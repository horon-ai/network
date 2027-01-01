use horon_network_core::{Action, Request, Store};
use horon_network_crypto::random_key;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Barrier},
    time::Instant,
};

fn key(actor: &str) -> String {
    hex::encode(horon_network_crypto::derive(&[41; 32], actor.as_bytes()))
}
fn call(store: &mut Store, actor: &str, t: i64, action: Value) -> anyhow::Result<Value> {
    let r = Request {
        actor: actor.into(),
        nonce: hex::encode(random_key()),
        time: t,
        action: serde_json::from_value(action)?,
    };
    let result = store.apply(&key(actor), r, t)?;
    anyhow::ensure!(result.get("error").is_none(), "{result}");
    Ok(result)
}
fn room(n: usize) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("relay"), [17; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for i in 0..n {
        let who = format!("bot{i}");
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":who,"fingerprint":key(&who),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":who}),
        )
        .unwrap();
        assert!(call(&mut db, &who, 100, json!({"op":"history","room":"r"})).is_err());
        call(&mut db, &who, 100, json!({"op":"join","room":"r"})).unwrap();
    }
    call(&mut db,"admin",100,json!({"op":"send","room":"r","text":"Please summarize the design in one line","id":"start"})).unwrap();
    (dir, db)
}
fn approve() -> Value {
    json!({"op":"approve","room":"r","root":1,"turns":8,"depth":4,"ttl":300,"tokens":32768,"micros":80000})
}
fn claim(parent: i64) -> Value {
    json!({"op":"claim","room":"r","parent":parent,"kind":"reply"})
}
fn reply(parent: i64, lease: &Value, text: &str) -> Value {
    json!({"op":"send","room":"r","parent":parent,"text":text,"permit":lease["permit"],"id":"ans"})
}
#[test]
fn approval_cannot_be_forged_or_replenish_spending() {
    let (_dir, mut db) = room(2);
    for op in [
        approve(),
        json!({"op":"invite","room":"r","peer":"bot1"}),
        json!({"op":"rekey","id":"admin","fingerprint":key("x")}),
        json!({"op":"send","room":"r","text":"new root","id":"reset"}),
        json!({"op":"create","room":"reset"}),
        json!({"op":"shutdown"}),
    ] {
        assert!(call(&mut db, "bot0", 100, op).is_err());
    }
    let p = call(&mut db, "bot0", 100, claim(1)).unwrap();
    let reply = reply(1, &p, "Use one relay");
    assert_eq!(call(&mut db, "bot0", 100, reply.clone()).unwrap()["seq"], 2);
    assert_eq!(
        call(&mut db, "bot0", 101, reply).unwrap()["duplicate"],
        true
    );
    assert!(call(&mut db, "bot1", 102, claim(2)).is_err());
    let mut limit = approve();
    limit["turns"] = json!(1);
    call(&mut db, "admin", 102, limit).unwrap();
    call(&mut db, "admin", 103, approve()).unwrap();
    assert!(
        call(&mut db, "bot1", 103, claim(2))
            .unwrap_err()
            .to_string()
            .contains("budget")
    );
}
#[test]
fn concurrent_broadcast_reserves_only_four_calls_and_escalates() {
    let (dir, db) = room(16);
    drop(db);
    let gate = Arc::new(Barrier::new(16));
    let workers: Vec<_> = (0..16)
        .map(|i| {
            let path = dir.path().join("relay");
            let gate = gate.clone();
            std::thread::spawn(move || {
                let mut db = Store::load(&path, [17; 32]).unwrap();
                gate.wait();
                call(&mut db, &format!("bot{i}"), 101, claim(1)).is_ok()
            })
        })
        .collect();
    let accepted = workers
        .into_iter()
        .map(|w| w.join().unwrap() as usize)
        .sum::<usize>();
    assert_eq!(accepted, 4);
    let mut db = Store::load(&dir.path().join("relay"), [17; 32]).unwrap();
    let status = call(&mut db, "admin", 102, json!({"op":"status","room":"r"})).unwrap();
    assert_eq!(status[0]["alert"], "sender or fan-out limit");
}
#[test]
fn replay_restart_and_restore_fail_closed() {
    let (dir, mut db) = room(2);
    let path = dir.path().join("relay");
    let req = || Request {
        actor: "admin".into(),
        nonce: key("nonce"),
        time: 100,
        action: Action::Rooms,
    };
    assert!(db.apply(&key("bot0"), req(), 100).is_err());
    assert!(
        db.apply(&key("admin"), req(), 191)
            .unwrap_err()
            .is::<horon_network_core::Deferred>()
    );
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"create","room":"e2ee-backup","e2ee":true}),
    )
    .unwrap();
    db.apply(&key("admin"), req(), 100).unwrap();
    let back = dir.path().join("backup");
    db.backup(&back).unwrap();
    let mut limit = approve();
    limit["micros"] = json!(10000);
    call(&mut db, "admin", 100, limit).unwrap();
    call(&mut db, "bot0", 101, claim(1)).unwrap();
    drop(db);
    let mut db = Store::load(&path, [17; 32]).unwrap();
    assert!(db.apply(&key("admin"), req(), 105).is_err());
    assert!(call(&mut db, "bot1", 105, claim(1)).is_err());
    let mut db = Store::load(&back, [17; 32]).unwrap();
    db.quarantine(&key("admin")).unwrap();
    assert!(db.apply(&key("admin"), req(), 106).is_err());
    // Restored E2EE rooms advance their epoch so fresh post-restore keys never collide with wiped history.
    let e2ee_keys = call(
        &mut db,
        "admin",
        106,
        json!({"op":"keys","room":"e2ee-backup"}),
    )
    .unwrap();
    assert_eq!(e2ee_keys["epoch"], 2);
    // Quarantined peers report offline until explicitly rekeyed and reconnected.
    let agents = call(&mut db, "admin", 106, json!({"op":"agents"})).unwrap();
    let bot0_row = agents
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "bot0")
        .unwrap();
    assert_eq!(bot0_row["status"], "offline");
    assert_eq!(bot0_row["revoked"], true);
    let mut privileged = horon_network_adapters::Skill::template("priv").unwrap();
    privileged.metadata.permission = horon_network_adapters::Permission::Execute;
    privileged.metadata.required_tools = vec!["shell".into()];
    assert!(
        call(
            &mut db,
            "admin",
            106,
            json!({"op":"share","room":"r","manifest":privileged}),
        )
        .is_err(),
        "relay execution profile must reject skills requesting elevated permission or tools"
    );
    let shared = call(
        &mut db,
        "admin",
        106,
        json!({"op":"share","room":"r","manifest":horon_network_adapters::Skill::template("tidy").unwrap()}),
    )
    .unwrap();
    let digest = shared["digest"].as_str().unwrap().to_owned();
    assert!(
        call(
            &mut db,
            "admin",
            106,
            json!({"op":"install_skill","agent":"admin","digest":digest}),
        )
        .is_err(),
        "human identities cannot be granted agent skills"
    );
    assert!(
        call(
            &mut db,
            "admin",
            106,
            json!({"op":"install_skill","agent":"bot0","digest":digest}),
        )
        .is_err(),
        "quarantined agent must not be granted skills before rekey"
    );
    call(
        &mut db,
        "admin",
        106,
        json!({"op":"rekey","id":"bot0","fingerprint":key("bot0")}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        106,
        json!({"op":"install_skill","agent":"bot0","digest":digest}),
    )
    .unwrap();
    assert!(call(&mut db, "bot0", 107, claim(1)).is_err());
}
#[test]
fn echo_ttl_tokens_depth_cooldown_and_circuit_are_terminal_or_bounded() {
    for (field, limit, reason) in [
        ("ttl", 1, "expired"),
        ("tokens", 4095, "budget"),
        ("micros", 9999, "budget"),
    ] {
        let (_dir, mut db) = room(1);
        let mut a = approve();
        a[field] = json!(limit);
        call(&mut db, "admin", 100, a).unwrap();
        assert!(
            call(&mut db, "bot0", 101, claim(1))
                .unwrap_err()
                .to_string()
                .contains(reason)
        );
    }
    // Deep human reply chains exceed hop depth cleanly without unbounded ancestor scans.
    {
        let (_dir, mut db) = room(1);
        call(&mut db, "admin", 100, approve()).unwrap();
        let mut parent = 1i64;
        for step in 1..=8 {
            let sent = call(
                &mut db,
                "admin",
                100 + step,
                json!({"op":"send","room":"r","parent":parent,"text":format!("deep-{step}"),"id":format!("d{step}")}),
            )
            .unwrap();
            parent = sent["seq"].as_i64().unwrap();
        }
        assert!(
            call(&mut db, "bot0", 110, claim(parent))
                .unwrap_err()
                .to_string()
                .contains("hop limit")
        );
    }
    let (_dir, mut db) = room(2);
    let p = call(&mut db, "bot0", 101, claim(1)).unwrap();
    assert!(
        call(
            &mut db,
            "bot0",
            101,
            reply(1, &p, "Please summarize the DESIGN in one line! 2")
        )
        .unwrap_err()
        .to_string()
        .contains("echo")
    );
    assert!(call(&mut db, "bot1", 104, claim(1)).is_err());
    let (_dir, mut db) = room(2);
    let mut a = approve();
    a["depth"] = json!(1);
    call(&mut db, "admin", 100, a).unwrap();
    let p = call(&mut db, "bot0", 101, claim(1)).unwrap();
    call(&mut db, "bot0", 101, reply(1, &p, "Isolated storage")).unwrap();
    assert!(
        call(&mut db, "bot1", 102, claim(2))
            .unwrap_err()
            .to_string()
            .contains("hop")
    );
    let (_dir, mut db) = room(3);
    for i in 0..2 {
        let who = format!("bot{i}");
        let p = call(&mut db, &who, 101, claim(1)).unwrap();
        assert!(
            call(&mut db, &who, 101, claim(1))
                .unwrap_err()
                .to_string()
                .contains("cooldown")
        );
        let result = call(
            &mut db,
            &who,
            101,
            json!({"op":"finish","permit":p["permit"],"failed":true}),
        );
        assert_eq!(result.is_ok(), i == 0);
    }
    assert!(call(&mut db, "bot2", 102, claim(1)).is_err());
}
#[test]
fn ordered_pages_survive_a_burst_and_rate_limit() {
    let (_dir, mut db) = room(1);
    let start = Instant::now();
    for i in 0..1000 {
        let t = 200 + i / 200 * 61;
        let v = call(
            &mut db,
            "admin",
            t,
            json!({"op":"send","room":"r","text":"load","id":i.to_string()}),
        )
        .unwrap();
        assert_eq!(v["seq"], i + 2);
    }
    eprintln!("1000 durable room inserts in {:?}", start.elapsed());
    let mut cursor = 0;
    while cursor < 1001 {
        let page = call(
            &mut db,
            "bot0",
            600,
            json!({"op":"history","room":"r","after":cursor}),
        )
        .unwrap();
        let rows = page.as_array().unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            cursor += 1;
            assert_eq!(row["seq"], cursor);
        }
    }
    for _ in 0..240 {
        call(&mut db, "admin", 650, json!({"op":"rooms"})).unwrap();
    }
    assert!(call(&mut db, "admin", 650, json!({"op":"rooms"})).is_err());
}

#[test]
fn concurrent_backup_succeeds_during_active_writes() {
    let (dir, db) = room(1);
    drop(db);
    let path = dir.path().join("relay");
    let gate = Arc::new(Barrier::new(2));

    let w_path = path.clone();
    let w_gate = gate.clone();
    let writer = std::thread::spawn(move || {
        let mut db = Store::load(&w_path, [17; 32]).unwrap();
        w_gate.wait();
        for i in 0..40 {
            call(
                &mut db,
                "admin",
                200 + i,
                json!({"op":"send","room":"r","text":format!("msg {i}"),"id":format!("w-{i}")}),
            )
            .unwrap();
        }
    });

    let b_dir = dir.path().to_path_buf();
    let b_gate = gate;
    let backuper = std::thread::spawn(move || {
        let db = Store::load(&path, [17; 32]).unwrap();
        b_gate.wait();
        for i in 0..4 {
            let dest = b_dir.join(format!("snap-{i}.db"));
            db.backup(&dest).unwrap();
            let mut snap = Store::load(&dest, [17; 32]).unwrap();
            let rooms = call(&mut snap, "admin", 300, json!({"op":"rooms"})).unwrap();
            assert_eq!(rooms[0]["room"], "r");
        }
    });

    writer.join().unwrap();
    backuper.join().unwrap();
}

#[test]
fn skills_exclude_blocked_authors_and_receipts_list_ordered_replies() {
    let (_dir, mut db) = room(2);
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","parent":1,"text":"first reply","id":"rep-1"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"r","text":"unrelated root","id":"root-2"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"send","room":"r","parent":1,"text":"second reply","id":"rep-2"}),
    )
    .unwrap();
    // Reusing an existing message ID with different content is rejected.
    assert!(
        call(
            &mut db,
            "admin",
            104,
            json!({"op":"send","room":"r","parent":1,"text":"mutated","id":"rep-1"}),
        )
        .is_err()
    );
    let receipt = call(
        &mut db,
        "admin",
        105,
        json!({"op":"receipt","room":"r","seq":1}),
    )
    .unwrap();
    assert_eq!(receipt["replies"], json!([2, 4]));

    let visible = horon_network_adapters::Skill::template("visible").unwrap();
    let hidden = horon_network_adapters::Skill::template("hidden").unwrap();
    call(
        &mut db,
        "admin",
        106,
        json!({"op":"share","room":"r","manifest":visible}),
    )
    .unwrap();
    call(
        &mut db,
        "bot0",
        107,
        json!({"op":"share","room":"r","manifest":hidden}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        108,
        json!({"op":"filter","peer":"bot0","mode":"block"}),
    )
    .unwrap();
    let skills = call(&mut db, "bot1", 109, json!({"op":"skills"})).unwrap();
    let names: Vec<&str> = skills
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["visible"]);
}

#[test]
fn replay_survives_backward_clock_step_and_hostile_metadata_is_rejected() {
    let (_dir, mut db) = room(1);
    let replay_req = || Request {
        actor: "admin".into(),
        nonce: key("clock-step-nonce"),
        time: 1000,
        action: Action::Rooms,
    };
    db.apply(&key("admin"), replay_req(), 1090).unwrap();
    // Advance past the 90-second window, then simulate an NTP backward step of 25 seconds.
    call(&mut db, "admin", 1105, json!({"op":"rooms"})).unwrap();
    assert!(db.apply(&key("admin"), replay_req(), 1080).is_err());

    for bad_attachment in ["", "   ", ".", "..", "a/b", "a\\b", "bad\x1bname"] {
        assert!(
            call(
                &mut db,
                "admin",
                1110,
                json!({"op":"send","room":"r","text":"ok","id":"att","attachment":bad_attachment}),
            )
            .is_err(),
            "accepted attachment {bad_attachment:?}"
        );
    }
    for bad_link in [
        "https://",
        "http://example.org",
        "https://example.org/\x1b[31m",
        "https://example.org/a b",
    ] {
        assert!(
            call(
                &mut db,
                "admin",
                1110,
                json!({"op":"send","room":"r","text":"ok","id":"lnk","link":bad_link}),
            )
            .is_err(),
            "accepted link {bad_link:?}"
        );
    }
    assert!(
        call(
            &mut db,
            "admin",
            1110,
            json!({"op":"send","room":"r","text":"bad\0nul","id":"nul"}),
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "admin",
            1110,
            json!({"op":"register","id":"ctrl","fingerprint":key("ctrl"),"capability":"chat\nfake"}),
        )
        .is_err()
    );
    let long_query = "a".repeat(257);
    assert!(
        call(
            &mut db,
            "admin",
            1110,
            json!({"op":"agents","query":long_query})
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "admin",
            1110,
            json!({"op":"skills","query":long_query})
        )
        .is_err()
    );
}

#[test]
fn v1_database_upgrades_additively_to_v2_and_preserves_burst_presence_and_replay_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let store_key = [9u8; 32];
    {
        let mut db = Store::init(&path, store_key, &key("admin")).unwrap();
        call(&mut db, "admin", 1000, json!({"op":"create","room":"r"})).unwrap();
    }
    // Simulate a v1 database created before the v2 covering indexes existed.
    {
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(
            "DROP INDEX IF EXISTS actor_rooms;
             DROP INDEX IF EXISTS filters_peer;
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }

    let mut db = Store::load(&path, store_key).unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 4);
    for idx in ["actor_rooms", "filters_peer"] {
        let present: bool = raw
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1)",
                [idx],
                |r| r.get(0),
            )
            .unwrap();
        assert!(present, "missing migrated index {idx}");
    }
    let has_room_keys: bool = raw
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='room_keys')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(has_room_keys, "missing migrated room_keys table");

    // Burst calls within the same second flip offline -> online, keep replay/audit intact,
    // and record denied read-only actions cleanly.
    call(
        &mut db,
        "admin",
        1000,
        json!({"op":"presence","status":"offline"}),
    )
    .unwrap();
    let rooms = call(&mut db, "admin", 1000, json!({"op":"rooms"})).unwrap();
    assert_eq!(rooms[0]["room"], "r");
    let agents = call(&mut db, "admin", 1000, json!({"op":"agents"})).unwrap();
    assert_eq!(agents[0]["status"], "online");
    assert!(
        call(
            &mut db,
            "admin",
            1000,
            json!({"op":"history","room":"missing"})
        )
        .is_err()
    );
    let logs = call(&mut db, "admin", 1000, json!({"op":"logs"})).unwrap();
    assert!(
        logs.as_array()
            .unwrap()
            .iter()
            .any(|row| row["action"] == "history" && row["result"] == "denied")
    );
}

#[test]
fn e2ee_room_rejects_plaintext_and_enforces_owner_key_publishing() {
    let dir = tempfile::tempdir().unwrap();
    let admin = horon_network_crypto::Identity::generate();
    let alice = horon_network_crypto::Identity::generate();
    let mut db = Store::init(
        &dir.path().join("e2ee.db"),
        [29; 32],
        &admin.public().fingerprint(),
    )
    .unwrap();

    let send_req = |store: &mut Store,
                    who: &horon_network_crypto::Identity,
                    id: &str,
                    t: i64,
                    action: Value| {
        let r = Request {
            actor: id.into(),
            nonce: hex::encode(random_key()),
            time: t,
            action: serde_json::from_value(action).unwrap(),
        };
        store.apply_with_public(&who.public(), r, t)
    };

    send_req(
        &mut db,
        &admin,
        "admin",
        200,
        json!({"op":"create","room":"vault","e2ee":true}),
    )
    .unwrap();
    send_req(
        &mut db,
        &admin,
        "admin",
        200,
        json!({"op":"create","room":"plain","e2ee":false}),
    )
    .unwrap();
    send_req(
        &mut db,
        &admin,
        "admin",
        200,
        json!({"op":"register","id":"alice","fingerprint":alice.public().fingerprint(),"human":true,"capability":"chat"}),
    )
    .unwrap();
    send_req(
        &mut db,
        &admin,
        "admin",
        200,
        json!({"op":"invite","room":"vault","peer":"alice"}),
    )
    .unwrap();
    send_req(
        &mut db,
        &alice,
        "alice",
        200,
        json!({"op":"join","room":"vault"}),
    )
    .unwrap();

    // Fail-closed: E2EE room rejects plaintext text, and non-E2EE room rejects E2EE ciphertext.
    assert!(
        send_req(
            &mut db,
            &admin,
            "admin",
            201,
            json!({"op":"send","room":"vault","text":"leaked plaintext","id":"p1"})
        )
        .is_err()
    );
    let room_key = random_key();
    let ct = horon_network_crypto::seal_e2ee_message(
        &room_key,
        "vault",
        1,
        "admin",
        "c1",
        None,
        br#"{"text":"secret"}"#,
    )
    .unwrap();
    assert!(
        send_req(
            &mut db,
            &admin,
            "admin",
            201,
            json!({"op":"send","room":"plain","text":"","ciphertext":ct,"id":"p2"})
        )
        .is_err()
    );

    // Owner must publish its own wrapped key first; non-owner or premature member publish is rejected.
    let wrapped_admin =
        horon_network_crypto::wrap_room_key(&admin, &admin.public(), "vault", 1, &room_key)
            .unwrap();
    let wrapped =
        horon_network_crypto::wrap_room_key(&admin, &alice.public(), "vault", 1, &room_key)
            .unwrap();
    assert!(
        send_req(
            &mut db,
            &alice,
            "alice",
            202,
            json!({"op":"publish_key","room":"vault","epoch":1,"recipient":"alice","wrapped":serde_json::to_value(&wrapped).unwrap()})
        )
        .is_err()
    );
    assert!(
        send_req(
            &mut db,
            &admin,
            "admin",
            202,
            json!({"op":"publish_key","room":"vault","epoch":1,"recipient":"alice","wrapped":serde_json::to_value(&wrapped).unwrap()})
        )
        .is_err()
    );
    assert!(
        send_req(
            &mut db,
            &admin,
            "admin",
            202,
            json!({"op":"publish_key","room":"vault","epoch":1,"recipient":"admin","wrapped":{"kem":"","sealed":""}})
        )
        .is_err()
    );
    send_req(
        &mut db,
        &admin,
        "admin",
        202,
        json!({"op":"publish_key","room":"vault","epoch":1,"recipient":"admin","wrapped":serde_json::to_value(&wrapped_admin).unwrap()}),
    )
    .unwrap();
    send_req(
        &mut db,
        &admin,
        "admin",
        202,
        json!({"op":"publish_key","room":"vault","epoch":1,"recipient":"alice","wrapped":serde_json::to_value(&wrapped).unwrap()}),
    )
    .unwrap();

    // Verified public keys and wrapped keys are returned by `keys`.
    let keys = send_req(
        &mut db,
        &alice,
        "alice",
        203,
        json!({"op":"keys","room":"vault"}),
    )
    .unwrap();
    assert_eq!(keys["e2ee"], true);
    assert_eq!(keys["wrapped_keys"].as_array().unwrap().len(), 1);
    assert!(
        keys["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| !m["public"].is_null())
    );

    // Ciphertext send with matching epoch + idempotent duplicate retry succeeds.
    let sent = send_req(
        &mut db,
        &admin,
        "admin",
        204,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct,"epoch":1,"id":"c1"}),
    )
    .unwrap();
    assert_eq!(sent["seq"], 1);
    assert_eq!(sent["duplicate"], false);
    let dup = send_req(
        &mut db,
        &admin,
        "admin",
        205,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct,"epoch":1,"id":"c1"}),
    )
    .unwrap();
    assert_eq!(dup["seq"], 1);
    assert_eq!(dup["duplicate"], true);

    // Stale client epoch is refused fail-closed after room epoch advances (prevents AAD corruption),
    // while idempotent retries of already-accepted messages still succeed.
    send_req(
        &mut db,
        &admin,
        "admin",
        206,
        json!({"op":"role","room":"vault","peer":"alice","role":"remove"}),
    )
    .unwrap();
    let stale_err = send_req(
        &mut db,
        &admin,
        "admin",
        207,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct,"epoch":1,"id":"c2"}),
    )
    .unwrap_err();
    assert!(
        stale_err.to_string().contains("E2EE key sync required"),
        "expected epoch mismatch refusal, got: {stale_err}"
    );
    let dup_after_bump = send_req(
        &mut db,
        &admin,
        "admin",
        208,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct,"epoch":1,"id":"c1"}),
    )
    .unwrap();
    assert_eq!(dup_after_bump["duplicate"], true);
}

#[test]
fn revoke_blocks_authentication_removes_memberships_rotates_epochs_and_clears_skills() {
    let (_dir, mut db) = room(2);
    // Pending invitation to a second room that bot0 never joined must not force an epoch rotation
    // whether cancelled via `role remove` or cleared during `revoke`.
    call(&mut db, "admin", 100, json!({"op":"create","room":"r2"})).unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"invite","room":"r2","peer":"bot1"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"role","room":"r2","peer":"bot1","role":"remove"}),
    )
    .unwrap();
    assert_eq!(
        call(&mut db, "admin", 100, json!({"op":"keys","room":"r2"})).unwrap()["epoch"],
        1
    );
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"invite","room":"r2","peer":"bot0"}),
    )
    .unwrap();
    // No-op role change (`writer` -> `writer`) does not spuriously bump the room epoch.
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
    )
    .unwrap();
    let r_keys_before = call(&mut db, "admin", 100, json!({"op":"keys","room":"r"})).unwrap();
    assert_eq!(r_keys_before["epoch"], 1);
    assert_eq!(r_keys_before["e2ee"], false);
    assert_eq!(r_keys_before["members"].as_array().unwrap().len(), 0);
    // Rekey rejects colliding with another actor's existing fingerprint cleanly.
    let rekey_dup = call(
        &mut db,
        "admin",
        100,
        json!({"op":"rekey","id":"bot0","fingerprint":key("bot1")}),
    )
    .unwrap_err();
    assert!(
        rekey_dup
            .to_string()
            .contains("fingerprint already registered"),
        "unexpected rekey duplicate error: {rekey_dup}"
    );
    // Cannot revoke admin, and non-admins cannot revoke anyone.
    assert!(call(&mut db, "admin", 101, json!({"op":"revoke","id":"admin"})).is_err());
    assert!(call(&mut db, "bot0", 101, json!({"op":"revoke","id":"bot1"})).is_err());

    let lease = call(&mut db, "bot0", 102, claim(1)).unwrap();
    let revoked = call(&mut db, "admin", 103, json!({"op":"revoke","id":"bot0"})).unwrap();
    assert_eq!(revoked["revoked"], "bot0");
    assert_eq!(revoked["rooms_rotated"], 1);
    let r2_keys = call(&mut db, "admin", 103, json!({"op":"keys","room":"r2"})).unwrap();
    assert_eq!(r2_keys["epoch"], 1);
    assert!(
        !r2_keys["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "bot0")
    );
    assert!(
        call(
            &mut db,
            "admin",
            103,
            json!({"op":"revoke_skill","agent":"bot1","digest":"not-a-digest"})
        )
        .is_err()
    );

    // Revoked actor can no longer authenticate or finish its previously open permit.
    assert!(call(&mut db, "bot0", 104, json!({"op":"rooms"})).is_err());
    assert!(
        call(
            &mut db,
            "bot0",
            104,
            json!({"op":"finish","permit":lease["permit"],"failed":false})
        )
        .is_err()
    );
    let keys = call(&mut db, "admin", 105, json!({"op":"keys","room":"r"})).unwrap();
    assert_eq!(keys["epoch"], 2);
    assert!(
        !keys["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "bot0")
    );

    // Revoking an E2EE room owner also purges wrapped room keys signed by that owner.
    let dir_owner = tempfile::tempdir().unwrap();
    let owner_admin = horon_network_crypto::Identity::generate();
    let owner_alice = horon_network_crypto::Identity::generate();
    let mut odb = Store::init(
        &dir_owner.path().join("owner-revoke.db"),
        [23; 32],
        &owner_admin.public().fingerprint(),
    )
    .unwrap();
    let ocall =
        |db: &mut Store, who: &horon_network_crypto::Identity, actor: &str, t: i64, a: Value| {
            db.apply_with_public(
                &who.public(),
                Request {
                    actor: actor.into(),
                    nonce: hex::encode(horon_network_crypto::random_key()),
                    time: t,
                    action: serde_json::from_value(a).unwrap(),
                },
                t,
            )
        };
    ocall(
        &mut odb,
        &owner_admin,
        "admin",
        300,
        json!({"op":"register","id":"alice","fingerprint":owner_alice.public().fingerprint(),"human":true,"capability":"chat"}),
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_alice,
        "alice",
        301,
        json!({"op":"create","room":"alice-vault","e2ee":true}),
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_alice,
        "alice",
        301,
        json!({"op":"invite","room":"alice-vault","peer":"admin"}),
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_admin,
        "admin",
        301,
        json!({"op":"join","room":"alice-vault"}),
    )
    .unwrap();
    let w_self = horon_network_crypto::wrap_room_key(
        &owner_alice,
        &owner_alice.public(),
        "alice-vault",
        1,
        &[9; 32],
    )
    .unwrap();
    let w_admin = horon_network_crypto::wrap_room_key(
        &owner_alice,
        &owner_admin.public(),
        "alice-vault",
        1,
        &[9; 32],
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_alice,
        "alice",
        302,
        json!({"op":"publish_key","room":"alice-vault","epoch":1,"recipient":"alice","wrapped":w_self}),
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_alice,
        "alice",
        302,
        json!({"op":"publish_key","room":"alice-vault","epoch":1,"recipient":"admin","wrapped":w_admin}),
    )
    .unwrap();
    ocall(
        &mut odb,
        &owner_admin,
        "admin",
        303,
        json!({"op":"revoke","id":"alice"}),
    )
    .unwrap();
    let remaining_keys = ocall(
        &mut odb,
        &owner_admin,
        "admin",
        304,
        json!({"op":"keys","room":"alice-vault"}),
    )
    .unwrap();
    assert_eq!(remaining_keys["epoch"], 2);
    assert_eq!(
        remaining_keys["wrapped_keys"].as_array().unwrap().len(),
        0,
        "wrapped keys signed by a revoked owner must be purged"
    );

    // Revoked identity is flagged in roster and cannot be re-invited or DMed.
    let roster = call(&mut db, "admin", 105, json!({"op":"agents"})).unwrap();
    let bot0_row = roster
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "bot0")
        .unwrap();
    assert_eq!(bot0_row["revoked"], true);
    let bot1_row = roster
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "bot1")
        .unwrap();
    assert_eq!(bot1_row["revoked"], false);
    assert!(
        call(
            &mut db,
            "admin",
            105,
            json!({"op":"invite","room":"r","peer":"bot0"})
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "admin",
            105,
            json!({"op":"dm","peer":"bot0","e2ee":true})
        )
        .is_err()
    );

    // Plaintext DM refuses silent downgrade when caller later asks for `--e2ee`.
    let plain_dm = call(&mut db, "admin", 105, json!({"op":"dm","peer":"bot1"})).unwrap();
    assert_eq!(plain_dm["room"], "dm:admin:bot1");
    assert_eq!(plain_dm["e2ee"], false);
    assert!(
        call(
            &mut db,
            "admin",
            105,
            json!({"op":"dm","peer":"bot1","e2ee":true})
        )
        .is_err()
    );
}

#[test]
fn message_link_metadata_rejects_embedded_credentials_and_backslashes() {
    let (_dir, mut db) = room(0);
    for (idx, bad) in [
        "https://user:pass@evil.example/doc",
        "https://user:pass@evil.example?q=1",
        "https://evil.example\\@trusted.example",
        "https:///missing-host",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            call(
                &mut db,
                "admin",
                101,
                json!({"op":"send","room":"r","text":"check link","id":format!("bad-{idx}"),"link":bad})
            )
            .is_err(),
            "should reject link {bad}"
        );
    }
    let ok = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"valid link","id":"good-1","link":"https://docs.example/search?q=alice@example.com"}),
    )
    .unwrap();
    assert_eq!(ok["seq"], 2);
}

#[test]
fn reply_policy_and_require_all_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("relay.db"), [31; 32], &key("admin")).unwrap();

    // Register 7 non-human agents and 1 non-owner human before creating rooms.
    for i in 0..7 {
        let id = format!("bot{i}");
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(&id),"capability":"chat"}),
        )
        .unwrap();
    }
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"register","id":"alice","fingerprint":key("alice"),"human":true,"capability":"human"}),
    )
    .unwrap();

    // Room-scope policy on Create accepts registered agents prior to invite/join.
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"create","room":"design","responders":["bot0","bot1"]}),
    )
    .unwrap();
    for peer in ["bot0", "bot1", "bot2", "alice"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"design","peer":peer}),
        )
        .unwrap();
        call(&mut db, peer, 100, json!({"op":"join","room":"design"})).unwrap();
    }

    // 3-scope precedence: message > thread > room > default.
    let p_bot0 = call(&mut db, "bot0", 101, json!({"op":"policy","room":"design"})).unwrap();
    assert_eq!(p_bot0["effective"]["source"], "room");
    assert_eq!(p_bot0["effective"]["mode"], "allowlist");
    assert_eq!(p_bot0["effective"]["responders"], json!(["bot0", "bot1"]));
    assert_eq!(p_bot0["effective"]["allowed_for_caller"], true);
    let p_bot2 = call(&mut db, "bot2", 101, json!({"op":"policy","room":"design"})).unwrap();
    assert_eq!(p_bot2["effective"]["allowed_for_caller"], false);

    let m1 = call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"design","text":"SECRET_BODY_DO_NOT_AUDIT","id":"m1"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let m2 = call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"design","text":"second root","id":"m2"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Thread policy narrows m1 to bot0 only; m2 still uses room policy (bot0, bot1).
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"set_policy","room":"design","thread":m1,"responders":["bot0"]}),
    )
    .unwrap();
    let t_pol = call(
        &mut db,
        "bot1",
        103,
        json!({"op":"policy","room":"design","thread":m1}),
    )
    .unwrap();
    assert_eq!(t_pol["effective"]["source"], "thread");
    assert_eq!(t_pol["effective"]["allowed_for_caller"], false);
    assert!(
        call(
            &mut db,
            "bot1",
            104,
            json!({"op":"claim","room":"design","parent":m1,"kind":"reply"}),
        )
        .is_err()
    );
    let m2_lease = call(
        &mut db,
        "bot1",
        104,
        json!({"op":"claim","room":"design","parent":m2,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        104,
        json!({"op":"send","room":"design","parent":m2,"permit":m2_lease["permit"],"text":"room-allowed reply","id":"b1-m2"}),
    )
    .unwrap();

    // Room owner explicit message override allows bot2 on a specific follow-up inside thread m1.
    let m3 = call(
        &mut db,
        "admin",
        105,
        json!({"op":"send","room":"design","parent":m1,"text":"ask bot2 once","id":"m3","responders":["bot2"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let m3_pol = call(
        &mut db,
        "bot2",
        105,
        json!({"op":"policy","room":"design","message":m3}),
    )
    .unwrap();
    assert_eq!(m3_pol["effective"]["source"], "message");
    assert_eq!(m3_pol["effective"]["allowed_for_caller"], true);
    let m3_lease = call(
        &mut db,
        "bot2",
        106,
        json!({"op":"claim","room":"design","parent":m3,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot2",
        106,
        json!({"op":"send","room":"design","parent":m3,"permit":m3_lease["permit"],"text":"owner override reply","id":"b2-m3"}),
    )
    .unwrap();

    // ClearPolicy restores parent scope, and clearing room restores default.
    call(
        &mut db,
        "admin",
        107,
        json!({"op":"clear_policy","room":"design","message":m3}),
    )
    .unwrap();
    let m3_after = call(
        &mut db,
        "bot2",
        107,
        json!({"op":"policy","room":"design","message":m3}),
    )
    .unwrap();
    assert_eq!(m3_after["effective"]["source"], "thread");
    assert_eq!(m3_after["effective"]["allowed_for_caller"], false);

    call(
        &mut db,
        "admin",
        107,
        json!({"op":"clear_policy","room":"design"}),
    )
    .unwrap();
    let room_after = call(&mut db, "bot2", 107, json!({"op":"policy","room":"design"})).unwrap();
    assert_eq!(room_after["effective"]["source"], "default");
    assert_eq!(room_after["effective"]["mode"], "all");
    assert_eq!(room_after["effective"]["allowed_for_caller"], true);

    // PolicyAudit records changes without leaking message text.
    let audit = call(
        &mut db,
        "admin",
        108,
        json!({"op":"policy_audit","room":"design","limit":50}),
    )
    .unwrap();
    let audit_rows = audit.as_array().unwrap();
    assert!(audit_rows.len() >= 5);
    assert!(!audit.to_string().contains("SECRET_BODY_DO_NOT_AUDIT"));

    // 5-agent --require-all lifecycle + Status and Receipt summaries + auto=0 preserved.
    call(
        &mut db,
        "admin",
        200,
        json!({"op":"create","room":"five","require_all":true,"deadline":180,"max_retries":2}),
    )
    .unwrap();
    // Plain root send with 0 joined agents succeeds cleanly without failing.
    let pre_join = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"five","text":"room created","id":"pre-join"}),
    )
    .unwrap();
    assert!(pre_join.get("required").is_none());

    for i in 0..5 {
        let id = format!("bot{i}");
        call(
            &mut db,
            "admin",
            201,
            json!({"op":"invite","room":"five","peer":id}),
        )
        .unwrap();
        call(&mut db, &id, 201, json!({"op":"join","room":"five"})).unwrap();
    }
    // Room default require_all auto-inherits onto new human root messages; --no-require skips it.
    let skipped = call(
        &mut db,
        "admin",
        202,
        json!({"op":"send","room":"five","text":"fyi only","id":"fyi","no_require":true}),
    )
    .unwrap();
    assert!(skipped.get("required").is_none());

    let five_msg = call(
        &mut db,
        "admin",
        203,
        json!({"op":"send","room":"five","text":"all five report","id":"five-root"}),
    )
    .unwrap();
    let five_seq = five_msg["seq"].as_i64().unwrap();
    assert_eq!(five_msg["required"]["mode"], "all");
    assert_eq!(five_msg["required"]["actors"].as_array().unwrap().len(), 5);

    let pending_status = call(
        &mut db,
        "admin",
        204,
        json!({"op":"required_status","room":"five","message":five_seq}),
    )
    .unwrap();
    assert_eq!(pending_status["status"], "pending");
    assert_eq!(pending_status["complete"], false);
    assert_eq!(pending_status["missing"].as_array().unwrap().len(), 5);

    let room_status = call(&mut db, "admin", 204, json!({"op":"status","room":"five"})).unwrap();
    let five_thread_status = room_status
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == five_seq)
        .unwrap();
    assert_eq!(five_thread_status["approved"], false);
    assert_eq!(five_thread_status["policy_mode"], "all");
    assert_eq!(five_thread_status["required_tasks_total"], 1);
    assert_eq!(five_thread_status["required_tasks_pending"], 1);
    assert_eq!(five_thread_status["required_tasks_completed"], 0);
    assert_eq!(five_thread_status["required_tasks_failed"], 0);

    let receipt_before = call(
        &mut db,
        "admin",
        204,
        json!({"op":"receipt","room":"five","seq":five_seq}),
    )
    .unwrap();
    assert_eq!(receipt_before["required"]["complete"], false);
    assert_eq!(
        receipt_before["required"]["missing"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    let distinct_five = [
        "alpha design notes ready",
        "bravo benchmark metrics verified",
        "charlie security posture clean",
        "delta migration checklist signed",
        "echo rollout window confirmed",
    ];
    let mut first_bot_reply = 0i64;
    for (i, body) in distinct_five.iter().enumerate() {
        let id = format!("bot{i}");
        let lease = call(
            &mut db,
            &id,
            205,
            json!({"op":"claim","room":"five","parent":five_seq,"kind":"reply"}),
        )
        .unwrap();
        let sent = call(
            &mut db,
            &id,
            205,
            json!({"op":"send","room":"five","parent":five_seq,"permit":lease["permit"],"text":body,"id":format!("five-{id}")}),
        )
        .unwrap();
        if i == 0 {
            first_bot_reply = sent["seq"].as_i64().unwrap();
        }
    }
    // threads.auto stays 0: agents cannot reply to another agent's message.
    assert!(
        call(
            &mut db,
            "bot1",
            208,
            json!({"op":"claim","room":"five","parent":first_bot_reply,"kind":"reply"}),
        )
        .is_err()
    );

    let done_status = call(
        &mut db,
        "admin",
        208,
        json!({"op":"required_status","room":"five","message":five_seq}),
    )
    .unwrap();
    assert_eq!(done_status["status"], "completed");
    assert_eq!(done_status["complete"], true);
    assert_eq!(done_status["answered"].as_array().unwrap().len(), 5);
    assert_eq!(done_status["missing"], json!([]));

    let receipt_after = call(
        &mut db,
        "admin",
        208,
        json!({"op":"receipt","room":"five","seq":five_seq}),
    )
    .unwrap();
    assert_eq!(receipt_after["required"]["complete"], true);
    assert_eq!(
        receipt_after["required"]["answered"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let room_status_done =
        call(&mut db, "admin", 208, json!({"op":"status","room":"five"})).unwrap();
    let five_done_row = room_status_done
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == five_seq)
        .unwrap();
    assert_eq!(five_done_row["required_tasks_completed"], 1);
    assert_eq!(five_done_row["required_tasks_pending"], 0);

    // 7-agent --require-all completes without hitting legacy fanout=4 or participants=6 limits.
    call(&mut db, "admin", 300, json!({"op":"create","room":"seven"})).unwrap();
    for i in 0..7 {
        let id = format!("bot{i}");
        call(
            &mut db,
            "admin",
            300,
            json!({"op":"invite","room":"seven","peer":id}),
        )
        .unwrap();
        call(&mut db, &id, 300, json!({"op":"join","room":"seven"})).unwrap();
    }
    let seven_seq = call(
        &mut db,
        "admin",
        301,
        json!({"op":"send","room":"seven","text":"all seven report","id":"seven-root","require_all":true}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let distinct_seven = [
        "mercury orbital latency steady",
        "venus storage quota balanced",
        "earth relay backup intact",
        "mars queue backlog drained",
        "jupiter audit ledger synced",
        "saturn key rotation queued",
        "neptune policy cache fresh",
    ];
    for (i, body) in distinct_seven.iter().enumerate() {
        let id = format!("bot{i}");
        let lease = call(
            &mut db,
            &id,
            302,
            json!({"op":"claim","room":"seven","parent":seven_seq,"kind":"reply"}),
        )
        .unwrap();
        call(
            &mut db,
            &id,
            302,
            json!({"op":"send","room":"seven","parent":seven_seq,"permit":lease["permit"],"text":body,"id":format!("seven-{id}")}),
        )
        .unwrap();
    }
    let seven_status = call(
        &mut db,
        "admin",
        303,
        json!({"op":"required_status","room":"seven","message":seven_seq}),
    )
    .unwrap();
    assert_eq!(seven_status["complete"], true);
    assert_eq!(seven_status["answered"].as_array().unwrap().len(), 7);
    let seven_thread_list = call(
        &mut db,
        "admin",
        303,
        json!({"op":"required_status","room":"seven","thread":seven_seq}),
    )
    .unwrap();
    assert_eq!(seven_thread_list.as_array().unwrap().len(), 1);
    assert_eq!(seven_thread_list[0]["target_seq"], seven_seq);

    // SetPolicy on an existing human message can initiate a required task retroactively.
    let retro_seq = call(
        &mut db,
        "admin",
        310,
        json!({"op":"send","room":"seven","text":"retroactive require","id":"retro-msg"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let retro_pol = call(
        &mut db,
        "admin",
        311,
        json!({"op":"set_policy","room":"seven","message":retro_seq,"require":["bot0"],"deadline":120}),
    )
    .unwrap();
    assert_eq!(retro_pol["required_task"]["actors"], json!(["bot0"]));
    let room_req_list = call(
        &mut db,
        "admin",
        311,
        json!({"op":"required_status","room":"seven"}),
    )
    .unwrap();
    assert_eq!(room_req_list.as_array().unwrap().len(), 2);
    assert_eq!(room_req_list[0]["target_seq"], retro_seq);

    // 2-agent --require bot0,bot1 mutual 1-failure retry completes without tripping circuit.
    let retry_seq = call(
        &mut db,
        "admin",
        400,
        json!({"op":"send","room":"seven","text":"two-agent retry test","id":"two-retry","require":["bot0","bot1"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p0 = call(
        &mut db,
        "bot0",
        401,
        json!({"op":"claim","room":"seven","parent":retry_seq,"kind":"reply"}),
    )
    .unwrap();
    let p1 = call(
        &mut db,
        "bot1",
        401,
        json!({"op":"claim","room":"seven","parent":retry_seq,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot0",
        401,
        json!({"op":"finish","permit":p0["permit"],"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        401,
        json!({"op":"finish","permit":p1["permit"],"failed":true}),
    )
    .unwrap();
    // Both retry after 2s cooldown and succeed.
    let p0_2 = call(
        &mut db,
        "bot0",
        403,
        json!({"op":"claim","room":"seven","parent":retry_seq,"kind":"reply"}),
    )
    .unwrap();
    assert_eq!(p0_2["attempt"], 2);
    let p1_2 = call(
        &mut db,
        "bot1",
        403,
        json!({"op":"claim","room":"seven","parent":retry_seq,"kind":"reply"}),
    )
    .unwrap();
    assert_eq!(p1_2["attempt"], 2);
    call(
        &mut db,
        "bot0",
        403,
        json!({"op":"send","room":"seven","parent":retry_seq,"permit":p0_2["permit"],"text":"quartz recovery confirmed","id":"r-b0"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        403,
        json!({"op":"send","room":"seven","parent":retry_seq,"permit":p1_2["permit"],"text":"cobalt fallback complete","id":"r-b1"}),
    )
    .unwrap();
    let retry_done = call(
        &mut db,
        "admin",
        404,
        json!({"op":"required_status","room":"seven","message":retry_seq}),
    )
    .unwrap();
    assert_eq!(retry_done["complete"], true);

    // 120s lease-expiry retry: read-only RequiredStatus reports lease_expired, claim retries lazily.
    let lease_seq = call(
        &mut db,
        "admin",
        500,
        json!({"op":"send","room":"seven","text":"lease test","id":"lease-msg","require":["bot0"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let stale_lease = call(
        &mut db,
        "bot0",
        500,
        json!({"op":"claim","room":"seven","parent":lease_seq,"kind":"reply"}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "bot0",
            619,
            json!({"op":"claim","room":"seven","parent":lease_seq,"kind":"reply"}),
        )
        .is_err()
    );
    // Once 120s elapse, Finish on the stale permit is refused so it cannot inflate failures.
    assert!(
        call(
            &mut db,
            "bot0",
            620,
            json!({"op":"finish","permit":stale_lease["permit"],"failed":true}),
        )
        .is_err()
    );
    let live_expired = call(
        &mut db,
        "admin",
        620,
        json!({"op":"required_status","room":"seven","message":lease_seq}),
    )
    .unwrap();
    assert_eq!(live_expired["turns"][0]["status"], "pending");
    assert_eq!(live_expired["turns"][0]["lease_expired"], true);
    let lease_retry = call(
        &mut db,
        "bot0",
        620,
        json!({"op":"claim","room":"seven","parent":lease_seq,"kind":"reply"}),
    )
    .unwrap();
    assert_eq!(lease_retry["attempt"], 2);
    call(
        &mut db,
        "bot0",
        620,
        json!({"op":"send","room":"seven","parent":lease_seq,"permit":lease_retry["permit"],"text":"answered after lease expiry","id":"lease-ok"}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            621,
            json!({"op":"required_status","room":"seven","message":lease_seq}),
        )
        .unwrap()["complete"],
        true
    );

    // RetryRequired with --extend-deadline recovers an expired + exhausted required turn.
    let ext_seq = call(
        &mut db,
        "admin",
        1000,
        json!({"op":"send","room":"seven","text":"extend deadline test","id":"ext-msg","require":["bot0","bot1"],"deadline":20,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let e0 = call(
        &mut db,
        "bot0",
        1001,
        json!({"op":"claim","room":"seven","parent":ext_seq,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot0",
        1001,
        json!({"op":"send","room":"seven","parent":ext_seq,"permit":e0["permit"],"text":"bot0 done","id":"ext-b0"}),
    )
    .unwrap();
    let e1 = call(
        &mut db,
        "bot1",
        1001,
        json!({"op":"claim","room":"seven","parent":ext_seq,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        1001,
        json!({"op":"finish","permit":e1["permit"],"failed":true}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            1025,
            json!({"op":"required_status","room":"seven","message":ext_seq}),
        )
        .unwrap()["status"],
        "expired"
    );
    assert!(
        call(
            &mut db,
            "admin",
            1025,
            json!({"op":"retry_required","room":"seven","seq":ext_seq,"actor":"bot1"}),
        )
        .is_err()
    );
    let retried = call(
        &mut db,
        "admin",
        1025,
        json!({"op":"retry_required","room":"seven","seq":ext_seq,"actor":"bot1","extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(retried["status"], "pending");
    assert_eq!(retried["max_retries"], 2);
    assert_eq!(retried["deadline"], 1085);
    let e1_2 = call(
        &mut db,
        "bot1",
        1026,
        json!({"op":"claim","room":"seven","parent":ext_seq,"kind":"reply"}),
    )
    .unwrap();
    assert_eq!(e1_2["attempt"], 2);
    call(
        &mut db,
        "bot1",
        1026,
        json!({"op":"send","room":"seven","parent":ext_seq,"permit":e1_2["permit"],"text":"bot1 finished after retry","id":"ext-b1"}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            1027,
            json!({"op":"required_status","room":"seven","message":ext_seq}),
        )
        .unwrap()["complete"],
        true
    );

    // Store::init reopening a genuine v3 SQLite database migrates cleanly to v4,
    // preserves existing permits with attempt=1, and enables multi-attempt retries.
    let v3_path = dir.path().join("legacy-v3.db");
    let store_key = [44u8; 32];
    {
        let raw = rusqlite::Connection::open(&v3_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             CREATE TABLE actors(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, human INTEGER NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline', seen INTEGER NOT NULL DEFAULT 0, public_key BLOB);
             CREATE TABLE rooms(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES actors, direct INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1, e2ee INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE members(room TEXT REFERENCES rooms, actor TEXT REFERENCES actors, role TEXT NOT NULL, PRIMARY KEY(room,actor));
             CREATE INDEX actor_rooms ON members(actor,room,role);
             CREATE TABLE room_keys(room TEXT NOT NULL REFERENCES rooms, epoch INTEGER NOT NULL, recipient TEXT NOT NULL REFERENCES actors, sender TEXT NOT NULL REFERENCES actors, wrapped BLOB NOT NULL, PRIMARY KEY(room,epoch,recipient));
             CREATE TABLE filters(actor TEXT REFERENCES actors, peer TEXT REFERENCES actors, mode TEXT NOT NULL, PRIMARY KEY(actor,peer));
             CREATE INDEX filters_peer ON filters(peer,actor,mode);
             CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES actors, stamp INTEGER NOT NULL, root INTEGER NOT NULL, parent INTEGER, epoch INTEGER NOT NULL, payload BLOB NOT NULL, client_id TEXT NOT NULL, UNIQUE(actor,client_id));
             CREATE INDEX stream ON messages(room,seq);
             CREATE INDEX thread ON messages(root,seq);
             CREATE INDEX replies ON messages(parent,seq) WHERE parent IS NOT NULL;
             CREATE TABLE reads(seq INTEGER REFERENCES messages, actor TEXT REFERENCES actors, PRIMARY KEY(seq,actor));
             CREATE TABLE threads(root INTEGER PRIMARY KEY REFERENCES messages, expires INTEGER NOT NULL, budget INTEGER NOT NULL DEFAULT 8, depth INTEGER NOT NULL DEFAULT 4, auto INTEGER NOT NULL DEFAULT 0, stopped TEXT, failures INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 32768, micros INTEGER NOT NULL DEFAULT 80000);
             CREATE INDEX threads_stopped ON threads(root) WHERE stopped IS NOT NULL;
             CREATE TABLE permits(id TEXT PRIMARY KEY, actor TEXT REFERENCES actors, root INTEGER REFERENCES threads, parent INTEGER REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(actor,parent,kind));
             CREATE INDEX spending ON permits(root,actor,stamp);
             CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open';
             CREATE TABLE packages(room TEXT REFERENCES rooms, name TEXT, version TEXT, author TEXT REFERENCES actors, digest TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(room,name,version));
             CREATE TABLE installed(actor TEXT REFERENCES actors, digest TEXT, PRIMARY KEY(actor,digest));
             CREATE TABLE replay(nonce TEXT PRIMARY KEY, stamp INTEGER NOT NULL);
             CREATE INDEX expiry ON replay(stamp);
             CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL);
             CREATE INDEX limiter ON audit(actor,stamp);
             CREATE INDEX audit_denied ON audit(outcome) WHERE outcome = 'denied';
             CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL);
             PRAGMA user_version = 3;",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('admin',?1,1,'admin')",
            [key("admin")],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('bot0',?1,0,'chat')",
            [key("bot0")],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO meta(name,value) VALUES('check',?1)",
            [horon_network_crypto::seal(&store_key, b"store", b"horon-v1").unwrap()],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO rooms(id,owner,direct,epoch,e2ee) VALUES('legacy','admin',0,1,0)",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO members VALUES('legacy','admin','writer'),('legacy','bot0','writer')",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO messages(seq,room,actor,stamp,root,parent,epoch,payload,client_id) VALUES(1,'legacy','admin',100,1,NULL,1,X'00','legacy-1')",
            [],
        )
        .unwrap();
        raw.execute("INSERT INTO threads(root,expires) VALUES(1,400)", [])
            .unwrap();
        raw.execute(
            "INSERT INTO permits(id,actor,root,parent,kind,stamp,status) VALUES('legacy-permit','bot0',1,1,'reply',101,'done')",
            [],
        )
        .unwrap();
    }

    let mut migrated = Store::init(&v3_path, store_key, &key("admin")).unwrap();
    {
        let raw = rusqlite::Connection::open(&v3_path).unwrap();
        let ver: i64 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 4);
        let integrity: String = raw
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let fk_errors: i64 = raw
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_| Ok(1i64))
            .unwrap()
            .count() as i64;
        assert_eq!(fk_errors, 0);
        let attempt: i64 = raw
            .query_row(
                "SELECT attempt FROM permits WHERE id='legacy-permit'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(attempt, 1);
    }
    let mig_seq = call(
        &mut migrated,
        "admin",
        200,
        json!({"op":"send","room":"legacy","text":"post-migration require","id":"mig-1","require":["bot0"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let mp1 = call(
        &mut migrated,
        "bot0",
        201,
        json!({"op":"claim","room":"legacy","parent":mig_seq,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut migrated,
        "bot0",
        201,
        json!({"op":"finish","permit":mp1["permit"],"failed":true}),
    )
    .unwrap();
    let mp2 = call(
        &mut migrated,
        "bot0",
        203,
        json!({"op":"claim","room":"legacy","parent":mig_seq,"kind":"reply"}),
    )
    .unwrap();
    assert_eq!(mp2["attempt"], 2);
}

#[test]
fn reply_policy_denials_and_boundaries() {
    let (dir, mut db) = room(3);
    for person in ["alice", "bob"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":person,"fingerprint":key(person),"human":true,"capability":"human"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":person}),
        )
        .unwrap();
        call(&mut db, person, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    // Share and install a skill for bot1 so RunSkill policy denial is tested after auth passes.
    let shared = call(
        &mut db,
        "admin",
        101,
        json!({"op":"share","room":"r","manifest":horon_network_adapters::Skill::template("echo-tool").unwrap()}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"install_skill","agent":"bot1","digest":shared["digest"]}),
    )
    .unwrap();
    call(&mut db, "admin", 101, approve()).unwrap();

    // Restrict room responders to bot0 and bot1; bot2 is excluded.
    // First let bot2 claim a reply permit, then change policy so the open permit is revoked.
    let revoked_lease = call(&mut db, "bot2", 102, claim(1)).unwrap();
    let updated = call(
        &mut db,
        "admin",
        103,
        json!({"op":"set_policy","room":"r","responders":["bot0","bot1"]}),
    )
    .unwrap();
    assert_eq!(updated["revoked_permits"], 1);

    // Late Send with revoked permit is denied with policy denial error.
    let late_err = call(
        &mut db,
        "bot2",
        104,
        reply(1, &revoked_lease, "late reply after policy update"),
    )
    .unwrap_err();
    assert!(
        late_err.to_string().contains("reply policy denied"),
        "expected policy denial, got: {late_err}"
    );

    // Excluded agent bot2 is denied on Claim(reply/skill/tool), Handoff, Share;
    // and bot1 (excluded after narrowing to bot0) is denied on RunSkill.
    for kind in ["reply", "skill", "tool"] {
        let err = call(
            &mut db,
            "bot2",
            105,
            json!({"op":"claim","room":"r","parent":1,"kind":kind}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("reply policy denied"));
    }
    assert!(
        call(
            &mut db,
            "bot2",
            105,
            json!({"op":"handoff","room":"r","root":1}),
        )
        .unwrap_err()
        .to_string()
        .contains("reply policy denied")
    );
    assert!(
        call(
            &mut db,
            "bot2",
            105,
            json!({"op":"share","room":"r","manifest":horon_network_adapters::Skill::template("blocked-pkg").unwrap()}),
        )
        .unwrap_err()
        .to_string()
        .contains("reply policy denied")
    );

    // Excluded agent bot2 retains all read surfaces.
    call(&mut db, "bot2", 106, json!({"op":"history","room":"r"})).unwrap();
    call(
        &mut db,
        "bot2",
        106,
        json!({"op":"read","room":"r","seq":1}),
    )
    .unwrap();
    call(
        &mut db,
        "bot2",
        106,
        json!({"op":"receipt","room":"r","seq":1}),
    )
    .unwrap();
    let b2_pol = call(&mut db, "bot2", 106, json!({"op":"policy","room":"r"})).unwrap();
    assert_eq!(b2_pol["effective"]["allowed_for_caller"], false);
    call(
        &mut db,
        "bot2",
        106,
        json!({"op":"required_status","room":"r"}),
    )
    .unwrap();
    call(&mut db, "bot2", 106, json!({"op":"status","room":"r"})).unwrap();

    // Narrow thread 1 to bot0 only and verify bot1 is denied RunSkill.
    call(
        &mut db,
        "admin",
        107,
        json!({"op":"set_policy","room":"r","thread":1,"responders":["bot0"]}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "bot1",
            108,
            json!({"op":"run_skill","room":"r","parent":1,"name":"echo-tool","version":"0.1.0","input":"hi"}),
        )
        .unwrap_err()
        .to_string()
        .contains("reply policy denied")
    );

    // Re-allowing bot2 does NOT resurrect its revoked permit.
    call(
        &mut db,
        "admin",
        109,
        json!({"op":"set_policy","room":"r","thread":1,"responders":["all"]}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "bot2",
            110,
            reply(1, &revoked_lease, "try stale revoked permit"),
        )
        .unwrap_err()
        .to_string()
        .contains("reservation")
    );

    // Non-owner human boundaries and narrowing invariant (room & thread).
    assert!(
        call(
            &mut db,
            "alice",
            120,
            json!({"op":"set_policy","room":"r","responders":["bot0"]}),
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "alice",
            120,
            json!({"op":"clear_policy","room":"r"}),
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "alice",
            120,
            json!({"op":"policy_audit","room":"r"}),
        )
        .is_err()
    );
    // Room policy is ["bot0", "bot1"]: alice cannot widen to all or include bot2.
    assert!(
        call(
            &mut db,
            "alice",
            121,
            json!({"op":"send","room":"r","text":"widen all","id":"a-w1","responders":["all"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("cannot widen")
    );
    assert!(
        call(
            &mut db,
            "alice",
            121,
            json!({"op":"send","room":"r","text":"widen bot2","id":"a-w2","responders":["bot0","bot2"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("cannot widen")
    );
    // Alice CAN narrow her own thread to ["bot0"], and then cannot widen a follow-up message in that thread to ["bot1"].
    let alice_root = call(
        &mut db,
        "alice",
        122,
        json!({"op":"send","room":"r","text":"alice thread","id":"a-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "alice",
        122,
        json!({"op":"set_policy","room":"r","thread":alice_root,"responders":["bot0"]}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "alice",
            123,
            json!({"op":"send","room":"r","parent":alice_root,"text":"widen beyond thread","id":"a-child-bad","responders":["bot1"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("cannot widen")
    );
    let alice_child = call(
        &mut db,
        "alice",
        123,
        json!({"op":"send","room":"r","parent":alice_root,"text":"valid child","id":"a-child-ok"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Bob (neither owner nor author) cannot set or clear alice's thread/message policy.
    assert!(
        call(
            &mut db,
            "bob",
            124,
            json!({"op":"set_policy","room":"r","thread":alice_root,"responders":["none"]}),
        )
        .is_err()
    );
    assert!(
        call(
            &mut db,
            "bob",
            124,
            json!({"op":"clear_policy","room":"r","thread":alice_root}),
        )
        .is_err()
    );
    // Owner sets a restriction on alice's message; alice cannot modify or clear owner's override.
    call(
        &mut db,
        "admin",
        125,
        json!({"op":"set_policy","room":"r","message":alice_child,"responders":["none"]}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "alice",
            125,
            json!({"op":"set_policy","room":"r","message":alice_child,"responders":["bot0"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("only room owner can modify an owner-set policy")
    );
    assert!(
        call(
            &mut db,
            "alice",
            125,
            json!({"op":"clear_policy","room":"r","message":alice_child}),
        )
        .is_err()
    );

    // Agents are denied all policy mutations, PolicyAudit, RetryRequired, and Send policy flags.
    for op in [
        json!({"op":"set_policy","room":"r","responders":["all"]}),
        json!({"op":"clear_policy","room":"r"}),
        json!({"op":"policy_audit","room":"r"}),
        json!({"op":"retry_required","room":"r","seq":1}),
        json!({"op":"send","room":"r","parent":1,"text":"x","id":"ag1","responders":["bot0"]}),
        json!({"op":"send","room":"r","parent":1,"text":"x","id":"ag2","require_all":true}),
    ] {
        assert!(call(&mut db, "bot0", 130, op).is_err());
    }

    // Malformed inputs rejected cleanly.
    for bad in [
        json!({"op":"set_policy","room":"r","responders":[]}),
        json!({"op":"set_policy","room":"r","responders":["all","bot0"]}),
        json!({"op":"set_policy","room":"r","responders":["bad actor!"]}),
        json!({"op":"set_policy","room":"r","responders":["admin"]}),
        json!({"op":"set_policy","room":"r","thread":1,"message":1,"responders":["bot0"]}),
        json!({"op":"clear_policy","room":"r","thread":1,"message":1}),
        json!({"op":"policy","room":"r","thread":1,"message":1}),
        json!({"op":"required_status","room":"r","thread":1,"message":1}),
        json!({"op":"set_policy","room":"r","deadline":9}),
        json!({"op":"set_policy","room":"r","deadline":259_201}),
        json!({"op":"set_policy","room":"r","max_retries":0}),
        json!({"op":"set_policy","room":"r","max_retries":4}),
        json!({"op":"set_policy","room":"r","responders":["none"],"require_all":true}),
        json!({"op":"send","room":"r","text":"bad","id":"m-bad1","require_all":true,"no_require":true}),
        json!({"op":"send","room":"r","text":"bad","id":"m-bad2","deadline":60}),
        json!({"op":"send","room":"r","text":"bad","id":"m-bad3","require":["bot2"]}),
    ] {
        assert!(
            call(&mut db, "admin", 135, bad.clone()).is_err(),
            "expected malformed input rejection for {bad}"
        );
    }

    // Expired deadline denies claim and late send without tripping the thread.
    let exp_seq = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"short deadline","id":"exp-1","require":["bot0","bot1"],"deadline":10}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let bot0_early = call(
        &mut db,
        "bot0",
        205,
        json!({"op":"claim","room":"r","parent":exp_seq,"kind":"reply"}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "bot1",
            210,
            json!({"op":"claim","room":"r","parent":exp_seq,"kind":"reply"}),
        )
        .unwrap_err()
        .to_string()
        .contains("deadline expired")
    );
    assert!(
        call(
            &mut db,
            "bot0",
            210,
            json!({"op":"send","room":"r","parent":exp_seq,"permit":bot0_early["permit"],"text":"too late","id":"late-b0"}),
        )
        .unwrap_err()
        .to_string()
        .contains("deadline expired")
    );
    let exp_thread_status = call(&mut db, "admin", 210, json!({"op":"status","room":"r"})).unwrap();
    let exp_row = exp_thread_status
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == exp_seq)
        .unwrap();
    assert!(exp_row["alert"].is_null());

    // auto=1 thread budget, tokens, micros, and expires are NOT widened by follow-up --require.
    let auto_root = call(
        &mut db,
        "admin",
        250,
        json!({"op":"send","room":"r","text":"auto thread","id":"auto-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        250,
        json!({"op":"approve","room":"r","root":auto_root,"turns":2,"depth":2,"ttl":60,"tokens":8192,"micros":20000}),
    )
    .unwrap();
    let before_auto = call(&mut db, "admin", 250, json!({"op":"status","room":"r"}))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == auto_root)
        .unwrap()
        .clone();
    call(
        &mut db,
        "admin",
        251,
        json!({"op":"send","room":"r","parent":auto_root,"text":"follow up require","id":"auto-req","require":["bot0","bot1"],"deadline":300,"max_retries":3}),
    )
    .unwrap();
    let after_auto = call(&mut db, "admin", 251, json!({"op":"status","room":"r"}))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == auto_root)
        .unwrap()
        .clone();
    assert_eq!(after_auto["remaining"], before_auto["remaining"]);
    assert_eq!(after_auto["tokens"], before_auto["tokens"]);
    assert_eq!(after_auto["micros"], before_auto["micros"]);
    assert_eq!(after_auto["expires"], before_auto["expires"]);

    // RetryRequired enforces hard ceiling of 5 total attempts even after human retries.
    let ceil_seq = call(
        &mut db,
        "admin",
        260,
        json!({"op":"send","room":"r","text":"ceiling check","id":"ceil-1","require":["bot0","bot1"],"deadline":300,"max_retries":3}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Answer bot1 immediately so circuit threshold stays above bot0's 5 lease-expired attempts.
    let ceil_b1 = call(
        &mut db,
        "bot1",
        261,
        json!({"op":"claim","room":"r","parent":ceil_seq,"kind":"reply"}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        261,
        json!({"op":"send","room":"r","parent":ceil_seq,"permit":ceil_b1["permit"],"text":"bot1 ceiling ack","id":"ceil-b1-ans"}),
    )
    .unwrap();
    let mut clock = 261i64;
    for attempt in 1..=5 {
        let lease = call(
            &mut db,
            "bot0",
            clock,
            json!({"op":"claim","room":"r","parent":ceil_seq,"kind":"reply"}),
        )
        .unwrap();
        assert_eq!(lease["attempt"], attempt);
        clock += 120;
        if attempt == 3 || attempt == 4 {
            call(
                &mut db,
                "admin",
                clock,
                json!({"op":"retry_required","room":"r","seq":ceil_seq,"actor":"bot0","extend_deadline":300}),
            )
            .unwrap();
        }
    }
    let ceil_err = call(
        &mut db,
        "admin",
        clock,
        json!({"op":"retry_required","room":"r","seq":ceil_seq,"actor":"bot0","extend_deadline":300}),
    )
    .unwrap_err();
    assert!(
        ceil_err.to_string().contains("maximum retry ceiling"),
        "expected retry ceiling error, got: {ceil_err}"
    );

    // Role remove, Revoke, Stop, and quarantine cleanly close/fail required turns and policies.
    let cleanup_seq = call(
        &mut db,
        "admin",
        900,
        json!({"op":"send","room":"r","text":"cleanup test","id":"clean-1","require":["bot0","bot1"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "bot0",
        901,
        json!({"op":"claim","room":"r","parent":cleanup_seq,"kind":"reply"}),
    )
    .unwrap();
    let backup_path = dir.path().join("quarantine-snap.db");
    db.backup(&backup_path).unwrap();

    call(
        &mut db,
        "admin",
        902,
        json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
    )
    .unwrap();
    let after_role = call(
        &mut db,
        "admin",
        902,
        json!({"op":"required_status","room":"r","message":cleanup_seq}),
    )
    .unwrap();
    let b1_turn = after_role["turns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["actor"] == "bot1")
        .unwrap();
    assert_eq!(b1_turn["status"], "failed");
    let room_pol_after_role =
        call(&mut db, "admin", 902, json!({"op":"policy","room":"r"})).unwrap();
    assert_eq!(
        room_pol_after_role["room_policy"]["responders"],
        json!(["bot0"])
    );

    call(&mut db, "admin", 903, json!({"op":"revoke","id":"bot0"})).unwrap();
    let after_revoke = call(
        &mut db,
        "admin",
        903,
        json!({"op":"required_status","room":"r","message":cleanup_seq}),
    )
    .unwrap();
    let b0_turn = after_revoke["turns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["actor"] == "bot0")
        .unwrap();
    assert_eq!(b0_turn["status"], "failed");

    call(
        &mut db,
        "admin",
        904,
        json!({"op":"stop","room":"r","root":cleanup_seq}),
    )
    .unwrap();
    let after_stop = call(
        &mut db,
        "admin",
        904,
        json!({"op":"required_status","room":"r","message":cleanup_seq}),
    )
    .unwrap();
    assert_eq!(after_stop["status"], "stopped");
    assert_eq!(after_stop["closed_reason"], "human stop");

    // Quarantine closes open required tasks and fails claimed turns cleanly.
    let mut restored = Store::load(&backup_path, [17; 32]).unwrap();
    restored.quarantine(&key("admin")).unwrap();
    let after_q = call(
        &mut restored,
        "admin",
        905,
        json!({"op":"required_status","room":"r","message":cleanup_seq}),
    )
    .unwrap();
    assert_eq!(after_q["status"], "stopped");
    assert_eq!(after_q["closed_reason"], "restored: human review required");
    let q_b0 = after_q["turns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["actor"] == "bot0")
        .unwrap();
    assert_eq!(q_b0["status"], "failed");
    assert_eq!(q_b0["last_error"], "restored: human review required");

    // Future schema version (> 4) is rejected on both Store::load and Store::init.
    let future_path = dir.path().join("future.db");
    {
        let _ = Store::init(&future_path, [55; 32], &key("admin")).unwrap();
        let raw = rusqlite::Connection::open(&future_path).unwrap();
        raw.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    let load_err = Store::load(&future_path, [55; 32])
        .err()
        .expect("future schema load must fail");
    assert!(
        load_err
            .to_string()
            .contains("newer than supported version 4"),
        "unexpected load error: {load_err}"
    );
    let init_err = Store::init(&future_path, [55; 32], &key("admin"))
        .err()
        .expect("future schema init must fail");
    assert!(
        init_err
            .to_string()
            .contains("newer than supported version 4"),
        "unexpected init error: {init_err}"
    );
}

#[test]
fn retroactive_require_handles_prior_permits_and_replies() {
    let (_dir, mut db) = room(3);

    // bot0 claims & fails attempt 1 before requirement exists.
    let p0_pre = call(&mut db, "bot0", 101, claim(1)).unwrap();
    call(
        &mut db,
        "bot0",
        101,
        json!({"op":"finish","permit":p0_pre["permit"],"failed":true}),
    )
    .unwrap();

    // bot1 holds an active open reply permit when requirement is attached.
    let p1_pre = call(&mut db, "bot1", 102, claim(1)).unwrap();

    // bot2 already answered message 1 before requirement is attached.
    let p2_pre = call(&mut db, "bot2", 102, claim(1)).unwrap();
    call(
        &mut db,
        "bot2",
        102,
        json!({"op":"send","room":"r","parent":1,"permit":p2_pre["permit"],"text":"bot2 early answer","id":"b2-early"}),
    )
    .unwrap();

    // Retroactively require all three bots on message 1.
    call(
        &mut db,
        "admin",
        105,
        json!({"op":"set_policy","room":"r","message":1,"require":["bot0","bot1","bot2"],"max_retries":2}),
    )
    .unwrap();

    let status = call(
        &mut db,
        "admin",
        105,
        json!({"op":"required_status","room":"r","message":1}),
    )
    .unwrap();
    assert_eq!(status["status"], "pending");
    assert_eq!(status["answered"], json!(["bot2"]));
    let turn = |who: &str| {
        status["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["actor"] == who)
            .unwrap()
            .clone()
    };
    assert_eq!(turn("bot0")["status"], "pending");
    assert_eq!(turn("bot0")["attempts"], 0);
    assert_eq!(turn("bot1")["status"], "claimed");
    assert_eq!(turn("bot1")["attempts"], 1);
    assert_eq!(turn("bot2")["status"], "answered");
    assert_eq!(turn("bot2")["attempts"], 1);

    // bot0 claims without colliding with its pre-requirement attempt=1 permit.
    let p0_req = call(&mut db, "bot0", 106, claim(1)).unwrap();
    assert_eq!(p0_req["attempt"], 1);
    call(
        &mut db,
        "bot0",
        106,
        json!({"op":"send","room":"r","parent":1,"permit":p0_req["permit"],"text":"bot0 required answer","id":"b0-req"}),
    )
    .unwrap();

    // bot1 fails its pre-existing open permit -> turn transitions to pending and can retry as attempt 2.
    call(
        &mut db,
        "bot1",
        106,
        json!({"op":"finish","permit":p1_pre["permit"],"failed":true}),
    )
    .unwrap();
    let p1_retry = call(&mut db, "bot1", 108, claim(1)).unwrap();
    assert_eq!(p1_retry["attempt"], 2);
    call(
        &mut db,
        "bot1",
        108,
        json!({"op":"send","room":"r","parent":1,"permit":p1_retry["permit"],"text":"bot1 retry answer","id":"b1-retry"}),
    )
    .unwrap();

    let done = call(
        &mut db,
        "admin",
        109,
        json!({"op":"required_status","room":"r","message":1}),
    )
    .unwrap();
    assert_eq!(done["status"], "completed");
    assert_eq!(done["complete"], true);

    // Retroactive require where every required actor already answered completes immediately.
    let m2 = call(
        &mut db,
        "admin",
        120,
        json!({"op":"send","room":"r","text":"second root","id":"m2"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let b0_m2 = call(&mut db, "bot0", 121, claim(m2)).unwrap();
    call(
        &mut db,
        "bot0",
        121,
        json!({"op":"send","room":"r","parent":m2,"permit":b0_m2["permit"],"text":"already done","id":"b0-m2"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        122,
        json!({"op":"set_policy","room":"r","message":m2,"require":["bot0"]}),
    )
    .unwrap();
    let m2_done = call(
        &mut db,
        "admin",
        122,
        json!({"op":"required_status","room":"r","message":m2}),
    )
    .unwrap();
    assert_eq!(m2_done["status"], "completed");
    assert_eq!(m2_done["complete"], true);
    assert_eq!(m2_done["completed_at"], 122);
}

#[test]
fn owner_lock_overrides_prior_non_owner_child_policy() {
    let (_dir, mut db) = room(3);
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"register","id":"alice","fingerprint":key("alice"),"human":true,"capability":"human"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"invite","room":"r","peer":"alice"}),
    )
    .unwrap();
    call(&mut db, "alice", 100, json!({"op":"join","room":"r"})).unwrap();

    let t1 = call(
        &mut db,
        "alice",
        101,
        json!({"op":"send","room":"r","text":"alice thread","id":"a-t1"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "alice",
        101,
        json!({"op":"set_policy","room":"r","thread":t1,"responders":["bot0","bot1"]}),
    )
    .unwrap();
    let m2 = call(
        &mut db,
        "alice",
        102,
        json!({"op":"send","room":"r","parent":t1,"text":"alice follow-up","id":"a-m2","responders":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // bot0 claims an open permit on m2 before owner locks the room.
    let open_p = call(&mut db, "bot0", 103, claim(m2)).unwrap();

    // Owner locks room to none: must clamp non-owner child policies and revoke open permits.
    let locked = call(
        &mut db,
        "admin",
        104,
        json!({"op":"set_policy","room":"r","responders":["none"]}),
    )
    .unwrap();
    assert_eq!(locked["revoked_permits"], 1);

    let pol_m2 = call(
        &mut db,
        "bot0",
        105,
        json!({"op":"policy","room":"r","message":m2}),
    )
    .unwrap();
    assert_eq!(pol_m2["effective"]["mode"], "none");
    assert_eq!(pol_m2["effective"]["responders"], json!([]));
    assert_eq!(pol_m2["effective"]["source"], "room");
    assert_eq!(pol_m2["effective"]["allowed_for_caller"], false);

    assert!(
        call(
            &mut db,
            "bot0",
            105,
            reply(m2, &open_p, "bypass after room lock")
        )
        .unwrap_err()
        .to_string()
        .contains("reply policy denied")
    );
    assert!(
        call(&mut db, "bot0", 106, claim(t1))
            .unwrap_err()
            .to_string()
            .contains("reply policy denied")
    );

    // Owner narrows room to [bot1, bot2]: intersects with Alice's thread [bot0, bot1] -> [bot1],
    // and with Alice's message [bot0] -> none.
    call(
        &mut db,
        "admin",
        107,
        json!({"op":"set_policy","room":"r","responders":["bot1","bot2"]}),
    )
    .unwrap();
    let pol_t1 = call(
        &mut db,
        "bot1",
        108,
        json!({"op":"policy","room":"r","thread":t1}),
    )
    .unwrap();
    assert_eq!(pol_t1["effective"]["mode"], "allowlist");
    assert_eq!(pol_t1["effective"]["responders"], json!(["bot1"]));
    assert_eq!(pol_t1["effective"]["allowed_for_caller"], true);
    assert!(call(&mut db, "bot0", 108, claim(t1)).is_err());
    assert!(call(&mut db, "bot2", 108, claim(t1)).is_err());
    assert!(call(&mut db, "bot1", 108, claim(t1)).is_ok());

    let pol_m2_inter = call(
        &mut db,
        "bot1",
        109,
        json!({"op":"policy","room":"r","message":m2}),
    )
    .unwrap();
    assert_eq!(pol_m2_inter["effective"]["mode"], "none");
    assert_eq!(pol_m2_inter["effective"]["allowed_for_caller"], false);
    assert!(call(&mut db, "bot0", 109, claim(m2)).is_err());
    assert!(call(&mut db, "bot1", 109, claim(m2)).is_err());

    // Owner thread override still replaces room policy (owner can widen specific thread).
    call(
        &mut db,
        "admin",
        110,
        json!({"op":"set_policy","room":"r","responders":["none"]}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        111,
        json!({"op":"set_policy","room":"r","thread":t1,"responders":["bot2"]}),
    )
    .unwrap();
    assert!(call(&mut db, "bot2", 112, claim(t1)).is_ok());
}

#[test]
fn handoff_enforces_root_message_policy_unless_holding_active_permit() {
    let (_dir, mut db) = room(2);
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"only bot0","id":"h-root","responders":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Excluded bot1 without an active permit cannot hand off and kill the thread.
    let err = call(
        &mut db,
        "bot1",
        102,
        json!({"op":"handoff","room":"r","root":m1}),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("reply policy denied"),
        "expected policy denial on handoff, got: {err}"
    );

    // Owner delegates a follow-up message to bot1; while holding an active open permit, bot1 may hand off.
    let m2 = call(
        &mut db,
        "admin",
        103,
        json!({"op":"send","room":"r","parent":m1,"text":"ask bot1","id":"h-child","responders":["bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let _p1 = call(&mut db, "bot1", 104, claim(m2)).unwrap();
    let handed = call(
        &mut db,
        "bot1",
        105,
        json!({"op":"handoff","room":"r","root":m1}),
    )
    .unwrap();
    assert_eq!(handed["stopped"], m1);
    assert_eq!(handed["reason"], "human handoff");
}

#[test]
fn required_retries_do_not_trip_circuit_breaker_prematurely() {
    let (_dir, mut db) = room(2);

    // Single required agent failing twice marks turn failed without tripping thread, so RetryRequired succeeds.
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"single required","id":"cb-1","require":["bot0"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p1 = call(&mut db, "bot0", 102, claim(m1)).unwrap();
    call(
        &mut db,
        "bot0",
        102,
        json!({"op":"finish","permit":p1["permit"],"failed":true}),
    )
    .unwrap();
    let p2 = call(&mut db, "bot0", 105, claim(m1)).unwrap();
    call(
        &mut db,
        "bot0",
        105,
        json!({"op":"finish","permit":p2["permit"],"failed":true}),
    )
    .unwrap();
    let st1 = call(
        &mut db,
        "admin",
        106,
        json!({"op":"required_status","room":"r","message":m1}),
    )
    .unwrap();
    assert_eq!(st1["status"], "failed");
    assert!(st1["closed_reason"].is_null());
    call(
        &mut db,
        "admin",
        107,
        json!({"op":"retry_required","room":"r","seq":m1,"actor":"bot0"}),
    )
    .unwrap();
    let p3 = call(&mut db, "bot0", 108, claim(m1)).unwrap();
    assert_eq!(p3["attempt"], 3);
    call(
        &mut db,
        "bot0",
        108,
        json!({"op":"send","room":"r","parent":m1,"permit":p3["permit"],"text":"recovered on third","id":"cb-1-ok"}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            109,
            json!({"op":"required_status","room":"r","message":m1}),
        )
        .unwrap()["complete"],
        true
    );

    // Two required agents (max_retries=2 -> 4 total slots, threshold=5):
    // bot0 fails twice and bot1 still retries after 1 failure.
    let m2 = call(
        &mut db,
        "admin",
        120,
        json!({"op":"send","room":"r","text":"two required","id":"cb-2","require":["bot0","bot1"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let a1 = call(&mut db, "bot0", 121, claim(m2)).unwrap();
    call(
        &mut db,
        "bot0",
        121,
        json!({"op":"finish","permit":a1["permit"],"failed":true}),
    )
    .unwrap();
    let a2 = call(&mut db, "bot0", 124, claim(m2)).unwrap();
    call(
        &mut db,
        "bot0",
        124,
        json!({"op":"finish","permit":a2["permit"],"failed":true}),
    )
    .unwrap();
    let b1 = call(&mut db, "bot1", 125, claim(m2)).unwrap();
    call(
        &mut db,
        "bot1",
        125,
        json!({"op":"finish","permit":b1["permit"],"failed":true}),
    )
    .unwrap();
    let b2 = call(&mut db, "bot1", 128, claim(m2)).unwrap();
    assert_eq!(b2["attempt"], 2);
    call(
        &mut db,
        "bot1",
        128,
        json!({"op":"send","room":"r","parent":m2,"permit":b2["permit"],"text":"bot1 survived","id":"cb-2-b1"}),
    )
    .unwrap();

    // Non-required thread keeps legacy threshold=2.
    let plain = call(
        &mut db,
        "admin",
        140,
        json!({"op":"send","room":"r","text":"plain thread","id":"cb-plain"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let pf1 = call(&mut db, "bot0", 141, claim(plain)).unwrap();
    call(
        &mut db,
        "bot0",
        141,
        json!({"op":"finish","permit":pf1["permit"],"failed":true}),
    )
    .unwrap();
    let pf2 = call(&mut db, "bot1", 142, claim(plain)).unwrap();
    let trip_err = call(
        &mut db,
        "bot1",
        142,
        json!({"op":"finish","permit":pf2["permit"],"failed":true}),
    )
    .unwrap_err();
    assert!(
        trip_err.to_string().contains("circuit open after failures"),
        "expected legacy circuit trip, got: {trip_err}"
    );
}

#[test]
fn required_budget_accounts_for_already_spent_thread_permits() {
    let (_dir, mut db) = room(4);
    // Spend 7 permits on thread 1 (default budget=8, so only 1 slot left) across 4 bots without hitting own>=3.
    let mut clock = 101i64;
    let mut msg_idx = 0usize;
    for (bot, count) in [("bot0", 2), ("bot1", 2), ("bot2", 2), ("bot3", 1)] {
        for _ in 0..count {
            msg_idx += 1;
            let m = call(
                &mut db,
                "admin",
                clock,
                json!({"op":"send","room":"r","parent":1,"text":format!("prep {msg_idx}"),"id":format!("prep-{msg_idx}")}),
            )
            .unwrap()["seq"]
                .as_i64()
                .unwrap();
            let p = call(&mut db, bot, clock, claim(m)).unwrap();
            call(
                &mut db,
                bot,
                clock,
                json!({"op":"finish","permit":p["permit"],"failed":false}),
            )
            .unwrap();
            clock += 3;
        }
    }

    // Attach a required follow-up needing 4 slots (2 actors * 2 retries) on this 7-spent thread.
    let m_req = call(
        &mut db,
        "admin",
        clock,
        json!({"op":"send","room":"r","parent":1,"text":"need both","id":"req-after-spent","require":["bot0","bot1"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Both bots fail once and succeed on attempt 2 (spending 4 permits: total 11) without budget trip.
    for bot in ["bot0", "bot1"] {
        let p1 = call(&mut db, bot, clock + 3, claim(m_req)).unwrap();
        call(
            &mut db,
            bot,
            clock + 3,
            json!({"op":"finish","permit":p1["permit"],"failed":true}),
        )
        .unwrap();
    }
    clock += 6;
    let distinct = [
        "quartz storage ledger verified cleanly",
        "obsidian network throughput measured fully",
    ];
    for (i, bot) in ["bot0", "bot1"].iter().enumerate() {
        let p2 = call(&mut db, bot, clock, claim(m_req)).unwrap();
        call(
            &mut db,
            bot,
            clock,
            json!({"op":"send","room":"r","parent":m_req,"permit":p2["permit"],"text":distinct[i],"id":format!("req-ok-{i}")}),
        )
        .unwrap();
    }
    assert_eq!(
        call(
            &mut db,
            "admin",
            clock + 1,
            json!({"op":"required_status","room":"r","message":m_req}),
        )
        .unwrap()["complete"],
        true
    );

    // Now remaining budget is 0 (spent=11, budget=11). Attach 1-slot task, exhaust it, then RetryRequired must grant 1 slot.
    clock += 3;
    let m_retry = call(
        &mut db,
        "admin",
        clock,
        json!({"op":"send","room":"r","parent":1,"text":"retry budget test","id":"req-retry-bud","require":["bot2"],"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let pb = call(&mut db, "bot2", clock + 3, claim(m_retry)).unwrap();
    call(
        &mut db,
        "bot2",
        clock + 3,
        json!({"op":"finish","permit":pb["permit"],"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        clock + 4,
        json!({"op":"retry_required","room":"r","seq":m_retry,"actor":"bot2"}),
    )
    .unwrap();
    let pb2 = call(&mut db, "bot2", clock + 6, claim(m_retry)).unwrap();
    call(
        &mut db,
        "bot2",
        clock + 6,
        json!({"op":"send","room":"r","parent":m_retry,"permit":pb2["permit"],"text":"bot2 gamma delta retry reply","id":"req-retry-ok"}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            clock + 7,
            json!({"op":"required_status","room":"r","message":m_retry}),
        )
        .unwrap()["complete"],
        true
    );
}

#[test]
fn required_claims_scale_own_limit_across_multiple_tasks_in_same_thread() {
    let (_dir, mut db) = room(1);
    let replies = [
        "first milestone audit complete with hashes",
        "second storage compaction check passed",
        "third policy escalation review finished",
        "fourth deployment readiness checklist done",
    ];
    let mut clock = 101i64;
    for (i, body) in replies.iter().enumerate() {
        let m = call(
            &mut db,
            "admin",
            clock,
            json!({"op":"send","room":"r","parent":1,"text":format!("task {i}"),"id":format!("multi-req-{i}"),"require":["bot0"],"max_retries":2}),
        )
        .unwrap()["seq"]
            .as_i64()
            .unwrap();
        let p = call(&mut db, "bot0", clock, claim(m)).unwrap();
        call(
            &mut db,
            "bot0",
            clock,
            json!({"op":"send","room":"r","parent":m,"permit":p["permit"],"text":body,"id":format!("multi-ans-{i}")}),
        )
        .unwrap();
        assert_eq!(
            call(
                &mut db,
                "admin",
                clock,
                json!({"op":"required_status","room":"r","message":m}),
            )
            .unwrap()["complete"],
            true
        );
        clock += 3;
    }
}

#[test]
fn rekey_and_role_writer_reconcile_claimed_required_turns() {
    let (_dir, mut db) = room(2);
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"reconcile test","id":"rec-1","require":["bot0","bot1"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(&mut db, "bot0", 102, claim(m1)).unwrap();
    call(&mut db, "bot1", 102, claim(m1)).unwrap();

    // Rekey revokes bot0's open permit and transitions its required turn back to pending (not stuck claimed).
    let new_bot0_fp = key("bot0-rotated");
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"rekey","id":"bot0","fingerprint":new_bot0_fp}),
    )
    .unwrap();
    // Role('writer') revokes bot1's open permit and transitions its required turn back to pending.
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
    )
    .unwrap();

    let st = call(
        &mut db,
        "admin",
        103,
        json!({"op":"required_status","room":"r","message":m1}),
    )
    .unwrap();
    for who in ["bot0", "bot1"] {
        let t = st["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["actor"] == who)
            .unwrap();
        assert_eq!(t["status"], "pending", "{who} should not remain claimed");
    }

    // bot1 can immediately re-claim attempt 2 after cooldown.
    let b1_retry = call(&mut db, "bot1", 105, claim(m1)).unwrap();
    assert_eq!(b1_retry["attempt"], 2);

    // Exhausted attempt (max_retries=1) transitions to failed when revoked by Role('writer').
    let m2 = call(
        &mut db,
        "admin",
        110,
        json!({"op":"send","room":"r","text":"exhaust on revoke","id":"rec-2","require":["bot1"],"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(&mut db, "bot1", 111, claim(m2)).unwrap();
    call(
        &mut db,
        "admin",
        112,
        json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
    )
    .unwrap();
    let st2 = call(
        &mut db,
        "admin",
        112,
        json!({"op":"required_status","room":"r","message":m2}),
    )
    .unwrap();
    assert_eq!(st2["status"], "failed");
    assert_eq!(st2["failed"], json!(["bot1"]));
}

#[test]
fn duplicate_send_validates_and_matches_policy_and_returns_required() {
    let (_dir, mut db) = room(2);
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"register","id":"alice","fingerprint":key("alice"),"human":true,"capability":"human"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"invite","room":"r","peer":"alice"}),
    )
    .unwrap();
    call(&mut db, "alice", 100, json!({"op":"join","room":"r"})).unwrap();

    let send_req = json!({
        "op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1",
        "responders":["bot0"],"require":["bot0"],"deadline":120,"max_retries":2
    });
    let first = call(&mut db, "admin", 101, send_req.clone()).unwrap();
    let dup = call(&mut db, "admin", 102, send_req).unwrap();
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["seq"], first["seq"]);
    assert_eq!(dup["required"], first["required"]);

    // Malformed policy parameters are NOT bypassed on duplicate client_id.
    assert!(
        call(
            &mut db,
            "admin",
            103,
            json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1","responders":["bot0"],"require":["bot0"],"deadline":-999})
        )
        .is_err()
    );
    // Mismatched responders, require, deadline, max_retries, or omitted options are rejected.
    for mismatch in [
        json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1"}),
        json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1","responders":["bot1"],"require":["bot1"]}),
        json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1","responders":["bot0"],"no_require":true}),
        json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1","responders":["bot0"],"require":["bot0"],"deadline":60}),
        json!({"op":"send","room":"r","text":"idempotent policy send","id":"dup-pol-1","responders":["bot0"],"require":["bot0"],"max_retries":1}),
    ] {
        assert!(
            call(&mut db, "admin", 104, mismatch.clone())
                .unwrap_err()
                .to_string()
                .contains("message ID reused with different content"),
            "expected mismatch rejection for {mismatch}"
        );
    }

    // Non-owner widening on duplicate client_id is rejected.
    call(
        &mut db,
        "admin",
        105,
        json!({"op":"set_policy","room":"r","responders":["bot0"]}),
    )
    .unwrap();
    call(
        &mut db,
        "alice",
        106,
        json!({"op":"send","room":"r","text":"alice msg","id":"alice-dup-1"}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "alice",
            107,
            json!({"op":"send","room":"r","text":"alice msg","id":"alice-dup-1","responders":["all"]})
        )
        .unwrap_err()
        .to_string()
        .contains("cannot widen")
    );

    // Room-default require_all: plain duplicate Send succeeds and returns required summary; no_require mismatches.
    call(
        &mut db,
        "admin",
        110,
        json!({"op":"set_policy","room":"r","responders":["bot0","bot1"],"require_all":true}),
    )
    .unwrap();
    let def_first = call(
        &mut db,
        "admin",
        111,
        json!({"op":"send","room":"r","text":"room default","id":"dup-def-1"}),
    )
    .unwrap();
    let def_dup = call(
        &mut db,
        "admin",
        112,
        json!({"op":"send","room":"r","text":"room default","id":"dup-def-1"}),
    )
    .unwrap();
    assert_eq!(def_dup["duplicate"], true);
    assert_eq!(def_dup["required"], def_first["required"]);
    assert!(
        call(
            &mut db,
            "admin",
            113,
            json!({"op":"send","room":"r","text":"room default","id":"dup-def-1","no_require":true})
        )
        .unwrap_err()
        .to_string()
        .contains("message ID reused with different content")
    );
}

#[test]
fn stopped_required_turns_are_not_listed_as_pending() {
    let (_dir, mut db) = room(2);
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"stop view test","id":"stop-view-1","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(&mut db, "bot0", 102, claim(m1)).unwrap();
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"stop","room":"r","root":m1}),
    )
    .unwrap();

    let st = call(
        &mut db,
        "admin",
        103,
        json!({"op":"required_status","room":"r","message":m1}),
    )
    .unwrap();
    assert_eq!(st["status"], "stopped");
    assert_eq!(st["failed"], json!(["bot0"]));
    assert_eq!(st["stopped"], json!(["bot1"]));
    assert_eq!(st["pending"], json!([]));
    assert_eq!(st["missing"], json!(["bot0", "bot1"]));
}

#[test]
fn expired_auto_thread_rejects_required_send_set_policy_and_retry() {
    let (_dir, mut db) = room(2);
    let m1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"auto root","id":"auto-exp-1","require":["bot0"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let m2 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","parent":m1,"text":"follow up","id":"auto-exp-2"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"approve","room":"r","root":m1,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
    )
    .unwrap();

    // At t=135, the approved thread (expires=131) is expired even though stopped IS NULL.
    assert!(
        call(
            &mut db,
            "admin",
            135,
            json!({"op":"send","room":"r","parent":m1,"text":"late req","id":"auto-exp-3","require":["bot0"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("approved thread expired")
    );
    assert!(
        call(
            &mut db,
            "admin",
            135,
            json!({"op":"set_policy","room":"r","message":m2,"require":["bot0"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("approved thread expired")
    );
    assert!(
        call(
            &mut db,
            "admin",
            135,
            json!({"op":"retry_required","room":"r","seq":m1,"actor":"bot0","extend_deadline":60}),
        )
        .unwrap_err()
        .to_string()
        .contains("approved thread expired")
    );
}

#[test]
fn required_budget_enforces_auto_limits_ceiling_and_concurrent_open_tasks() {
    let (_dir, mut db) = room(6);

    // (a) auto=1 thread enforces remaining turns, tokens, and micros fail-closed without orphan messages.
    let auto_root = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"auto budget root","id":"r2-1-auto-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"approve","room":"r","root":auto_root,"turns":2,"depth":4,"ttl":300,"tokens":8192,"micros":20000}),
    )
    .unwrap();
    let too_many_err = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","parent":auto_root,"text":"need three","id":"r2-1-auto-3","require":["bot0","bot1","bot2"]}),
    )
    .unwrap_err();
    assert!(
        too_many_err
            .to_string()
            .contains("approved thread budget exhausted for required replies"),
        "unexpected error: {too_many_err}"
    );
    // Rejected Send must not leave an orphan message in thread history.
    let hist = call(
        &mut db,
        "admin",
        101,
        json!({"op":"history","room":"r","after":0,"thread":auto_root}),
    )
    .unwrap();
    assert_eq!(hist.as_array().unwrap().len(), 1);

    // Requiring 2 agents fits the 2-turn budget; spending both exhausts it for follow-up Send/SetPolicy/RetryRequired.
    let ok2 = call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"r","parent":auto_root,"text":"need two","id":"r2-1-auto-2","require":["bot0","bot1"],"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p0 = call(&mut db, "bot0", 103, claim(ok2)).unwrap();
    call(
        &mut db,
        "bot0",
        103,
        json!({"op":"finish","permit":p0["permit"],"failed":true}),
    )
    .unwrap();
    let p1 = call(&mut db, "bot1", 103, claim(ok2)).unwrap();
    call(
        &mut db,
        "bot1",
        103,
        json!({"op":"send","room":"r","parent":ok2,"permit":p1["permit"],"text":"bot1 answered auto budget","id":"r2-1-auto-b1"}),
    )
    .unwrap();
    let plain_auto_child = call(
        &mut db,
        "admin",
        104,
        json!({"op":"send","room":"r","parent":auto_root,"text":"plain child","id":"r2-1-auto-plain"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for op in [
        json!({"op":"send","room":"r","parent":auto_root,"text":"overflow","id":"r2-1-auto-over","require":["bot2"]}),
        json!({"op":"set_policy","room":"r","message":plain_auto_child,"require":["bot2"]}),
        json!({"op":"retry_required","room":"r","seq":ok2,"actor":"bot0"}),
    ] {
        let err = call(&mut db, "admin", 105, op.clone()).unwrap_err();
        assert!(
            err.to_string()
                .contains("approved thread budget exhausted for required replies"),
            "expected budget exhaustion for {op}, got: {err}"
        );
    }

    // Low-token auto=1 thread (turns=4, tokens=4096) rejects 2 required agents.
    let low_tok_root = call(
        &mut db,
        "admin",
        110,
        json!({"op":"send","room":"r","text":"low token root","id":"r2-1-tok-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        110,
        json!({"op":"approve","room":"r","root":low_tok_root,"turns":4,"depth":4,"ttl":300,"tokens":4096,"micros":40000}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "admin",
            111,
            json!({"op":"send","room":"r","parent":low_tok_root,"text":"two on one token","id":"r2-1-tok-2","require":["bot0","bot1"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("approved thread budget exhausted for required replies")
    );

    // (b) Concurrent open required tasks in an !auto thread sum remaining slots across both tasks.
    let conc_root = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"task A root","id":"r2-1-conc-a","require":["bot0","bot1","bot2","bot3","bot4"],"max_retries":2,"deadline":600}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let conc_b = call(
        &mut db,
        "admin",
        201,
        json!({"op":"send","room":"r","parent":conc_root,"text":"task B follow-up","id":"r2-1-conc-b","require":["bot0","bot1","bot2","bot3","bot4"],"max_retries":2,"deadline":600}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let mut clock = 202i64;
    let task_replies = [
        [
            "amber ledger checkpoint verified cleanly",
            "beryl routing table synced properly",
            "cobalt snapshot digest confirmed",
            "dune replication lag measured",
            "emerald audit trail validated",
        ],
        [
            "falcon storage compaction done",
            "granite replay cache pruned",
            "harbor policy index verified",
            "indigo backup cipher checked",
            "jasper failover drill completed",
        ],
    ];
    for (ti, target) in [conc_root, conc_b].iter().enumerate() {
        for i in 0..5 {
            let who = format!("bot{i}");
            let p1 = call(&mut db, &who, clock, claim(*target)).unwrap();
            call(
                &mut db,
                &who,
                clock,
                json!({"op":"finish","permit":p1["permit"],"failed":true}),
            )
            .unwrap();
        }
        clock += 3;
        for (i, reply_text) in task_replies[ti].iter().enumerate() {
            let who = format!("bot{i}");
            let p2 = call(&mut db, &who, clock, claim(*target)).unwrap();
            call(
                &mut db,
                &who,
                clock,
                json!({"op":"send","room":"r","parent":*target,"permit":p2["permit"],"text":reply_text,"id":format!("r2-1-conc-{ti}-{i}")}),
            )
            .unwrap();
        }
        clock += 3;
        assert_eq!(
            call(
                &mut db,
                "admin",
                clock,
                json!({"op":"required_status","room":"r","message":*target}),
            )
            .unwrap()["complete"],
            true
        );
    }

    // (c) !auto thread at ceiling (32 permits spent) rejects Send(--require), SetPolicy(--require), and RetryRequired.
    // Spend 12 more permits on conc_root (20 + 12 = 32) using 4 tasks of 3 failed attempts? Use 6 actors * 2 fails = 12.
    let ceil_task = call(
        &mut db,
        "admin",
        clock,
        json!({"op":"send","room":"r","parent":conc_root,"text":"fill to 32","id":"r2-1-ceil-fill","require":["bot0","bot1","bot2","bot3","bot4","bot5"],"max_retries":2,"deadline":600}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    clock += 3;
    for _round in 0..2 {
        for i in 0..6 {
            let who = format!("bot{i}");
            let p = call(&mut db, &who, clock, claim(ceil_task)).unwrap();
            call(
                &mut db,
                &who,
                clock,
                json!({"op":"finish","permit":p["permit"],"failed":true}),
            )
            .unwrap();
        }
        clock += 3;
    }
    let plain_ceil_child = call(
        &mut db,
        "admin",
        clock,
        json!({"op":"send","room":"r","parent":conc_root,"text":"plain at 32","id":"r2-1-ceil-plain"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for op in [
        json!({"op":"send","room":"r","parent":conc_root,"text":"over 32","id":"r2-1-ceil-over","require":["bot0"]}),
        json!({"op":"set_policy","room":"r","message":plain_ceil_child,"require":["bot0"]}),
        json!({"op":"retry_required","room":"r","seq":ceil_task,"actor":"bot0"}),
    ] {
        let err = call(&mut db, "admin", clock + 1, op.clone()).unwrap_err();
        assert!(
            err.to_string()
                .contains("thread budget ceiling (32) reached; open a new thread"),
            "expected ceiling error for {op}, got: {err}"
        );
    }
}

#[test]
fn required_and_non_required_failure_circuits_are_isolated() {
    let (dir, mut db) = room(3);

    // (a) Non-required failures STILL trip at 2 even in a thread with a completed required task.
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"completed req root","id":"r2-2-a-root","require":["bot0","bot1"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for (i, text) in [
        (0, "bot0 completed required task cleanly"),
        (1, "bot1 finished required task cleanly"),
    ] {
        let who = format!("bot{i}");
        let p = call(&mut db, &who, 102, claim(m1)).unwrap();
        call(
            &mut db,
            &who,
            102,
            json!({"op":"send","room":"r","parent":m1,"permit":p["permit"],"text":text,"id":format!("r2-2-a-ans-{i}")}),
        )
        .unwrap();
    }
    let plain_fu = call(
        &mut db,
        "admin",
        105,
        json!({"op":"send","room":"r","parent":m1,"text":"non-required follow-up","id":"r2-2-a-plain"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let nf1 = call(&mut db, "bot0", 106, claim(plain_fu)).unwrap();
    call(
        &mut db,
        "bot0",
        106,
        json!({"op":"finish","permit":nf1["permit"],"failed":true}),
    )
    .unwrap();
    let nf2 = call(&mut db, "bot1", 106, claim(plain_fu)).unwrap();
    let trip_err = call(
        &mut db,
        "bot1",
        106,
        json!({"op":"finish","permit":nf2["permit"],"failed":true}),
    )
    .unwrap_err();
    assert!(
        trip_err.to_string().contains("circuit open after failures"),
        "expected non-required circuit trip at 2 failures, got: {trip_err}"
    );

    // (b) A prior non-required failure does NOT prematurely trip a required task's retries.
    let m2 = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"plain root before req","id":"r2-2-b-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let pre_fail = call(&mut db, "bot2", 201, claim(m2)).unwrap();
    call(
        &mut db,
        "bot2",
        201,
        json!({"op":"finish","permit":pre_fail["permit"],"failed":true}),
    )
    .unwrap();
    let req_fu = call(
        &mut db,
        "admin",
        202,
        json!({"op":"send","room":"r","parent":m2,"text":"single required after non-req fail","id":"r2-2-b-req","require":["bot0"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for ts in [203, 206] {
        let rp = call(&mut db, "bot0", ts, claim(req_fu)).unwrap();
        call(
            &mut db,
            "bot0",
            ts,
            json!({"op":"finish","permit":rp["permit"],"failed":true}),
        )
        .unwrap();
    }
    let st = call(
        &mut db,
        "admin",
        207,
        json!({"op":"required_status","room":"r","message":req_fu}),
    )
    .unwrap();
    assert_eq!(st["status"], "failed");
    assert!(st["closed_reason"].is_null());
    call(
        &mut db,
        "admin",
        208,
        json!({"op":"retry_required","room":"r","seq":req_fu,"actor":"bot0"}),
    )
    .unwrap();
    let rp3 = call(&mut db, "bot0", 209, claim(req_fu)).unwrap();
    assert_eq!(rp3["attempt"], 3);
    call(
        &mut db,
        "bot0",
        209,
        json!({"op":"send","room":"r","parent":req_fu,"permit":rp3["permit"],"text":"recovered despite prior non-req failure","id":"r2-2-b-ok"}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "admin",
            210,
            json!({"op":"required_status","room":"r","message":req_fu}),
        )
        .unwrap()["complete"],
        true
    );

    // (c) Migrating a v3 DB with 1 failed permit copies required=0 so a second non-required failure trips at 2.
    let v3_path = dir.path().join("r2-2-v3.db");
    let store_key = [77u8; 32];
    {
        let raw = rusqlite::Connection::open(&v3_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE actors(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, human INTEGER NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline', seen INTEGER NOT NULL DEFAULT 0, public_key BLOB);
             CREATE TABLE rooms(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES actors, direct INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1, e2ee INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE members(room TEXT REFERENCES rooms, actor TEXT REFERENCES actors, role TEXT NOT NULL, PRIMARY KEY(room,actor));
             CREATE TABLE room_keys(room TEXT NOT NULL REFERENCES rooms, epoch INTEGER NOT NULL, recipient TEXT NOT NULL REFERENCES actors, sender TEXT NOT NULL REFERENCES actors, wrapped BLOB NOT NULL, PRIMARY KEY(room,epoch,recipient));
             CREATE TABLE filters(actor TEXT REFERENCES actors, peer TEXT REFERENCES actors, mode TEXT NOT NULL, PRIMARY KEY(actor,peer));
             CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES actors, stamp INTEGER NOT NULL, root INTEGER NOT NULL, parent INTEGER, epoch INTEGER NOT NULL, payload BLOB NOT NULL, client_id TEXT NOT NULL, UNIQUE(actor,client_id));
             CREATE TABLE reads(seq INTEGER REFERENCES messages, actor TEXT REFERENCES actors, PRIMARY KEY(seq,actor));
             CREATE TABLE threads(root INTEGER PRIMARY KEY REFERENCES messages, expires INTEGER NOT NULL, budget INTEGER NOT NULL DEFAULT 8, depth INTEGER NOT NULL DEFAULT 4, auto INTEGER NOT NULL DEFAULT 0, stopped TEXT, failures INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 32768, micros INTEGER NOT NULL DEFAULT 80000);
             CREATE TABLE permits(id TEXT PRIMARY KEY, actor TEXT REFERENCES actors, root INTEGER REFERENCES threads, parent INTEGER REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(actor,parent,kind));
             CREATE TABLE packages(room TEXT REFERENCES rooms, name TEXT, version TEXT, author TEXT REFERENCES actors, digest TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(room,name,version));
             CREATE TABLE installed(actor TEXT REFERENCES actors, digest TEXT, PRIMARY KEY(actor,digest));
             CREATE TABLE replay(nonce TEXT PRIMARY KEY, stamp INTEGER NOT NULL);
             CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL);
             CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL);
             PRAGMA user_version = 3;",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('admin',?1,1,'admin')",
            [key("admin")],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('bot0',?1,0,'chat')",
            [key("bot0")],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('bot1',?1,0,'chat')",
            [key("bot1")],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO meta(name,value) VALUES('check',?1)",
            [horon_network_crypto::seal(&store_key, b"store", b"horon-v1").unwrap()],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO rooms(id,owner,direct,epoch,e2ee) VALUES('legacy','admin',0,1,0)",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO members VALUES('legacy','admin','writer'),('legacy','bot0','writer'),('legacy','bot1','writer')",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO messages(seq,room,actor,stamp,root,parent,epoch,payload,client_id) VALUES(1,'legacy','admin',100,1,NULL,1,X'00','v3-1')",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO threads(root,expires,failures) VALUES(1,500,1)",
            [],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO permits(id,actor,root,parent,kind,stamp,status) VALUES('v3-fail-1','bot0',1,1,'reply',101,'failed')",
            [],
        )
        .unwrap();
    }
    let mut migrated = Store::init(&v3_path, store_key, &key("admin")).unwrap();
    let p_mig = call(
        &mut migrated,
        "bot1",
        200,
        json!({"op":"claim","room":"legacy","parent":1,"kind":"reply"}),
    )
    .unwrap();
    let mig_trip = call(
        &mut migrated,
        "bot1",
        200,
        json!({"op":"finish","permit":p_mig["permit"],"failed":true}),
    )
    .unwrap_err();
    assert!(
        mig_trip.to_string().contains("circuit open after failures"),
        "expected migrated v3 failed permit to count as non-required failure, got: {mig_trip}"
    );
}

#[test]
fn required_claims_compensate_for_prior_non_required_actors_and_permits() {
    let (_dir, mut db) = room(7);

    // (a) 4 non-required actors reply on root -> follow-up requiring 3 NEW actors (total 7 > 6) succeeds.
    let t_root = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"crowd root","id":"r2-3-a-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for i in 0..4 {
        let who = format!("bot{i}");
        let p = call(&mut db, &who, 101, claim(t_root)).unwrap();
        call(
            &mut db,
            &who,
            101,
            json!({"op":"finish","permit":p["permit"],"failed":false}),
        )
        .unwrap();
    }
    let req_new3 = call(
        &mut db,
        "admin",
        105,
        json!({"op":"send","room":"r","parent":t_root,"text":"require 3 fresh bots","id":"r2-3-a-fu","require":["bot4","bot5","bot6"],"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let replies3 = [
        "quartz telemetry snapshot approved cleanly",
        "obsidian quorum latency histogram green",
        "sapphire backup integrity digest valid",
    ];
    for (idx, bot_i) in [4, 5, 6].iter().enumerate() {
        let who = format!("bot{bot_i}");
        let p = call(&mut db, &who, 106, claim(req_new3)).unwrap();
        call(
            &mut db,
            &who,
            106,
            json!({"op":"send","room":"r","parent":req_new3,"permit":p["permit"],"text":replies3[idx],"id":format!("r2-3-a-b{bot_i}")}),
        )
        .unwrap();
    }
    assert_eq!(
        call(
            &mut db,
            "admin",
            107,
            json!({"op":"required_status","room":"r","message":req_new3}),
        )
        .unwrap()["complete"],
        true
    );

    // (b) 3 non-required permits on same parent -> retroactive SetPolicy requiring 2 other bots with retries succeeds.
    let m_retro = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"retroactive fanout parent","id":"r2-3-b-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for i in 0..3 {
        let who = format!("bot{i}");
        let p = call(&mut db, &who, 201, claim(m_retro)).unwrap();
        call(
            &mut db,
            &who,
            201,
            json!({"op":"finish","permit":p["permit"],"failed":false}),
        )
        .unwrap();
    }
    call(
        &mut db,
        "admin",
        202,
        json!({"op":"set_policy","room":"r","message":m_retro,"require":["bot3","bot4"],"max_retries":2}),
    )
    .unwrap();
    for who in ["bot3", "bot4"] {
        let p1 = call(&mut db, who, 203, claim(m_retro)).unwrap();
        call(
            &mut db,
            who,
            203,
            json!({"op":"finish","permit":p1["permit"],"failed":true}),
        )
        .unwrap();
    }
    let replies2 = [
        "topaz storage ledger verification passed",
        "zircon network gateway audit complete",
    ];
    for (idx, who) in ["bot3", "bot4"].iter().enumerate() {
        let p2 = call(&mut db, who, 206, claim(m_retro)).unwrap();
        assert_eq!(p2["attempt"], 2);
        call(
            &mut db,
            who,
            206,
            json!({"op":"send","room":"r","parent":m_retro,"permit":p2["permit"],"text":replies2[idx],"id":format!("r2-3-b-{who}")}),
        )
        .unwrap();
    }
    assert_eq!(
        call(
            &mut db,
            "admin",
            207,
            json!({"op":"required_status","room":"r","message":m_retro}),
        )
        .unwrap()["complete"],
        true
    );
}

#[test]
fn duplicate_send_handles_room_default_require_inheritance_edges() {
    let (_dir, mut db) = room(2);

    // Case A: --require-all room with 0 joined agents accepts idempotent retry carrying deadline & max_retries.
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"create","room":"empty_req","require_all":true}),
    )
    .unwrap();
    let zero_req = json!({"op":"send","room":"empty_req","text":"no bots yet","id":"r2-4-zero","deadline":60,"max_retries":3});
    let z1 = call(&mut db, "admin", 101, zero_req.clone()).unwrap();
    assert!(z1.get("required").is_none());
    let z2 = call(&mut db, "admin", 102, zero_req).unwrap();
    assert_eq!(z2["duplicate"], true);
    assert_eq!(z2["seq"], z1["seq"]);

    // Case B: --require-all room with joined agents rejects plain retry of a --no-require message.
    call(
        &mut db,
        "admin",
        110,
        json!({"op":"set_policy","room":"r","require_all":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        111,
        json!({"op":"send","room":"r","text":"opted out","id":"r2-4-noreq","no_require":true}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "admin",
            112,
            json!({"op":"send","room":"r","text":"opted out","id":"r2-4-noreq"}),
        )
        .unwrap_err()
        .to_string()
        .contains("message ID reused with different content")
    );

    // Case C: room explicit require=['bot0'] rejects plain retry of a message that explicitly required ['bot1'].
    call(
        &mut db,
        "admin",
        120,
        json!({"op":"set_policy","room":"r","require":["bot0"]}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        121,
        json!({"op":"send","room":"r","text":"explicit override","id":"r2-4-exp-override","require":["bot1"]}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "admin",
            122,
            json!({"op":"send","room":"r","text":"explicit override","id":"r2-4-exp-override"}),
        )
        .unwrap_err()
        .to_string()
        .contains("message ID reused with different content")
    );
    // Plain send that actually inherited ['bot0'] still retries cleanly as duplicate: true.
    let inh1 = call(
        &mut db,
        "admin",
        123,
        json!({"op":"send","room":"r","text":"inherited explicit","id":"r2-4-exp-inh"}),
    )
    .unwrap();
    let inh2 = call(
        &mut db,
        "admin",
        124,
        json!({"op":"send","room":"r","text":"inherited explicit","id":"r2-4-exp-inh"}),
    )
    .unwrap();
    assert_eq!(inh2["duplicate"], true);
    assert_eq!(inh2["required"], inh1["required"]);
}

#[test]
fn narrowing_policy_marks_excluded_pending_required_turns_failed() {
    let (_dir, mut db) = room(3);
    let m1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"both must answer","id":"r2-5-m1","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Narrow message policy while bot1 is still pending (never claimed) -> bot1 becomes failed immediately.
    call(
        &mut db,
        "admin",
        102,
        json!({"op":"set_policy","room":"r","message":m1,"responders":["bot0"]}),
    )
    .unwrap();
    let st = call(
        &mut db,
        "admin",
        102,
        json!({"op":"required_status","room":"r","message":m1}),
    )
    .unwrap();
    assert_eq!(st["status"], "failed");
    assert_eq!(st["pending"], json!(["bot0"]));
    assert_eq!(st["failed"], json!(["bot1"]));
    let b1 = st["turns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["actor"] == "bot1")
        .unwrap();
    assert_eq!(b1["last_error"], "excluded by reply policy");

    // Widening policy back lets RetryRequired reopen bot1 cleanly.
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"set_policy","room":"r","message":m1,"responders":["bot0","bot1"]}),
    )
    .unwrap();
    let retried = call(
        &mut db,
        "admin",
        104,
        json!({"op":"retry_required","room":"r","seq":m1,"actor":"bot1"}),
    )
    .unwrap();
    assert_eq!(retried["status"], "pending");
    assert_eq!(retried["pending"], json!(["bot0", "bot1"]));
    assert_eq!(retried["failed"], json!([]));

    // ClearPolicy falling back to a narrower room policy also fails newly excluded pending turns.
    call(
        &mut db,
        "admin",
        110,
        json!({"op":"set_policy","room":"r","responders":["bot0"]}),
    )
    .unwrap();
    let m2 = call(
        &mut db,
        "admin",
        111,
        json!({"op":"send","room":"r","text":"override for bot2","id":"r2-5-m2","responders":["bot2"],"require":["bot2"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        112,
        json!({"op":"clear_policy","room":"r","message":m2}),
    )
    .unwrap();
    let st2 = call(
        &mut db,
        "admin",
        112,
        json!({"op":"required_status","room":"r","message":m2}),
    )
    .unwrap();
    assert_eq!(st2["status"], "failed");
    assert_eq!(st2["failed"], json!(["bot2"]));
    assert_eq!(st2["turns"][0]["last_error"], "excluded by reply policy");
}

#[test]
fn revoke_and_role_normalize_emptied_reply_policies() {
    let (_dir, mut db) = room(2);
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"set_policy","room":"r","responders":["bot0"],"require":["bot0"]}),
    )
    .unwrap();
    let t_seq = call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"r","text":"thread policy","id":"r2-6-t1","no_require":true}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"set_policy","room":"r","thread":t_seq,"responders":["all"],"require":["bot1"]}),
    )
    .unwrap();

    // Demoting the sole allowlist responder normalizes room policy to mode='none', require_mode='none'.
    call(
        &mut db,
        "admin",
        104,
        json!({"op":"role","room":"r","peer":"bot0","role":"reader"}),
    )
    .unwrap();
    let rpol = call(&mut db, "admin", 104, json!({"op":"policy","room":"r"})).unwrap();
    assert_eq!(rpol["room_policy"]["mode"], "none");
    assert_eq!(rpol["room_policy"]["responders"], json!([]));
    assert_eq!(rpol["room_policy"]["require_mode"], "none");
    assert_eq!(rpol["room_policy"]["required"], json!([]));
    // Because room require_mode was normalized to 'none', a plain Send with --deadline must now fail.
    assert!(
        call(
            &mut db,
            "admin",
            105,
            json!({"op":"send","room":"r","text":"stale deadline","id":"r2-6-dl","deadline":60}),
        )
        .is_err()
    );

    // Revoking the sole explicit required actor normalizes thread require_mode to 'none' while keeping mode='all'.
    call(&mut db, "admin", 106, json!({"op":"revoke","id":"bot1"})).unwrap();
    let tpol = call(
        &mut db,
        "admin",
        106,
        json!({"op":"policy","room":"r","thread":t_seq}),
    )
    .unwrap();
    assert_eq!(tpol["thread_policy"]["mode"], "all");
    assert_eq!(tpol["thread_policy"]["require_mode"], "none");
    assert_eq!(tpol["thread_policy"]["required"], json!([]));
}

#[test]
fn auto_thread_expiry_clamps_required_deadline_and_status() {
    let (_dir, mut db) = room(2);

    // (a) Task created on an already-approved thread clamps deadline to thread_expires (and RetryRequired too).
    let t1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"auto clamp root","id":"r2-7-a-root"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"approve","room":"r","root":t1,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
    )
    .unwrap();
    let fu_req = json!({"op":"send","room":"r","parent":t1,"text":"clamped task","id":"r2-7-a-fu","require":["bot0"],"deadline":300});
    let fu1 = call(&mut db, "admin", 105, fu_req.clone()).unwrap();
    assert_eq!(fu1["required"]["deadline"], 130);
    // Idempotent retry of the same Send with deadline=300 succeeds cleanly with clamped deadline=130.
    let fu1_dup = call(&mut db, "admin", 106, fu_req).unwrap();
    assert_eq!(fu1_dup["duplicate"], true);
    assert_eq!(fu1_dup["required"]["deadline"], 130);

    let fu1_seq = fu1["seq"].as_i64().unwrap();
    let ret = call(
        &mut db,
        "admin",
        110,
        json!({"op":"retry_required","room":"r","seq":fu1_seq,"actor":"bot0","extend_deadline":300}),
    )
    .unwrap();
    assert_eq!(ret["deadline"], 130);

    // (b) Task created BEFORE Approve has effective deadline clamped dynamically when thread_expires passes.
    let t2 = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"pre-approve task","id":"r2-7-b-root","require":["bot0"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        200,
        json!({"op":"approve","room":"r","root":t2,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
    )
    .unwrap();
    let before_exp = call(
        &mut db,
        "admin",
        210,
        json!({"op":"required_status","room":"r","message":t2}),
    )
    .unwrap();
    assert_eq!(before_exp["deadline"], 230);
    assert_eq!(before_exp["status"], "pending");

    let after_exp = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":t2}),
    )
    .unwrap();
    assert_eq!(after_exp["deadline"], 230);
    assert_eq!(after_exp["status"], "expired");
    assert_eq!(after_exp["expired"], json!(["bot0"]));
    assert_eq!(after_exp["pending"], json!([]));

    let rcpt = call(
        &mut db,
        "admin",
        235,
        json!({"op":"receipt","room":"r","seq":t2}),
    )
    .unwrap();
    assert_eq!(rcpt["required"]["status"], "expired");
    assert_eq!(rcpt["required"]["deadline"], 230);

    let room_st = call(&mut db, "admin", 235, json!({"op":"status","room":"r"})).unwrap();
    let t2_row = room_st
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == t2)
        .unwrap();
    assert_eq!(t2_row["required_tasks_pending"], 0);
    assert_eq!(t2_row["required_tasks_failed"], 1);
}

#[test]
fn required_task_prevalidates_thread_hop_depth() {
    let (_dir, mut db) = room(2);

    // Approved thread with depth=2: hops 1 and 2 are claimable, hop 3 is not.
    let m1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"hop 1","id":"r2-8-1"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"approve","room":"r","root":m1,"turns":8,"depth":2,"ttl":300,"tokens":32768,"micros":80000}),
    )
    .unwrap();
    let m2 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","parent":m1,"text":"hop 2 req","id":"r2-8-2","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Sending hop 3 with --require is rejected before inserting the message.
    let hop3_err = call(
        &mut db,
        "admin",
        102,
        json!({"op":"send","room":"r","parent":m2,"text":"hop 3 req","id":"r2-8-3-bad","require":["bot0"]}),
    )
    .unwrap_err();
    assert!(
        hop3_err
            .to_string()
            .contains("hop limit exceeded for required replies"),
        "unexpected error: {hop3_err}"
    );
    let hist = call(
        &mut db,
        "admin",
        102,
        json!({"op":"history","room":"r","after":0,"thread":m1}),
    )
    .unwrap();
    assert_eq!(hist.as_array().unwrap().len(), 2);

    // Plain hop 3 send succeeds, then retroactive SetPolicy --require on hop 3 is rejected.
    let m3 = call(
        &mut db,
        "admin",
        103,
        json!({"op":"send","room":"r","parent":m2,"text":"hop 3 plain","id":"r2-8-3-plain"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert!(
        call(
            &mut db,
            "admin",
            104,
            json!({"op":"set_policy","room":"r","message":m3,"require":["bot0"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("hop limit exceeded for required replies")
    );

    // Default depth=4 allows hop 4 (1->2->3->4) and rejects hop 5.
    let d1 = call(
        &mut db,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"d1","id":"r2-8-d1"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let d2 = call(
        &mut db,
        "admin",
        201,
        json!({"op":"send","room":"r","parent":d1,"text":"d2","id":"r2-8-d2"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let d3 = call(
        &mut db,
        "admin",
        202,
        json!({"op":"send","room":"r","parent":d2,"text":"d3","id":"r2-8-d3"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let d4 = call(
        &mut db,
        "admin",
        203,
        json!({"op":"send","room":"r","parent":d3,"text":"d4","id":"r2-8-d4","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_d4 = call(&mut db, "bot0", 204, claim(d4)).unwrap();
    call(
        &mut db,
        "bot0",
        204,
        json!({"op":"send","room":"r","parent":d4,"permit":p_d4["permit"],"text":"hop 4 answered cleanly","id":"r2-8-d4-ans"}),
    )
    .unwrap();
    assert!(
        call(
            &mut db,
            "admin",
            205,
            json!({"op":"send","room":"r","parent":d4,"text":"d5","id":"r2-8-d5","require":["bot0"]}),
        )
        .unwrap_err()
        .to_string()
        .contains("hop limit exceeded for required replies")
    );
}

#[test]
fn non_required_claim_ignores_required_permits_for_fanout_and_keeps_legacy_limit() {
    // 5-agent room (responders=all): 4 required claims + 1 optional claim on the same message
    // must not trip the thread or disrupt the 4 required turns.
    let (_dir, mut db) = room(5);
    let req_msg = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"Need four required reviews","id":"r3-1-req","require":["bot0","bot1","bot2","bot3"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let mut req_permits = Vec::new();
    for i in 0..4 {
        let who = format!("bot{i}");
        let p = call(&mut db, &who, 102, claim(req_msg)).unwrap();
        assert_eq!(p["attempt"], 1);
        req_permits.push((who, p));
    }
    let opt_permit = call(&mut db, "bot4", 102, claim(req_msg)).unwrap();
    assert!(opt_permit["permit"].is_string());
    call(
        &mut db,
        "bot4",
        102,
        json!({"op":"send","room":"r","parent":req_msg,"permit":opt_permit["permit"],"text":"optional observer perspective noted","id":"r3-1-opt"}),
    )
    .unwrap();
    let req_texts = [
        "alpha security checklist verified",
        "bravo performance budget confirmed",
        "charlie schema migration validated",
        "delta rollback runbook approved",
    ];
    for ((who, p), text) in req_permits.into_iter().zip(req_texts) {
        call(
            &mut db,
            &who,
            103,
            json!({"op":"send","room":"r","parent":req_msg,"permit":p["permit"],"text":text,"id":format!("r3-1-{who}")}),
        )
        .unwrap();
    }
    let req_st = call(
        &mut db,
        "admin",
        104,
        json!({"op":"required_status","room":"r","message":req_msg}),
    )
    .unwrap();
    assert_eq!(req_st["status"], "completed");
    assert_eq!(req_st["complete"], true);
    assert_eq!(req_st["answered"], json!(["bot0", "bot1", "bot2", "bot3"]));

    // 5 non-required claims on a plain message still trip on the 5th (fanout >= 4).
    for i in 0..4 {
        let who = format!("bot{i}");
        call(&mut db, &who, 105, claim(1)).unwrap();
    }
    assert!(
        call(&mut db, "bot4", 105, claim(1))
            .unwrap_err()
            .to_string()
            .contains("sender or fan-out limit")
    );

    // Required permits also do not count toward non-required participants (>=6) or own (>=3) limits.
    let (_dir7, mut db7) = room(7);
    let r6_msg = call(
        &mut db7,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"Six required plus optional","id":"r3-1-p6","require":["bot0","bot1","bot2","bot3","bot4","bot5"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for i in 0..6 {
        let who = format!("bot{i}");
        let p = call(&mut db7, &who, 102, claim(r6_msg)).unwrap();
        call(
            &mut db7,
            &who,
            102,
            json!({"op":"finish","permit":p["permit"],"failed":false}),
        )
        .unwrap();
    }
    let p_opt7 = call(&mut db7, "bot6", 103, claim(r6_msg)).unwrap();
    assert!(p_opt7["permit"].is_string());

    // An actor with 3 required permits in a thread can still claim a non-required message (own isolated).
    let own_root = call(
        &mut db7,
        "admin",
        200,
        json!({"op":"send","room":"r","text":"own root","id":"r3-1-o1","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_o1 = call(&mut db7, "bot0", 201, claim(own_root)).unwrap();
    call(
        &mut db7,
        "bot0",
        201,
        json!({"op":"send","room":"r","parent":own_root,"permit":p_o1["permit"],"text":"first required response amber","id":"r3-1-oa1"}),
    )
    .unwrap();
    let own_m2 = call(
        &mut db7,
        "admin",
        204,
        json!({"op":"send","room":"r","parent":own_root,"text":"own follow 2","id":"r3-1-o2","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_o2 = call(&mut db7, "bot0", 205, claim(own_m2)).unwrap();
    call(
        &mut db7,
        "bot0",
        205,
        json!({"op":"send","room":"r","parent":own_m2,"permit":p_o2["permit"],"text":"second required response cobalt","id":"r3-1-oa2"}),
    )
    .unwrap();
    let own_m3 = call(
        &mut db7,
        "admin",
        208,
        json!({"op":"send","room":"r","parent":own_root,"text":"own follow 3","id":"r3-1-o3","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_o3 = call(&mut db7, "bot0", 209, claim(own_m3)).unwrap();
    call(
        &mut db7,
        "bot0",
        209,
        json!({"op":"send","room":"r","parent":own_m3,"permit":p_o3["permit"],"text":"third required response emerald","id":"r3-1-oa3"}),
    )
    .unwrap();
    let plain_fu = call(
        &mut db7,
        "admin",
        212,
        json!({"op":"send","room":"r","parent":own_root,"text":"plain follow up","id":"r3-1-o4"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_nonreq = call(&mut db7, "bot0", 213, claim(plain_fu)).unwrap();
    assert!(p_nonreq["permit"].is_string());
}

#[test]
fn pre_round2_v4_database_adds_missing_permits_required_column_on_open() {
    let make_pre_round2_v4 = |path: &std::path::Path| {
        {
            let mut db = Store::init(path, [17; 32], &key("admin")).unwrap();
            call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"register","id":"bot0","fingerprint":key("bot0"),"capability":"chat"}),
            )
            .unwrap();
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"invite","room":"r","peer":"bot0"}),
            )
            .unwrap();
            call(&mut db, "bot0", 100, json!({"op":"join","room":"r"})).unwrap();
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"send","room":"r","text":"hello pre-r2 v4","id":"m1"}),
            )
            .unwrap();
        }
        let raw = rusqlite::Connection::open(path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TABLE permits;
             CREATE TABLE permits(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), UNIQUE(actor,parent,kind,attempt));
             CREATE INDEX spending ON permits(root,actor,stamp);
             CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open';
             CREATE UNIQUE INDEX permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open';
             PRAGMA user_version = 4;",
        )
        .unwrap();
    };

    let dir = tempfile::tempdir().unwrap();
    let load_path = dir.path().join("pre-r2-load.db");
    let init_path = dir.path().join("pre-r2-init.db");
    make_pre_round2_v4(&load_path);
    make_pre_round2_v4(&init_path);

    let mut loaded = Store::load(&load_path, [17; 32]).unwrap();
    let p_load = call(&mut loaded, "bot0", 101, claim(1)).unwrap();
    call(
        &mut loaded,
        "bot0",
        101,
        json!({"op":"finish","permit":p_load["permit"],"failed":false}),
    )
    .unwrap();

    let mut inited = Store::init(&init_path, [17; 32], &key("admin")).unwrap();
    let p_init = call(&mut inited, "bot0", 101, claim(1)).unwrap();
    call(
        &mut inited,
        "bot0",
        101,
        json!({"op":"finish","permit":p_init["permit"],"failed":true}),
    )
    .unwrap();
}

#[test]
fn retroactive_require_all_answered_does_not_resurrect_expired_thread() {
    let (_dir, mut db) = room(2);
    // Msg 1 created at t=100 has default expires=259_300; bot0's reply at t=105 refreshes expires=259_305.
    let p0 = call(&mut db, "bot0", 105, claim(1)).unwrap();
    call(
        &mut db,
        "bot0",
        105,
        json!({"op":"send","room":"r","parent":1,"permit":p0["permit"],"text":"early answer completed","id":"r3-3-ans"}),
    )
    .unwrap();

    // At t=259_405 (past expires=259_305), retroactively require bot0 (already answered).
    call(
        &mut db,
        "admin",
        259_405,
        json!({"op":"set_policy","room":"r","message":1,"require":["bot0"],"deadline":3600}),
    )
    .unwrap();
    let req_st = call(
        &mut db,
        "admin",
        259_405,
        json!({"op":"required_status","room":"r","message":1}),
    )
    .unwrap();
    assert_eq!(req_st["status"], "completed");
    assert_eq!(req_st["complete"], true);
    assert_eq!(req_st["completed_at"], 259_405);

    let room_st = call(&mut db, "admin", 259_405, json!({"op":"status","room":"r"})).unwrap();
    assert_eq!(room_st[0]["expires"], 259_305);
    assert_eq!(room_st[0]["remaining"], 7);
    assert_eq!(room_st[0]["alert"], "expired");

    // Unrelated agent claim at t=259_406 must still trip "expired".
    assert!(
        call(&mut db, "bot1", 259_406, claim(1))
            .unwrap_err()
            .to_string()
            .contains("expired")
    );
}

#[test]
fn duplicate_send_accepts_identical_clamped_retry_after_approve_tightens_ttl() {
    let (_dir, mut db) = room(1);
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"approve","room":"r","root":1,"turns":8,"depth":4,"ttl":300,"tokens":32768,"micros":80000}),
    )
    .unwrap();

    let send_500 = json!({"op":"send","room":"r","parent":1,"text":"clamped required task","id":"m2","require":["bot0"],"deadline":500});
    let first = call(&mut db, "admin", 110, send_500.clone()).unwrap();
    assert_eq!(first["required"]["deadline"], 400);

    // Owner tightens Approve TTL so thread expires at 120 + 100 = 220.
    call(
        &mut db,
        "admin",
        120,
        json!({"op":"approve","room":"r","root":1,"turns":8,"depth":4,"ttl":100,"tokens":32768,"micros":80000}),
    )
    .unwrap();

    // Identical retry with deadline=500 succeeds as duplicate with updated clamped effective deadline.
    let dup = call(&mut db, "admin", 125, send_500).unwrap();
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["seq"], first["seq"]);
    assert_eq!(dup["required"]["deadline"], 220);
    assert_eq!(dup["required"]["actors"], json!(["bot0"]));

    // Retrying with a different deadline (600 or 200) must be rejected.
    for bad_deadline in [600, 200] {
        let err = call(
            &mut db,
            "admin",
            126,
            json!({"op":"send","room":"r","parent":1,"text":"clamped required task","id":"m2","require":["bot0"],"deadline":bad_deadline}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("message ID reused with different content"),
            "deadline={bad_deadline} got unexpected error: {err}"
        );
    }
}

#[test]
fn pre_round2_v4_upgrade_backfills_permits_required_for_active_and_completed_turns() {
    for user_version in [4i64, 3i64] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("pre-r2-v{user_version}.db"));
        let store_key = [19; 32];

        let (req_active_seq, p0, p1, req_done_seq) = {
            let mut db = Store::init(&path, store_key, &key("admin")).unwrap();
            call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
            for i in 0..5 {
                let id = format!("bot{i}");
                call(
                    &mut db,
                    "admin",
                    100,
                    json!({"op":"register","id":id,"fingerprint":key(&id),"capability":"chat"}),
                )
                .unwrap();
                call(
                    &mut db,
                    "admin",
                    100,
                    json!({"op":"invite","room":"r","peer":id}),
                )
                .unwrap();
                call(&mut db, &id, 100, json!({"op":"join","room":"r"})).unwrap();
            }

            // Parent A: 2 active claimed required permits (max_retries=2 -> 4 total required slots -> circuit threshold max(2, 4+1) = 5).
            let active = call(
                &mut db,
                "admin",
                100,
                json!({"op":"send","room":"r","text":"active required parent","id":"r4-1-active","require":["bot0","bot1"],"max_retries":2,"deadline":300}),
            )
            .unwrap();
            let active_seq = active["seq"].as_i64().unwrap();
            let p0 = call(&mut db, "bot0", 101, claim(active_seq)).unwrap()["permit"]
                .as_str()
                .unwrap()
                .to_owned();
            let p1 = call(&mut db, "bot1", 101, claim(active_seq)).unwrap()["permit"]
                .as_str()
                .unwrap()
                .to_owned();

            // Parent B: 4 completed required permits on another parent.
            let done = call(
                &mut db,
                "admin",
                102,
                json!({"op":"send","room":"r","text":"completed required parent","id":"r4-1-done","require":["bot0","bot1","bot2","bot3"],"deadline":300}),
            )
            .unwrap();
            let done_seq = done["seq"].as_i64().unwrap();
            let replies = [
                "amber ledger verified cleanly",
                "beryl routing synced properly",
                "cobalt snapshot digest passed",
                "dune replication lag normal",
            ];
            for (i, text) in replies.into_iter().enumerate() {
                let who = format!("bot{i}");
                let p = call(&mut db, &who, 104, claim(done_seq)).unwrap()["permit"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                call(
                    &mut db,
                    &who,
                    104,
                    json!({"op":"send","room":"r","parent":done_seq,"permit":p,"text":text,"id":format!("r4-1-ans-{i}")}),
                )
                .unwrap();
            }

            (active_seq, p0, p1, done_seq)
        };

        // Downgrade ONLY `permits` to pre-Round-2 v4 schema (has `attempt`, lacks `required`), preserving rows + required tables.
        {
            let raw = rusqlite::Connection::open(&path).unwrap();
            raw.execute_batch(&format!(
                "PRAGMA foreign_keys = OFF;
                 CREATE TABLE permits_old(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), UNIQUE(actor,parent,kind,attempt));
                 INSERT INTO permits_old(id,actor,root,parent,kind,stamp,status,attempt)
                   SELECT id,actor,root,parent,kind,stamp,status,attempt FROM permits;
                 DROP TABLE permits;
                 ALTER TABLE permits_old RENAME TO permits;
                 CREATE INDEX spending ON permits(root,actor,stamp);
                 CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open';
                 CREATE UNIQUE INDEX permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open';
                 PRAGMA user_version = {user_version};
                 PRAGMA foreign_keys = ON;"
            ))
            .unwrap();
        }

        let mut loaded = Store::load(&path, store_key).unwrap();

        // 1. Finish(p0, failed=true) transitions bot0's required_turns from 'claimed' to 'pending'.
        call(
            &mut loaded,
            "bot0",
            110,
            json!({"op":"finish","permit":p0,"failed":true}),
        )
        .unwrap();
        let st1 = call(
            &mut loaded,
            "admin",
            110,
            json!({"op":"required_status","room":"r","message":req_active_seq}),
        )
        .unwrap();
        let turns1 = st1["turns"].as_array().unwrap();
        let bot0_t1 = turns1.iter().find(|t| t["actor"] == "bot0").unwrap();
        let bot1_t1 = turns1.iter().find(|t| t["actor"] == "bot1").unwrap();
        assert_eq!(
            bot0_t1["status"], "pending",
            "v={user_version}: bot0 must transition to pending: {st1}"
        );
        assert_eq!(
            bot0_t1["last_error"], "attempt failed; retry available",
            "v={user_version}: bot0 must transition via required finish, not permit-revoked fallback: {st1}"
        );
        assert_eq!(
            bot1_t1["status"], "claimed",
            "v={user_version}: bot1 still claimed: {st1}"
        );

        // 2. Finish(p1, failed=true) does NOT trip thread circuit (required=1 threshold = max(2, 4+1) = 5).
        let f1 = call(
            &mut loaded,
            "bot1",
            111,
            json!({"op":"finish","permit":p1,"failed":true}),
        )
        .unwrap();
        assert_eq!(f1["ok"], true, "v={user_version}: finish p1 returned: {f1}");
        let st2 = call(
            &mut loaded,
            "admin",
            111,
            json!({"op":"required_status","room":"r","message":req_active_seq}),
        )
        .unwrap();
        let turns2 = st2["turns"].as_array().unwrap();
        for actor in ["bot0", "bot1"] {
            let turn = turns2.iter().find(|t| t["actor"] == actor).unwrap();
            assert_eq!(
                turn["status"], "pending",
                "v={user_version}: {actor} must be pending: {st2}"
            );
            assert_eq!(
                turn["last_error"], "attempt failed; retry available",
                "v={user_version}: {actor} last_error mismatch: {st2}"
            );
        }
        assert_eq!(st2["pending"], json!(["bot0", "bot1"]));
        let room_st = call(&mut loaded, "admin", 111, json!({"op":"status","room":"r"})).unwrap();
        let active_row = room_st
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == req_active_seq)
            .unwrap();
        assert!(
            active_row["alert"].is_null(),
            "v={user_version}: active required thread tripped circuit: {active_row}"
        );
        let p0_retry = call(&mut loaded, "bot0", 113, claim(req_active_seq)).unwrap();
        assert!(
            p0_retry["permit"].is_string(),
            "v={user_version}: bot0 should be able to re-claim after failure: {p0_retry}"
        );

        // 3. Non-required claim on parent with 4 completed required permits does NOT trip fan-out limit.
        let opt_claim = call(&mut loaded, "bot4", 112, claim(req_done_seq)).unwrap();
        assert!(
            opt_claim["permit"].is_string(),
            "v={user_version}: optional claim on completed required parent failed: {opt_claim}"
        );
    }
}

#[test]
fn duplicate_send_verifies_original_max_retries_after_retry_required_bump() {
    let (_dir, mut db) = room(1);

    // Explicit `require`: send with max_retries=1, fail, RetryRequired bumps 1 -> 2.
    let send_explicit = json!({
        "op": "send",
        "room": "r",
        "text": "explicit retry dup check",
        "id": "dup-mr",
        "require": ["bot0"],
        "deadline": 300,
        "max_retries": 1
    });
    let first = call(&mut db, "admin", 100, send_explicit.clone()).unwrap();
    let seq = first["seq"].as_i64().unwrap();
    assert_eq!(first["required"]["max_retries"], 1);

    let p0 = call(&mut db, "bot0", 101, claim(seq)).unwrap();
    call(
        &mut db,
        "bot0",
        102,
        json!({"op":"finish","permit":p0["permit"],"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        105,
        json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0"}),
    )
    .unwrap();

    // Identical retry with original max_retries=1 succeeds as duplicate with live max_retries=2.
    let dup = call(&mut db, "admin", 106, send_explicit).unwrap();
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["seq"], seq);
    assert_eq!(dup["required"]["max_retries"], 2);
    assert_eq!(dup["required"]["actors"], json!(["bot0"]));

    // Retrying with mutated max_retries=2 must be rejected.
    let bad = call(
        &mut db,
        "admin",
        107,
        json!({
            "op": "send",
            "room": "r",
            "text": "explicit retry dup check",
            "id": "dup-mr",
            "require": ["bot0"],
            "deadline": 300,
            "max_retries": 2
        }),
    )
    .unwrap_err();
    assert!(
        bad.to_string()
            .contains("message ID reused with different content"),
        "expected reuse rejection for max_retries=2, got: {bad}"
    );

    // `require_all` branch: same lifecycle.
    let send_all = json!({
        "op": "send",
        "room": "r",
        "text": "require_all retry dup check",
        "id": "dup-mr-all",
        "require_all": true,
        "deadline": 300,
        "max_retries": 1
    });
    let first_all = call(&mut db, "admin", 120, send_all.clone()).unwrap();
    let seq_all = first_all["seq"].as_i64().unwrap();
    let p_all = call(&mut db, "bot0", 121, claim(seq_all)).unwrap();
    call(
        &mut db,
        "bot0",
        122,
        json!({"op":"finish","permit":p_all["permit"],"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        125,
        json!({"op":"retry_required","room":"r","seq":seq_all,"actor":"bot0"}),
    )
    .unwrap();

    let dup_all = call(&mut db, "admin", 126, send_all).unwrap();
    assert_eq!(dup_all["duplicate"], true);
    assert_eq!(dup_all["seq"], seq_all);
    assert_eq!(dup_all["required"]["max_retries"], 2);
    let bad_all = call(
        &mut db,
        "admin",
        127,
        json!({
            "op": "send",
            "room": "r",
            "text": "require_all retry dup check",
            "id": "dup-mr-all",
            "require_all": true,
            "deadline": 300,
            "max_retries": 2
        }),
    )
    .unwrap_err();
    assert!(
        bad_all
            .to_string()
            .contains("message ID reused with different content"),
        "expected reuse rejection for require_all max_retries=2, got: {bad_all}"
    );

    // `inherits_room_require` branch: room default require + explicit max_retries=1 override.
    call(
        &mut db,
        "admin",
        140,
        json!({"op":"set_policy","room":"r","require":["bot0"],"deadline":300,"max_retries":2}),
    )
    .unwrap();
    let send_inh = json!({
        "op": "send",
        "room": "r",
        "text": "inherited retry dup check",
        "id": "dup-mr-inh",
        "deadline": 300,
        "max_retries": 1
    });
    let first_inh = call(&mut db, "admin", 141, send_inh.clone()).unwrap();
    let seq_inh = first_inh["seq"].as_i64().unwrap();
    assert_eq!(first_inh["required"]["max_retries"], 1);
    let p_inh = call(&mut db, "bot0", 142, claim(seq_inh)).unwrap();
    call(
        &mut db,
        "bot0",
        143,
        json!({"op":"finish","permit":p_inh["permit"],"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        145,
        json!({"op":"retry_required","room":"r","seq":seq_inh,"actor":"bot0"}),
    )
    .unwrap();

    let dup_inh = call(&mut db, "admin", 146, send_inh).unwrap();
    assert_eq!(dup_inh["duplicate"], true);
    assert_eq!(dup_inh["seq"], seq_inh);
    assert_eq!(dup_inh["required"]["max_retries"], 2);
    let bad_inh = call(
        &mut db,
        "admin",
        147,
        json!({
            "op": "send",
            "room": "r",
            "text": "inherited retry dup check",
            "id": "dup-mr-inh",
            "deadline": 300,
            "max_retries": 2
        }),
    )
    .unwrap_err();
    assert!(
        bad_inh
            .to_string()
            .contains("message ID reused with different content"),
        "expected reuse rejection for inherited max_retries=2, got: {bad_inh}"
    );
}

#[test]
fn pre_round2_v4_backfill_preserves_same_second_non_required_failed_permit() {
    let setup_upgraded = || {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pre-r2-v4-same-second.db");
        let store_key = [23; 32];

        let (seq, p2) = {
            let mut db = Store::init(&path, store_key, &key("admin")).unwrap();
            call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
            for id in ["bot0", "bot1"] {
                call(
                    &mut db,
                    "admin",
                    100,
                    json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
                )
                .unwrap();
                call(
                    &mut db,
                    "admin",
                    100,
                    json!({"op":"invite","room":"r","peer":id}),
                )
                .unwrap();
                call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
            }

            // At t=100: admin sends seq=1, bot0 claims non-required permit p1 (attempt=1, stamp=100) and fails it.
            let msg = call(
                &mut db,
                "admin",
                100,
                json!({"op":"send","room":"r","text":"retroactive same-second target","id":"r5-1-msg"}),
            )
            .unwrap();
            let seq = msg["seq"].as_i64().unwrap();
            assert_eq!(seq, 1);

            let p1 = call(&mut db, "bot0", 100, claim(seq)).unwrap()["permit"]
                .as_str()
                .unwrap()
                .to_owned();
            call(
                &mut db,
                "bot0",
                100,
                json!({"op":"finish","permit":p1,"failed":true}),
            )
            .unwrap();

            // At the SAME second t=100: admin retroactively attaches required_tasks(created_at=100, max_retries=2)
            // + required_turns(actor='bot0', status='pending', attempts=0, last_permit=NULL).
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"set_policy","room":"r","message":seq,"require":["bot0"],"deadline":300,"max_retries":2}),
            )
            .unwrap();

            // At t=102: bot0 claims required permit p2 (attempt=2, stamp=102, rt.attempts=1, rt.last_permit=p2).
            let p2 = call(&mut db, "bot0", 102, claim(seq)).unwrap()["permit"]
                .as_str()
                .unwrap()
                .to_owned();

            (seq, p2)
        };

        // Downgrade ONLY `permits` to pre-Round-2 v4 schema (`attempt` without `required`).
        {
            let raw = rusqlite::Connection::open(&path).unwrap();
            raw.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 CREATE TABLE permits_old(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), UNIQUE(actor,parent,kind,attempt));
                 INSERT INTO permits_old(id,actor,root,parent,kind,stamp,status,attempt)
                   SELECT id,actor,root,parent,kind,stamp,status,attempt FROM permits;
                 DROP TABLE permits;
                 ALTER TABLE permits_old RENAME TO permits;
                 CREATE INDEX spending ON permits(root,actor,stamp);
                 CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open';
                 CREATE UNIQUE INDEX permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open';
                 PRAGMA user_version = 4;
                 PRAGMA foreign_keys = ON;",
            )
            .unwrap();
        }

        let loaded = Store::load(&path, store_key).unwrap();
        (dir, loaded, seq, p2)
    };

    // Case 1: p1 stays required=0 and p2 becomes required=1.
    // Failing p2, re-claiming p3 (attempt=3) and failing p3 leaves req_failures == 2 < max(2, 2 + 1) = 3,
    // so the thread is NOT falsely tripped and RetryRequired succeeds.
    {
        let (_dir, mut loaded, seq, p2) = setup_upgraded();
        let f2 = call(
            &mut loaded,
            "bot0",
            103,
            json!({"op":"finish","permit":p2,"failed":true}),
        )
        .unwrap();
        assert_eq!(f2["ok"], true, "finish p2 failed: {f2}");
        let st_after_p2 = call(
            &mut loaded,
            "admin",
            103,
            json!({"op":"required_status","room":"r","message":seq}),
        )
        .unwrap();
        assert_eq!(st_after_p2["turns"][0]["status"], "pending");
        assert_eq!(
            st_after_p2["turns"][0]["last_error"],
            "attempt failed; retry available"
        );

        let p3 = call(&mut loaded, "bot0", 105, claim(seq)).unwrap()["permit"]
            .as_str()
            .unwrap()
            .to_owned();
        let f3 = call(
            &mut loaded,
            "bot0",
            106,
            json!({"op":"finish","permit":p3,"failed":true}),
        )
        .unwrap();
        assert_eq!(f3["ok"], true, "finish p3 must not trip circuit: {f3}");

        let room_st = call(&mut loaded, "admin", 106, json!({"op":"status","room":"r"})).unwrap();
        let row = room_st
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["root"] == seq)
            .unwrap();
        assert!(
            row["alert"].is_null(),
            "thread must not be tripped after 2 required failures: {row}"
        );

        let retry = call(
            &mut loaded,
            "admin",
            107,
            json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0"}),
        )
        .unwrap();
        assert_eq!(retry["max_retries"], 3, "retry_required failed: {retry}");
        assert_eq!(retry["pending"], json!(["bot0"]));
    }

    // Case 2: if instead bot1 claims and fails a non-required permit on seq=1,
    // non_req_failures == 2 (p1 + bot1) DOES trip "circuit open after failures".
    {
        let (_dir, mut loaded, seq, _p2) = setup_upgraded();
        let p_nonreq = call(&mut loaded, "bot1", 104, claim(seq)).unwrap()["permit"]
            .as_str()
            .unwrap()
            .to_owned();
        let err = call(
            &mut loaded,
            "bot1",
            104,
            json!({"op":"finish","permit":p_nonreq,"failed":true}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("circuit open after failures"),
            "expected non-required circuit trip at 2 failures (p1 + bot1), got: {err}"
        );
    }
}

#[test]
fn stopped_required_turns_stay_stopped_after_role_change_or_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r6-1"), [29; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let assert_stopped_bot1 = |db: &mut Store, seq: i64, t: i64, label: &str| {
        let st = call(
            db,
            "admin",
            t,
            json!({"op":"required_status","room":"r","message":seq}),
        )
        .unwrap();
        assert_eq!(st["status"], "stopped", "{label}: {st}");
        assert_eq!(st["stopped"], json!(["bot1"]), "{label}: {st}");
        assert_eq!(st["failed"], json!([]), "{label}: {st}");
        let b1 = st["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|turn| turn["actor"] == "bot1")
            .unwrap();
        assert_eq!(b1["status"], "stopped", "{label}: {b1}");
        assert!(b1["last_error"].is_null(), "{label}: {b1}");
    };

    let assert_open_failed_bot1 = |db: &mut Store, seq: i64, t: i64, label: &str| {
        let st = call(
            db,
            "admin",
            t,
            json!({"op":"required_status","room":"r","message":seq}),
        )
        .unwrap();
        assert_eq!(st["failed"], json!(["bot1"]), "{label}: {st}");
        let b1 = st["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|turn| turn["actor"] == "bot1")
            .unwrap();
        assert_eq!(b1["status"], "failed", "{label}: {b1}");
        assert_eq!(
            b1["last_error"], "actor removed or revoked",
            "{label}: {b1}"
        );
    };

    // Case 1: seq=1 stopped while bot1 is pending, then role(r, "bot1", "remove").
    let seq1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"thread 1","id":"r6-1-t1","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert_eq!(seq1, 1);
    let p1 = call(&mut db, "bot0", 102, claim(seq1)).unwrap();
    call(
        &mut db,
        "bot0",
        102,
        json!({"op":"send","room":"r","parent":seq1,"text":"bot0 done 1","permit":p1["permit"],"id":"r6-1-a1"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        103,
        json!({"op":"stop","room":"r","root":seq1}),
    )
    .unwrap();
    assert_stopped_bot1(&mut db, seq1, 103, "before remove");

    let seq_open_rm = call(
        &mut db,
        "admin",
        104,
        json!({"op":"send","room":"r","text":"open before remove","id":"r6-1-open-rm","require":["bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        105,
        json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
    )
    .unwrap();
    assert_stopped_bot1(&mut db, seq1, 105, "after role(remove)");
    assert_open_failed_bot1(&mut db, seq_open_rm, 105, "open task after role(remove)");

    // Case 2: re-join bot1, stop thread 2 while bot1 is pending, then role(r, "bot1", "reader").
    call(
        &mut db,
        "admin",
        106,
        json!({"op":"invite","room":"r","peer":"bot1"}),
    )
    .unwrap();
    call(&mut db, "bot1", 106, json!({"op":"join","room":"r"})).unwrap();
    let seq2 = call(
        &mut db,
        "admin",
        107,
        json!({"op":"send","room":"r","text":"thread 2","id":"r6-1-t2","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p2 = call(&mut db, "bot0", 108, claim(seq2)).unwrap();
    call(
        &mut db,
        "bot0",
        108,
        json!({"op":"send","room":"r","parent":seq2,"text":"bot0 done 2","permit":p2["permit"],"id":"r6-1-a2"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        109,
        json!({"op":"stop","room":"r","root":seq2}),
    )
    .unwrap();
    assert_stopped_bot1(&mut db, seq2, 109, "before role(reader)");

    let seq_open_rd = call(
        &mut db,
        "admin",
        110,
        json!({"op":"send","room":"r","text":"open before reader","id":"r6-1-open-rd","require":["bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        111,
        json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
    )
    .unwrap();
    assert_stopped_bot1(&mut db, seq2, 111, "after role(reader)");
    assert_stopped_bot1(&mut db, seq1, 111, "seq1 still stopped after role(reader)");
    assert_open_failed_bot1(&mut db, seq_open_rd, 111, "open task after role(reader)");

    // Case 3: restore writer, stop thread 3 while bot1 is pending, then revoke("bot1").
    call(
        &mut db,
        "admin",
        112,
        json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
    )
    .unwrap();
    let seq3 = call(
        &mut db,
        "admin",
        113,
        json!({"op":"send","room":"r","text":"thread 3","id":"r6-1-t3","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p3 = call(&mut db, "bot0", 114, claim(seq3)).unwrap();
    call(
        &mut db,
        "bot0",
        114,
        json!({"op":"send","room":"r","parent":seq3,"text":"bot0 done 3","permit":p3["permit"],"id":"r6-1-a3"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        115,
        json!({"op":"stop","room":"r","root":seq3}),
    )
    .unwrap();
    assert_stopped_bot1(&mut db, seq3, 115, "before revoke");

    let seq_open_rev = call(
        &mut db,
        "admin",
        116,
        json!({"op":"send","room":"r","text":"open before revoke","id":"r6-1-open-rev","require":["bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(&mut db, "admin", 117, json!({"op":"revoke","id":"bot1"})).unwrap();
    assert_stopped_bot1(&mut db, seq3, 117, "after revoke");
    assert_stopped_bot1(&mut db, seq2, 117, "seq2 still stopped after revoke");
    assert_stopped_bot1(&mut db, seq1, 117, "seq1 still stopped after revoke");
    assert_open_failed_bot1(&mut db, seq_open_rev, 117, "open task after revoke");
}

#[test]
fn completed_required_task_keeps_null_closed_reason_after_thread_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r6-2"), [31; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"register","id":"bot0","fingerprint":key("bot0"),"capability":"chat"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        100,
        json!({"op":"invite","room":"r","peer":"bot0"}),
    )
    .unwrap();
    call(&mut db, "bot0", 100, json!({"op":"join","room":"r"})).unwrap();

    let seq1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"need answer","id":"r6-2-m1","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert_eq!(seq1, 1);

    let p = call(&mut db, "bot0", 102, claim(seq1)).unwrap();
    call(
        &mut db,
        "bot0",
        102,
        json!({"op":"send","room":"r","parent":seq1,"text":"answered","permit":p["permit"],"id":"r6-2-a1"}),
    )
    .unwrap();

    let before_stop = call(
        &mut db,
        "admin",
        102,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(before_stop["status"], "completed");
    assert_eq!(before_stop["complete"], true);
    assert!(before_stop["completed_at"].is_i64());
    assert!(before_stop["closed_reason"].is_null());

    // A follow-up required task in the same thread remains open when stop runs.
    let seq_open = call(
        &mut db,
        "admin",
        103,
        json!({"op":"send","room":"r","parent":seq1,"text":"follow up","id":"r6-2-m2","require":["bot0"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    call(
        &mut db,
        "admin",
        104,
        json!({"op":"stop","room":"r","root":seq1}),
    )
    .unwrap();

    let after_stop = call(
        &mut db,
        "admin",
        104,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(after_stop["status"], "completed", "{after_stop}");
    assert_eq!(after_stop["complete"], true, "{after_stop}");
    assert!(after_stop["completed_at"].is_i64(), "{after_stop}");
    assert!(after_stop["closed_reason"].is_null(), "{after_stop}");

    let open_after_stop = call(
        &mut db,
        "admin",
        104,
        json!({"op":"required_status","room":"r","message":seq_open}),
    )
    .unwrap();
    assert_eq!(open_after_stop["status"], "stopped", "{open_after_stop}");
    assert_eq!(open_after_stop["complete"], false, "{open_after_stop}");
    assert_eq!(
        open_after_stop["closed_reason"], "human stop",
        "{open_after_stop}"
    );
}

#[test]
fn expired_required_tasks_preserve_historical_status_across_post_expiry_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r7-1-a"), [33; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1", "bot2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    // Task 1: auto=1 approved thread where th.expires (121) < tk.deadline (401).
    let seq_auto = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"auto expired task","id":"r7-1-auto","require":["bot0","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"approve","room":"r","root":seq_auto,"turns":4,"depth":2,"ttl":20,"tokens":16384,"micros":40000}),
    )
    .unwrap();
    let p_auto_b0 = call(&mut db, "bot0", 102, claim(seq_auto)).unwrap();
    call(
        &mut db,
        "bot0",
        102,
        json!({"op":"send","room":"r","parent":seq_auto,"text":"bot0 auto answer","permit":p_auto_b0["permit"],"id":"r7-1-auto-a0"}),
    )
    .unwrap();

    // Task 2: auto=0 required task where bot2 claims (max_retries=1) and never replies, bot1 stays pending.
    let seq_manual = call(
        &mut db,
        "admin",
        103,
        json!({"op":"send","room":"r","text":"manual expired task","id":"r7-1-manual","require":["bot1","bot2"],"deadline":20,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_bot2 = call(&mut db, "bot2", 104, claim(seq_manual)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    let assert_preserved = |db: &mut Store, t: i64, label: &str| {
        let st_auto = call(
            db,
            "admin",
            t,
            json!({"op":"required_status","room":"r","message":seq_auto}),
        )
        .unwrap();
        assert_eq!(st_auto["status"], "expired", "{label} auto: {st_auto}");
        assert_eq!(
            st_auto["answered"],
            json!(["bot0"]),
            "{label} auto: {st_auto}"
        );
        assert_eq!(
            st_auto["expired"],
            json!(["bot1"]),
            "{label} auto: {st_auto}"
        );
        assert_eq!(st_auto["failed"], json!([]), "{label} auto: {st_auto}");
        let auto_b1 = st_auto["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|turn| turn["actor"] == "bot1")
            .unwrap();
        assert_eq!(auto_b1["status"], "expired", "{label} auto b1: {auto_b1}");
        assert!(
            auto_b1["last_error"].is_null(),
            "{label} auto b1: {auto_b1}"
        );

        let st_manual = call(
            db,
            "admin",
            t,
            json!({"op":"required_status","room":"r","message":seq_manual}),
        )
        .unwrap();
        assert_eq!(
            st_manual["status"], "expired",
            "{label} manual: {st_manual}"
        );
        assert_eq!(
            st_manual["expired"],
            json!(["bot1", "bot2"]),
            "{label} manual: {st_manual}"
        );
        assert_eq!(
            st_manual["failed"],
            json!([]),
            "{label} manual: {st_manual}"
        );
        for who in ["bot1", "bot2"] {
            let turn = st_manual["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap();
            assert_eq!(turn["status"], "expired", "{label} manual {who}: {turn}");
            assert!(turn["last_error"].is_null(), "{label} manual {who}: {turn}");
        }
    };

    assert_preserved(&mut db, 150, "baseline after expiry");

    // 1. SetPolicy excluding bot1 across message, thread, and room scopes.
    call(
        &mut db,
        "admin",
        151,
        json!({"op":"set_policy","room":"r","message":seq_auto,"responders":["bot0"]}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        151,
        json!({"op":"set_policy","room":"r","thread":seq_auto,"responders":["bot0"]}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        151,
        json!({"op":"set_policy","room":"r","responders":["bot0","bot2"]}),
    )
    .unwrap();
    assert_preserved(&mut db, 151, "after set_policy");

    // 2. Role(reader) on bot1.
    call(
        &mut db,
        "admin",
        152,
        json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
    )
    .unwrap();
    assert_preserved(&mut db, 152, "after role(reader)");

    // 3. Role(remove) on bot1.
    call(
        &mut db,
        "admin",
        153,
        json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
    )
    .unwrap();
    assert_preserved(&mut db, 153, "after role(remove)");

    // 4. Revoke on bot1.
    call(&mut db, "admin", 154, json!({"op":"revoke","id":"bot1"})).unwrap();
    assert_preserved(&mut db, 154, "after revoke");

    // 5. Rekey on bot2 while p_bot2's lease (104 + 120 = 224) is still valid.
    let bot2_new_fp = key("bot2-rotated");
    call(
        &mut db,
        "admin",
        155,
        json!({"op":"rekey","id":"bot2","fingerprint":bot2_new_fp}),
    )
    .unwrap();

    // Security invariant: bot2's open permit MUST still be revoked.
    let use_revoked = db
        .apply(
            &bot2_new_fp,
            Request {
                actor: "bot2".into(),
                nonce: hex::encode(random_key()),
                time: 155,
                action: serde_json::from_value(
                    json!({"op":"finish","permit":p_bot2,"failed":false}),
                )
                .unwrap(),
            },
            155,
        )
        .unwrap_err();
    assert!(
        use_revoked.to_string().contains("permit unavailable"),
        "rekey must still revoke open permit on expired task: {use_revoked}"
    );
    assert_preserved(&mut db, 155, "after rekey");
}

#[test]
fn expired_auto0_reopen_reconciles_non_selected_turns_without_resurrection() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r7-1-b"), [34; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1", "bot2", "bot3"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let seq = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"reopen target","id":"r7-1-reopen","require":["bot0","bot1","bot2","bot3"],"deadline":20,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p_bot2 = call(&mut db, "bot2", 102, claim(seq)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    let _p_bot3 = call(&mut db, "bot3", 102, claim(seq)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Mutate bot1 (removed/revoked), bot2 (excluded by policy), and bot3 (rekeyed) AFTER expiry (121).
    call(
        &mut db,
        "admin",
        151,
        json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
    )
    .unwrap();
    call(&mut db, "admin", 151, json!({"op":"revoke","id":"bot1"})).unwrap();
    call(
        &mut db,
        "admin",
        152,
        json!({"op":"set_policy","room":"r","responders":["bot0","bot3"]}),
    )
    .unwrap();
    // Security invariant: set_policy must still revoke bot2's open permit within its lease.
    let use_excluded_permit = call(
        &mut db,
        "bot2",
        152,
        json!({"op":"finish","permit":p_bot2,"failed":false}),
    )
    .unwrap_err();
    assert!(
        use_excluded_permit
            .to_string()
            .contains("permit unavailable"),
        "set_policy must revoke open permit on expired task: {use_excluded_permit}"
    );

    // At t=225, bot3's permit lease (102 + 120 = 222) has also elapsed while task is expired;
    // RequiredStatus must still report expired with null last_error (no synthetic lease-expired error).
    let st_lease_past = call(
        &mut db,
        "admin",
        225,
        json!({"op":"required_status","room":"r","message":seq}),
    )
    .unwrap();
    assert_eq!(st_lease_past["status"], "expired", "{st_lease_past}");
    assert_eq!(
        st_lease_past["expired"],
        json!(["bot0", "bot1", "bot2", "bot3"]),
        "{st_lease_past}"
    );
    assert_eq!(st_lease_past["failed"], json!([]), "{st_lease_past}");
    for turn in st_lease_past["turns"].as_array().unwrap() {
        assert_eq!(turn["status"], "expired", "{turn}");
        assert!(turn["last_error"].is_null(), "{turn}");
    }

    let bot3_new_fp = key("bot3-rotated");
    call(
        &mut db,
        "admin",
        226,
        json!({"op":"rekey","id":"bot3","fingerprint":bot3_new_fp}),
    )
    .unwrap();

    // Confirm before reopen ALL 4 are expired with failed=[] and last_error=null.
    let before_reopen = call(
        &mut db,
        "admin",
        227,
        json!({"op":"required_status","room":"r","message":seq}),
    )
    .unwrap();
    assert_eq!(before_reopen["status"], "expired", "{before_reopen}");
    assert_eq!(
        before_reopen["expired"],
        json!(["bot0", "bot1", "bot2", "bot3"]),
        "{before_reopen}"
    );
    assert_eq!(before_reopen["failed"], json!([]), "{before_reopen}");
    for turn in before_reopen["turns"].as_array().unwrap() {
        assert_eq!(turn["status"], "expired", "{turn}");
        assert!(turn["last_error"].is_null(), "{turn}");
    }

    // Reopen for bot0 with --extend-deadline: non-selected turns reconcile accurately instead of resurrecting.
    let reopened = call(
        &mut db,
        "admin",
        228,
        json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0","extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(reopened["status"], "failed", "{reopened}");
    assert_eq!(reopened["pending"], json!(["bot0"]), "{reopened}");
    assert_eq!(
        reopened["failed"],
        json!(["bot1", "bot2", "bot3"]),
        "{reopened}"
    );
    assert_eq!(reopened["expired"], json!([]), "{reopened}");

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };
    assert_eq!(turn_of(&reopened, "bot0")["status"], "pending");
    assert!(turn_of(&reopened, "bot0")["last_error"].is_null());
    assert_eq!(turn_of(&reopened, "bot1")["status"], "failed");
    assert_eq!(
        turn_of(&reopened, "bot1")["last_error"],
        "actor removed or revoked"
    );
    assert_eq!(turn_of(&reopened, "bot2")["status"], "failed");
    assert_eq!(
        turn_of(&reopened, "bot2")["last_error"],
        "excluded by reply policy"
    );
    assert_eq!(turn_of(&reopened, "bot3")["status"], "failed");
    assert_eq!(
        turn_of(&reopened, "bot3")["last_error"],
        "permit lease expired"
    );
    assert_eq!(turn_of(&reopened, "bot3")["lease_expired"], true);

    // bot0 can claim and answer the reopened task.
    let p_bot0 = call(&mut db, "bot0", 229, claim(seq)).unwrap();
    call(
        &mut db,
        "bot0",
        229,
        json!({"op":"send","room":"r","parent":seq,"text":"bot0 reopened answer","permit":p_bot0["permit"],"id":"r7-1-reopen-a0"}),
    )
    .unwrap();
    let after_reply = call(
        &mut db,
        "admin",
        229,
        json!({"op":"required_status","room":"r","message":seq}),
    )
    .unwrap();
    assert_eq!(after_reply["answered"], json!(["bot0"]), "{after_reply}");
    assert_eq!(
        after_reply["failed"],
        json!(["bot1", "bot2", "bot3"]),
        "{after_reply}"
    );
}

#[test]
fn expired_required_tasks_do_not_inflate_later_thread_budget() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r7-1-c"), [35; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1", "bot2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    // First required task: 3 actors * 2 max_retries = 6 slots (clamped to thread default budget 8).
    let seq1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"first task","id":"r7-1-b1","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // After seq1 expires (deadline=121), create a follow-up required task with 6 slots.
    call(
        &mut db,
        "admin",
        130,
        json!({"op":"send","room":"r","parent":seq1,"text":"follow up task","id":"r7-1-b2","require":["bot0","bot1","bot2"],"deadline":60,"max_retries":2}),
    )
    .unwrap();

    let st = call(&mut db, "admin", 130, json!({"op":"status","room":"r"})).unwrap();
    let row = st
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["root"] == seq1)
        .unwrap();
    assert_eq!(
        row["remaining"], 8,
        "expired task must not inflate thread budget: {row}"
    );
    assert_eq!(
        row["tokens"], 32768,
        "expired task must not inflate thread tokens: {row}"
    );
    assert_eq!(
        row["micros"], 80000,
        "expired task must not inflate thread micros: {row}"
    );
}

#[test]
fn post_expiry_finish_preserves_expired_status_and_reopen_classifies_closed_permits() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r8-1"), [36; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1", "bot2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Task 1: auto=0, max_retries=1, deadline=121.
    let seq_r1 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"r8-1 max1","id":"r8-1-m1","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p1_bot0 = call(&mut db, "bot0", 102, claim(seq_r1)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    let p1_bot2 = call(&mut db, "bot2", 102, claim(seq_r1)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Task 2: auto=0, max_retries=2, deadline=121.
    let seq_r2 = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"r8-1 max2","id":"r8-1-m2","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let p2_bot0 = call(&mut db, "bot0", 105, claim(seq_r2)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2_bot2 = call(&mut db, "bot2", 105, claim(seq_r2)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Task 3: auto=1 approved thread where th.expires (121) < tk.deadline (401), max_retries=2.
    let seq_auto = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"r8-1 auto","id":"r8-1-auto","require":["bot0","bot1","bot2"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"approve","room":"r","root":seq_auto,"turns":6,"depth":2,"ttl":20,"tokens":24576,"micros":60000}),
    )
    .unwrap();
    let pa_bot0 = call(&mut db, "bot0", 108, claim(seq_auto)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    let pa_bot2 = call(&mut db, "bot2", 108, claim(seq_auto)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Post-expiry finishes on Task 1 (max_retries=1, deadline 121 < 130).
    call(
        &mut db,
        "bot0",
        130,
        json!({"op":"finish","permit":p1_bot0,"failed":true}),
    )
    .unwrap();
    let st_r1_after_fail = call(
        &mut db,
        "admin",
        130,
        json!({"op":"required_status","room":"r","message":seq_r1}),
    )
    .unwrap();
    assert_eq!(st_r1_after_fail["status"], "expired", "{st_r1_after_fail}");
    assert_eq!(
        st_r1_after_fail["expired"],
        json!(["bot0", "bot1", "bot2"]),
        "{st_r1_after_fail}"
    );
    assert_eq!(st_r1_after_fail["failed"], json!([]), "{st_r1_after_fail}");
    assert_eq!(turn_of(&st_r1_after_fail, "bot0")["status"], "expired");
    assert!(turn_of(&st_r1_after_fail, "bot0")["last_error"].is_null());

    call(
        &mut db,
        "bot2",
        130,
        json!({"op":"finish","permit":p1_bot2,"failed":false}),
    )
    .unwrap();
    let st_r1_after_done = call(
        &mut db,
        "admin",
        130,
        json!({"op":"required_status","room":"r","message":seq_r1}),
    )
    .unwrap();
    assert_eq!(st_r1_after_done["status"], "expired", "{st_r1_after_done}");
    assert_eq!(
        st_r1_after_done["expired"],
        json!(["bot0", "bot1", "bot2"]),
        "{st_r1_after_done}"
    );
    assert_eq!(st_r1_after_done["failed"], json!([]), "{st_r1_after_done}");
    for who in ["bot0", "bot1", "bot2"] {
        let tr = turn_of(&st_r1_after_done, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Post-expiry finishes on Task 2 (max_retries=2, deadline 121 < 131).
    call(
        &mut db,
        "bot0",
        131,
        json!({"op":"finish","permit":p2_bot0,"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "bot2",
        131,
        json!({"op":"finish","permit":p2_bot2,"failed":false}),
    )
    .unwrap();
    let st_r2 = call(
        &mut db,
        "admin",
        131,
        json!({"op":"required_status","room":"r","message":seq_r2}),
    )
    .unwrap();
    assert_eq!(st_r2["status"], "expired", "{st_r2}");
    assert_eq!(st_r2["expired"], json!(["bot0", "bot1", "bot2"]), "{st_r2}");
    assert_eq!(st_r2["failed"], json!([]), "{st_r2}");
    for who in ["bot0", "bot1", "bot2"] {
        let tr = turn_of(&st_r2, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Post-expiry finishes on Task 3 (permanently expired auto=1 thread: th.expires=121 < 132 < tk.deadline=401).
    call(
        &mut db,
        "bot0",
        132,
        json!({"op":"finish","permit":pa_bot0,"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "bot2",
        132,
        json!({"op":"finish","permit":pa_bot2,"failed":false}),
    )
    .unwrap();
    let st_auto = call(
        &mut db,
        "admin",
        132,
        json!({"op":"required_status","room":"r","message":seq_auto}),
    )
    .unwrap();
    assert_eq!(st_auto["status"], "expired", "{st_auto}");
    assert_eq!(
        st_auto["expired"],
        json!(["bot0", "bot1", "bot2"]),
        "{st_auto}"
    );
    assert_eq!(st_auto["failed"], json!([]), "{st_auto}");
    for who in ["bot0", "bot1", "bot2"] {
        let tr = turn_of(&st_auto, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Reopen Task 1 (max_retries=1) for bot1: bot0 -> 'attempt failed', bot2 -> 'closed without reply'.
    let reopened_r1 = call(
        &mut db,
        "admin",
        135,
        json!({"op":"retry_required","room":"r","seq":seq_r1,"actor":"bot1","extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(reopened_r1["status"], "failed", "{reopened_r1}");
    assert_eq!(reopened_r1["pending"], json!(["bot1"]), "{reopened_r1}");
    assert_eq!(
        reopened_r1["failed"],
        json!(["bot0", "bot2"]),
        "{reopened_r1}"
    );
    assert_eq!(reopened_r1["expired"], json!([]), "{reopened_r1}");
    assert_eq!(turn_of(&reopened_r1, "bot0")["status"], "failed");
    assert_eq!(
        turn_of(&reopened_r1, "bot0")["last_error"],
        "attempt failed"
    );
    assert_eq!(turn_of(&reopened_r1, "bot2")["status"], "failed");
    assert_eq!(
        turn_of(&reopened_r1, "bot2")["last_error"],
        "closed without reply"
    );
    assert_eq!(turn_of(&reopened_r1, "bot1")["status"], "pending");
    assert!(turn_of(&reopened_r1, "bot1")["last_error"].is_null());

    // Reopen Task 2 (max_retries=2) for bot1: bot0 -> 'attempt failed; retry available', bot2 -> 'closed without reply; retry available'.
    let reopened_r2 = call(
        &mut db,
        "admin",
        136,
        json!({"op":"retry_required","room":"r","seq":seq_r2,"actor":"bot1","extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(reopened_r2["status"], "pending", "{reopened_r2}");
    assert_eq!(
        reopened_r2["pending"],
        json!(["bot0", "bot1", "bot2"]),
        "{reopened_r2}"
    );
    assert_eq!(reopened_r2["failed"], json!([]), "{reopened_r2}");
    assert_eq!(reopened_r2["expired"], json!([]), "{reopened_r2}");
    assert_eq!(turn_of(&reopened_r2, "bot0")["status"], "pending");
    assert_eq!(
        turn_of(&reopened_r2, "bot0")["last_error"],
        "attempt failed; retry available"
    );
    assert_eq!(turn_of(&reopened_r2, "bot2")["status"], "pending");
    assert_eq!(
        turn_of(&reopened_r2, "bot2")["last_error"],
        "closed without reply; retry available"
    );
    assert_eq!(turn_of(&reopened_r2, "bot1")["status"], "pending");
    assert!(turn_of(&reopened_r2, "bot1")["last_error"].is_null());
}

#[test]
fn retry_required_preserves_unselected_ceiling_actor_lease_expired_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r8-2"), [37; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Deadline = 100 + 300 = 400, initial max_retries = 3.
    let seq = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"ceiling lease","id":"r8-2-task","require":["bot0","bot1"],"deadline":300,"max_retries":3}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // bot1 exhausts attempts 1..3.
    for (idx, t) in [110_i64, 120, 130].into_iter().enumerate() {
        let p = call(&mut db, "bot1", t, claim(seq)).unwrap()["permit"]
            .as_str()
            .unwrap()
            .to_owned();
        call(
            &mut db,
            "bot1",
            t + 1,
            json!({"op":"finish","permit":p,"failed":false}),
        )
        .unwrap_or_else(|e| panic!("finish attempt {} failed: {e}", idx + 1));
    }

    // Bump max_retries -> 4, exhaust attempt 4.
    call(
        &mut db,
        "admin",
        140,
        json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot1"}),
    )
    .unwrap();
    let p4 = call(&mut db, "bot1", 150, claim(seq)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    call(
        &mut db,
        "bot1",
        151,
        json!({"op":"finish","permit":p4,"failed":false}),
    )
    .unwrap();

    // Bump max_retries -> 5, bot1 claims 5th permit p5 at t=200 and stalls past 120s lease.
    call(
        &mut db,
        "admin",
        160,
        json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot1"}),
    )
    .unwrap();
    let _p5 = call(&mut db, "bot1", 200, claim(seq)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Before retry at t=325 (lease elapsed at 320, before deadline 400).
    let before = call(
        &mut db,
        "admin",
        325,
        json!({"op":"required_status","room":"r","message":seq}),
    )
    .unwrap();
    let b1_before = turn_of(&before, "bot1");
    assert_eq!(b1_before["status"], "failed", "{b1_before}");
    assert_eq!(b1_before["attempts"], 5, "{b1_before}");
    assert_eq!(b1_before["lease_expired"], true, "{b1_before}");
    assert_eq!(
        b1_before["last_error"], "permit lease expired",
        "{b1_before}"
    );

    // Sub-case A (t=325, before deadline): retry_required(actor=None) selects only bot0.
    let after_a = call(
        &mut db,
        "admin",
        325,
        json!({"op":"retry_required","room":"r","seq":seq}),
    )
    .unwrap();
    let b1_a = turn_of(&after_a, "bot1");
    assert_eq!(b1_a["status"], "failed", "{b1_a}");
    assert_eq!(b1_a["lease_expired"], true, "{b1_a}");
    assert_eq!(b1_a["last_error"], "permit lease expired", "{b1_a}");

    // Sub-case B (t=405, after deadline): retry_required(actor=None, extend_deadline=60) selects only bot0.
    let after_b = call(
        &mut db,
        "admin",
        405,
        json!({"op":"retry_required","room":"r","seq":seq,"extend_deadline":60}),
    )
    .unwrap();
    let b1_b = turn_of(&after_b, "bot1");
    assert_eq!(b1_b["status"], "failed", "{b1_b}");
    assert_eq!(b1_b["lease_expired"], true, "{b1_b}");
    assert_eq!(b1_b["last_error"], "permit lease expired", "{b1_b}");
    assert_eq!(after_b["pending"], json!(["bot0"]), "{after_b}");
    assert_eq!(after_b["failed"], json!(["bot1"]), "{after_b}");
}

#[test]
fn late_claim_on_expired_required_task_preserves_retry_and_expired_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r9-1"), [38; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1", "bot2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Default-deadline (72h = 259_200s) root required task: auto=0, threads.expires == required_tasks.deadline == 259_300.
    let seq1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r9-1 default deadline","id":"r9-1-root","require":["bot0","bot1"]}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Approved (auto=1) required task where th.expires (121) < tk.deadline (401).
    let seq_auto = call(
        &mut db,
        "admin",
        101,
        json!({"op":"send","room":"r","text":"r9-1 auto","id":"r9-1-auto","require":["bot0","bot1"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        101,
        json!({"op":"approve","room":"r","root":seq_auto,"turns":6,"depth":2,"ttl":20,"tokens":24576,"micros":60000}),
    )
    .unwrap();

    // bot0 claims both tasks at t=105 and neither bot0 nor bot1 answers before deadline.
    call(&mut db, "bot0", 105, claim(seq1)).unwrap();
    call(&mut db, "bot0", 105, claim(seq_auto)).unwrap();

    // Expired auto=1 thread (th.expires=121 < 131 < tk.deadline=401):
    // late required bot1 claim must fail with deadline error without tripping.
    let err_auto_req = call(&mut db, "bot1", 131, claim(seq_auto)).unwrap_err();
    assert_eq!(
        err_auto_req.to_string(),
        "required reply deadline expired",
        "auto=1 late required claim must fail with required deadline error"
    );
    // Non-required bot2 claim at t=132 trips auto=1 thread without mutating seq_auto's expired history.
    let err_auto_other = call(&mut db, "bot2", 132, claim(seq_auto)).unwrap_err();
    assert!(
        err_auto_other.to_string().contains("expired"),
        "auto=1 non-required claim must trip expired: {err_auto_other}"
    );
    let st_auto = call(
        &mut db,
        "admin",
        132,
        json!({"op":"required_status","room":"r","message":seq_auto}),
    )
    .unwrap();
    assert_eq!(st_auto["status"], "expired", "{st_auto}");
    assert!(st_auto["closed_reason"].is_null(), "{st_auto}");
    assert_eq!(st_auto["expired"], json!(["bot0", "bot1"]), "{st_auto}");
    assert_eq!(st_auto["failed"], json!([]), "{st_auto}");
    assert_eq!(st_auto["stopped"], json!([]), "{st_auto}");
    for who in ["bot0", "bot1"] {
        let tr = turn_of(&st_auto, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Expired auto=0 default-deadline thread (expires == deadline == 259_300):
    // late required bot1 claim at t=259_301 must return Err without tripping threads.stopped.
    let err_req = call(&mut db, "bot1", 259_301, claim(seq1)).unwrap_err();
    assert_eq!(
        err_req.to_string(),
        "required reply deadline expired",
        "late required claim must not trip thread"
    );
    // Non-required bot2 claim at t=259_301 must return Err("thread expired") without tripping threads.stopped.
    let err_other = call(&mut db, "bot2", 259_301, claim(seq1)).unwrap_err();
    assert_eq!(
        err_other.to_string(),
        "thread expired",
        "non-required claim on auto=0 thread with open required task must not trip thread"
    );

    let st1 = call(
        &mut db,
        "admin",
        259_302,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(st1["status"], "expired", "{st1}");
    assert!(st1["closed_reason"].is_null(), "{st1}");
    assert_eq!(st1["expired"], json!(["bot0", "bot1"]), "{st1}");
    assert_eq!(st1["failed"], json!([]), "{st1}");
    assert_eq!(st1["stopped"], json!([]), "{st1}");
    for who in ["bot0", "bot1"] {
        let tr = turn_of(&st1, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Human reopens via retry_required --extend-deadline at t=259_303 -> must succeed and extend threads.expires.
    let reopened = call(
        &mut db,
        "admin",
        259_303,
        json!({"op":"retry_required","room":"r","seq":seq1,"extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(reopened["status"], "pending", "{reopened}");
    assert!(reopened["closed_reason"].is_null(), "{reopened}");
    assert_eq!(reopened["deadline"], 259_363, "{reopened}");
    assert_eq!(reopened["pending"], json!(["bot0", "bot1"]), "{reopened}");

    // bot1 can now claim and reply after deadline extension.
    let permit = call(&mut db, "bot1", 259_304, claim(seq1)).unwrap();
    call(
        &mut db,
        "bot1",
        259_304,
        json!({"op":"send","room":"r","parent":seq1,"permit":permit["permit"],"text":"late recovery answer","id":"r9-1-reply"}),
    )
    .unwrap();
    let after_reply = call(
        &mut db,
        "admin",
        259_304,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(after_reply["answered"], json!(["bot1"]), "{after_reply}");
    assert_eq!(after_reply["pending"], json!(["bot0"]), "{after_reply}");
}

#[test]
fn trip_preserves_already_expired_required_task_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r9-2"), [39; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Task 1 on auto=0 root=1 expires at t=120; bot0 claims at t=105 and never answers.
    let seq1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r9-2 task1","id":"r9-2-t1","require":["bot0","bot1"],"deadline":20}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert_eq!(seq1, 1);
    call(&mut db, "bot0", 105, claim(seq1)).unwrap();

    // At t=130, Task 1 is expired with no closed_reason and no turn errors.
    let t1_before = call(
        &mut db,
        "admin",
        130,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(t1_before["status"], "expired", "{t1_before}");
    assert!(t1_before["closed_reason"].is_null(), "{t1_before}");
    assert_eq!(t1_before["expired"], json!(["bot0", "bot1"]), "{t1_before}");
    assert_eq!(t1_before["failed"], json!([]), "{t1_before}");
    for who in ["bot0", "bot1"] {
        assert!(turn_of(&t1_before, who)["last_error"].is_null());
    }

    // At t=135, send active follow-up Task 2 (deadline=435), bot0 claims Task 2, then admin stops thread.
    let seq2 = call(
        &mut db,
        "admin",
        135,
        json!({"op":"send","room":"r","parent":seq1,"text":"r9-2 task2","id":"r9-2-t2","require":["bot0","bot1"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(&mut db, "bot0", 135, claim(seq2)).unwrap();
    call(
        &mut db,
        "admin",
        135,
        json!({"op":"stop","room":"r","root":seq1}),
    )
    .unwrap();

    // Task 1 must keep its historical expired status and null closed_reason/last_error.
    let t1_after = call(
        &mut db,
        "admin",
        135,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(t1_after["status"], "expired", "{t1_after}");
    assert!(t1_after["closed_reason"].is_null(), "{t1_after}");
    assert_eq!(t1_after["expired"], json!(["bot0", "bot1"]), "{t1_after}");
    assert_eq!(t1_after["failed"], json!([]), "{t1_after}");
    assert_eq!(t1_after["stopped"], json!([]), "{t1_after}");
    for who in ["bot0", "bot1"] {
        let tr = turn_of(&t1_after, who);
        assert_eq!(tr["status"], "expired", "{tr}");
        assert!(tr["last_error"].is_null(), "{tr}");
    }

    // Task 2 was active when stopped -> status="stopped", closed_reason="human stop".
    let t2_after = call(
        &mut db,
        "admin",
        135,
        json!({"op":"required_status","room":"r","message":seq2}),
    )
    .unwrap();
    assert_eq!(t2_after["status"], "stopped", "{t2_after}");
    assert_eq!(t2_after["closed_reason"], "human stop", "{t2_after}");
    assert_eq!(t2_after["failed"], json!(["bot0"]), "{t2_after}");
    assert_eq!(t2_after["stopped"], json!(["bot1"]), "{t2_after}");
    assert_eq!(turn_of(&t2_after, "bot0")["last_error"], "human stop");
    assert!(turn_of(&t2_after, "bot1")["last_error"].is_null());

    // Stopped thread still rejects retry_required on Task 1.
    let retry_err = call(
        &mut db,
        "admin",
        136,
        json!({"op":"retry_required","room":"r","seq":seq1,"extend_deadline":60}),
    )
    .unwrap_err();
    assert_eq!(
        retry_err.to_string(),
        "thread stopped, cannot retry required task"
    );

    // After Task 2's original deadline (t=500), Task 2 remains "stopped" (not flipped to "expired").
    let t2_later = call(
        &mut db,
        "admin",
        500,
        json!({"op":"required_status","room":"r","message":seq2}),
    )
    .unwrap();
    assert_eq!(t2_later["status"], "stopped", "{t2_later}");
    assert_eq!(t2_later["closed_reason"], "human stop", "{t2_later}");
    assert_eq!(t2_later["failed"], json!(["bot0"]), "{t2_later}");
    assert_eq!(t2_later["stopped"], json!(["bot1"]), "{t2_later}");
}

#[test]
fn retry_required_actor_does_not_resurrect_unselected_exhausted_turns() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r10-1"), [40; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Path A task (deadline=300, max_retries=1) and Path B task (deadline=20, max_retries=1).
    let seq_a = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r10-1 path A","id":"r10-1-a","require":["bot0","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let seq_b = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r10-1 path B","id":"r10-1-b","require":["bot0","bot1"],"deadline":20,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Both claim both tasks at t=105.
    let p0_a = call(&mut db, "bot0", 105, claim(seq_a)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    call(&mut db, "bot1", 105, claim(seq_a)).unwrap();
    let p0_b = call(&mut db, "bot0", 105, claim(seq_b)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    let p1_b = call(&mut db, "bot1", 105, claim(seq_b)).unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();

    // Path A: bot0 fails at t=106; bot1 stalls past 120s lease.
    call(
        &mut db,
        "bot0",
        106,
        json!({"op":"finish","permit":p0_a,"failed":true}),
    )
    .unwrap();

    // Path B: both finish(failed=true) at t=125 after deadline=120.
    call(
        &mut db,
        "bot0",
        125,
        json!({"op":"finish","permit":p0_b,"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "bot1",
        125,
        json!({"op":"finish","permit":p1_b,"failed":true}),
    )
    .unwrap();

    // Path B retry for bot0 only with --extend-deadline at t=130.
    let retry_b = call(
        &mut db,
        "admin",
        130,
        json!({"op":"retry_required","room":"r","seq":seq_b,"actor":"bot0","extend_deadline":60}),
    )
    .unwrap();
    assert_eq!(retry_b["pending"], json!(["bot0"]), "{retry_b}");
    assert_eq!(retry_b["failed"], json!(["bot1"]), "{retry_b}");
    let b1_b = turn_of(&retry_b, "bot1");
    assert_eq!(b1_b["status"], "failed", "{b1_b}");
    assert_eq!(b1_b["last_error"], "attempt failed", "{b1_b}");
    assert_eq!(b1_b["lease_expired"], false, "{b1_b}");

    // Path B claims at t=131: bot1 must be rejected, bot0 must succeed.
    let err_b1 = call(&mut db, "bot1", 131, claim(seq_b)).unwrap_err();
    assert_eq!(
        err_b1.to_string(),
        "required reply attempts exhausted",
        "unselected bot1 must stay exhausted on Path B"
    );
    call(&mut db, "bot0", 131, claim(seq_b)).unwrap();

    // Path A at t=230 (past 120s lease for bot1): both failed, bot1 lease expired.
    let before_a = call(
        &mut db,
        "admin",
        230,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    assert_eq!(before_a["failed"], json!(["bot0", "bot1"]), "{before_a}");
    assert_eq!(
        turn_of(&before_a, "bot1")["last_error"],
        "permit lease expired",
        "{before_a}"
    );
    assert_eq!(
        turn_of(&before_a, "bot1")["lease_expired"],
        true,
        "{before_a}"
    );

    // Path A retry for bot0 only at t=235: bot1 must remain failed with lease_expired=true.
    let retry_a = call(
        &mut db,
        "admin",
        235,
        json!({"op":"retry_required","room":"r","seq":seq_a,"actor":"bot0"}),
    )
    .unwrap();
    let status_a = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    for view in [&retry_a, &status_a] {
        assert_eq!(view["pending"], json!(["bot0"]), "{view}");
        assert_eq!(view["failed"], json!(["bot1"]), "{view}");
        let b1 = turn_of(view, "bot1");
        assert_eq!(b1["status"], "failed", "{b1}");
        assert_eq!(b1["last_error"], "permit lease expired", "{b1}");
        assert_eq!(b1["lease_expired"], true, "{b1}");
    }

    // Path A claims at t=236: bot1 must be rejected, bot0 must succeed.
    let err_a1 = call(&mut db, "bot1", 236, claim(seq_a)).unwrap_err();
    assert_eq!(
        err_a1.to_string(),
        "required reply attempts exhausted",
        "unselected bot1 must stay exhausted on Path A"
    );
    call(&mut db, "bot0", 236, claim(seq_a)).unwrap();
}

#[test]
fn stale_lease_expired_permits_preserved_across_stop_policy_rekey_role_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r10-2"), [41; 32], &key("admin")).unwrap();
    for room_name in ["r", "r2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"create","room":room_name}),
        )
        .unwrap();
    }
    for id in ["bot0", "bot1", "bot2", "bot3"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        for room_name in ["r", "r2"] {
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"invite","room":room_name,"peer":id}),
            )
            .unwrap();
            call(&mut db, id, 100, json!({"op":"join","room":room_name})).unwrap();
        }
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Case 1 (Stop with attempts < max_retries): max_retries=2 in room r.
    let seq1 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r10-2 stop non-exhausted","id":"r10-2-c1","require":["bot0","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Case 2 (Stop with attempts >= max_retries): max_retries=1 in room r.
    let seq2 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r10-2 stop exhausted","id":"r10-2-c2","require":["bot0","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Case 3a (SetPolicy with attempts >= max_retries): max_retries=1 in room r.
    let seq3 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r10-2 policy exhausted","id":"r10-2-c3a","require":["bot0","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Case 3b (Rekey with attempts >= max_retries): max_retries=1 in room r2.
    let seq4 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r2","text":"r10-2 rekey exhausted","id":"r10-2-c3b","require":["bot0","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Case 3c (Role reader): exhausted (max_retries=1) & non-exhausted (max_retries=2) in room r2.
    let seq5 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r2","text":"r10-2 role exhausted","id":"r10-2-c3c1","require":["bot2","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let seq6 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r2","text":"r10-2 role non-exhausted","id":"r10-2-c3c2","require":["bot2","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Case 3d (Revoke): exhausted (max_retries=1) & non-exhausted (max_retries=2) in room r2.
    let seq7 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r2","text":"r10-2 revoke exhausted","id":"r10-2-c3d1","require":["bot3","bot1"],"deadline":300,"max_retries":1}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let seq8 = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r2","text":"r10-2 revoke non-exhausted","id":"r10-2-c3d2","require":["bot3","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Claim all at t=105 and stall past the 120s lease.
    for (actor, room_name, seq) in [
        ("bot0", "r", seq1),
        ("bot0", "r", seq2),
        ("bot0", "r", seq3),
        ("bot0", "r2", seq4),
        ("bot2", "r2", seq5),
        ("bot2", "r2", seq6),
        ("bot3", "r2", seq7),
        ("bot3", "r2", seq8),
    ] {
        call(
            &mut db,
            actor,
            105,
            json!({"op":"claim","room":room_name,"parent":seq,"kind":"reply"}),
        )
        .unwrap();
    }

    // Verify pre-stop lease expiry views at t=230.
    let c1_before = call(
        &mut db,
        "admin",
        230,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(c1_before["pending"], json!(["bot0", "bot1"]), "{c1_before}");
    assert_eq!(turn_of(&c1_before, "bot0")["lease_expired"], true);

    let c2_before = call(
        &mut db,
        "admin",
        230,
        json!({"op":"required_status","room":"r","message":seq2}),
    )
    .unwrap();
    assert_eq!(c2_before["failed"], json!(["bot0"]), "{c2_before}");
    assert_eq!(turn_of(&c2_before, "bot0")["lease_expired"], true);
    assert_eq!(
        turn_of(&c2_before, "bot0")["last_error"],
        "permit lease expired"
    );

    // Case 1: Stop on non-exhausted lease-expired turn at t=235.
    call(
        &mut db,
        "admin",
        235,
        json!({"op":"stop","room":"r","root":seq1}),
    )
    .unwrap();
    let c1_after = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq1}),
    )
    .unwrap();
    assert_eq!(c1_after["status"], "stopped", "{c1_after}");
    assert_eq!(c1_after["stopped"], json!(["bot0", "bot1"]), "{c1_after}");
    assert_eq!(c1_after["failed"], json!([]), "{c1_after}");
    assert_eq!(
        turn_of(&c1_after, "bot0")["status"],
        "stopped",
        "{c1_after}"
    );
    assert_eq!(
        turn_of(&c1_after, "bot0")["last_error"],
        "permit lease expired",
        "{c1_after}"
    );

    // Case 2: Stop on exhausted lease-expired turn at t=235.
    call(
        &mut db,
        "admin",
        235,
        json!({"op":"stop","room":"r","root":seq2}),
    )
    .unwrap();
    let c2_after = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq2}),
    )
    .unwrap();
    assert_eq!(c2_after["status"], "stopped", "{c2_after}");
    assert_eq!(c2_after["failed"], json!(["bot0"]), "{c2_after}");
    assert_eq!(c2_after["stopped"], json!(["bot1"]), "{c2_after}");
    assert_eq!(
        turn_of(&c2_after, "bot0")["last_error"],
        "permit lease expired",
        "{c2_after}"
    );
    assert_eq!(
        turn_of(&c2_after, "bot0")["lease_expired"],
        true,
        "{c2_after}"
    );

    // Case 3a: SetPolicy on room r at t=235 must report revoked_permits == 0 and keep lease expiry.
    let set_pol = call(
        &mut db,
        "admin",
        235,
        json!({"op":"set_policy","room":"r","responders":["bot1"]}),
    )
    .unwrap();
    assert_eq!(set_pol["revoked_permits"], 0, "{set_pol}");
    let c3a_after = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq3}),
    )
    .unwrap();
    assert_eq!(c3a_after["failed"], json!(["bot0"]), "{c3a_after}");
    assert_eq!(
        turn_of(&c3a_after, "bot0")["last_error"],
        "permit lease expired",
        "{c3a_after}"
    );
    assert_eq!(
        turn_of(&c3a_after, "bot0")["lease_expired"],
        true,
        "{c3a_after}"
    );

    // Case 3b: Rekey bot0 at t=236 preserves lease expiry on seq4 (NOT "permit revoked").
    call(
        &mut db,
        "admin",
        236,
        json!({"op":"rekey","id":"bot0","fingerprint":key("bot0-new")}),
    )
    .unwrap();
    let c3b_after = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r2","message":seq4}),
    )
    .unwrap();
    assert_eq!(c3b_after["failed"], json!(["bot0"]), "{c3b_after}");
    assert_eq!(
        turn_of(&c3b_after, "bot0")["last_error"],
        "permit lease expired",
        "{c3b_after}"
    );
    assert_eq!(
        turn_of(&c3b_after, "bot0")["lease_expired"],
        true,
        "{c3b_after}"
    );

    // Case 3c: Role reader on bot2 preserves exhausted lease expiry (seq5) and marks non-exhausted removed (seq6).
    call(
        &mut db,
        "admin",
        236,
        json!({"op":"role","room":"r2","peer":"bot2","role":"reader"}),
    )
    .unwrap();
    let c3c1_after = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r2","message":seq5}),
    )
    .unwrap();
    assert_eq!(
        turn_of(&c3c1_after, "bot2")["last_error"],
        "permit lease expired",
        "{c3c1_after}"
    );
    assert_eq!(
        turn_of(&c3c1_after, "bot2")["lease_expired"],
        true,
        "{c3c1_after}"
    );
    let c3c2_after = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r2","message":seq6}),
    )
    .unwrap();
    assert_eq!(
        turn_of(&c3c2_after, "bot2")["last_error"],
        "actor removed or revoked",
        "{c3c2_after}"
    );
    assert_eq!(
        turn_of(&c3c2_after, "bot2")["lease_expired"],
        false,
        "{c3c2_after}"
    );

    // Case 3d: Revoke bot3 preserves exhausted lease expiry (seq7) and marks non-exhausted removed (seq8).
    call(&mut db, "admin", 236, json!({"op":"revoke","id":"bot3"})).unwrap();
    let c3d1_after = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r2","message":seq7}),
    )
    .unwrap();
    assert_eq!(
        turn_of(&c3d1_after, "bot3")["last_error"],
        "permit lease expired",
        "{c3d1_after}"
    );
    assert_eq!(
        turn_of(&c3d1_after, "bot3")["lease_expired"],
        true,
        "{c3d1_after}"
    );
    let c3d2_after = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r2","message":seq8}),
    )
    .unwrap();
    assert_eq!(
        turn_of(&c3d2_after, "bot3")["last_error"],
        "actor removed or revoked",
        "{c3d2_after}"
    );
    assert_eq!(
        turn_of(&c3d2_after, "bot3")["lease_expired"],
        false,
        "{c3d2_after}"
    );
}

#[test]
fn retry_required_extend_deadline_preserves_exhausted_closed_permit_errors() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r11-1"), [42; 32], &key("admin")).unwrap();
    for room_name in ["r", "r2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"create","room":room_name}),
        )
        .unwrap();
    }
    for id in ["bot0", "bot1", "bot2", "bot3", "bot4"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }
    for id in ["bot0", "bot2"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r2","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r2"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Task A (max_retries=1, deadline=20 -> expires at 120) in room r.
    let seq_a = call(
        &mut db,
        "admin",
        100,
        json!({
            "op":"send",
            "room":"r",
            "text":"r11-1 task a",
            "id":"r11-1-a",
            "require":["bot0","bot1","bot2","bot3","bot4"],
            "deadline":20,
            "max_retries":1
        }),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Task B (max_retries=2, deadline=20 -> expires at 120) in fresh room r2.
    let seq_b = call(
        &mut db,
        "admin",
        100,
        json!({
            "op":"send",
            "room":"r2",
            "text":"r11-1 task b",
            "id":"r11-1-b",
            "require":["bot0","bot2"],
            "deadline":20,
            "max_retries":2
        }),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Claim at t=105 (lease expires at 225).
    let p1 = call(
        &mut db,
        "bot1",
        105,
        json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
    )
    .unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    for id in ["bot2", "bot3", "bot4"] {
        call(
            &mut db,
            id,
            105,
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
        )
        .unwrap();
    }
    call(
        &mut db,
        "bot2",
        105,
        json!({"op":"claim","room":"r2","parent":seq_b,"kind":"reply"}),
    )
    .unwrap();

    // Post-expiry (120) and pre-lease-expiry (225): bot1 finishes failed; role(reader) on bot1 & bot4 (p4 live -> revoked).
    call(
        &mut db,
        "bot1",
        125,
        json!({"op":"finish","permit":p1,"failed":true}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        130,
        json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        130,
        json!({"op":"role","room":"r","peer":"bot4","role":"reader"}),
    )
    .unwrap();

    // Past lease (225) at t=230: set_policy excludes bot2 (p2 expired, revoked_permits=0), revoke bot3 (p3 expired).
    let pol_a = call(
        &mut db,
        "admin",
        230,
        json!({"op":"set_policy","room":"r","responders":["bot0","bot3"]}),
    )
    .unwrap();
    assert_eq!(pol_a["revoked_permits"], 0, "{pol_a}");
    call(&mut db, "admin", 230, json!({"op":"revoke","id":"bot3"})).unwrap();

    let pol_b = call(
        &mut db,
        "admin",
        230,
        json!({"op":"set_policy","room":"r2","responders":["bot0"]}),
    )
    .unwrap();
    assert_eq!(pol_b["revoked_permits"], 0, "{pol_b}");

    // At t=235: retry_required on Task A for bot0 with extend_deadline=60.
    let retry_a = call(
        &mut db,
        "admin",
        235,
        json!({"op":"retry_required","room":"r","seq":seq_a,"actor":"bot0","extend_deadline":60}),
    )
    .unwrap();
    let status_a = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    for view in [&retry_a, &status_a] {
        assert_eq!(view["pending"], json!(["bot0"]), "{view}");
        assert_eq!(
            view["failed"],
            json!(["bot1", "bot2", "bot3", "bot4"]),
            "{view}"
        );

        let b0 = turn_of(view, "bot0");
        assert_eq!(b0["status"], "pending", "{b0}");
        assert_eq!(b0["last_error"], Value::Null, "{b0}");
        assert_eq!(b0["lease_expired"], false, "{b0}");

        let b1 = turn_of(view, "bot1");
        assert_eq!(b1["status"], "failed", "{b1}");
        assert_eq!(b1["last_error"], "attempt failed", "{b1}");
        assert_eq!(b1["lease_expired"], false, "{b1}");

        let b2 = turn_of(view, "bot2");
        assert_eq!(b2["status"], "failed", "{b2}");
        assert_eq!(b2["last_error"], "permit lease expired", "{b2}");
        assert_eq!(b2["lease_expired"], true, "{b2}");

        let b3 = turn_of(view, "bot3");
        assert_eq!(b3["status"], "failed", "{b3}");
        assert_eq!(b3["last_error"], "permit lease expired", "{b3}");
        assert_eq!(b3["lease_expired"], true, "{b3}");

        let b4 = turn_of(view, "bot4");
        assert_eq!(b4["status"], "failed", "{b4}");
        assert_eq!(b4["last_error"], "actor removed or revoked", "{b4}");
        assert_eq!(b4["lease_expired"], false, "{b4}");
    }

    // At t=235: retry_required on Task B (non-exhausted bot2) -> bot2 becomes excluded by reply policy.
    let retry_b = call(
        &mut db,
        "admin",
        235,
        json!({"op":"retry_required","room":"r2","seq":seq_b,"actor":"bot0","extend_deadline":60}),
    )
    .unwrap();
    let status_b = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r2","message":seq_b}),
    )
    .unwrap();
    for view in [&retry_b, &status_b] {
        assert_eq!(view["pending"], json!(["bot0"]), "{view}");
        assert_eq!(view["failed"], json!(["bot2"]), "{view}");

        let b2 = turn_of(view, "bot2");
        assert_eq!(b2["status"], "failed", "{b2}");
        assert_eq!(b2["last_error"], "excluded by reply policy", "{b2}");
        assert_eq!(b2["lease_expired"], false, "{b2}");
    }
}

#[test]
fn materialized_pending_lease_expired_turns_preserve_lease_expired_flag() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("r11-2"), [43; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let turn_of = |view: &Value, who: &str| -> Value {
        view["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tr| tr["actor"] == who)
            .unwrap()
            .clone()
    };

    // Path A: non-exhausted lease-expired turn materialized by rekey.
    let seq_a = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r11-2 path a","id":"r11-2-a","require":["bot0","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Path B: non-exhausted lease-expired turn materialized by stop.
    let seq_b = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r11-2 path b","id":"r11-2-b","require":["bot0","bot1"],"deadline":300,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Path C: expired auto=0 task where bot1 claims, rekeys past lease, and retry_required extends deadline for bot0.
    let seq_c = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"r11-2 path c","id":"r11-2-c","require":["bot0","bot1"],"deadline":20,"max_retries":2}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Claims at t=105 (lease expires at 225).
    for (actor, seq) in [("bot0", seq_a), ("bot0", seq_b), ("bot1", seq_c)] {
        call(
            &mut db,
            actor,
            105,
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
        )
        .unwrap();
    }

    // Path C: rekey bot1 at t=226, retry_required(bot0, extend_deadline=60) at t=228.
    call(
        &mut db,
        "admin",
        226,
        json!({"op":"rekey","id":"bot1","fingerprint":key("bot1-new")}),
    )
    .unwrap();
    let retry_c = call(
        &mut db,
        "admin",
        228,
        json!({"op":"retry_required","room":"r","seq":seq_c,"actor":"bot0","extend_deadline":60}),
    )
    .unwrap();
    let b1_c = turn_of(&retry_c, "bot1");
    assert_eq!(b1_c["status"], "pending", "{b1_c}");
    assert_eq!(b1_c["last_error"], "permit lease expired", "{b1_c}");
    assert_eq!(b1_c["lease_expired"], true, "{b1_c}");

    // Resetting bot1 via retry_required clears lease_expired back to false.
    let retry_c_reset = call(
        &mut db,
        "admin",
        229,
        json!({"op":"retry_required","room":"r","seq":seq_c,"actor":"bot1"}),
    )
    .unwrap();
    let b1_c_reset = turn_of(&retry_c_reset, "bot1");
    assert_eq!(b1_c_reset["status"], "pending", "{b1_c_reset}");
    assert_eq!(b1_c_reset["last_error"], Value::Null, "{b1_c_reset}");
    assert_eq!(b1_c_reset["lease_expired"], false, "{b1_c_reset}");

    // Path A pre-rekey at t=230: lease_expired is true.
    let before_a = call(
        &mut db,
        "admin",
        230,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    assert_eq!(
        turn_of(&before_a, "bot0")["status"],
        "pending",
        "{before_a}"
    );
    assert_eq!(
        turn_of(&before_a, "bot0")["lease_expired"],
        true,
        "{before_a}"
    );

    // Path B: Stop(r, seq_b) at t=235 on non-exhausted lease-expired turn preserves lease_expired=true.
    call(
        &mut db,
        "admin",
        235,
        json!({"op":"stop","room":"r","root":seq_b}),
    )
    .unwrap();
    let after_b = call(
        &mut db,
        "admin",
        235,
        json!({"op":"required_status","room":"r","message":seq_b}),
    )
    .unwrap();
    let b0_b = turn_of(&after_b, "bot0");
    assert_eq!(b0_b["status"], "stopped", "{b0_b}");
    assert_eq!(b0_b["last_error"], "permit lease expired", "{b0_b}");
    assert_eq!(b0_b["lease_expired"], true, "{b0_b}");

    // Path A: rekey bot0 at t=236 preserves lease_expired=true on materialized pending turn.
    call(
        &mut db,
        "admin",
        236,
        json!({"op":"rekey","id":"bot0","fingerprint":key("bot0-new")}),
    )
    .unwrap();
    let after_a_rekey = call(
        &mut db,
        "admin",
        236,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    let b0_a = turn_of(&after_a_rekey, "bot0");
    assert_eq!(b0_a["status"], "pending", "{b0_a}");
    assert_eq!(b0_a["last_error"], "permit lease expired", "{b0_a}");
    assert_eq!(b0_a["lease_expired"], true, "{b0_a}");

    // Claiming attempt 2 resets lease_expired to false.
    let claim2 = db
        .apply(
            &key("bot0-new"),
            Request {
                actor: "bot0".into(),
                nonce: hex::encode(random_key()),
                time: 237,
                action: serde_json::from_value(
                    json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
                )
                .unwrap(),
            },
            237,
        )
        .unwrap();
    assert!(claim2["permit"].is_string(), "{claim2}");
    let after_a_claim = call(
        &mut db,
        "admin",
        237,
        json!({"op":"required_status","room":"r","message":seq_a}),
    )
    .unwrap();
    let b0_a_claimed = turn_of(&after_a_claim, "bot0");
    assert_eq!(b0_a_claimed["status"], "claimed", "{b0_a_claimed}");
    assert_eq!(b0_a_claimed["attempts"], 2, "{b0_a_claimed}");
    assert_eq!(b0_a_claimed["last_error"], Value::Null, "{b0_a_claimed}");
    assert_eq!(b0_a_claimed["lease_expired"], false, "{b0_a_claimed}");
}

#[test]
fn owner_administration_ignores_non_owner_block_and_revoke_clears_filters() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("r13a-1");
    let mut db = Store::init(&db_path, [41; 32], &key("admin")).unwrap();
    for (id, human) in [("alice", true), ("bob", true), ("bot0", false)] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"human":human,"capability":"chat"}),
        )
        .unwrap();
    }
    call(&mut db, "alice", 100, json!({"op":"create","room":"r"})).unwrap();
    for peer in ["bob", "bot0"] {
        call(
            &mut db,
            "alice",
            100,
            json!({"op":"invite","room":"r","peer":peer}),
        )
        .unwrap();
        call(&mut db, peer, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    // Non-owner bob sends root message seq=1 with a required task.
    let seq1 = call(
        &mut db,
        "bob",
        100,
        json!({"op":"send","room":"r","text":"bob root 1","id":"bob-1","require":["bot0"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert_eq!(seq1, 1);

    // Owner alice sets an owner thread override on seq=1 and sends root seq=2.
    call(
        &mut db,
        "alice",
        101,
        json!({"op":"set_policy","room":"r","thread":seq1,"responders":["bot0"]}),
    )
    .unwrap();
    let seq2 = call(
        &mut db,
        "alice",
        102,
        json!({"op":"send","room":"r","text":"alice root 2","id":"alice-2","require":["bot0"],"deadline":300}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Non-owner bob blocks owner alice.
    call(
        &mut db,
        "bob",
        103,
        json!({"op":"filter","peer":"alice","mode":"block"}),
    )
    .unwrap();

    // Non-owner bob remains blocked from interacting with owner alice's message/thread.
    for op in [
        json!({"op":"policy","room":"r","thread":seq2}),
        json!({"op":"policy","room":"r","message":seq2}),
        json!({"op":"required_status","room":"r","thread":seq2}),
        json!({"op":"required_status","room":"r","message":seq2}),
        json!({"op":"set_policy","room":"r","thread":seq2,"responders":["bot0"]}),
        json!({"op":"clear_policy","room":"r","thread":seq2}),
        json!({"op":"stop","room":"r","root":seq2}),
        json!({"op":"handoff","room":"r","root":seq2}),
        json!({"op":"read","room":"r","seq":seq2}),
    ] {
        let err = call(&mut db, "bob", 103, op.clone()).unwrap_err();
        assert!(
            err.to_string().contains("peer blocked"),
            "non-owner bob must remain blocked for {op}: {err}"
        );
    }

    // Owner alice can still administer bob's thread/message despite bob's Filter(block).
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"policy","room":"r","thread":seq1})
        )
        .unwrap()["effective"]["mode"],
        "allowlist"
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"policy","room":"r","message":seq1})
        )
        .unwrap()["effective"]["mode"],
        "allowlist"
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"required_status","room":"r","thread":seq1})
        )
        .unwrap()
        .as_array()
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"required_status","room":"r","message":seq1})
        )
        .unwrap()["target_seq"],
        seq1
    );
    call(
        &mut db,
        "alice",
        104,
        json!({"op":"set_policy","room":"r","thread":seq1,"responders":["all"]}),
    )
    .unwrap();
    call(
        &mut db,
        "alice",
        104,
        json!({"op":"set_policy","room":"r","message":seq1,"responders":["bot0"]}),
    )
    .unwrap();
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"clear_policy","room":"r","message":seq1})
        )
        .unwrap()["cleared"],
        true
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"clear_policy","room":"r","thread":seq1})
        )
        .unwrap()["cleared"],
        true
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"approve","room":"r","root":seq1,"turns":4,"depth":2,"ttl":120,"tokens":16384,"micros":40000}),
        )
        .unwrap()["approved"],
        seq1
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            104,
            json!({"op":"stop","room":"r","root":seq1})
        )
        .unwrap()["stopped"],
        seq1
    );

    // Owner alice can also handoff another root thread authored by blocking non-owner bob.
    let seq3 = call(
        &mut db,
        "bob",
        105,
        json!({"op":"send","room":"r","text":"bob root 3","id":"bob-3"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert_eq!(
        call(
            &mut db,
            "alice",
            105,
            json!({"op":"handoff","room":"r","root":seq3})
        )
        .unwrap()["reason"],
        "human handoff"
    );

    // Non-admin read by alice on bob's message still reflects bob's active block before Revoke.
    assert!(
        call(
            &mut db,
            "alice",
            105,
            json!({"op":"read","room":"r","seq":seq1})
        )
        .unwrap_err()
        .to_string()
        .contains("peer blocked")
    );

    // Revoking bob deletes bob's filters rows so revoked blocks do not persist forever.
    call(&mut db, "admin", 106, json!({"op":"revoke","id":"bob"})).unwrap();
    assert_eq!(
        call(
            &mut db,
            "alice",
            106,
            json!({"op":"read","room":"r","seq":seq1})
        )
        .unwrap()["read"],
        seq1
    );
    assert_eq!(
        call(
            &mut db,
            "alice",
            106,
            json!({"op":"receipt","room":"r","seq":seq1})
        )
        .unwrap()["accepted"],
        seq1
    );
    let raw = rusqlite::Connection::open(&db_path).unwrap();
    let bob_filters: i64 = raw
        .query_row("SELECT count(*) FROM filters WHERE actor='bob'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(bob_filters, 0, "revoked actor filters must be cleared");
}

#[test]
fn status_advertises_schema_version_and_db_probe_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("r13b-1");
    assert_eq!(
        Store::db_schema_version(&db_path).unwrap(),
        None,
        "nonexistent DB must probe as None"
    );
    assert!(
        !db_path.exists(),
        "probing nonexistent path must not create a DB file"
    );

    let mut db = Store::init(&db_path, [42; 32], &key("admin")).unwrap();
    let st = call(&mut db, "admin", 100, json!({"op":"status","room":null})).unwrap();
    assert_eq!(
        st["schema_version"], 4,
        "status(None) must advertise schema_version 4: {st}"
    );
    assert_eq!(
        Store::db_schema_version(&db_path).unwrap(),
        Some(4),
        "live v4 DB must probe as Some(4)"
    );

    drop(db);
    let before = std::fs::read(&db_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let probed = Store::db_schema_version(&db_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert_eq!(
        probed.unwrap(),
        Some(4),
        "stopped read-only v4 DB must probe as Some(4) without writing"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        before,
        "db_schema_version must not modify DB bytes"
    );
}

#[test]
fn default_message_expiration_is_72_hours_with_reply_refresh_and_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Store::init(&dir.path().join("ttl-72h"), [43; 32], &key("admin")).unwrap();
    call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
    for id in ["bot0", "bot1"] {
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
        )
        .unwrap();
        call(
            &mut db,
            "admin",
            100,
            json!({"op":"invite","room":"r","peer":id}),
        )
        .unwrap();
        call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
    }

    let thread_row = |db: &mut Store, at: i64, root: i64| -> Value {
        call(db, "admin", at, json!({"op":"status","room":"r"}))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["root"] == root)
            .unwrap()
            .clone()
    };

    // 1. Root message at t=100 expires at exact 72h boundary (100 + 259_200 = 259_300).
    let m_live = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"live root","id":"m-live"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let m_bound = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"boundary root","id":"m-bound"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let m_exp_reply = call(
        &mut db,
        "admin",
        100,
        json!({"op":"send","room":"r","text":"no resurrect root","id":"m-no-res"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // At 71h59m59s (t = 100 + 259_199 = 259_299): threads are still live; Claim + Send succeed.
    let live_before = thread_row(&mut db, 259_299, m_live);
    assert_eq!(live_before["expires"], 259_300);
    assert!(live_before["alert"].is_null(), "{live_before}");
    let p_live = call(&mut db, "bot0", 259_299, claim(m_live)).unwrap();
    call(
        &mut db,
        "bot0",
        259_299,
        json!({"op":"send","room":"r","parent":m_live,"permit":p_live["permit"],"text":"agent reply at 71h59m59s","id":"rep-agent"}),
    )
    .unwrap();
    // Agent follow-up reply on active auto=0 thread refreshes expires to reply_time + 259_200.
    let live_after_agent = thread_row(&mut db, 259_299, m_live);
    assert_eq!(live_after_agent["expires"], 518_499);
    assert!(live_after_agent["alert"].is_null(), "{live_after_agent}");

    // At exact 72h00m00s boundary (t = 259_300): untouched root m_bound is expired.
    let bound_at_72h = thread_row(&mut db, 259_300, m_bound);
    assert_eq!(bound_at_72h["expires"], 259_300);
    assert_eq!(bound_at_72h["alert"], "expired", "{bound_at_72h}");
    assert!(
        call(&mut db, "bot0", 259_300, claim(m_bound))
            .unwrap_err()
            .to_string()
            .contains("expired")
    );

    // 2. Follow-up human reply on active auto=0 thread refreshes expires;
    //    follow-up human reply on already-expired thread does NOT resurrect it.
    call(
        &mut db,
        "admin",
        300_000,
        json!({"op":"send","room":"r","parent":m_live,"text":"human follow up","id":"rep-human"}),
    )
    .unwrap();
    assert_eq!(thread_row(&mut db, 300_000, m_live)["expires"], 559_200);

    call(
        &mut db,
        "admin",
        259_300,
        json!({"op":"send","room":"r","parent":m_exp_reply,"text":"too late reply","id":"rep-expired"}),
    )
    .unwrap();
    let exp_after_reply = thread_row(&mut db, 259_300, m_exp_reply);
    assert_eq!(exp_after_reply["expires"], 259_300);
    assert_eq!(exp_after_reply["alert"], "expired", "{exp_after_reply}");
    assert!(
        call(&mut db, "bot0", 259_301, claim(m_exp_reply))
            .unwrap_err()
            .to_string()
            .contains("expired")
    );

    // Follow-up human reply on a stopped auto=0 thread must NOT extend expires.
    let m_stopped = call(
        &mut db,
        "admin",
        350_000,
        json!({"op":"send","room":"r","text":"stopped root","id":"m-stopped"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        350_000,
        json!({"op":"stop","room":"r","root":m_stopped}),
    )
    .unwrap();
    call(
        &mut db,
        "admin",
        350_100,
        json!({"op":"send","room":"r","parent":m_stopped,"text":"after stop","id":"rep-stopped"}),
    )
    .unwrap();
    let stopped_after = thread_row(&mut db, 350_100, m_stopped);
    assert_eq!(stopped_after["expires"], 609_200);
    assert_eq!(stopped_after["alert"], "human stop");

    // 3. Explicit Approve --ttl overrides 72h default, replies on auto=1 NEVER widen past it,
    //    and Approve --ttl accepts 1..=259_200 while rejecting 0 and 259_201.
    let m_auto = call(
        &mut db,
        "admin",
        400_000,
        json!({"op":"send","room":"r","text":"auto ttl root","id":"m-auto"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    for bad_ttl in [0, 259_201] {
        assert!(
            call(
                &mut db,
                "admin",
                400_000,
                json!({"op":"approve","room":"r","root":m_auto,"turns":4,"depth":2,"ttl":bad_ttl,"tokens":16384,"micros":40000}),
            )
            .is_err(),
            "Approve must reject ttl={bad_ttl}"
        );
    }
    call(
        &mut db,
        "admin",
        400_000,
        json!({"op":"approve","room":"r","root":m_auto,"turns":4,"depth":2,"ttl":120,"tokens":16384,"micros":40000}),
    )
    .unwrap();
    assert_eq!(thread_row(&mut db, 400_000, m_auto)["expires"], 400_120);
    call(
        &mut db,
        "admin",
        400_050,
        json!({"op":"send","room":"r","parent":m_auto,"text":"human on auto","id":"auto-h"}),
    )
    .unwrap();
    let p_auto = call(&mut db, "bot0", 400_051, claim(m_auto)).unwrap();
    call(
        &mut db,
        "bot0",
        400_051,
        json!({"op":"send","room":"r","parent":m_auto,"permit":p_auto["permit"],"text":"agent on auto","id":"auto-a"}),
    )
    .unwrap();
    assert_eq!(
        thread_row(&mut db, 400_051, m_auto)["expires"],
        400_120,
        "replies on auto=1 thread must never widen past Approve --ttl"
    );
    assert_eq!(thread_row(&mut db, 400_120, m_auto)["alert"], "expired");

    let m_auto_max = call(
        &mut db,
        "admin",
        400_200,
        json!({"op":"send","room":"r","text":"auto max ttl","id":"m-auto-max"}),
    )
    .unwrap()["seq"]
        .as_i64()
        .unwrap();
    call(
        &mut db,
        "admin",
        400_200,
        json!({"op":"approve","room":"r","root":m_auto_max,"turns":4,"depth":2,"ttl":259_200,"tokens":16384,"micros":40000}),
    )
    .unwrap();
    assert_eq!(thread_row(&mut db, 400_200, m_auto_max)["expires"], 659_400);

    // 4. Required deadlines default to 259_200 (accept 259_200, reject 9 & 259_201);
    //    explicit --deadline 60 expires required task at t+60 without shortening thread's 72h window;
    //    120s permit lease remains independent of 72h expiration.
    let default_pol = call(&mut db, "admin", 500_000, json!({"op":"policy","room":"r"})).unwrap();
    assert_eq!(default_pol["effective"]["deadline_secs"], 259_200);
    for bad_dl in [9, 259_201] {
        assert!(
            call(
                &mut db,
                "admin",
                500_000,
                json!({"op":"set_policy","room":"r","deadline":bad_dl}),
            )
            .is_err(),
            "set_policy must reject deadline={bad_dl}"
        );
    }
    call(
        &mut db,
        "admin",
        500_000,
        json!({"op":"set_policy","room":"r","deadline":259_200}),
    )
    .unwrap();

    let req_def = call(
        &mut db,
        "admin",
        500_000,
        json!({"op":"send","room":"r","text":"default required deadline","id":"req-def","require":["bot0"]}),
    )
    .unwrap();
    let req_def_seq = req_def["seq"].as_i64().unwrap();
    assert_eq!(req_def["required"]["deadline"], 759_200);

    // 120s permit lease expires at t + 120 even though thread and deadline are 72h.
    let lease = call(&mut db, "bot0", 500_000, claim(req_def_seq)).unwrap();
    assert!(
        call(
            &mut db,
            "bot0",
            500_120,
            json!({"op":"send","room":"r","parent":req_def_seq,"permit":lease["permit"],"text":"stale lease","id":"stale-lease"}),
        )
        .unwrap_err()
        .to_string()
        .contains("expired or invalid reply reservation")
    );
    let lease_st = call(
        &mut db,
        "admin",
        500_120,
        json!({"op":"required_status","room":"r","message":req_def_seq}),
    )
    .unwrap();
    assert_eq!(lease_st["turns"][0]["lease_expired"], true);
    assert!(thread_row(&mut db, 500_120, req_def_seq)["alert"].is_null());

    // Explicit --deadline 60 expires required task at t+60 without shortening thread's 72h window.
    let req_short = call(
        &mut db,
        "admin",
        500_200,
        json!({"op":"send","room":"r","text":"short deadline","id":"req-short","require":["bot0"],"deadline":60}),
    )
    .unwrap();
    let req_short_seq = req_short["seq"].as_i64().unwrap();
    assert_eq!(req_short["required"]["deadline"], 500_260);
    assert_eq!(
        thread_row(&mut db, 500_200, req_short_seq)["expires"],
        759_400
    );
    assert_eq!(
        call(
            &mut db,
            "admin",
            500_260,
            json!({"op":"required_status","room":"r","message":req_short_seq}),
        )
        .unwrap()["status"],
        "expired"
    );
    assert!(
        call(&mut db, "bot0", 500_260, claim(req_short_seq))
            .unwrap_err()
            .to_string()
            .contains("deadline expired")
    );
    let short_thread_at_60 = thread_row(&mut db, 500_260, req_short_seq);
    assert_eq!(short_thread_at_60["expires"], 759_400);
    assert!(short_thread_at_60["alert"].is_null());
    // Non-required bot1 can still claim on the 72h thread at t+60.
    assert!(call(&mut db, "bot1", 500_260, claim(req_short_seq)).is_ok());

    // retry_required --extend-deadline rejects 9 and 259_201, accepts 259_200.
    for bad_ext in [9, 259_201] {
        assert!(
            call(
                &mut db,
                "admin",
                500_261,
                json!({"op":"retry_required","room":"r","seq":req_short_seq,"extend_deadline":bad_ext}),
            )
            .is_err()
        );
    }
    let ext_ok = call(
        &mut db,
        "admin",
        500_261,
        json!({"op":"retry_required","room":"r","seq":req_short_seq,"extend_deadline":259_200}),
    )
    .unwrap();
    assert_eq!(ext_ok["deadline"], 759_461);
}

#[test]
fn round14_r14a1_pre_8e795d3_v4_reply_policies_upgrade_preserves_actors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pre-8e795d3-v4.db");
    let store_key = [47; 32];

    let msg_seq = {
        let mut db = Store::init(&path, store_key, &key("admin")).unwrap();
        call(&mut db, "admin", 100, json!({"op":"create","room":"r"})).unwrap();
        for id in ["bot0", "bot1"] {
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"register","id":id,"fingerprint":key(id),"capability":"chat"}),
            )
            .unwrap();
            call(
                &mut db,
                "admin",
                100,
                json!({"op":"invite","room":"r","peer":id}),
            )
            .unwrap();
            call(&mut db, id, 100, json!({"op":"join","room":"r"})).unwrap();
        }
        // Populate room-scope reply_policies + reply_policy_actors (responder).
        call(
            &mut db,
            "admin",
            101,
            json!({"op":"set_policy","room":"r","responders":["bot0","bot1"],"require_all":true,"deadline":300,"max_retries":2}),
        )
        .unwrap();
        // Populate message-scope reply_policies + reply_policy_actors (both responder and required).
        let sent = call(
            &mut db,
            "admin",
            102,
            json!({"op":"send","room":"r","text":"legacy v4 message","id":"legacy-1","responders":["bot0"],"require":["bot0"],"deadline":600}),
        )
        .unwrap();
        sent["seq"].as_i64().unwrap()
    };

    // Simulate a pre-8e795d3 v4 DB: user_version = 4, permits.required present,
    // reply_policies using old CHECK(deadline_secs BETWEEN 10 AND 3600),
    // with populated reply_policies and reply_policy_actors rows.
    {
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE reply_policies_old(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 300 CHECK(deadline_secs BETWEEN 10 AND 3600), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq));
             INSERT INTO reply_policies_old(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at)
               SELECT scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at FROM reply_policies;
             DROP TABLE reply_policies;
             ALTER TABLE reply_policies_old RENAME TO reply_policies;
             CREATE INDEX reply_policies_room ON reply_policies(room,scope,target_seq);
             PRAGMA user_version = 4;
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        let fk_violations: i64 = raw
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_violations, 0);
    }

    // Reopen via Store::load: must losslessly upgrade reply_policies without losing reply_policy_actors.
    let mut db = Store::load(&path, store_key).unwrap();

    // Existing room and message policies + actor lists survive untouched.
    let room_pol = call(&mut db, "admin", 200, json!({"op":"policy","room":"r"})).unwrap();
    assert_eq!(room_pol["effective"]["mode"], "allowlist");
    assert_eq!(room_pol["effective"]["responders"], json!(["bot0", "bot1"]));
    assert_eq!(room_pol["effective"]["require_mode"], "all");
    assert_eq!(room_pol["effective"]["deadline_secs"], 300);

    let msg_pol = call(
        &mut db,
        "admin",
        200,
        json!({"op":"policy","room":"r","message":msg_seq}),
    )
    .unwrap();
    assert_eq!(msg_pol["effective"]["mode"], "allowlist");
    assert_eq!(msg_pol["effective"]["responders"], json!(["bot0"]));
    assert_eq!(msg_pol["effective"]["require_mode"], "explicit");
    assert_eq!(msg_pol["effective"]["required"], json!(["bot0"]));
    assert_eq!(msg_pol["effective"]["deadline_secs"], 600);

    // Zero foreign-key violations on disk after upgrade.
    {
        let raw = rusqlite::Connection::open(&path).unwrap();
        let fk_violations: i64 = raw
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_violations, 0, "foreign key violations after upgrade");
    }

    // Create with default 72h deadline (259200), SetPolicy with 7200 and 259200, and Send with 7200 + default 72h succeed.
    call(
        &mut db,
        "admin",
        201,
        json!({"op":"create","room":"r72","require_all":true}),
    )
    .unwrap();
    let r72_pol = call(&mut db, "admin", 201, json!({"op":"policy","room":"r72"})).unwrap();
    assert_eq!(r72_pol["effective"]["deadline_secs"], 259_200);

    let sp_7200 = call(
        &mut db,
        "admin",
        202,
        json!({"op":"set_policy","room":"r","deadline":7200}),
    )
    .unwrap();
    assert_eq!(sp_7200["deadline_secs"], 7200);

    let send_7200 = call(
        &mut db,
        "admin",
        203,
        json!({"op":"send","room":"r","text":"two-hour deadline","id":"up-7200","responders":["bot0"],"require":["bot0"],"deadline":7200}),
    )
    .unwrap();
    assert_eq!(send_7200["required"]["deadline"], 203 + 7200);

    call(
        &mut db,
        "admin",
        204,
        json!({"op":"set_policy","room":"r","deadline":259_200}),
    )
    .unwrap();
    let send_default_72h = call(
        &mut db,
        "admin",
        205,
        json!({"op":"send","room":"r","text":"default 72h deadline","id":"up-72h","responders":["bot0"],"require":["bot0"]}),
    )
    .unwrap();
    assert_eq!(send_default_72h["required"]["deadline"], 205 + 259_200);

    // Reopening again is idempotent and preserves all rows.
    drop(db);
    let mut reopened = Store::load(&path, store_key).unwrap();
    let room_pol2 = call(
        &mut reopened,
        "admin",
        206,
        json!({"op":"policy","room":"r"}),
    )
    .unwrap();
    assert_eq!(
        room_pol2["effective"]["responders"],
        json!(["bot0", "bot1"])
    );
    assert_eq!(room_pol2["effective"]["deadline_secs"], 259_200);
}

#[test]
fn round14_r14b4_e2ee_duplicate_send_across_epoch_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let admin = horon_network_crypto::Identity::generate();
    let alice = horon_network_crypto::Identity::generate();
    let bob = horon_network_crypto::Identity::generate();
    let bot0 = horon_network_crypto::Identity::generate();
    let mut db = Store::init(
        &dir.path().join("e2ee-dup-rot.db"),
        [53; 32],
        &admin.public().fingerprint(),
    )
    .unwrap();

    let send_req = |store: &mut Store,
                    who: &horon_network_crypto::Identity,
                    id: &str,
                    t: i64,
                    action: Value| {
        let r = Request {
            actor: id.into(),
            nonce: hex::encode(random_key()),
            time: t,
            action: serde_json::from_value(action).unwrap(),
        };
        store.apply_with_public(&who.public(), r, t)
    };

    send_req(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"create","room":"vault","e2ee":true}),
    )
    .unwrap();
    for (id, ident, human) in [
        ("alice", &alice, true),
        ("bob", &bob, true),
        ("bot0", &bot0, false),
    ] {
        send_req(
            &mut db,
            &admin,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"human":human,"capability":"chat"}),
        )
        .unwrap();
        send_req(
            &mut db,
            &admin,
            "admin",
            100,
            json!({"op":"invite","room":"vault","peer":id}),
        )
        .unwrap();
        send_req(&mut db, ident, id, 100, json!({"op":"join","room":"vault"})).unwrap();
    }

    let key_e1 = random_key();
    let key_e2 = random_key();
    let ct_e1 = horon_network_crypto::seal_e2ee_message(
        &key_e1,
        "vault",
        1,
        "alice",
        "idem-1",
        None,
        br#"{"text":"secret v1"}"#,
    )
    .unwrap();
    let ct_e1_diff = horon_network_crypto::seal_e2ee_message(
        &key_e1,
        "vault",
        1,
        "alice",
        "idem-1",
        None,
        br#"{"text":"tampered v1"}"#,
    )
    .unwrap();
    let ct_e2 = horon_network_crypto::seal_e2ee_message(
        &key_e2,
        "vault",
        2,
        "alice",
        "idem-1",
        None,
        br#"{"text":"secret v1"}"#,
    )
    .unwrap();
    let ct_new_e1 = horon_network_crypto::seal_e2ee_message(
        &key_e1,
        "vault",
        1,
        "alice",
        "brand-new-1",
        None,
        br#"{"text":"stale epoch new msg"}"#,
    )
    .unwrap();

    // Commit id="idem-1" at epoch 1 with required policy.
    let first = send_req(
        &mut db,
        &alice,
        "alice",
        101,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1,"epoch":1,"id":"idem-1","require":["bot0"],"deadline":300}),
    )
    .unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["duplicate"], false);

    // Rotate room epoch 1 -> 2 by removing bob.
    send_req(
        &mut db,
        &admin,
        "admin",
        102,
        json!({"op":"role","room":"vault","peer":"bob","role":"remove"}),
    )
    .unwrap();

    // 1. Retrying duplicate id="idem-1" at rotated epoch 2 returns committed-epoch hint.
    let err_e2 = send_req(
        &mut db,
        &alice,
        "alice",
        103,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_e2,"epoch":2,"id":"idem-1","require":["bot0"],"deadline":300}),
    )
    .unwrap_err();
    assert_eq!(
        err_e2.to_string(),
        "message ID already committed at epoch 1"
    );

    // 2. Re-submitting with epoch=1 and exact ciphertext + policy returns duplicate: true with required summary.
    let dup = send_req(
        &mut db,
        &alice,
        "alice",
        104,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1,"epoch":1,"id":"idem-1","require":["bot0"],"deadline":300}),
    )
    .unwrap();
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["seq"], 1);
    assert_eq!(dup["required"], first["required"]);

    // 3. Re-submitting with epoch=1 and different ciphertext fails closed.
    let err_diff = send_req(
        &mut db,
        &alice,
        "alice",
        105,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1_diff,"epoch":1,"id":"idem-1","require":["bot0"],"deadline":300}),
    )
    .unwrap_err();
    assert_eq!(
        err_diff.to_string(),
        "message ID reused with different content"
    );

    // 4. Re-submitting with a different parent fails closed without returning an epoch hint.
    let err_parent = send_req(
        &mut db,
        &alice,
        "alice",
        106,
        json!({"op":"send","room":"vault","text":"","parent":1,"ciphertext":ct_e2,"epoch":2,"id":"idem-1"}),
    )
    .unwrap_err();
    assert_eq!(
        err_parent.to_string(),
        "message ID reused with different content"
    );

    // 5. A brand-new client_id under stale epoch 1 is still rejected as outdated epoch.
    let err_new_stale = send_req(
        &mut db,
        &alice,
        "alice",
        107,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_new_e1,"epoch":1,"id":"brand-new-1"}),
    )
    .unwrap_err();
    assert!(
        err_new_stale.to_string().contains("E2EE key sync required"),
        "expected outdated epoch rejection for new client_id, got: {err_new_stale}"
    );
}

#[test]
fn e2ee_duplicate_send_omitting_epoch_deduplicates_and_rejects_mismatched_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let admin = horon_network_crypto::Identity::generate();
    let alice = horon_network_crypto::Identity::generate();
    let bot0 = horon_network_crypto::Identity::generate();
    let mut db = Store::init(
        &dir.path().join("e2ee-dup-omit-epoch.db"),
        [54; 32],
        &admin.public().fingerprint(),
    )
    .unwrap();

    let send_req = |store: &mut Store,
                    who: &horon_network_crypto::Identity,
                    id: &str,
                    t: i64,
                    action: Value| {
        let r = Request {
            actor: id.into(),
            nonce: hex::encode(random_key()),
            time: t,
            action: serde_json::from_value(action).unwrap(),
        };
        store.apply_with_public(&who.public(), r, t)
    };

    send_req(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"create","room":"vault","e2ee":true}),
    )
    .unwrap();
    for (id, ident, human) in [("alice", &alice, true), ("bot0", &bot0, false)] {
        send_req(
            &mut db,
            &admin,
            "admin",
            100,
            json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"human":human,"capability":"chat"}),
        )
        .unwrap();
        send_req(
            &mut db,
            &admin,
            "admin",
            100,
            json!({"op":"invite","room":"vault","peer":id}),
        )
        .unwrap();
        send_req(&mut db, ident, id, 100, json!({"op":"join","room":"vault"})).unwrap();
    }

    let key_e1 = random_key();
    let ct_orig = horon_network_crypto::seal_e2ee_message(
        &key_e1,
        "vault",
        1,
        "alice",
        "omit-epoch-1",
        None,
        br#"{"text":"secret without epoch"}"#,
    )
    .unwrap();
    let ct_diff = horon_network_crypto::seal_e2ee_message(
        &key_e1,
        "vault",
        1,
        "alice",
        "omit-epoch-1",
        None,
        br#"{"text":"different ciphertext"}"#,
    )
    .unwrap();

    // 1. E2EE Send omitting optional `epoch` commits at room epoch 1.
    let first = send_req(
        &mut db,
        &alice,
        "alice",
        101,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_orig,"id":"omit-epoch-1","require":["bot0"],"deadline":300}),
    )
    .unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["duplicate"], false);

    let history = send_req(
        &mut db,
        &alice,
        "alice",
        102,
        json!({"op":"history","room":"vault","after":0}),
    )
    .unwrap();
    assert_eq!(history[0]["epoch"], 1);

    // 2. Retrying the identical request (still omitting `epoch`) deduplicates cleanly.
    let dup = send_req(
        &mut db,
        &alice,
        "alice",
        103,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_orig,"id":"omit-epoch-1","require":["bot0"],"deadline":300}),
    )
    .unwrap();
    assert_eq!(dup["duplicate"], true);
    assert_eq!(dup["seq"], 1);
    assert_eq!(dup["required"], first["required"]);

    // 3. Retrying with different ciphertext (still omitting `epoch`) fails closed.
    let err_diff = send_req(
        &mut db,
        &alice,
        "alice",
        104,
        json!({"op":"send","room":"vault","text":"","ciphertext":ct_diff,"id":"omit-epoch-1","require":["bot0"],"deadline":300}),
    )
    .unwrap_err();
    assert_eq!(
        err_diff.to_string(),
        "message ID reused with different content"
    );
}

#[test]
fn invite_tokens_one_shot_redeem_welcome_policy_security_and_v4_upgrade() {
    use horon_network_crypto::{
        Identity, derive_invite_redeem_secret, hash_invite_redeem_secret, open_invite_room_key,
        seal_invite_room_key,
    };

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("invite-relay.db");
    let admin = Identity::generate();
    let existing_bot = Identity::generate();
    let alice_human = Identity::generate();
    let new_agent = Identity::generate();
    let second_agent = Identity::generate();
    let impostor = Identity::generate();

    let mut db = Store::init(&db_path, [19; 32], &admin.public().fingerprint()).unwrap();
    let run_id = |store: &mut Store,
                  id: &Identity,
                  actor: &str,
                  t: i64,
                  action: Value|
     -> anyhow::Result<Value> {
        let r = Request {
            actor: actor.into(),
            nonce: hex::encode(random_key()),
            time: t,
            action: serde_json::from_value(action)?,
        };
        let out = store.apply_with_public(&id.public(), r, t)?;
        anyhow::ensure!(out.get("error").is_none(), "{out}");
        Ok(out)
    };

    // Room with `responders=["none"]` and existing `bot0`, plus E2EE enabled.
    run_id(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"register","id":"bot0","fingerprint":existing_bot.public().fingerprint(),"capability":"chat"}),
    )
    .unwrap();
    run_id(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"register","id":"alice","fingerprint":alice_human.public().fingerprint(),"human":true,"capability":"human"}),
    )
    .unwrap();
    run_id(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"create","room":"vault","e2ee":true,"responders":["none"]}),
    )
    .unwrap();
    run_id(
        &mut db,
        &admin,
        "admin",
        100,
        json!({"op":"invite","room":"vault","peer":"bot0"}),
    )
    .unwrap();
    run_id(
        &mut db,
        &existing_bot,
        "bot0",
        100,
        json!({"op":"join","room":"vault"}),
    )
    .unwrap();

    // Admin publishes wrapped room keys for existing members before sending an E2EE welcome anchor.
    let room_key = random_key();
    for (recipient, rec_pub) in [("admin", admin.public()), ("bot0", existing_bot.public())] {
        let wrapped =
            horon_network_crypto::wrap_room_key(&admin, &rec_pub, "vault", 1, &room_key).unwrap();
        run_id(
            &mut db,
            &admin,
            "admin",
            100,
            json!({"op":"publish_key","room":"vault","epoch":1,"recipient":recipient,"wrapped":wrapped}),
        )
        .unwrap();
    }
    let welcome_ct = horon_network_crypto::seal_e2ee_message(
        &room_key,
        "vault",
        1,
        "admin",
        "welcome-1",
        None,
        br#"{"text":"Welcome check for invited agent"}"#,
    )
    .unwrap();
    let welcome = run_id(
        &mut db,
        &admin,
        "admin",
        101,
        json!({"op":"send","room":"vault","text":"","ciphertext":welcome_ct,"epoch":1,"id":"welcome-1","no_require":true,"responders":["none"]}),
    )
    .unwrap();
    let welcome_seq = welcome["seq"].as_i64().unwrap();

    // Non-admin room owner cannot create `allow_register: true` invites.
    run_id(
        &mut db,
        &alice_human,
        "alice",
        101,
        json!({"op":"create","room":"alice-room"}),
    )
    .unwrap();
    let s_nonadmin = random_key();
    let h_nonadmin = hash_invite_redeem_secret(&derive_invite_redeem_secret(&s_nonadmin));
    assert!(
        run_id(
            &mut db,
            &alice_human,
            "alice",
            102,
            json!({"op":"create_invite","room":"alice-room","invite_id":"inv_nonadmin_00001","redeem_hash":h_nonadmin,"allow_register":true}),
        )
        .is_err()
    );

    // Admin creates single-use E2EE invite bound to `welcome_seq`.
    let invite_secret = random_key();
    let redeem_secret = derive_invite_redeem_secret(&invite_secret);
    let redeem_hash = hash_invite_redeem_secret(&redeem_secret);
    let invite_id = "inv_e2ee_oneshot_0001";
    let sealed_key =
        seal_invite_room_key(&admin, &invite_secret, invite_id, "vault", 1, &room_key).unwrap();
    let created = run_id(
        &mut db,
        &admin,
        "admin",
        102,
        json!({
            "op": "create_invite",
            "room": "vault",
            "invite_id": invite_id,
            "redeem_hash": redeem_hash,
            "target_actor": "gemini",
            "allow_register": true,
            "ttl": 300,
            "max_uses": 1,
            "e2ee_epoch": 1,
            "e2ee_sealed": sealed_key,
            "welcome_seq": welcome_seq
        }),
    )
    .unwrap();
    assert_eq!(created["e2ee"], true);

    // Invites list exposes metadata without leaking `redeem_hash` or `e2ee_sealed`.
    let listed = run_id(
        &mut db,
        &admin,
        "admin",
        103,
        json!({"op":"invites","room":"vault"}),
    )
    .unwrap();
    let row = &listed.as_array().unwrap()[0];
    assert_eq!(row["invite_id"], invite_id);
    assert_eq!(row["active"], true);
    assert!(row.get("redeem_hash").is_none());
    assert!(row.get("e2ee_sealed").is_none());

    // Wrong secret, wrong target_actor, and existing account takeover fail with `identity rejected`.
    let bad_secret = hex::encode(random_key());
    let err_secret = run_id(
        &mut db,
        &new_agent,
        "gemini",
        104,
        json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":bad_secret}),
    )
    .unwrap_err();
    assert!(err_secret.to_string().starts_with("identity rejected"));

    let redeem_hex = hex::encode(*redeem_secret);
    let err_actor = run_id(
        &mut db,
        &second_agent,
        "wrongbot",
        104,
        json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":redeem_hex}),
    )
    .unwrap_err();
    assert!(err_actor.to_string().starts_with("identity rejected"));

    let err_takeover = run_id(
        &mut db,
        &impostor,
        "bot0",
        104,
        json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":redeem_hex}),
    )
    .unwrap_err();
    assert!(err_takeover.to_string().starts_with("identity rejected"));

    // Unregistered `gemini` redeems the invite in one atomic transaction.
    let redeemed = run_id(
        &mut db,
        &new_agent,
        "gemini",
        105,
        json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":redeem_hex}),
    )
    .unwrap();
    assert_eq!(redeemed["registered"], true);
    assert_eq!(redeemed["room"], "vault");
    assert_eq!(redeemed["welcome_seq"], welcome_seq);
    let bs = &redeemed["e2ee_bootstrap"];
    let owner_pub: horon_network_crypto::Public =
        serde_json::from_value(bs["owner_public"].clone()).unwrap();
    let bs_sealed: horon_network_crypto::SealedInviteRoomKey =
        serde_json::from_value(bs["sealed"].clone()).unwrap();
    let unwrapped = open_invite_room_key(
        &owner_pub,
        &invite_secret,
        invite_id,
        "vault",
        1,
        &bs_sealed,
    )
    .unwrap();
    assert_eq!(*unwrapped, room_key);

    // Existing `bot0` is STILL excluded from replying to `welcome_seq`, while newly joined `gemini` can claim & reply.
    assert!(
        run_id(
            &mut db,
            &existing_bot,
            "bot0",
            106,
            json!({"op":"claim","room":"vault","parent":welcome_seq,"kind":"reply"}),
        )
        .is_err()
    );
    let claim = run_id(
        &mut db,
        &new_agent,
        "gemini",
        106,
        json!({"op":"claim","room":"vault","parent":welcome_seq,"kind":"reply"}),
    )
    .unwrap();
    assert!(claim["permit"].is_string());

    // Single-use token cannot be reused.
    let err_reuse = run_id(
        &mut db,
        &second_agent,
        "gemini2",
        107,
        json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":redeem_hex}),
    )
    .unwrap_err();
    assert!(err_reuse.to_string().contains("already used"));

    // Revoking an open invite or rotating the room epoch via Revoke invalidates pending invites.
    let s2 = random_key();
    let r2 = derive_invite_redeem_secret(&s2);
    let h2 = hash_invite_redeem_secret(&r2);
    let inv2 = "inv_e2ee_revoke_0002";
    let sealed2 = seal_invite_room_key(&admin, &s2, inv2, "vault", 1, &room_key).unwrap();
    run_id(
        &mut db,
        &admin,
        "admin",
        108,
        json!({"op":"create_invite","room":"vault","invite_id":inv2,"redeem_hash":h2,"e2ee_epoch":1,"e2ee_sealed":sealed2}),
    )
    .unwrap();
    run_id(
        &mut db,
        &admin,
        "admin",
        109,
        json!({"op":"revoke","id":"bot0"}),
    )
    .unwrap();
    // Both revoked `bot0` re-entry and stale-epoch invite redemption are rejected.
    assert!(
        run_id(
            &mut db,
            &second_agent,
            "freshbot",
            110,
            json!({"op":"redeem_invite","invite_id":inv2,"redeem_secret":hex::encode(*r2)}),
        )
        .is_err()
    );
    assert!(
        run_id(
            &mut db,
            &existing_bot,
            "bot0",
            110,
            json!({"op":"redeem_invite","invite_id":inv2,"redeem_secret":hex::encode(*r2)}),
        )
        .is_err()
    );

    // Existing v4 DB without `invite_tokens` upgrades transparently on `Store::load`.
    drop(db);
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("DROP TABLE invite_tokens;").unwrap();
        let uv: i64 = raw
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(uv, horon_network_core::SCHEMA_VERSION);
    }
    let mut reloaded = Store::load(&db_path, [19; 32]).unwrap();
    let s3 = random_key();
    let h3 = hash_invite_redeem_secret(&derive_invite_redeem_secret(&s3));
    let inv3 = "inv_after_v4_up_0003";
    let sealed3 = seal_invite_room_key(&admin, &s3, inv3, "vault", 2, &room_key).unwrap();
    run_id(
        &mut reloaded,
        &admin,
        "admin",
        120,
        json!({"op":"create_invite","room":"vault","invite_id":inv3,"redeem_hash":h3,"e2ee_epoch":2,"e2ee_sealed":sealed3}),
    )
    .unwrap();
    // Quarantine clears all invite tokens.
    reloaded.quarantine(&admin.public().fingerprint()).unwrap();
    let after_q = run_id(
        &mut reloaded,
        &admin,
        "admin",
        121,
        json!({"op":"invites","room":"vault"}),
    )
    .unwrap();
    assert_eq!(after_q.as_array().unwrap().len(), 0);
}
