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
    assert_eq!(version, 3);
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
