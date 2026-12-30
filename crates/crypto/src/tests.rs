//! Forgeries that need a hostile peer and so cannot be built from the public API.

use super::*;

#[test]
fn claiming_another_identity_is_rejected() {
    let alice = Identity::generate();
    let relay = Identity::generate();
    let Identity { signing, kem, .. } = Identity::generate();
    let impostor = Identity {
        signing,
        kem,
        public: alice.public(),
    };

    let (packet, _) = request(&impostor, &relay.public(), b"as alice").unwrap();

    assert!(accept(&relay, packet).is_err());
}

#[test]
fn recipient_cannot_forward_a_request_to_another_recipient() {
    let alice = Identity::generate();
    let first = Identity::generate();
    let second = Identity::generate();
    let (packet, _) = request(&alice, &first.public(), b"for the first relay only").unwrap();

    // The first recipient recovers the signed content and encrypts it anew.
    let ciphertext = Ciphertext::try_from(packet.kem.as_slice()).unwrap();
    let shared = first.kem.try_decapsulate(&ciphertext).unwrap();
    let mut content = packet.sealed;
    let key = request_key(&shared, &first.public, &packet.kem);
    open_in_place(&key, &[], &mut content).unwrap();

    let (kem, shared) = second.public.kem.encapsulate();
    let key = request_key(&shared, &second.public, &kem);
    let forwarded = Packet {
        kem: kem.to_vec(),
        sealed: seal(&key, &[], &content).unwrap(),
    };

    assert!(accept(&second, forwarded).is_err());
}

#[test]
fn wrapped_room_key_binds_room_epoch_recipient_and_domain() {
    let owner = Identity::generate();
    let alice = Identity::generate();
    let mallory = Identity::generate();
    let room_key = random_key();

    let wrapped = wrap_room_key(&owner, &alice.public(), "vault", 1, &room_key).unwrap();
    let (sender, unwrapped) = unwrap_room_key(&alice, "vault", 1, &wrapped).unwrap();
    assert_eq!(sender, owner.public());
    assert_eq!(*unwrapped, room_key);

    // Wrong room, wrong epoch, wrong recipient, or cross-protocol replay into `accept` all fail.
    assert!(unwrap_room_key(&alice, "other", 1, &wrapped).is_err());
    assert!(unwrap_room_key(&alice, "vault", 2, &wrapped).is_err());
    assert!(unwrap_room_key(&mallory, "vault", 1, &wrapped).is_err());
    let cross_protocol = Packet {
        kem: wrapped.kem.clone(),
        sealed: wrapped.sealed.clone(),
    };
    assert!(accept(&alice, cross_protocol).is_err());
}

#[test]
fn e2ee_message_authenticates_metadata_and_rejects_tampering() {
    let room_key = random_key();
    let ct = seal_e2ee_message(
        &room_key,
        "vault",
        1,
        "alice",
        "msg-1",
        None,
        br#"{"text":"secret"}"#,
    )
    .unwrap();
    assert!(ct.starts_with("e2ee_v1:"));
    let plain = open_e2ee_message(&room_key, "vault", 1, "alice", "msg-1", None, &ct).unwrap();
    assert_eq!(plain, br#"{"text":"secret"}"#);

    // Swapping any authenticated metadata or key must fail decryption.
    assert!(open_e2ee_message(&room_key, "other", 1, "alice", "msg-1", None, &ct).is_err());
    assert!(open_e2ee_message(&room_key, "vault", 2, "alice", "msg-1", None, &ct).is_err());
    assert!(open_e2ee_message(&room_key, "vault", 1, "bob", "msg-1", None, &ct).is_err());
    assert!(open_e2ee_message(&room_key, "vault", 1, "alice", "msg-2", None, &ct).is_err());
    assert!(open_e2ee_message(&room_key, "vault", 1, "alice", "msg-1", Some(1), &ct).is_err());
    assert!(open_e2ee_message(&random_key(), "vault", 1, "alice", "msg-1", None, &ct).is_err());

    // Wire-compatibility invariant: multi-info HKDF matches canonical single-slice derive,
    // and oversized metadata falls back to heap AAD cleanly.
    assert_eq!(
        *e2ee_message_key(&room_key, "vault", 42),
        derive(&room_key, b"horon/e2ee/v1/msg/vault/42")
    );
    let long_room = "r".repeat(400);
    let long_ct =
        seal_e2ee_message(&room_key, &long_room, 7, "alice", "id-1", Some(3), b"hi").unwrap();
    assert_eq!(
        open_e2ee_message(&room_key, &long_room, 7, "alice", "id-1", Some(3), &long_ct).unwrap(),
        b"hi"
    );
}

#[test]
fn session_derived_keys_match_across_peers_and_separate_domains() {
    let alice = Identity::generate();
    let relay = Identity::generate();
    let (packet, client_session) = request(&alice, &relay.public(), b"rooms").unwrap();
    let (_sender, _plain, server_session) = accept(&relay, packet).unwrap();

    let client_push = client_session.derive_key(b"horon-network/v1/events-push");
    let server_push = server_session.derive_key(b"horon-network/v1/events-push");
    let other_domain = server_session.derive_key(b"horon-network/v1/other");

    assert_eq!(*client_push, *server_push);
    assert_ne!(*client_push, *other_domain);

    // Reply encryption still succeeds independently of derived subkeys.
    let sealed_reply = server_session.reply(b"ok").unwrap();
    assert_eq!(client_session.open(&sealed_reply).unwrap(), b"ok");
}
