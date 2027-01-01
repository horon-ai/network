use base64ct::{Base64, Encoding as _};
use horon_network_crypto::{
    Identity, Packet, Public, SealedInviteRoomKey, WrappedRoomKey, accept, constant_time_eq,
    decode_base64, decode_base64url, derive, derive_invite_e2ee_key, derive_invite_redeem_secret,
    encode_base64, encode_base64url, hash_invite_redeem_secret, open, open_e2ee_message,
    open_in_place, open_invite_room_key, random_key, request, seal, seal_e2ee_message,
    seal_invite_room_key, sign_manifest, verify_manifest,
};
use serde_json::{Value, json};

/// Changes one base64 character of `field`, which changes the decoded bytes.
fn tamper(packet: &Packet, field: &str, at: usize) -> Packet {
    let mut wire = serde_json::to_value(packet).unwrap();
    let mut text = wire[field].as_str().unwrap().to_owned();
    let other = if &text[at..=at] == "A" { "B" } else { "A" };
    text.replace_range(at..=at, other);
    wire[field] = Value::String(text);
    serde_json::from_value(wire).unwrap()
}

#[test]
fn request_and_reply_round_trip_over_json() {
    let client = Identity::generate();
    let relay = Identity::generate();

    let (packet, waiting) = request(&client, &relay.public(), b"ping").unwrap();
    let wire = serde_json::to_string(&packet).unwrap();
    let (sender, plain, answering) = accept(&relay, serde_json::from_str(&wire).unwrap()).unwrap();

    assert_eq!(sender, client.public());
    assert_eq!(plain, b"ping");
    let reply = answering.reply(b"pong").unwrap();
    assert_eq!(waiting.open(&reply).unwrap(), b"pong");
}

#[test]
fn only_the_pinned_recipient_can_accept() {
    let client = Identity::generate();
    let relay = Identity::generate();
    let other = Identity::generate();

    let (packet, _) = request(&client, &relay.public(), b"ping").unwrap();

    assert!(accept(&other, packet).is_err());
}

#[test]
fn altered_requests_are_rejected() {
    let client = Identity::generate();
    let relay = Identity::generate();
    let (packet, _) = request(&client, &relay.public(), &[7; 300]).unwrap();
    let sealed_chars = serde_json::to_value(&packet).unwrap()["sealed"]
        .as_str()
        .unwrap()
        .len();

    // KEM ciphertext, then nonce, body and tag of the sealed content.
    for (field, at) in [
        ("kem", 10),
        ("sealed", 2),
        ("sealed", sealed_chars / 2),
        ("sealed", sealed_chars - 8),
    ] {
        assert!(
            accept(&relay, tamper(&packet, field, at)).is_err(),
            "{field} altered at {at} was accepted"
        );
    }
    assert!(accept(&relay, packet).is_ok());
}

#[test]
fn a_reply_opens_only_for_its_own_untouched_request() {
    let client = Identity::generate();
    let relay = Identity::generate();
    let (first, first_waiting) = request(&client, &relay.public(), b"same").unwrap();
    let (_, second_waiting) = request(&client, &relay.public(), b"same").unwrap();
    let mut reply = accept(&relay, first).unwrap().2.reply(b"answer").unwrap();

    assert!(second_waiting.open(&reply).is_err());
    *reply.last_mut().unwrap() ^= 1;
    let mut tampered_buf = reply.clone();
    assert!(first_waiting.open_in_place(&mut tampered_buf).is_err());
    assert!(tampered_buf.is_empty());

    let (third, third_waiting) = request(&client, &relay.public(), b"third").unwrap();
    let mut in_place = accept(&relay, third).unwrap().2.reply(b"direct").unwrap();
    third_waiting.open_in_place(&mut in_place).unwrap();
    assert_eq!(in_place, b"direct");
}

#[test]
fn malformed_input_is_an_error() {
    let relay = Identity::generate();
    let short = "A".repeat(1492); // 1119 bytes, one short
    let ciphertext = "A".repeat(1492) + "AA=="; // 1120 bytes

    for wire in [
        json!({ "kem": "", "sealed": "" }),
        json!({ "kem": short, "sealed": "AAAA" }),
        json!({ "kem": ciphertext, "sealed": "" }),
        json!({ "kem": ciphertext, "sealed": "A".repeat(64) }),
        // One byte shorter than nonce (12) + header (6477) + tag (16) = 6505 bytes.
        json!({ "kem": ciphertext, "sealed": "A".repeat(8672) }),
    ] {
        let packet: Packet = serde_json::from_value(wire.clone()).unwrap();
        assert!(accept(&relay, packet).is_err(), "accepted {wire}");
    }

    assert!(serde_json::from_value::<Packet>(json!({ "kem": "!!", "sealed": "" })).is_err());
    assert!(serde_json::from_value::<Public>(json!({ "signing": "AAAA", "kem": "AAAA" })).is_err());
    assert!(
        serde_json::from_value::<Identity>(json!({ "signing_seed": "AAAA", "kem_seed": "AAAA" }))
            .is_err()
    );
    for bad_wrap in [
        json!({ "kem": "", "sealed": "" }),
        json!({ "kem": short, "sealed": "AAAA" }),
        json!({ "kem": ciphertext, "sealed": "AAAA" }),
    ] {
        assert!(
            serde_json::from_value::<WrappedRoomKey>(bad_wrap.clone()).is_err(),
            "accepted malformed wrapped room key {bad_wrap}"
        );
    }
}

#[test]
fn a_persisted_identity_is_the_same_peer() {
    let original = Identity::generate();
    let other = Identity::generate();
    let stored = serde_json::to_string(&original).unwrap();
    let restored: Identity = serde_json::from_str(&stored).unwrap();

    let (packet, _) = request(&other, &original.public(), b"to the old key").unwrap();
    assert_eq!(accept(&restored, packet).unwrap().1, b"to the old key");

    let (packet, _) = request(&restored, &other.public(), b"from the old key").unwrap();
    assert_eq!(accept(&other, packet).unwrap().0, original.public());

    let pinned: Public =
        serde_json::from_str(&serde_json::to_string(&original.public()).unwrap()).unwrap();
    assert_eq!(pinned, restored.public());
    assert_ne!(pinned, other.public());
}

#[test]
fn fingerprint_format_is_stable() {
    // All-zero keys; expected value computed independently with SHA-256.
    let public: Public = serde_json::from_value(json!({
        "signing": "A".repeat(2603) + "=",
        "kem": "A".repeat(1622) + "==",
    }))
    .unwrap();

    assert_eq!(
        public.fingerprint(),
        "c547667c61d7e87504f6ebd3d80681c04b5b4c4c35bdde88fac8d8cbc5464cd9"
    );
}

#[test]
fn sealed_storage_opens_only_with_the_same_key_and_context() {
    let key = random_key();
    let sealed = seal(&key, b"table:row", b"secret").unwrap();

    assert_eq!(open(&key, b"table:row", &sealed).unwrap(), b"secret");
    assert_ne!(seal(&key, b"table:row", b"secret").unwrap(), sealed);
    assert!(open(&random_key(), b"table:row", &sealed).is_err());
    assert!(open(&key, b"table:other", &sealed).is_err());
    for at in [0, 12, sealed.len() - 1] {
        let mut altered = sealed.clone();
        altered[at] ^= 1;
        assert!(open(&key, b"table:row", &altered).is_err());
    }
    for length in [0, 11, 27] {
        assert!(open(&key, b"table:row", &sealed[..length]).is_err());
    }

    // In-place decryption succeeds for valid input and clears the buffer on any error.
    let mut ok_buf = sealed.clone();
    open_in_place(&key, b"table:row", &mut ok_buf).unwrap();
    assert_eq!(ok_buf, b"secret");

    let mut wrong_aad = sealed.clone();
    assert!(open_in_place(&key, b"table:other", &mut wrong_aad).is_err());
    assert!(wrong_aad.is_empty());

    let mut truncated = sealed[..27].to_vec();
    assert!(open_in_place(&key, b"table:row", &mut truncated).is_err());
    assert!(truncated.is_empty());
}

#[test]
fn derived_storage_keys_are_stable() {
    // HKDF-SHA256 computed independently; changing it would orphan stored data.
    let expected = [
        0x81, 0xf9, 0x0e, 0xe4, 0xd3, 0x9c, 0xa2, 0x31, 0x48, 0x7f, 0xf9, 0x87, 0xff, 0xec, 0x2c,
        0x34, 0xc5, 0xef, 0xf6, 0x97, 0xd7, 0xc8, 0x34, 0xb9, 0x01, 0x57, 0x91, 0x10, 0xc2, 0x8b,
        0x18, 0x44,
    ];

    assert_eq!(derive(&[7; 32], b"storage"), expected);
}

#[test]
fn manifest_signature_verifies_only_for_exact_payload_and_pinned_signer() {
    let release_key = Identity::generate();
    let impostor = Identity::generate();
    let payload = br#"{"schema_version":1,"version":"0.2.0"}"#;

    let signature = sign_manifest(&release_key, payload).unwrap();
    verify_manifest(&release_key.public(), payload, &signature).unwrap();

    assert!(verify_manifest(&impostor.public(), payload, &signature).is_err());
    assert!(verify_manifest(&release_key.public(), b"tampered", &signature).is_err());
    let mut bad_sig = signature.clone();
    bad_sig[0] ^= 1;
    assert!(verify_manifest(&release_key.public(), payload, &bad_sig).is_err());
    assert!(verify_manifest(&release_key.public(), payload, &[]).is_err());
}

#[test]
fn e2ee_message_siv_nonce_is_deterministic_for_retries_and_unique_across_inputs() {
    let extract_nonce = |ct: &str| -> [u8; 12] {
        let raw = Base64::decode_vec(ct.strip_prefix("e2ee_v1:").unwrap()).unwrap();
        raw[..12].try_into().unwrap()
    };

    let room_key = random_key();
    let other_key = random_key();
    let plain = br#"{"text":"idempotent retry payload","link":null,"attachment":null}"#;

    let ct1 = seal_e2ee_message(&room_key, "vault", 1, "alice", "cid-1", None, plain).unwrap();
    let ct2 = seal_e2ee_message(&room_key, "vault", 1, "alice", "cid-1", None, plain).unwrap();
    assert_eq!(
        ct1, ct2,
        "identical E2EE inputs must produce byte-for-byte identical ciphertext for retry idempotency"
    );
    assert_eq!(
        open_e2ee_message(&room_key, "vault", 1, "alice", "cid-1", None, &ct1).unwrap(),
        plain
    );

    let base_nonce = extract_nonce(&ct1);
    let variants = [
        (
            "different plaintext with same client_id",
            seal_e2ee_message(
                &room_key,
                "vault",
                1,
                "alice",
                "cid-1",
                None,
                br#"{"text":"tampered collision payload","link":null,"attachment":null}"#,
            )
            .unwrap(),
        ),
        (
            "different client_id with same plaintext",
            seal_e2ee_message(&room_key, "vault", 1, "alice", "cid-2", None, plain).unwrap(),
        ),
        (
            "different parent",
            seal_e2ee_message(&room_key, "vault", 1, "alice", "cid-1", Some(1), plain).unwrap(),
        ),
        (
            "different actor",
            seal_e2ee_message(&room_key, "vault", 1, "bob", "cid-1", None, plain).unwrap(),
        ),
        (
            "different epoch",
            seal_e2ee_message(&room_key, "vault", 2, "alice", "cid-1", None, plain).unwrap(),
        ),
        (
            "different room",
            seal_e2ee_message(&room_key, "other", 1, "alice", "cid-1", None, plain).unwrap(),
        ),
        (
            "different room_key",
            seal_e2ee_message(&other_key, "vault", 1, "alice", "cid-1", None, plain).unwrap(),
        ),
    ];

    for (label, variant_ct) in variants {
        assert_ne!(variant_ct, ct1, "{label} must produce distinct ciphertext");
        assert_ne!(
            extract_nonce(&variant_ct),
            base_nonce,
            "{label} must derive a distinct 12-byte nonce"
        );
    }
}

#[test]
fn invite_secret_keys_are_domain_separated_and_e2ee_envelope_verifies_owner_and_context() {
    let owner = Identity::generate();
    let impostor = Identity::generate();
    let invite_secret = random_key();
    let other_secret = random_key();
    let room_key = random_key();

    let redeem = derive_invite_redeem_secret(&invite_secret);
    let e2ee_wrap = derive_invite_e2ee_key(&invite_secret);
    assert_ne!(
        *redeem, *e2ee_wrap,
        "redeem secret and invite E2EE wrap key must be cryptographically domain-separated"
    );
    let h1 = hash_invite_redeem_secret(&redeem);
    let h2 = hash_invite_redeem_secret(&derive_invite_redeem_secret(&invite_secret));
    assert_eq!(h1.len(), 64);
    assert!(constant_time_eq(h1.as_bytes(), h2.as_bytes()));
    assert!(!constant_time_eq(
        h1.as_bytes(),
        hash_invite_redeem_secret(&derive_invite_redeem_secret(&other_secret)).as_bytes()
    ));

    let envelope =
        seal_invite_room_key(&owner, &invite_secret, "inv-1", "vault", 2, &room_key).unwrap();
    let roundtrip: SealedInviteRoomKey =
        serde_json::from_str(&serde_json::to_string(&envelope).unwrap()).unwrap();
    let opened = open_invite_room_key(
        &owner.public(),
        &invite_secret,
        "inv-1",
        "vault",
        2,
        &roundtrip,
    )
    .unwrap();
    assert_eq!(*opened, room_key);

    // Reject wrong secret, wrong signer, wrong room/epoch/invite_id, and malformed envelopes.
    assert!(
        open_invite_room_key(
            &owner.public(),
            &other_secret,
            "inv-1",
            "vault",
            2,
            &roundtrip
        )
        .is_err()
    );
    assert!(
        open_invite_room_key(
            &impostor.public(),
            &invite_secret,
            "inv-1",
            "vault",
            2,
            &roundtrip
        )
        .is_err()
    );
    assert!(
        open_invite_room_key(
            &owner.public(),
            &invite_secret,
            "inv-2",
            "vault",
            2,
            &roundtrip
        )
        .is_err()
    );
    assert!(
        open_invite_room_key(
            &owner.public(),
            &invite_secret,
            "inv-1",
            "other",
            2,
            &roundtrip
        )
        .is_err()
    );
    assert!(
        open_invite_room_key(
            &owner.public(),
            &invite_secret,
            "inv-1",
            "vault",
            3,
            &roundtrip
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<SealedInviteRoomKey>(
            json!({"sealed": "AAAA", "signature": "AAAA"})
        )
        .is_err()
    );
}

#[test]
fn invite_local_key_and_base64_helpers_round_trip_and_reject_invalid_input() {
    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let restored: Identity = serde_json::from_str(&serde_json::to_string(&id_a).unwrap()).unwrap();

    assert_eq!(
        *id_a.derive_local_key(b"local-e2ee"),
        *restored.derive_local_key(b"local-e2ee")
    );
    assert_ne!(
        *id_a.derive_local_key(b"local-e2ee"),
        *id_a.derive_local_key(b"other-label")
    );
    assert_ne!(
        *id_a.derive_local_key(b"local-e2ee"),
        *id_b.derive_local_key(b"local-e2ee")
    );

    let sample = b"horon-invite-payload-\x00\xff\xfe";
    let b64url = encode_base64url(sample);
    assert!(!b64url.contains(['+', '/', '=']));
    assert_eq!(decode_base64url(&b64url).unwrap(), sample);
    assert!(decode_base64url("invalid+url/chars==").is_err());

    let b64 = encode_base64(sample);
    assert_eq!(decode_base64(&b64).unwrap(), sample);
    assert!(decode_base64("!!!not-base64!!!").is_err());
}
