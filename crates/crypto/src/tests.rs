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
