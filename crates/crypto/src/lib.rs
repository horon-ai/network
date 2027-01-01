//! Identities, one-round sealed request/reply and storage encryption.
//!
//! # Protocol
//!
//! An [`Identity`] is an ML-DSA-65 signing key plus an X-Wing (ML-KEM-768 +
//! X25519, draft-06) decapsulation key. Its [`Public`] half is what peers pin,
//! usually by comparing [`Public::fingerprint`].
//!
//! 1. [`request`] encapsulates to the pinned recipient, signs the message with
//!    the sender's ML-DSA key and encrypts sender identity, signature and
//!    message together.
//! 2. [`accept`] decrypts, verifies the signature and returns the sender's
//!    [`Public`], the message and a [`Session`].
//! 3. [`Session::reply`] encrypts one answer that only the [`Session`] returned
//!    by the originating [`request`] can [`Session::open`].
//!
//! # Guarantees
//!
//! - The message and the sender identity are hidden from anyone who does not
//!   hold the recipient's decapsulation key.
//! - An accepted request was signed by the returned identity for this very
//!   recipient and this very encapsulation, so neither an observer nor the
//!   recipient can retarget it to a third party.
//! - A reply that opens was produced by a holder of the pinned recipient's
//!   decapsulation key in answer to exactly that request. The reply is not
//!   signed, so it proves nothing to third parties.
//! - Request and reply use independent keys derived with HKDF-SHA256.
//!
//! # Limits
//!
//! - **Replay:** [`accept`] is stateless and accepts the same packet again.
//!   Callers must check the sender against their allow list and put a timestamp
//!   and a persistently recorded unique nonce inside `plain`.
//! - **No forward secrecy:** whoever obtains the recipient's secret key can
//!   decrypt recorded requests and replies.
//! - **No size limit:** bound the encoded [`Packet`] at the transport before
//!   parsing it. [`accept`] decapsulates and decrypts before it can know who
//!   sent a packet, so unauthenticated traffic needs rate limiting.
//! - Lengths are not padded.
//! - [`seal`] uses random 96-bit nonces; rotate a key well before 2^32 messages.
//! - Secret keys are zeroized on drop on a best-effort basis. Serialized
//!   identities are **plaintext secrets**; serializer buffers are not wiped.
//!   Store them with restrictive permissions or wrap them with [`seal`].
//! - The underlying RustCrypto crates have not all been independently audited,
//!   and the combined protocol has not been audited.
//!
//! # Formats
//!
//! JSON values are objects whose byte fields are padded standard base64.
//!
//! | Type | Fields (decoded length in bytes) |
//! |---|---|
//! | [`Identity`] | `signing_seed` (32), `kem_seed` (32) |
//! | [`Public`] | `signing` (1952), `kem` (1216) |
//! | [`Packet`] | `kem` (1120), `sealed` (6505 + message) |
//!
//! Sealed bytes ([`seal`], [`Session::reply`], `Packet.sealed`) are
//! `nonce (12) || ChaCha20-Poly1305 ciphertext || tag (16)`. The decrypted
//! `Packet.sealed` is `Public.signing || Public.kem || signature (3309) ||
//! message`. The signature is ML-DSA-65 with context
//! `horon-network/v1/request` over `recipient fingerprint (32 raw bytes) ||
//! Packet.kem || sender signing key || sender KEM key || message`. The
//! fingerprint is `SHA-256("horon-network/v1/fingerprint" || signing || kem)`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{fmt, sync::Arc};

use anyhow::{Context as _, Result, anyhow, ensure};
use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use chacha20poly1305::{AeadInOut as _, ChaCha20Poly1305, KeyInit as _, Nonce, Tag};
use getrandom::SysRng;
use hkdf::Hkdf;
use ml_dsa::{B32, MlDsa65, Signature, SigningKey, VerifyingKey, signature::digest::Update as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use sha2::{Digest as _, Sha256};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator as _, Encapsulate as _,
    EncapsulationKey, KeyExport as _, TryDecapsulate as _,
};
pub use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

const SIGNATURE_CONTEXT: &[u8] = b"horon-network/v1/request";
const MANIFEST_SIGNATURE_CONTEXT: &[u8] = b"horon-network/v1/release-manifest";
const E2EE_KEY_SIGNATURE_CONTEXT: &[u8] = b"horon-network/v1/e2ee-room-key";
const INVITE_E2EE_SIGNATURE_CONTEXT: &[u8] = b"horon-network/v1/invite-e2ee-key";
const REQUEST_KEY_SALT: &[u8] = b"horon-network/v1/request-key";
const REPLY_KEY_SALT: &[u8] = b"horon-network/v1/reply-key";
const E2EE_KEY_WRAP_SALT: &[u8] = b"horon-network/v1/e2ee-key-wrap";
const E2EE_WRAP_AAD: &[u8] = b"horon-e2ee-wrap-v1";
const INVITE_REDEEM_SECRET_LABEL: &[u8] = b"horon-network/v1/invite-redeem";
const INVITE_REDEEM_HASH_LABEL: &[u8] = b"horon-network/v1/invite-redeem-hash";
const INVITE_E2EE_KEY_LABEL: &[u8] = b"horon-network/v1/invite-e2ee-wrap";
const LOCAL_STORAGE_KEY_SALT: &[u8] = b"horon-network/v1/local-storage";
const E2EE_MSG_PREFIX: &str = "e2ee_v1:";
const E2EE_SIV_NONCE_INFO: &[u8] = b"horon-network-e2ee-v1-siv-nonce\0";
const DERIVE_SALT: &[u8] = b"horon-network/v1/derive";
const FINGERPRINT_LABEL: &[u8] = b"horon-network/v1/fingerprint";

const SIGNING_PUBLIC_LEN: usize = 1952;
const KEM_PUBLIC_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
const SIGNATURE_LEN: usize = 3309;
/// Bytes in front of the message inside a decrypted request.
const HEADER_LEN: usize = SIGNING_PUBLIC_LEN + KEM_PUBLIC_LEN + SIGNATURE_LEN;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MIN_SEALED_PACKET_LEN: usize = NONCE_LEN + HEADER_LEN + TAG_LEN;
const WRAPPED_ROOM_KEY_LEN: usize = NONCE_LEN + HEADER_LEN + 32 + TAG_LEN;
const SEALED_INVITE_ROOM_KEY_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

/// Secret signing and decapsulation keys of one peer.
///
/// Serializes to the two 32-byte seeds, which are secrets in plain text.
pub struct Identity {
    // Expanded keys are large. Keep them off the stack of every async caller.
    signing: Box<SigningKey<MlDsa65>>,
    kem: Box<DecapsulationKeyRejectNonContrib>,
    public: Public,
}

impl Identity {
    /// Creates a new identity from operating system randomness.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot provide randomness.
    #[must_use]
    pub fn generate() -> Self {
        let signing = Zeroizing::new(random_key());
        let kem = Zeroizing::new(random_key());
        Self::from_seeds(&signing, &kem)
    }

    /// Returns the public half to hand to peers.
    #[must_use]
    pub fn public(&self) -> Public {
        self.public.clone()
    }

    /// Derives a deterministic 32-byte key from this identity's private seeds for sealing
    /// local client state at rest (such as bootstrapped E2EE room keys).
    #[must_use]
    pub fn derive_local_key(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut seed_material = Zeroizing::new([0u8; 64]);
        seed_material[..32].copy_from_slice(self.signing.as_seed().as_slice());
        let kem_bytes = Zeroizing::new(self.kem.to_bytes());
        seed_material[32..].copy_from_slice(kem_bytes.as_slice());
        kdf(
            LOCAL_STORAGE_KEY_SALT,
            seed_material.as_slice(),
            &[&self.public.digest, label],
        )
    }

    fn from_seeds(signing: &[u8; 32], kem: &[u8; 32]) -> Self {
        let signing = SigningKey::<MlDsa65>::from_seed(<&B32>::from(signing));
        let kem = DecapsulationKeyRejectNonContrib::new(kem.into());
        let public = Public::new(signing.as_ref().clone(), kem.encapsulation_key().clone());
        Self {
            signing: Box::new(signing),
            kem: Box::new(kem),
            public,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct IdentityWire {
    #[serde(with = "secret_base64_bytes")]
    signing_seed: Zeroizing<Vec<u8>>,
    #[serde(with = "secret_base64_bytes")]
    kem_seed: Zeroizing<Vec<u8>>,
}

impl Serialize for Identity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let kem = Zeroizing::new(self.kem.to_bytes());
        IdentityWire {
            signing_seed: Zeroizing::new(self.signing.as_seed().to_vec()),
            kem_seed: Zeroizing::new(kem.to_vec()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Identity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = IdentityWire::deserialize(deserializer)?;
        let seed = |bytes: &[u8]| -> Result<Zeroizing<[u8; 32]>, D::Error> {
            <[u8; 32]>::try_from(bytes)
                .map(Zeroizing::new)
                .map_err(|_| D::Error::custom("identity seeds must be 32 bytes"))
        };
        Ok(Self::from_seeds(
            &*seed(&wire.signing_seed)?,
            &*seed(&wire.kem_seed)?,
        ))
    }
}

struct EncodedPublic {
    signing: Box<[u8]>,
    kem: Box<[u8]>,
    fingerprint: String,
}

/// Public verification and encapsulation keys of one peer.
#[derive(Clone, Deserialize)]
#[serde(try_from = "PublicWire")]
pub struct Public {
    signing: Arc<VerifyingKey<MlDsa65>>,
    kem: Arc<EncapsulationKey>,
    encoded: Arc<EncodedPublic>,
    digest: [u8; 32],
}

impl Public {
    /// Lowercase hex SHA-256 over both public keys, stable across processes and
    /// releases of protocol version 1.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.encoded.fingerprint.clone()
    }

    fn new(signing: VerifyingKey<MlDsa65>, kem: EncapsulationKey) -> Self {
        let signing_bytes: Box<[u8]> = signing.encode().to_vec().into_boxed_slice();
        let kem_bytes: Box<[u8]> = kem.to_bytes().to_vec().into_boxed_slice();
        Self::from_parts(signing, kem, signing_bytes, kem_bytes)
    }

    fn from_parts(
        signing: VerifyingKey<MlDsa65>,
        kem: EncapsulationKey,
        signing_bytes: Box<[u8]>,
        kem_bytes: Box<[u8]>,
    ) -> Self {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(FINGERPRINT_LABEL)
            .chain_update(&signing_bytes)
            .chain_update(&kem_bytes)
            .finalize()
            .into();
        let fingerprint = hex_digest(&digest);
        Self {
            signing: Arc::new(signing),
            kem: Arc::new(kem),
            encoded: Arc::new(EncodedPublic {
                signing: signing_bytes,
                kem: kem_bytes,
                fingerprint,
            }),
            digest,
        }
    }

    fn from_bytes(signing: &[u8], kem: &[u8]) -> Result<Self> {
        let verifying = VerifyingKey::<MlDsa65>::new_from_slice(signing)
            .map_err(|_| anyhow!("signing key must be {SIGNING_PUBLIC_LEN} bytes"))?;
        let encap =
            EncapsulationKey::try_from(kem).map_err(|_| anyhow!("invalid KEM public key"))?;
        Ok(Self::from_parts(
            verifying,
            encap,
            signing.into(),
            kem.into(),
        ))
    }
}

impl PartialEq for Public {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl Eq for Public {}

impl fmt::Debug for Public {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Public")
            .field(&self.encoded.fingerprint)
            .finish()
    }
}

#[derive(Deserialize)]
struct PublicWire {
    #[serde(with = "base64_bytes")]
    signing: Vec<u8>,
    #[serde(with = "base64_bytes")]
    kem: Vec<u8>,
}

#[derive(Serialize)]
struct PublicWireRef<'a> {
    #[serde(with = "base64_bytes")]
    signing: &'a [u8],
    #[serde(with = "base64_bytes")]
    kem: &'a [u8],
}

impl Serialize for Public {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PublicWireRef {
            signing: &self.encoded.signing,
            kem: &self.encoded.kem,
        }
        .serialize(serializer)
    }
}

impl TryFrom<PublicWire> for Public {
    type Error = anyhow::Error;

    fn try_from(wire: PublicWire) -> Result<Self> {
        let verifying = VerifyingKey::<MlDsa65>::new_from_slice(&wire.signing)
            .map_err(|_| anyhow!("signing key must be {SIGNING_PUBLIC_LEN} bytes"))?;
        let encap = EncapsulationKey::try_from(wire.kem.as_slice())
            .map_err(|_| anyhow!("invalid KEM public key"))?;
        Ok(Self::from_parts(
            verifying,
            encap,
            wire.signing.into_boxed_slice(),
            wire.kem.into_boxed_slice(),
        ))
    }
}

/// One encrypted and signed request as sent over the wire.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Packet {
    #[serde(with = "base64_bytes")]
    kem: Vec<u8>,
    #[serde(with = "base64_bytes")]
    sealed: Vec<u8>,
}

/// An ML-DSA-65 signed, X-Wing encapsulated 32-byte E2EE room epoch key bound to
/// a specific `(room, epoch, recipient)` tuple so the relay cannot read or retarget it.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "WrappedRoomKeyWire")]
pub struct WrappedRoomKey {
    kem: Vec<u8>,
    sealed: Vec<u8>,
}

#[derive(Deserialize)]
struct WrappedRoomKeyWire {
    #[serde(with = "base64_bytes")]
    kem: Vec<u8>,
    #[serde(with = "base64_bytes")]
    sealed: Vec<u8>,
}

#[derive(Serialize)]
struct WrappedRoomKeyWireRef<'a> {
    #[serde(with = "base64_bytes")]
    kem: &'a [u8],
    #[serde(with = "base64_bytes")]
    sealed: &'a [u8],
}

impl Serialize for WrappedRoomKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WrappedRoomKeyWireRef {
            kem: &self.kem,
            sealed: &self.sealed,
        }
        .serialize(serializer)
    }
}

impl TryFrom<WrappedRoomKeyWire> for WrappedRoomKey {
    type Error = anyhow::Error;

    fn try_from(wire: WrappedRoomKeyWire) -> Result<Self> {
        let _ =
            Ciphertext::try_from(wire.kem.as_slice()).context("invalid KEM ciphertext length")?;
        ensure!(
            wire.sealed.len() == WRAPPED_ROOM_KEY_LEN,
            "wrapped room key has invalid length"
        );
        Ok(Self {
            kem: wire.kem,
            sealed: wire.sealed,
        })
    }
}

/// An ML-DSA-65 signed, invite-secret-AEAD-sealed 32-byte E2EE room epoch key stored on
/// a single-use invite ticket so an invitee can decrypt immediately without exposing the
/// room key to the relay.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "SealedInviteRoomKeyWire")]
pub struct SealedInviteRoomKey {
    sealed: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Deserialize)]
struct SealedInviteRoomKeyWire {
    #[serde(with = "base64_bytes")]
    sealed: Vec<u8>,
    #[serde(with = "base64_bytes")]
    signature: Vec<u8>,
}

#[derive(Serialize)]
struct SealedInviteRoomKeyWireRef<'a> {
    #[serde(with = "base64_bytes")]
    sealed: &'a [u8],
    #[serde(with = "base64_bytes")]
    signature: &'a [u8],
}

impl Serialize for SealedInviteRoomKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SealedInviteRoomKeyWireRef {
            sealed: &self.sealed,
            signature: &self.signature,
        }
        .serialize(serializer)
    }
}

impl TryFrom<SealedInviteRoomKeyWire> for SealedInviteRoomKey {
    type Error = anyhow::Error;

    fn try_from(wire: SealedInviteRoomKeyWire) -> Result<Self> {
        ensure!(
            wire.sealed.len() == SEALED_INVITE_ROOM_KEY_LEN,
            "sealed invite room key has invalid length"
        );
        ensure!(
            wire.signature.len() == SIGNATURE_LEN,
            "sealed invite room key signature has invalid length"
        );
        Ok(Self {
            sealed: wire.sealed,
            signature: wire.signature,
        })
    }
}

/// Compares two byte slices in constant time with respect to their contents when lengths match.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Encodes `bytes` using unpadded URL-safe base64 (`[A-Za-z0-9_-]`).
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes unpadded URL-safe base64 (`[A-Za-z0-9_-]`).
pub fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| anyhow!("invalid base64url encoding"))
}

/// Encodes `bytes` using standard padded base64.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// Decodes standard padded base64.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    Base64::decode_vec(input).map_err(|_| anyhow!("invalid base64 encoding"))
}

/// Derives the 32-byte redemption secret sent to the relay when redeeming a one-shot invite.
///
/// Domain-separated from [`derive_invite_e2ee_key`] so revealing the redemption secret to the
/// relay reveals zero bits of the E2EE invite wrap key.
#[must_use]
pub fn derive_invite_redeem_secret(invite_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    kdf(DERIVE_SALT, invite_secret, &[INVITE_REDEEM_SECRET_LABEL])
}

/// Computes the 64-char lowercase hex SHA-256 commitment stored by the relay for an invite's
/// redemption secret.
#[must_use]
pub fn hash_invite_redeem_secret(redeem_secret: &[u8; 32]) -> String {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(INVITE_REDEEM_HASH_LABEL)
        .chain_update(redeem_secret)
        .finalize()
        .into();
    hex_digest(&digest)
}

/// Derives the 32-byte client-only AEAD key used to seal an E2EE room epoch key inside an
/// invite ticket. Never transmitted to the relay.
#[must_use]
pub fn derive_invite_e2ee_key(invite_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    kdf(DERIVE_SALT, invite_secret, &[INVITE_E2EE_KEY_LABEL])
}

fn invite_e2ee_aad(invite_id: &str, room: &str, epoch: i64, owner_fp: &str) -> Vec<u8> {
    format!("horon-invite-e2ee-v1/{invite_id}/{room}/{epoch}/{owner_fp}").into_bytes()
}

fn invite_e2ee_digest(
    owner: &Public,
    invite_id: &str,
    room: &str,
    epoch: i64,
    sealed: &[u8],
) -> Result<ml_dsa::common::array::Array<u8, ml_dsa::common::typenum::U64>> {
    let invite_len = u32::try_from(invite_id.len())
        .context("invite ID too long")?
        .to_be_bytes();
    let room_len = u32::try_from(room.len())
        .context("room name too long")?
        .to_be_bytes();
    let epoch_be = epoch.to_be_bytes();
    owner
        .signing
        .compute_mu(
            |hasher| {
                for part in [
                    &owner.digest[..],
                    &invite_len,
                    invite_id.as_bytes(),
                    &room_len,
                    room.as_bytes(),
                    &epoch_be,
                    sealed,
                ] {
                    hasher.update(part);
                }
                Ok(())
            },
            INVITE_E2EE_SIGNATURE_CONTEXT,
        )
        .map_err(|_| anyhow!("cannot hash invite E2EE room key"))
}

/// Seals a 32-byte E2EE room epoch key under the invite's client-only HKDF key and signs
/// the ciphertext with the room owner's ML-DSA-65 key.
pub fn seal_invite_room_key(
    owner: &Identity,
    invite_secret: &[u8; 32],
    invite_id: &str,
    room: &str,
    epoch: i64,
    room_key: &[u8; 32],
) -> Result<SealedInviteRoomKey> {
    let wrap_key = derive_invite_e2ee_key(invite_secret);
    let aad = invite_e2ee_aad(invite_id, room, epoch, &owner.public.encoded.fingerprint);
    let sealed = seal(&wrap_key, &aad, room_key)?;
    let mu = invite_e2ee_digest(&owner.public, invite_id, room, epoch, &sealed)?;
    let signature = owner
        .signing
        .expanded_key()
        .sign_mu_randomized(&mu, &mut SysRng)
        .map_err(|_| anyhow!("signing invite room key failed"))?
        .encode()
        .to_vec();
    Ok(SealedInviteRoomKey { sealed, signature })
}

/// Verifies the room owner's ML-DSA-65 signature and decrypts a [`SealedInviteRoomKey`]
/// using the invite's client-only HKDF key.
pub fn open_invite_room_key(
    owner_public: &Public,
    invite_secret: &[u8; 32],
    invite_id: &str,
    room: &str,
    epoch: i64,
    envelope: &SealedInviteRoomKey,
) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        envelope.sealed.len() == SEALED_INVITE_ROOM_KEY_LEN,
        "sealed invite room key has invalid length"
    );
    let signature = Signature::<MlDsa65>::try_from(envelope.signature.as_slice())
        .map_err(|_| anyhow!("invalid invite room key signature"))?;
    let mu = invite_e2ee_digest(owner_public, invite_id, room, epoch, &envelope.sealed)?;
    ensure!(
        owner_public.signing.verify_mu(&mu, &signature),
        "invalid invite room key signature"
    );
    let wrap_key = derive_invite_e2ee_key(invite_secret);
    let aad = invite_e2ee_aad(invite_id, room, epoch, &owner_public.encoded.fingerprint);
    let mut plain = Zeroizing::new(envelope.sealed.clone());
    open_in_place(&wrap_key, &aad, &mut plain)?;
    let key: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("invalid invite room key length"))?;
    Ok(Zeroizing::new(key))
}

/// Key for the single reply that belongs to one request.
pub struct Session {
    reply_key: Zeroizing<[u8; 32]>,
}

impl Session {
    fn from_transcript(shared: &[u8], transcript: &[u8; 32]) -> Self {
        Self {
            reply_key: kdf(REPLY_KEY_SALT, shared, &[transcript]),
        }
    }

    /// Derives an independent 32-byte key from this authenticated request session
    /// for follow-up channel encryption (such as authenticated server-push event frames).
    #[must_use]
    pub fn derive_key(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        kdf(DERIVE_SALT, self.reply_key.as_slice(), &[label])
    }

    /// Encrypts the answer to the accepted request.
    pub fn reply(self, plain: &[u8]) -> Result<Vec<u8>> {
        seal(&self.reply_key, &[], plain)
    }

    /// Decrypts and authenticates the answer to the sent request.
    pub fn open(self, sealed: &[u8]) -> Result<Vec<u8>> {
        open(&self.reply_key, &[], sealed).context("reply does not belong to this request")
    }

    /// Decrypts and authenticates the answer to the sent request in place,
    /// avoiding an extra copy of `buffer`.
    pub fn open_in_place(self, buffer: &mut Vec<u8>) -> Result<()> {
        open_in_place(&self.reply_key, &[], buffer).context("reply does not belong to this request")
    }
}

fn reply_transcript(recipient: &Public, kem: &[u8], sealed: &[u8]) -> [u8; 32] {
    // Every field before `sealed` has a fixed length, so the transcript is unambiguous.
    Sha256::new()
        .chain_update(recipient.digest)
        .chain_update(kem)
        .chain_update(sealed)
        .finalize()
        .into()
}

/// Signs `plain` as `sender` and encrypts it for the pinned `relay` identity.
pub fn request(sender: &Identity, relay: &Public, plain: &[u8]) -> Result<(Packet, Session)> {
    let (kem, shared) = relay.kem.encapsulate();
    let shared = Zeroizing::new(shared);

    let signing = &sender.public.encoded.signing;
    let kem_public = &sender.public.encoded.kem;
    let mu = signed_digest(&sender.public, relay, &kem, signing, kem_public, plain)?;
    let signature = sender
        .signing
        .expanded_key()
        .sign_mu_randomized(&mu, &mut SysRng)
        .map_err(|_| anyhow!("signing failed"))?
        .encode();

    let key = request_key(&shared, relay, &kem);
    let sealed = seal_parts(&key, &[], &[signing, kem_public, &signature, plain])?;
    let transcript = reply_transcript(relay, &kem, &sealed);
    let session = Session::from_transcript(&shared, &transcript);
    let packet = Packet {
        kem: kem.to_vec(),
        sealed,
    };
    Ok((packet, session))
}

/// Decrypts a packet addressed to `relay` and verifies who sent it.
///
/// Returns the authenticated sender, the message and the reply session. The
/// caller still has to authorize the sender and reject replays.
pub fn accept(relay: &Identity, packet: Packet) -> Result<(Public, Vec<u8>, Session)> {
    let Packet { kem, sealed } = packet;
    ensure!(
        sealed.len() >= MIN_SEALED_PACKET_LEN,
        "request is too short"
    );
    let ciphertext =
        Ciphertext::try_from(kem.as_slice()).context("invalid KEM ciphertext length")?;
    let shared = Zeroizing::new(
        relay
            .kem
            .try_decapsulate(&ciphertext)
            .map_err(|_| anyhow!("decapsulation failed"))?,
    );
    let transcript = reply_transcript(&relay.public, &kem, &sealed);

    let key = request_key(&shared, &relay.public, &kem);
    let mut sealed = Zeroizing::new(sealed);
    let body_end = decrypt_in_place_raw(&key, &[], &mut sealed)?;
    let plaintext = &sealed[NONCE_LEN..body_end];
    let (header, plain) = plaintext
        .split_at_checked(HEADER_LEN)
        .context("request is too short")?;
    let (signing, rest) = header.split_at(SIGNING_PUBLIC_LEN);
    let (kem_public, signature) = rest.split_at(KEM_PUBLIC_LEN);

    let sender = Public::from_bytes(signing, kem_public)?;
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow!("invalid sender signature"))?;
    let mu = signed_digest(&sender, &relay.public, &kem, signing, kem_public, plain)?;
    ensure!(
        sender.signing.verify_mu(&mu, &signature),
        "invalid sender signature"
    );

    let session = Session::from_transcript(&shared, &transcript);
    let start = NONCE_LEN + HEADER_LEN;
    let plain_len = body_end - start;
    sealed.copy_within(start..body_end, 0);
    sealed[plain_len..].zeroize();
    sealed.truncate(plain_len);
    Ok((sender, std::mem::take(&mut *sealed), session))
}

/// Encrypts `plain` with `key`, authenticating `aad` without storing it.
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|error| anyhow!("randomness unavailable: {error}"))?;
    seal_with_nonce(key, &nonce, aad, plain)
}

/// Decrypts output of [`seal`], failing if the key, `aad` or any byte differs.
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let mut buffer = sealed.to_vec();
    open_in_place(key, aad, &mut buffer)?;
    Ok(buffer)
}

/// Returns 32 bytes of operating system randomness. The caller should wipe it.
///
/// # Panics
///
/// Panics if the operating system cannot provide randomness.
#[must_use]
pub fn random_key() -> [u8; 32] {
    let mut key = [0; 32];
    getrandom::fill(&mut key).expect("operating system randomness is unavailable");
    key
}

/// Derives an independent subkey of `key` for the purpose named by `label`
/// with HKDF-SHA256. The caller should wipe the result.
#[must_use]
pub fn derive(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    *kdf(DERIVE_SALT, key, &[label])
}

/// Signs canonical release manifest bytes with ML-DSA-65 under a dedicated
/// domain-separated context (`horon-network/v1/release-manifest`).
pub fn sign_manifest(signer: &Identity, payload: &[u8]) -> Result<Vec<u8>> {
    let mu = signer
        .public
        .signing
        .compute_mu(
            |hasher| {
                hasher.update(payload);
                Ok(())
            },
            MANIFEST_SIGNATURE_CONTEXT,
        )
        .map_err(|_| anyhow!("cannot hash manifest"))?;
    let signature = signer
        .signing
        .expanded_key()
        .sign_mu_randomized(&mu, &mut SysRng)
        .map_err(|_| anyhow!("manifest signing failed"))?
        .encode();
    Ok(signature.to_vec())
}

/// Verifies an ML-DSA-65 release manifest signature created by [`sign_manifest`].
pub fn verify_manifest(signer: &Public, payload: &[u8], signature: &[u8]) -> Result<()> {
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow!("invalid manifest signature"))?;
    let mu = signer
        .signing
        .compute_mu(
            |hasher| {
                hasher.update(payload);
                Ok(())
            },
            MANIFEST_SIGNATURE_CONTEXT,
        )
        .map_err(|_| anyhow!("cannot hash manifest"))?;
    ensure!(
        signer.signing.verify_mu(&mu, &signature),
        "invalid manifest signature"
    );
    Ok(())
}

/// Wraps a 32-byte E2EE room epoch key for `recipient` using X-Wing key encapsulation
/// and a domain-separated ML-DSA-65 signature bound to `(room, epoch, recipient)`.
pub fn wrap_room_key(
    sender: &Identity,
    recipient: &Public,
    room: &str,
    epoch: i64,
    room_key: &[u8; 32],
) -> Result<WrappedRoomKey> {
    let room_len = u32::try_from(room.len()).context("room name too long")?;
    let (kem, shared) = recipient.kem.encapsulate();
    let shared = Zeroizing::new(shared);

    let signing = &sender.public.encoded.signing;
    let kem_public = &sender.public.encoded.kem;
    let mu = e2ee_key_digest(
        &sender.public,
        recipient,
        &kem,
        signing,
        kem_public,
        room_len,
        room.as_bytes(),
        epoch,
        room_key,
    )?;
    let signature = sender
        .signing
        .expanded_key()
        .sign_mu_randomized(&mu, &mut SysRng)
        .map_err(|_| anyhow!("signing room key failed"))?
        .encode();

    let wrap_key = e2ee_wrap_key(&shared, recipient, &kem, room.as_bytes(), epoch);
    let sealed = seal_parts(
        &wrap_key,
        E2EE_WRAP_AAD,
        &[signing, kem_public, &signature, room_key],
    )?;
    Ok(WrappedRoomKey {
        kem: kem.to_vec(),
        sealed,
    })
}

/// Unwraps and authenticates a [`WrappedRoomKey`] addressed to `recipient` for `(room, epoch)`.
///
/// Returns the authenticated sender's [`Public`] identity (callers must verify its
/// fingerprint matches the authorized room owner) and the zeroized 32-byte room epoch key.
pub fn unwrap_room_key(
    recipient: &Identity,
    room: &str,
    epoch: i64,
    wrapped: &WrappedRoomKey,
) -> Result<(Public, Zeroizing<[u8; 32]>)> {
    let room_len = u32::try_from(room.len()).context("room name too long")?;
    ensure!(
        wrapped.sealed.len() == WRAPPED_ROOM_KEY_LEN,
        "wrapped room key has invalid length"
    );
    let ciphertext =
        Ciphertext::try_from(wrapped.kem.as_slice()).context("invalid KEM ciphertext length")?;
    let shared = Zeroizing::new(
        recipient
            .kem
            .try_decapsulate(&ciphertext)
            .map_err(|_| anyhow!("decapsulation failed"))?,
    );
    let wrap_key = e2ee_wrap_key(
        &shared,
        &recipient.public,
        &wrapped.kem,
        room.as_bytes(),
        epoch,
    );
    let mut sealed = Zeroizing::new(wrapped.sealed.clone());
    let body_end = decrypt_in_place_raw(&wrap_key, E2EE_WRAP_AAD, &mut sealed)?;
    let plaintext = &sealed[NONCE_LEN..body_end];
    ensure!(
        plaintext.len() == HEADER_LEN + 32,
        "wrapped room key payload length mismatch"
    );
    let (header, key_slice) = plaintext.split_at(HEADER_LEN);
    let (signing, rest) = header.split_at(SIGNING_PUBLIC_LEN);
    let (kem_public, signature) = rest.split_at(KEM_PUBLIC_LEN);

    let sender = Public::from_bytes(signing, kem_public)?;
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow!("invalid room key signature"))?;
    let mu = e2ee_key_digest(
        &sender,
        &recipient.public,
        &wrapped.kem,
        signing,
        kem_public,
        room_len,
        room.as_bytes(),
        epoch,
        key_slice,
    )?;
    ensure!(
        sender.signing.verify_mu(&mu, &signature),
        "invalid room key signature"
    );
    let room_key: [u8; 32] = key_slice
        .try_into()
        .map_err(|_| anyhow!("invalid room key length"))?;
    Ok((sender, Zeroizing::new(room_key)))
}

/// Encrypts a room message payload client-side under `room_key`, binding `(room, epoch, actor,
/// client_id, parent)` in authenticated associated data so the relay cannot read or tamper with it.
///
/// Uses an SIV-style deterministic 96-bit nonce derived via HKDF-SHA256 from the per-epoch
/// message key, authenticated metadata, and SHA-256 of `plain` so idempotent retries with the
/// same `client_id` and payload produce identical ciphertext while distinct payloads or metadata
/// always derive a distinct nonce.
pub fn seal_e2ee_message(
    room_key: &[u8; 32],
    room: &str,
    epoch: i64,
    actor: &str,
    client_id: &str,
    parent: Option<i64>,
    plain: &[u8],
) -> Result<String> {
    let msg_key = e2ee_message_key(room_key, room, epoch);
    let mut aad_stack = [0u8; 320];
    let mut aad_heap = Vec::new();
    let aad = e2ee_message_aad(
        room,
        epoch,
        actor,
        client_id,
        parent,
        &mut aad_stack,
        &mut aad_heap,
    );
    let plain_hash = Sha256::digest(plain);
    let mut nonce = [0u8; NONCE_LEN];
    Hkdf::<Sha256>::new(Some(aad), &*msg_key)
        .expand_multi_info(&[E2EE_SIV_NONCE_INFO, plain_hash.as_slice()], &mut nonce)
        .expect("12 bytes is a valid HKDF-SHA256 output length");
    let sealed = seal_with_nonce(&msg_key, &nonce, aad, plain)?;
    let encoded_len = Base64::encoded_len(&sealed);
    let mut out = vec![0u8; E2EE_MSG_PREFIX.len() + encoded_len];
    out[..E2EE_MSG_PREFIX.len()].copy_from_slice(E2EE_MSG_PREFIX.as_bytes());
    Base64::encode(&sealed, &mut out[E2EE_MSG_PREFIX.len()..])
        .map_err(|_| anyhow!("cannot encode E2EE ciphertext"))?;
    String::from_utf8(out).context("invalid UTF-8 in E2EE ciphertext")
}

/// Decrypts an E2EE room message sealed by [`seal_e2ee_message`], failing if the key,
/// metadata binding, or any ciphertext byte differs.
pub fn open_e2ee_message(
    room_key: &[u8; 32],
    room: &str,
    epoch: i64,
    actor: &str,
    client_id: &str,
    parent: Option<i64>,
    encoded: &str,
) -> Result<Vec<u8>> {
    let b64 = encoded
        .strip_prefix(E2EE_MSG_PREFIX)
        .context("unsupported E2EE ciphertext prefix")?;
    let mut raw = Base64::decode_vec(b64).context("invalid E2EE ciphertext base64")?;
    let msg_key = e2ee_message_key(room_key, room, epoch);
    let mut aad_stack = [0u8; 320];
    let mut aad_heap = Vec::new();
    let aad = e2ee_message_aad(
        room,
        epoch,
        actor,
        client_id,
        parent,
        &mut aad_stack,
        &mut aad_heap,
    );
    open_in_place(&msg_key, aad, &mut raw).context("E2EE message authentication failed")?;
    Ok(raw)
}

fn e2ee_message_key(room_key: &[u8; 32], room: &str, epoch: i64) -> Zeroizing<[u8; 32]> {
    use std::io::Write as _;
    let mut epoch_buf = [0u8; 24];
    let mut cursor = &mut epoch_buf[..];
    let _ = write!(cursor, "{epoch}");
    let len = 24 - cursor.len();
    kdf(
        DERIVE_SALT,
        room_key,
        &[
            b"horon/e2ee/v1/msg/",
            room.as_bytes(),
            b"/",
            &epoch_buf[..len],
        ],
    )
}

fn e2ee_message_aad<'a>(
    room: &str,
    epoch: i64,
    actor: &str,
    client_id: &str,
    parent: Option<i64>,
    stack: &'a mut [u8; 320],
    heap: &'a mut Vec<u8>,
) -> &'a [u8] {
    use std::io::Write as _;
    let mut cursor = &mut stack[..];
    if write!(
        cursor,
        "horon/e2ee/v1/aad/{room}/{epoch}/{actor}/{client_id}/{parent:?}"
    )
    .is_ok()
    {
        let len = 320 - cursor.len();
        return &stack[..len];
    }
    heap.clear();
    let _ = write!(
        heap,
        "horon/e2ee/v1/aad/{room}/{epoch}/{actor}/{client_id}/{parent:?}"
    );
    heap.as_slice()
}

fn e2ee_wrap_key(
    shared: &[u8],
    recipient: &Public,
    kem: &[u8],
    room: &[u8],
    epoch: i64,
) -> Zeroizing<[u8; 32]> {
    let epoch_be = epoch.to_be_bytes();
    kdf(
        E2EE_KEY_WRAP_SALT,
        shared,
        &[&recipient.digest, kem, room, &epoch_be],
    )
}

#[allow(clippy::too_many_arguments)]
fn e2ee_key_digest(
    sender: &Public,
    recipient: &Public,
    kem: &[u8],
    signing: &[u8],
    kem_public: &[u8],
    room_len: u32,
    room: &[u8],
    epoch: i64,
    room_key: &[u8],
) -> Result<ml_dsa::common::array::Array<u8, ml_dsa::common::typenum::U64>> {
    let room_len_be = room_len.to_be_bytes();
    let epoch_be = epoch.to_be_bytes();
    sender
        .signing
        .compute_mu(
            |hasher| {
                for part in [
                    &recipient.digest[..],
                    kem,
                    signing,
                    kem_public,
                    &room_len_be,
                    room,
                    &epoch_be,
                    room_key,
                ] {
                    hasher.update(part);
                }
                Ok(())
            },
            E2EE_KEY_SIGNATURE_CONTEXT,
        )
        .map_err(|_| anyhow!("cannot hash room key wrap"))
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (index, &byte) in bytes.iter().enumerate() {
        out[2 * index] = HEX[(byte >> 4) as usize];
        out[2 * index + 1] = HEX[(byte & 0x0f) as usize];
    }
    String::from_utf8(out.to_vec()).expect("hex bytes are valid UTF-8")
}

fn kdf(salt: &[u8], secret: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), secret)
        .expand_multi_info(info, key.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

fn request_key(shared: &[u8], recipient: &Public, kem: &[u8]) -> Zeroizing<[u8; 32]> {
    kdf(REQUEST_KEY_SALT, shared, &[&recipient.digest, kem])
}

/// The ML-DSA message representative of a request (FIPS 204 external µ), so
/// that the message is hashed without first being copied into one buffer.
fn signed_digest(
    sender: &Public,
    recipient: &Public,
    kem: &[u8],
    signing: &[u8],
    kem_public: &[u8],
    plain: &[u8],
) -> Result<ml_dsa::common::array::Array<u8, ml_dsa::common::typenum::U64>> {
    sender
        .signing
        .compute_mu(
            |hasher| {
                for part in [&recipient.digest[..], kem, signing, kem_public, plain] {
                    hasher.update(part);
                }
                Ok(())
            },
            SIGNATURE_CONTEXT,
        )
        .map_err(|_| anyhow!("cannot hash request"))
}

/// Encrypts `plain` with a caller-supplied 96-bit `nonce` into `nonce || ciphertext || tag`.
fn seal_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>> {
    seal_parts_with_nonce(key, nonce, aad, &[plain])
}

/// Encrypts the concatenation of `parts` into `nonce || ciphertext || tag`.
fn seal_parts(key: &[u8; 32], aad: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|error| anyhow!("randomness unavailable: {error}"))?;
    seal_parts_with_nonce(key, &nonce, aad, parts)
}

fn seal_parts_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    parts: &[&[u8]],
) -> Result<Vec<u8>> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut sealed = Vec::with_capacity(NONCE_LEN + length + TAG_LEN);
    sealed.extend_from_slice(nonce);
    for part in parts {
        sealed.extend_from_slice(part);
    }
    let tag = ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(&Nonce::from(*nonce), aad, (&mut sealed[NONCE_LEN..]).into())
        .map_err(|_| anyhow!("encryption failed"))?;
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Decrypts `nonce || ciphertext || tag` in place and returns the end offset of
/// the plaintext (`NONCE_LEN..end`) without shifting bytes.
fn decrypt_in_place_raw(key: &[u8; 32], aad: &[u8], buffer: &mut [u8]) -> Result<usize> {
    let end = buffer
        .len()
        .checked_sub(TAG_LEN)
        .filter(|end| *end >= NONCE_LEN)
        .context("sealed data is too short")?;
    let (body, tag) = buffer.split_at_mut(end);
    let (nonce, body) = body.split_at_mut(NONCE_LEN);
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(
            <&Nonce>::try_from(&*nonce)?,
            aad,
            body.into(),
            <&Tag>::try_from(&*tag)?,
        )
        .map_err(|_| anyhow!("authentication failed"))?;
    Ok(end)
}

/// Replaces `nonce || ciphertext || tag` in `buffer` with the authenticated plaintext in place.
///
/// Zeroizes and clears `buffer` if the key, `aad`, or any byte differs, and wipes trailing
/// bytes before truncating on success.
pub fn open_in_place(key: &[u8; 32], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
    let end = match decrypt_in_place_raw(key, aad, buffer) {
        Ok(end) => end,
        Err(err) => {
            buffer.as_mut_slice().zeroize();
            buffer.clear();
            return Err(err);
        }
    };
    let plain_len = end - NONCE_LEN;
    buffer.copy_within(NONCE_LEN..end, 0);
    buffer[plain_len..].zeroize();
    buffer.truncate(plain_len);
    Ok(())
}

mod base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(
        bytes: &impl AsRef<[u8]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base64::encode_string(bytes.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Base64Visitor;

        impl serde::de::Visitor<'_> for Base64Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a base64-encoded string")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Vec<u8>, E> {
                Base64::decode_vec(text).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Base64Visitor)
    }
}

mod secret_base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(
        bytes: &impl AsRef<[u8]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        // Zeroized because identity seeds are plaintext secrets.
        serializer.serialize_str(&Zeroizing::new(Base64::encode_string(bytes.as_ref())))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: From<Vec<u8>>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        Base64::decode_vec(&text)
            .map(T::from)
            .map_err(D::Error::custom)
    }
}
