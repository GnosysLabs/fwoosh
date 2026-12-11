//! Post-quantum layer.
//!
//! Everything Fwoosh publishes goes through a public relay, so an attacker can
//! record it today and attack the key exchange later with a quantum computer.
//! X25519 (HPKE) and SPAKE2 do not survive that; the symmetric layer
//! (XChaCha20-Poly1305, SHA-256, HMAC) does.
//!
//! ML-KEM keys and ciphertexts are over a kilobyte each, which doesn't fit in
//! per-clip key wraps or roster entries under the relay's message-size limit.
//! So ML-KEM-768 (FIPS 203) is used exactly once per device, inside the
//! link-code exchange (see `link.rs`), and everything after that is protected
//! by symmetric secrets that descend from it:
//!
//! ```text
//! link code:   SPAKE2 key + ML-KEM-768 shared secret -> offer key
//!              offer key encrypts the single-use invitation secret
//! pairing:     HPKE PSK mode, psk = f(invitation secret)
//!              the grant carries the device's pairwise key + topic secret
//! clips:       HPKE PSK mode, psk = topic secret
//! revocation:  new topic => new topic secret, delivered to each remaining
//!              device under its pairwise key (never under the old secret)
//! ```
//!
//! In HPKE's PSK mode (RFC 9180 §5.1.2) the key schedule mixes the PSK with
//! the X25519 shared secret, so an attacker has to break both. The scheme is
//! hybrid throughout: it is never weaker than the classical one it replaces.
//!
//! The group admin holds one random 32-byte master per group and derives
//! every other secret from it, so it can always re-issue a key on request:
//!
//! - `topic_secret(master, topic)`: shared by all current members;
//! - `pairwise_key(master, device)`: shared by the admin and one device.
//!
//! SECURITY: nothing in this module logs key material.

use crate::crypto::Ed25519PubKey;
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, KeyInit, Mac};
use ml_kem::{
    array::Array,
    kem::{Decapsulate, KeyExport},
    DecapsulationKey768, EncapsulationKey768,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// ML-KEM-768 encapsulation (public) key length.
pub const KEM_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const KEM_CT_LEN: usize = 1088;

const TOPIC_SECRET_DOMAIN: &[u8] = b"Fwoosh pq v1\0topic-secret\0";
const PAIRWISE_DOMAIN: &[u8] = b"Fwoosh pq v1\0pairwise\0";
const REKEY_KEY_DOMAIN: &[u8] = b"Fwoosh pq v1\0rekey-key";
const REKEY_AAD_DOMAIN: &[u8] = b"Fwoosh pq v1\0rekey\0";
const PAIRING_PSK_DOMAIN: &[u8] = b"Fwoosh pairing v3\0psk";

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    bytes
}

/// HMAC-SHA256 over the concatenation of `parts`. Callers pass a fixed
/// domain string first and length-prefix anything of variable length.
fn prf(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("hmac accepts any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------
//  ML-KEM-768
// ---------------------------------------------------------------------------

/// An ephemeral ML-KEM-768 keypair. Lives only in memory for one link-code
/// exchange; `ml-kem` wipes the decapsulation key when it is dropped.
pub struct KemKeypair {
    dk: DecapsulationKey768,
}

impl KemKeypair {
    /// Fresh keypair from the OS CSPRNG. Randomness is drawn as bytes (rand
    /// 0.9) and fed to the seed constructor, which sidesteps the rand_core
    /// version split between this crate's dependencies.
    pub fn generate() -> Self {
        let mut seed = random_bytes::<64>();
        let dk = DecapsulationKey768::from_seed(Array::from(seed));
        seed.fill(0);
        Self { dk }
    }

    /// The encoded encapsulation key to send to the peer.
    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.dk.encapsulation_key().to_bytes().to_vec()
    }

    /// Recover the shared secret. `None` only for a wrong-length ciphertext:
    /// a well-formed but invalid one decapsulates to an unrelated secret
    /// (ML-KEM implicit rejection), which the caller's AEAD then rejects.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<[u8; 32]> {
        if ciphertext.len() != KEM_CT_LEN {
            return None;
        }
        self.dk.decapsulate_slice(ciphertext).ok().map(Into::into)
    }
}

/// Encapsulate to a peer's encoded key. Returns `(ciphertext, shared secret)`,
/// or `None` if the key is malformed.
pub fn kem_encapsulate(encapsulation_key: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if encapsulation_key.len() != KEM_EK_LEN {
        return None;
    }
    let encoded = Array::try_from(encapsulation_key).ok()?;
    let ek = EncapsulationKey768::new(&encoded).ok()?;
    let mut m = random_bytes::<32>();
    let (ciphertext, shared) = ek.encapsulate_deterministic(&Array::from(m));
    m.fill(0);
    Some((ciphertext.to_vec(), shared.into()))
}

// ---------------------------------------------------------------------------
//  Group key hierarchy
// ---------------------------------------------------------------------------

/// A fresh group master. Generated once by the admin when a group is created
/// and never sent anywhere.
pub fn new_master() -> [u8; 32] {
    random_bytes()
}

/// The secret every current member mixes into clip key wraps on `topic`.
/// A removed device never learns the secret of the topic that replaces the
/// one it was removed from.
pub fn topic_secret(master: &[u8; 32], topic: &str) -> [u8; 32] {
    prf(master, &[TOPIC_SECRET_DOMAIN, topic.as_bytes()])
}

/// The key shared by the admin and one member device.
pub fn pairwise_key(master: &[u8; 32], device: &Ed25519PubKey) -> [u8; 32] {
    prf(master, &[PAIRWISE_DOMAIN, &device.0])
}

/// HPKE PSK for the pairing join request and roster grant. The invitation
/// secret is single-use and reaches the joining device inside the hybrid
/// link-code exchange, so only the admin and that device know it.
pub fn pairing_psk(invitation_secret: &[u8; 32]) -> [u8; 32] {
    prf(invitation_secret, &[PAIRING_PSK_DOMAIN])
}

/// A topic secret encrypted for one device under its pairwise key.
#[derive(Clone, Serialize, Deserialize)]
pub struct RekeyWrap {
    pub recipient_id: Ed25519PubKey,
    pub nonce: [u8; 24],
    pub ct: Vec<u8>,
}

fn rekey_aad(admin: &Ed25519PubKey, recipient: &Ed25519PubKey, topic: &str) -> Vec<u8> {
    let mut aad = REKEY_AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&admin.0);
    aad.extend_from_slice(&recipient.0);
    aad.extend_from_slice(topic.as_bytes());
    aad
}

fn rekey_cipher(pairwise: &[u8; 32]) -> XChaCha20Poly1305 {
    let mut key = prf(pairwise, &[REKEY_KEY_DOMAIN]);
    let cipher = XChaCha20Poly1305::new(&key.into());
    key.fill(0);
    cipher
}

/// Admin: wrap `topic`'s secret for `recipient`.
pub fn seal_rekey(
    pairwise: &[u8; 32],
    admin: &Ed25519PubKey,
    recipient: &Ed25519PubKey,
    topic: &str,
    secret: &[u8; 32],
) -> RekeyWrap {
    let nonce = random_bytes::<24>();
    let aad = rekey_aad(admin, recipient, topic);
    let ct = rekey_cipher(pairwise)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .expect("rekey wrap encrypts");
    RekeyWrap {
        recipient_id: recipient.clone(),
        nonce,
        ct,
    }
}

/// Member: unwrap a topic secret. Succeeds only for a wrap the admin made
/// for this device and this topic, which is what authenticates it: nobody
/// else holds the pairwise key.
pub fn open_rekey(
    pairwise: &[u8; 32],
    admin: &Ed25519PubKey,
    me: &Ed25519PubKey,
    topic: &str,
    wrap: &RekeyWrap,
) -> Option<[u8; 32]> {
    if &wrap.recipient_id != me {
        return None;
    }
    let aad = rekey_aad(admin, me, topic);
    let secret = rekey_cipher(pairwise)
        .decrypt(
            &XNonce::from(wrap.nonce),
            Payload {
                msg: &wrap.ct,
                aad: &aad,
            },
        )
        .ok()?;
    secret.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKeypairs;

    #[test]
    fn kem_roundtrips_with_standard_sizes() {
        let keypair = KemKeypair::generate();
        let ek = keypair.encapsulation_key();
        assert_eq!(ek.len(), KEM_EK_LEN);
        let (ct, sent) = kem_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), KEM_CT_LEN);
        assert_eq!(keypair.decapsulate(&ct), Some(sent));
    }

    #[test]
    fn kem_encapsulation_is_randomized() {
        let keypair = KemKeypair::generate();
        let ek = keypair.encapsulation_key();
        let (ct_a, ss_a) = kem_encapsulate(&ek).unwrap();
        let (ct_b, ss_b) = kem_encapsulate(&ek).unwrap();
        assert_ne!(ct_a, ct_b);
        assert_ne!(ss_a, ss_b);
    }

    #[test]
    fn kem_rejects_malformed_input() {
        let keypair = KemKeypair::generate();
        assert!(kem_encapsulate(&[0u8; 10]).is_none());
        // Coefficients above the modulus fail FIPS 203's key check.
        assert!(kem_encapsulate(&[0xff; KEM_EK_LEN]).is_none());
        assert!(keypair.decapsulate(&[0u8; 10]).is_none());
    }

    #[test]
    fn tampered_ciphertext_yields_a_different_secret() {
        let keypair = KemKeypair::generate();
        let (mut ct, sent) = kem_encapsulate(&keypair.encapsulation_key()).unwrap();
        ct[0] ^= 1;
        assert_ne!(keypair.decapsulate(&ct), Some(sent));
    }

    #[test]
    fn another_keypair_cannot_decapsulate() {
        let alice = KemKeypair::generate();
        let eve = KemKeypair::generate();
        let (ct, sent) = kem_encapsulate(&alice.encapsulation_key()).unwrap();
        assert_ne!(eve.decapsulate(&ct), Some(sent));
    }

    #[test]
    fn derived_secrets_are_separated() {
        let master = new_master();
        let device = DeviceKeypairs::generate().signing_pub;
        let other = DeviceKeypairs::generate().signing_pub;
        assert_eq!(topic_secret(&master, "t1"), topic_secret(&master, "t1"));
        assert_ne!(topic_secret(&master, "t1"), topic_secret(&master, "t2"));
        assert_ne!(
            pairwise_key(&master, &device),
            pairwise_key(&master, &other)
        );
        assert_ne!(topic_secret(&master, "t1"), pairwise_key(&master, &device));
        assert_ne!(
            topic_secret(&master, "t1"),
            topic_secret(&new_master(), "t1")
        );
        assert_ne!(pairing_psk(&master), master);
    }

    #[test]
    fn rekey_wrap_roundtrips_and_is_bound_to_its_context() {
        let master = new_master();
        let admin = DeviceKeypairs::generate().signing_pub;
        let member = DeviceKeypairs::generate().signing_pub;
        let other = DeviceKeypairs::generate().signing_pub;
        let pairwise = pairwise_key(&master, &member);
        let secret = topic_secret(&master, "new-topic");
        let wrap = seal_rekey(&pairwise, &admin, &member, "new-topic", &secret);

        assert_eq!(
            open_rekey(&pairwise, &admin, &member, "new-topic", &wrap),
            Some(secret)
        );
        // Wrong topic, wrong admin, wrong recipient, wrong key.
        assert!(open_rekey(&pairwise, &admin, &member, "old-topic", &wrap).is_none());
        assert!(open_rekey(&pairwise, &other, &member, "new-topic", &wrap).is_none());
        assert!(open_rekey(&pairwise, &admin, &other, "new-topic", &wrap).is_none());
        let other_pairwise = pairwise_key(&master, &other);
        assert!(open_rekey(&other_pairwise, &admin, &member, "new-topic", &wrap).is_none());

        let mut tampered = wrap.clone();
        tampered.ct[0] ^= 1;
        assert!(open_rekey(&pairwise, &admin, &member, "new-topic", &tampered).is_none());
    }

    #[test]
    fn a_removed_device_cannot_open_other_devices_rekeys() {
        // The removed device knows its own pairwise key and the old topic
        // secret, which is everything it ever held.
        let master = new_master();
        let admin = DeviceKeypairs::generate().signing_pub;
        let removed = DeviceKeypairs::generate().signing_pub;
        let remaining = DeviceKeypairs::generate().signing_pub;
        let removed_pairwise = pairwise_key(&master, &removed);
        let old_secret = topic_secret(&master, "old-topic");

        let new_secret = topic_secret(&master, "new-topic");
        let wrap = seal_rekey(
            &pairwise_key(&master, &remaining),
            &admin,
            &remaining,
            "new-topic",
            &new_secret,
        );
        let mut as_removed = wrap.clone();
        as_removed.recipient_id = removed.clone();
        assert!(open_rekey(
            &removed_pairwise,
            &admin,
            &removed,
            "new-topic",
            &as_removed
        )
        .is_none());
        assert!(open_rekey(&old_secret, &admin, &remaining, "new-topic", &wrap).is_none());
    }
}
