//! One-time link codes.
//!
//! A device that's already in a group shows a short code (`7KQ4-M9XT`). The
//! new device types it in. The code is far too short to carry the group's
//! invitation (admin keys plus a 32-byte secret) or to be used directly as a
//! key, so the two devices run SPAKE2 over the relay: each side publishes one
//! PAKE message, and both derive the same strong key only if they used the
//! same code. The joining device also publishes a fresh ML-KEM-768 key, and
//! the host encapsulates to it. The host then sends the full invitation
//! encrypted under a key derived from both secrets. From there the pairing
//! flow takes over: an authenticated join request, explicit admin approval,
//! and an encrypted roster grant.
//!
//! The code has two halves:
//! - the *channel* (first 4 characters) only picks the relay topic, so both
//!   devices find each other;
//! - the *password* (last 4 characters) is the SPAKE2 password.
//!
//! Security properties:
//! - Someone watching the relay sees two PAKE messages and one ciphertext.
//!   They can't test password guesses offline against them.
//! - An active attacker gets exactly one online guess per code: the host
//!   answers only the first joiner, then the code is spent.
//! - Even a correct guess only produces a join request that the admin still
//!   has to approve.
//! - Someone who records the exchange and later breaks SPAKE2 with a quantum
//!   computer still can't read the invitation: the offer key also depends on
//!   the ML-KEM shared secret. SPAKE2 is what authenticates the exchange, so
//!   an attacker without the code can't substitute their own ML-KEM key.
//!   (Impersonating a device *during* the ten-minute exchange would take a
//!   quantum computer running at that moment.)
//!
//! SECURITY: the password half of the code and the decrypted invitation are
//! secrets. Nothing in this module logs them.

use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

type HmacSha256 = Hmac<Sha256>;

/// How long a link code works after it's shown.
pub const LINK_CODE_TTL_SECS: u64 = 10 * 60;

/// Crockford base32: no I, L, O or U, so codes are easy to read aloud.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HALF_LEN: usize = 4;
const CODE_LEN: usize = HALF_LEN * 2;

const TOPIC_DOMAIN: &[u8] = b"Fwoosh link v2\0topic";
const IDENTITY_DOMAIN: &[u8] = b"Fwoosh link v2\0identity\0";
const PAKE_KEY_DOMAIN: &[u8] = b"Fwoosh link v2\0pake-key";
const OFFER_KEY_DOMAIN: &[u8] = b"Fwoosh link v2\0offer-key";
const OFFER_AAD_DOMAIN: &[u8] = b"Fwoosh link v2\0offer\0";

#[derive(Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The typed code isn't 8 valid characters.
    InvalidCode,
    /// The peer's PAKE message or ML-KEM key was malformed.
    BadPakeMessage,
    /// The offer didn't decrypt: the two devices used different codes.
    WrongCode,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::InvalidCode => {
                write!(f, "That code isn't valid. Codes are 8 letters and numbers.")
            }
            LinkError::BadPakeMessage => {
                write!(f, "The other device sent an unreadable link message.")
            }
            LinkError::WrongCode => write!(
                f,
                "That code didn't match. Get a new code on your other device and try again."
            ),
        }
    }
}

impl std::error::Error for LinkError {}

/// A one-time link code. `Debug` never prints the password half.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkCode {
    channel: String,
    password: String,
}

impl std::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkCode")
            .field("channel", &self.channel)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl LinkCode {
    /// A fresh random code. 32 divides 256, so `byte % 32` is unbiased.
    pub fn generate() -> Self {
        let mut bytes = [0u8; CODE_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
        let chars: String = bytes
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
        Self {
            channel: chars[..HALF_LEN].to_string(),
            password: chars[HALF_LEN..].to_string(),
        }
    }

    /// Parse what a person typed. Case, spaces and dashes don't matter, and
    /// the look-alikes O, I and L are read as 0, 1 and 1.
    pub fn parse(input: &str) -> Result<Self, LinkError> {
        let mut normalized = String::with_capacity(CODE_LEN);
        for ch in input.chars() {
            if ch.is_whitespace() || ch == '-' {
                continue;
            }
            let upper = ch.to_ascii_uppercase();
            let mapped = match upper {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            if !mapped.is_ascii() || !ALPHABET.contains(&(mapped as u8)) {
                return Err(LinkError::InvalidCode);
            }
            normalized.push(mapped);
        }
        if normalized.len() != CODE_LEN {
            return Err(LinkError::InvalidCode);
        }
        Ok(Self {
            channel: normalized[..HALF_LEN].to_string(),
            password: normalized[HALF_LEN..].to_string(),
        })
    }

    /// The code as shown to people: `7KQ4-M9XT`.
    pub fn display(&self) -> String {
        format!("{}-{}", self.channel, self.password)
    }

    /// Relay topic both devices use for this code. Derived from the channel
    /// half only; the password never leaves the device.
    pub fn topic(&self) -> String {
        let mut h = Sha256::new();
        h.update(TOPIC_DOMAIN);
        h.update(self.channel.as_bytes());
        let digest = h.finalize();
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..18]);
        format!("fw-link-{token}")
    }

    fn identity(&self) -> Vec<u8> {
        let mut id = IDENTITY_DOMAIN.to_vec();
        id.extend_from_slice(self.channel.as_bytes());
        id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkRole {
    /// The device already in the group, showing the code.
    Host,
    /// The new device, typing the code.
    Joiner,
}

/// Messages exchanged on a code's relay topic (postcard-encoded).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LinkWire {
    /// One SPAKE2 message from each side. The joiner's also carries its
    /// ephemeral ML-KEM-768 encapsulation key; the host's leaves it empty.
    Hello {
        role: LinkRole,
        session: [u8; 16],
        pake: Vec<u8>,
        kem_ek: Vec<u8>,
    },
    /// The invitation, encrypted for the joiner whose session is named,
    /// with the ML-KEM ciphertext for that joiner's key.
    Offer {
        joiner_session: [u8; 16],
        kem_ct: Vec<u8>,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    },
}

impl LinkWire {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("link message encodes")
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}

fn new_session() -> [u8; 16] {
    let mut session = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut session);
    session
}

/// One side of the SPAKE2 exchange. Single use: `finish` consumes it.
pub struct LinkHandshake {
    state: Spake2<Ed25519Group>,
}

impl LinkHandshake {
    /// Start the exchange and return the PAKE message to publish.
    pub fn start(code: &LinkCode) -> (Self, Vec<u8>) {
        let (state, pake) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.password.as_bytes()),
            &Identity::new(&code.identity()),
        );
        (Self { state }, pake)
    }

    /// Combine with the other side's PAKE message. Both sides get the same
    /// key only if they used the same code; a mismatch shows up later as
    /// `WrongCode` when the offer fails to decrypt.
    pub fn finish(self, peer_pake: &[u8]) -> Result<PakeKey, LinkError> {
        let shared = self
            .state
            .finish(peer_pake)
            .map_err(|_| LinkError::BadPakeMessage)?;
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&shared).expect("hmac key");
        mac.update(PAKE_KEY_DOMAIN);
        Ok(PakeKey(mac.finalize().into_bytes().into()))
    }
}

/// Key agreed through SPAKE2. It authenticates the exchange but is not used
/// to encrypt on its own: see `offer_key`.
pub struct PakeKey([u8; 32]);

impl PakeKey {
    /// Derive the key that encrypts the offer from the SPAKE2 key and the
    /// ML-KEM shared secret, bound to the ML-KEM key and ciphertext that
    /// produced it. Recovering it takes both secrets.
    pub fn offer_key(&self, kem_secret: &[u8; 32], kem_ek: &[u8], kem_ct: &[u8]) -> LinkKey {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.0).expect("hmac key");
        mac.update(OFFER_KEY_DOMAIN);
        mac.update(kem_secret);
        mac.update(&Sha256::digest(kem_ek));
        mac.update(&Sha256::digest(kem_ct));
        LinkKey(mac.finalize().into_bytes().into())
    }
}

impl Drop for PakeKey {
    fn drop(&mut self) {
        self.0 = [0u8; 32];
    }
}

/// Key for exactly one offer.
pub struct LinkKey([u8; 32]);

impl LinkKey {
    fn aad(joiner_session: &[u8; 16]) -> Vec<u8> {
        let mut aad = OFFER_AAD_DOMAIN.to_vec();
        aad.extend_from_slice(joiner_session);
        aad
    }

    /// Host: encrypt the invitation for one joiner.
    pub fn seal_offer(
        &self,
        joiner_session: [u8; 16],
        kem_ct: Vec<u8>,
        invitation: &[u8],
    ) -> LinkWire {
        let cipher = XChaCha20Poly1305::new(&self.0.into());
        let mut nonce = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
        let aad = Self::aad(&joiner_session);
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: invitation,
                    aad: &aad,
                },
            )
            .expect("link offer encrypts");
        LinkWire::Offer {
            joiner_session,
            kem_ct,
            nonce,
            ciphertext,
        }
    }

    /// Joiner: decrypt the invitation. Fails with `WrongCode` if the host's
    /// code was different.
    pub fn open_offer(
        &self,
        joiner_session: &[u8; 16],
        nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, LinkError> {
        let cipher = XChaCha20Poly1305::new(&self.0.into());
        let aad = Self::aad(joiner_session);
        cipher
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| LinkError::WrongCode)
    }
}

impl Drop for LinkKey {
    fn drop(&mut self) {
        self.0 = [0u8; 32];
    }
}

/// Host side of one link code: answers the first joiner, then is spent.
pub struct HostExchange {
    handshake: Option<LinkHandshake>,
    invitation: Vec<u8>,
}

impl HostExchange {
    /// Start showing `code`. Returns the exchange and the `Hello` to publish.
    pub fn new(code: &LinkCode, invitation: Vec<u8>) -> (Self, LinkWire) {
        let (handshake, pake) = LinkHandshake::start(code);
        let hello = LinkWire::Hello {
            role: LinkRole::Host,
            session: new_session(),
            pake,
            kem_ek: Vec::new(),
        };
        (
            Self {
                handshake: Some(handshake),
                invitation,
            },
            hello,
        )
    }

    /// Feed one relay message. Returns `Some(Ok(offer))` to publish when a
    /// joiner shows up, `Some(Err(_))` if its message was unusable (the code
    /// is spent either way), and `None` for anything to ignore.
    pub fn receive(&mut self, payload: &[u8]) -> Option<Result<LinkWire, LinkError>> {
        let LinkWire::Hello {
            role: LinkRole::Joiner,
            session,
            pake,
            kem_ek,
        } = LinkWire::decode(payload)?
        else {
            return None;
        };
        let handshake = self.handshake.take()?;
        Some(self.answer(handshake, session, &pake, &kem_ek))
    }

    fn answer(
        &self,
        handshake: LinkHandshake,
        session: [u8; 16],
        pake: &[u8],
        kem_ek: &[u8],
    ) -> Result<LinkWire, LinkError> {
        let pake_key = handshake.finish(pake)?;
        let (kem_ct, mut kem_secret) =
            crate::pq::kem_encapsulate(kem_ek).ok_or(LinkError::BadPakeMessage)?;
        let key = pake_key.offer_key(&kem_secret, kem_ek, &kem_ct);
        kem_secret.fill(0);
        Ok(key.seal_offer(session, kem_ct, &self.invitation))
    }

    /// Whether this code has already answered a joiner.
    pub fn is_spent(&self) -> bool {
        self.handshake.is_none()
    }
}

/// An offer held until the host's `Hello` arrives.
struct EarlyOffer {
    kem_ct: Vec<u8>,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

/// Joining side of a link code.
pub struct JoinerExchange {
    handshake: Option<LinkHandshake>,
    session: [u8; 16],
    kem: crate::pq::KemKeypair,
    kem_ek: Vec<u8>,
    pake_key: Option<PakeKey>,
    early_offer: Option<EarlyOffer>,
}

impl JoinerExchange {
    /// Start entering `code`. Returns the exchange and the `Hello` to publish.
    pub fn new(code: &LinkCode) -> (Self, LinkWire) {
        let (handshake, pake) = LinkHandshake::start(code);
        let session = new_session();
        let kem = crate::pq::KemKeypair::generate();
        let kem_ek = kem.encapsulation_key();
        let hello = LinkWire::Hello {
            role: LinkRole::Joiner,
            session,
            pake,
            kem_ek: kem_ek.clone(),
        };
        (
            Self {
                handshake: Some(handshake),
                session,
                kem,
                kem_ek,
                pake_key: None,
                early_offer: None,
            },
            hello,
        )
    }

    /// Whether the host's half of the exchange has arrived.
    pub fn found_host(&self) -> bool {
        self.pake_key.is_some()
    }

    fn open(&self, pake_key: &PakeKey, offer: &EarlyOffer) -> Result<Vec<u8>, LinkError> {
        // A wrong-length ciphertext can't have come from a host that knew
        // the code; anything else decapsulates and is judged by the AEAD.
        let mut kem_secret = self
            .kem
            .decapsulate(&offer.kem_ct)
            .ok_or(LinkError::WrongCode)?;
        let key = pake_key.offer_key(&kem_secret, &self.kem_ek, &offer.kem_ct);
        kem_secret.fill(0);
        key.open_offer(&self.session, &offer.nonce, &offer.ciphertext)
    }

    /// Feed one relay message. Returns `Some(Ok(invitation))` once the
    /// invitation is decrypted, `Some(Err(_))` if the exchange failed, and
    /// `None` while still waiting. Offers that arrive before the host's
    /// `Hello` are held until it does.
    pub fn receive(&mut self, payload: &[u8]) -> Option<Result<Vec<u8>, LinkError>> {
        match LinkWire::decode(payload)? {
            LinkWire::Hello {
                role: LinkRole::Host,
                pake,
                ..
            } if self.pake_key.is_none() => {
                let handshake = self.handshake.take()?;
                let pake_key = match handshake.finish(&pake) {
                    Ok(key) => key,
                    Err(error) => return Some(Err(error)),
                };
                if let Some(offer) = self.early_offer.take() {
                    return Some(self.open(&pake_key, &offer));
                }
                self.pake_key = Some(pake_key);
                None
            }
            LinkWire::Offer {
                joiner_session,
                kem_ct,
                nonce,
                ciphertext,
            } if joiner_session == self.session => {
                let offer = EarlyOffer {
                    kem_ct,
                    nonce,
                    ciphertext,
                };
                match &self.pake_key {
                    Some(pake_key) => Some(self.open(pake_key, &offer)),
                    None => {
                        self.early_offer = Some(offer);
                        None
                    }
                }
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq;

    /// Both halves of an exchange, run by hand.
    struct Agreed {
        host: LinkKey,
        joiner: LinkKey,
        host_pake: PakeKey,
        kem_ek: Vec<u8>,
        kem_ct: Vec<u8>,
    }

    fn agree(host_code: &str, joiner_code: &str) -> Agreed {
        let host_code = LinkCode::parse(host_code).unwrap();
        let joiner_code = LinkCode::parse(joiner_code).unwrap();
        let (host, host_pake_msg) = LinkHandshake::start(&host_code);
        let (joiner, joiner_pake_msg) = LinkHandshake::start(&joiner_code);
        let kem = pq::KemKeypair::generate();
        let kem_ek = kem.encapsulation_key();

        let host_pake = host.finish(&joiner_pake_msg).unwrap();
        let (kem_ct, host_secret) = pq::kem_encapsulate(&kem_ek).unwrap();
        let host_key = host_pake.offer_key(&host_secret, &kem_ek, &kem_ct);

        let joiner_pake = joiner.finish(&host_pake_msg).unwrap();
        let joiner_secret = kem.decapsulate(&kem_ct).unwrap();
        let joiner_key = joiner_pake.offer_key(&joiner_secret, &kem_ek, &kem_ct);

        Agreed {
            host: host_key,
            joiner: joiner_key,
            host_pake,
            kem_ek,
            kem_ct,
        }
    }

    fn offer_parts(offer: LinkWire) -> ([u8; 16], Vec<u8>, [u8; 24], Vec<u8>) {
        match offer {
            LinkWire::Offer {
                joiner_session,
                kem_ct,
                nonce,
                ciphertext,
            } => (joiner_session, kem_ct, nonce, ciphertext),
            _ => panic!("expected offer"),
        }
    }

    #[test]
    fn generated_codes_parse_back() {
        for _ in 0..200 {
            let code = LinkCode::generate();
            let shown = code.display();
            assert_eq!(shown.len(), 9);
            assert_eq!(LinkCode::parse(&shown).unwrap(), code);
        }
    }

    #[test]
    fn parse_is_forgiving_about_case_spacing_and_lookalikes() {
        let code = LinkCode::parse("7kq4-m9xt").unwrap();
        assert_eq!(code.display(), "7KQ4-M9XT");
        assert_eq!(LinkCode::parse(" 7KQ4 M9XT ").unwrap(), code);
        assert_eq!(LinkCode::parse("O0IL-ABCD").unwrap().display(), "0011-ABCD");
    }

    #[test]
    fn parse_rejects_bad_codes() {
        assert_eq!(LinkCode::parse("7KQ4-M9X"), Err(LinkError::InvalidCode));
        assert_eq!(LinkCode::parse("7KQ4-M9XTT"), Err(LinkError::InvalidCode));
        assert_eq!(LinkCode::parse("7KQ4-M9XU"), Err(LinkError::InvalidCode));
        assert_eq!(LinkCode::parse("7KQ4-M9X!"), Err(LinkError::InvalidCode));
        assert_eq!(LinkCode::parse(""), Err(LinkError::InvalidCode));
    }

    #[test]
    fn topic_depends_only_on_channel() {
        let a = LinkCode::parse("ABCD-1234").unwrap();
        let b = LinkCode::parse("ABCD-9999").unwrap();
        let c = LinkCode::parse("ABCE-1234").unwrap();
        assert_eq!(a.topic(), b.topic());
        assert_ne!(a.topic(), c.topic());
        assert!(a.topic().starts_with("fw-link-"));
        assert!(!a.topic().contains("1234"));
    }

    #[test]
    fn debug_hides_password() {
        let code = LinkCode::parse("ABCD-WXYZ").unwrap();
        let printed = format!("{code:?}");
        assert!(printed.contains("ABCD"));
        assert!(!printed.contains("WXYZ"));
    }

    #[test]
    fn matching_codes_deliver_the_invitation() {
        let agreed = agree("ABCD-1234", "abcd 1234");
        let invitation = b"fwoosh://pair?v=2&secret-stuff";
        let (session, _, nonce, ciphertext) = offer_parts(agreed.host.seal_offer(
            [3u8; 16],
            agreed.kem_ct.clone(),
            invitation,
        ));
        assert_eq!(
            agreed
                .joiner
                .open_offer(&session, &nonce, &ciphertext)
                .unwrap(),
            invitation
        );
        assert!(!ciphertext.windows(6).any(|w| w == b"secret"));
    }

    #[test]
    fn wrong_password_cannot_open_the_offer() {
        let agreed = agree("ABCD-1234", "ABCD-1235");
        let (session, _, nonce, ciphertext) = offer_parts(agreed.host.seal_offer(
            [3u8; 16],
            agreed.kem_ct.clone(),
            b"invite",
        ));
        assert_eq!(
            agreed.joiner.open_offer(&session, &nonce, &ciphertext),
            Err(LinkError::WrongCode)
        );
    }

    #[test]
    fn offer_is_bound_to_its_joiner_session() {
        let agreed = agree("ABCD-1234", "ABCD-1234");
        let (_, _, nonce, ciphertext) = offer_parts(agreed.host.seal_offer(
            [7u8; 16],
            agreed.kem_ct.clone(),
            b"invite",
        ));
        assert_eq!(
            agreed.joiner.open_offer(&[8u8; 16], &nonce, &ciphertext),
            Err(LinkError::WrongCode)
        );
    }

    /// The post-quantum property: an attacker who recorded the exchange and
    /// later recovers the SPAKE2 key still can't open the offer without the
    /// ML-KEM shared secret.
    #[test]
    fn the_pake_key_alone_cannot_open_the_offer() {
        let agreed = agree("ABCD-1234", "ABCD-1234");
        let (session, kem_ct, nonce, ciphertext) = offer_parts(agreed.host.seal_offer(
            [3u8; 16],
            agreed.kem_ct.clone(),
            b"invite",
        ));

        // The attacker holds the real PAKE key and sees the public ML-KEM
        // key and ciphertext, but has to guess the shared secret.
        for guess in [[0u8; 32], [0xff; 32]] {
            let key = agreed.host_pake.offer_key(&guess, &agreed.kem_ek, &kem_ct);
            assert_eq!(
                key.open_offer(&session, &nonce, &ciphertext),
                Err(LinkError::WrongCode)
            );
        }
        // Decapsulating with a different ML-KEM key doesn't help either.
        let other = pq::KemKeypair::generate();
        let wrong_secret = other.decapsulate(&kem_ct).unwrap();
        let key = agreed
            .host_pake
            .offer_key(&wrong_secret, &agreed.kem_ek, &kem_ct);
        assert_eq!(
            key.open_offer(&session, &nonce, &ciphertext),
            Err(LinkError::WrongCode)
        );
    }

    /// The classical property is kept: the ML-KEM secret alone (which an
    /// active attacker gets by substituting their own key) isn't enough.
    #[test]
    fn the_kem_secret_alone_cannot_open_the_offer() {
        let code = LinkCode::parse("ABCD-1234").unwrap();
        let guess = LinkCode::parse("ABCD-9999").unwrap();
        let (host, _) = LinkHandshake::start(&code);
        let (attacker, attacker_pake_msg) = LinkHandshake::start(&guess);
        let (_, host_pake_msg) = LinkHandshake::start(&code);
        let attacker_kem = pq::KemKeypair::generate();
        let attacker_ek = attacker_kem.encapsulation_key();

        let host_pake = host.finish(&attacker_pake_msg).unwrap();
        let (kem_ct, host_secret) = pq::kem_encapsulate(&attacker_ek).unwrap();
        let host_key = host_pake.offer_key(&host_secret, &attacker_ek, &kem_ct);
        let (session, kem_ct, nonce, ciphertext) =
            offer_parts(host_key.seal_offer([3u8; 16], kem_ct, b"invite"));

        let attacker_secret = attacker_kem.decapsulate(&kem_ct).unwrap();
        assert_eq!(attacker_secret, host_secret);
        let attacker_pake = attacker.finish(&host_pake_msg).unwrap();
        let key = attacker_pake.offer_key(&attacker_secret, &attacker_ek, &kem_ct);
        assert_eq!(
            key.open_offer(&session, &nonce, &ciphertext),
            Err(LinkError::WrongCode)
        );
    }

    #[test]
    fn malformed_pake_message_is_rejected() {
        let code = LinkCode::generate();
        let (host, _) = LinkHandshake::start(&code);
        assert!(matches!(
            host.finish(&[1, 2, 3]),
            Err(LinkError::BadPakeMessage)
        ));
    }

    #[test]
    fn wire_roundtrips() {
        let code = LinkCode::generate();
        let (_, hello) = JoinerExchange::new(&code);
        let decoded = LinkWire::decode(&hello.encode()).unwrap();
        assert!(matches!(
            decoded,
            LinkWire::Hello {
                role: LinkRole::Joiner,
                ref kem_ek,
                ..
            } if kem_ek.len() == pq::KEM_EK_LEN
        ));
        assert!(LinkWire::decode(b"\xff\xff\xff").is_none());
    }

    #[test]
    fn messages_fit_in_one_relay_body() {
        let code = LinkCode::generate();
        let admin = crate::crypto::DeviceKeypairs::generate();
        let invitation = crate::pairing::build_network_uri(
            &crate::network::new_id(),
            &admin.signing_pub,
            &admin.x25519_pub,
            &crate::pairing::random_secret(),
        );
        let (mut host, host_hello) = HostExchange::new(&code, invitation.into_bytes());
        let (_, joiner_hello) = JoinerExchange::new(&code);
        let offer = host.receive(&joiner_hello.encode()).unwrap().unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        for message in [host_hello, joiner_hello, offer] {
            assert!(b64.encode(message.encode()).len() <= crate::ntfy::MAX_BODY_BYTES);
        }
    }

    /// Simulated relay: every message published to the topic, in order.
    fn run(
        host_code: &str,
        joiner_code: &str,
        deliver_offer_first: bool,
    ) -> Option<Result<Vec<u8>, LinkError>> {
        let host_code = LinkCode::parse(host_code).unwrap();
        let joiner_code = LinkCode::parse(joiner_code).unwrap();
        let (mut host, host_hello) = HostExchange::new(&host_code, b"the invitation".to_vec());
        let (mut joiner, joiner_hello) = JoinerExchange::new(&joiner_code);
        let offer = host.receive(&joiner_hello.encode())?.ok()?;
        let order = if deliver_offer_first {
            vec![joiner_hello.encode(), offer.encode(), host_hello.encode()]
        } else {
            vec![host_hello.encode(), joiner_hello.encode(), offer.encode()]
        };
        let mut outcome = None;
        for message in order {
            if let Some(result) = joiner.receive(&message) {
                outcome = Some(result);
                break;
            }
        }
        outcome
    }

    #[test]
    fn exchange_delivers_invitation_in_order() {
        assert_eq!(
            run("ABCD-1234", "abcd 1234", false),
            Some(Ok(b"the invitation".to_vec()))
        );
    }

    #[test]
    fn exchange_handles_offer_arriving_before_host_hello() {
        assert_eq!(
            run("ABCD-1234", "ABCD-1234", true),
            Some(Ok(b"the invitation".to_vec()))
        );
    }

    #[test]
    fn exchange_with_wrong_code_reports_wrong_code() {
        assert_eq!(
            run("ABCD-1234", "ABCD-1235", false),
            Some(Err(LinkError::WrongCode))
        );
    }

    #[test]
    fn exchange_rejects_a_swapped_kem_ciphertext() {
        let code = LinkCode::parse("ABCD-1234").unwrap();
        let (mut host, host_hello) = HostExchange::new(&code, b"the invitation".to_vec());
        let (mut joiner, joiner_hello) = JoinerExchange::new(&code);
        let offer = host.receive(&joiner_hello.encode()).unwrap().unwrap();
        let (joiner_session, _, nonce, ciphertext) = offer_parts(offer);

        // Someone on the relay replaces the ciphertext with one they made
        // for the joiner's public ML-KEM key.
        let LinkWire::Hello { kem_ek, .. } = joiner_hello else {
            panic!("expected hello")
        };
        let (kem_ct, _) = pq::kem_encapsulate(&kem_ek).unwrap();
        let forged = LinkWire::Offer {
            joiner_session,
            kem_ct,
            nonce,
            ciphertext,
        };
        assert!(joiner.receive(&host_hello.encode()).is_none());
        assert_eq!(
            joiner.receive(&forged.encode()),
            Some(Err(LinkError::WrongCode))
        );
    }

    #[test]
    fn host_answers_only_the_first_joiner() {
        let code = LinkCode::generate();
        let (mut host, _) = HostExchange::new(&code, b"inv".to_vec());
        let (_, first) = JoinerExchange::new(&code);
        let (_, second) = JoinerExchange::new(&code);
        assert!(matches!(
            host.receive(&first.encode()),
            Some(Ok(LinkWire::Offer { .. }))
        ));
        assert!(host.is_spent());
        assert!(host.receive(&second.encode()).is_none());
    }

    #[test]
    fn host_ignores_noise_and_its_own_hello() {
        let code = LinkCode::generate();
        let (mut host, own_hello) = HostExchange::new(&code, b"inv".to_vec());
        assert!(host.receive(&own_hello.encode()).is_none());
        assert!(host.receive(b"not postcard at all").is_none());
        assert!(!host.is_spent());
    }

    #[test]
    fn host_spends_code_on_malformed_joiner_message() {
        let code = LinkCode::generate();
        let (mut host, _) = HostExchange::new(&code, b"inv".to_vec());
        let junk = LinkWire::Hello {
            role: LinkRole::Joiner,
            session: [0; 16],
            pake: vec![9; 3],
            kem_ek: pq::KemKeypair::generate().encapsulation_key(),
        };
        assert_eq!(host.receive(&junk.encode()).map(|r| r.is_err()), Some(true));
        assert!(host.is_spent());
    }

    #[test]
    fn host_spends_code_on_missing_or_malformed_kem_key() {
        for kem_ek in [Vec::new(), vec![0xff; pq::KEM_EK_LEN]] {
            let code = LinkCode::generate();
            let (mut host, _) = HostExchange::new(&code, b"inv".to_vec());
            let (_, pake) = LinkHandshake::start(&code);
            let hello = LinkWire::Hello {
                role: LinkRole::Joiner,
                session: [0; 16],
                pake,
                kem_ek,
            };
            assert_eq!(
                host.receive(&hello.encode()).map(|r| r.err()),
                Some(Some(LinkError::BadPakeMessage))
            );
            assert!(host.is_spent());
        }
    }

    #[test]
    fn joiner_ignores_offers_for_other_sessions() {
        let code = LinkCode::generate();
        let (mut host, host_hello) = HostExchange::new(&code, b"inv".to_vec());
        let (mut other, other_hello) = JoinerExchange::new(&code);
        let (mut joiner, _) = JoinerExchange::new(&code);
        let offer_for_other = host.receive(&other_hello.encode()).unwrap().unwrap();
        assert!(joiner.receive(&host_hello.encode()).is_none());
        assert!(joiner.found_host());
        assert!(joiner.receive(&offer_for_other.encode()).is_none());
        assert!(other.receive(&host_hello.encode()).is_none());
        assert_eq!(
            other.receive(&offer_for_other.encode()),
            Some(Ok(b"inv".to_vec()))
        );
    }
}
