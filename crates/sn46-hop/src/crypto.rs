//! The one crypto provider of every v2 binary (ADR 0020): SHA-256 and ed25519 from aws-lc-rs.
//!
//! Every rule that needs a signature check takes it as a function (`sn46-types` stays pure);
//! [`ed25519_valid`] is the real one, and tests pass their own.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sn46_types::attest::{ENVELOPE_LEN, EnvelopeSigner, EnvelopeVerifier};
use sn46_types::trust::{PublicKey, Signature};

/// SHA-256 of `bytes`: the body hash in an envelope, a summary's hash.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    debug_assert_eq!(d.as_ref().len(), 32);
    out
}

/// Whether `signature` is `key`'s ed25519 signature over `message`.
pub fn ed25519_valid(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    UnparsedPublicKey::new(&ED25519, key).verify(message, signature).is_ok()
}

/// A key that refuses to be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an ed25519 seed")]
pub struct KeyError;

/// An ed25519 signing key, from its 32-byte seed (kept in a mode-600 file, never logged).
pub struct SigningKey(Ed25519KeyPair);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({:02x?}..)", self.public_key().get(..4).unwrap_or(&[]))
    }
}

impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, KeyError> {
        Ed25519KeyPair::from_seed_unchecked(seed).map(Self).map_err(|_| KeyError)
    }

    pub fn public_key(&self) -> PublicKey {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.0.public_key().as_ref());
        debug_assert_eq!(self.0.public_key().as_ref().len(), 32);
        out
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.0.sign(message).as_ref());
        debug_assert!(ed25519_valid(&self.public_key(), message, &out));
        out
    }
}

impl EnvelopeSigner for SigningKey {
    fn sign(&self, envelope: &[u8; ENVELOPE_LEN]) -> [u8; 64] {
        Self::sign(self, envelope)
    }
}

/// The real envelope signature check.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ed25519;

impl EnvelopeVerifier for Ed25519 {
    fn valid(&self, key: &PublicKey, envelope: &[u8; ENVELOPE_LEN], signature: &[u8; 64]) -> bool {
        ed25519_valid(key, envelope, signature)
    }
}

/// Fresh random bytes from the operating system's generator: for seeds and nonces.
pub fn random_32() -> Result<[u8; 32], KeyError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut out = [0u8; 32];
    SystemRandom::new().fill(&mut out).map_err(|_| KeyError)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_abc() {
        let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let got: String = sha256(b"abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_signature_checks_only_with_its_key_and_message() {
        let key = SigningKey::from_seed(&[7; 32]).unwrap();
        let other = SigningKey::from_seed(&[8; 32]).unwrap();
        let sig = key.sign(b"hello");
        assert!(ed25519_valid(&key.public_key(), b"hello", &sig));
        assert!(!ed25519_valid(&other.public_key(), b"hello", &sig));
        assert!(!ed25519_valid(&key.public_key(), b"hellp", &sig));
        let mut bent = sig;
        bent[0] ^= 1;
        assert!(!ed25519_valid(&key.public_key(), b"hello", &bent));
    }

    #[test]
    fn random_bytes_differ() {
        assert_ne!(random_32().unwrap(), random_32().unwrap());
    }
}
