//! Ed25519 signing and verification (PRD §4.8).
//!
//! Hydra signs digests, not raw payloads:
//! `signature = base64(Ed25519_sign(32_digest_bytes))` (§4.8). The signed
//! message is therefore always exactly 32 bytes — a SHA-256 digest
//! produced by [`sha256`](crate::sha256) — and the stored signature is
//! the standard-alphabet base64 encoding (with padding) of the 64-byte
//! Ed25519 signature. Signing is deterministic (RFC 8032), so identical
//! digests under the same key always produce identical signatures.
//!
//! Keys enter as raw bytes: a 32-byte seed for signing
//! ([`SigningKey::from_bytes`]) and a 32-byte public key for verification
//! ([`VerifyingKey::from_bytes`]). Key generation/persistence (file
//! format, permissions, rotation) belongs to the daemon phases; this
//! module only provides the cryptographic primitives they will use.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, Verifier};
use thiserror::Error;

/// Length of an Ed25519 signature in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// Length of an Ed25519 seed / secret-key seed in bytes.
pub const SECRET_KEY_LEN: usize = 32;
/// Length of an Ed25519 verifying (public) key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Errors from Ed25519 key parsing, signing, verification, and the
/// base64 signature encoding.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// A secret-key seed was not exactly 32 bytes.
    #[error("invalid secret key length: expected {SECRET_KEY_LEN} bytes, got {0}")]
    InvalidSecretKeyLength(usize),
    /// A public key was not exactly 32 bytes or not a valid curve point.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    /// A signature was not exactly 64 bytes.
    #[error("invalid signature length: expected {SIGNATURE_LEN} bytes, got {0}")]
    InvalidSignatureLength(usize),
    /// The signature does not verify for the given digest and key.
    #[error("signature verification failed")]
    VerificationFailed,
    /// The stored signature string is not valid standard base64.
    #[error("invalid base64 signature: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
}

/// Ed25519 signing key (32-byte seed), used to sign event digests (§4.8).
///
/// The underlying `ed25519_dalek::SigningKey` derives the public key from
/// the seed deterministically (RFC 8032 §5.1.5); there is no separate
/// public-key input at signing time.
#[derive(Clone)]
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// Build a signing key from a 32-byte seed.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidSecretKeyLength`] unless
    /// `seed.len() == 32`.
    pub fn from_bytes(seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != SECRET_KEY_LEN {
            return Err(CryptoError::InvalidSecretKeyLength(seed.len()));
        }
        let mut bytes = [0u8; SECRET_KEY_LEN];
        bytes.copy_from_slice(seed);
        Ok(Self(ed25519_dalek::SigningKey::from_bytes(&bytes)))
    }

    /// The verifying (public) key corresponding to this signing key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Raw 64-byte Ed25519 signature over `message` (a 32-byte digest in
    /// Hydra's usage, §4.8). Deterministic per RFC 8032.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }

    /// `base64(Ed25519_sign(message))` — the §4.8 stored signature form.
    #[must_use]
    pub fn sign_base64(&self, message: &[u8]) -> String {
        BASE64_STANDARD.encode(self.sign(message))
    }
}

/// Ed25519 verifying (public) key, used to audit event signatures (§4.8).
#[derive(Clone)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    /// Build a verifying key from its 32-byte encoding.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPublicKey`] for a wrong length or a
    /// byte string that is not a valid Edwards-curve point.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidPublicKey(format!(
                "expected {PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; PUBLIC_KEY_LEN];
        arr.copy_from_slice(bytes);
        ed25519_dalek::VerifyingKey::from_bytes(&arr)
            .map(Self)
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))
    }

    /// The 32-byte encoding of this public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Verify a raw 64-byte Ed25519 `signature` over `message`.
    ///
    /// # Errors
    /// Returns [`CryptoError::VerificationFailed`] if the signature is
    /// mathematically invalid for this key and message.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let sig = parse_signature(signature)?;
        self.0
            .verify(message, &sig)
            .map_err(|_| CryptoError::VerificationFailed)
    }

    /// Verify a §4.8 base64-encoded signature over `message`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidBase64`] for malformed base64,
    /// [`CryptoError::InvalidSignatureLength`] for a decoded signature
    /// that is not 64 bytes, and [`CryptoError::VerificationFailed`] if
    /// the signature does not verify.
    pub fn verify_base64(&self, message: &[u8], signature_base64: &str) -> Result<(), CryptoError> {
        let decoded = BASE64_STANDARD.decode(signature_base64)?;
        self.verify(message, &decoded)
    }
}

/// Parse a raw 64-byte Ed25519 signature.
fn parse_signature(bytes: &[u8]) -> Result<Signature, CryptoError> {
    if bytes.len() != SIGNATURE_LEN {
        return Err(CryptoError::InvalidSignatureLength(bytes.len()));
    }
    let mut arr = [0u8; SIGNATURE_LEN];
    arr.copy_from_slice(bytes);
    Ok(Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 §7.1 known-answer tests: secret seed derives the public
    /// key, signs the message deterministically, and verifies.
    #[test]
    fn rfc8032_test_vectors() {
        // (secret, public, message, signature) — RFC 8032 §7.1 TEST 1-3.
        let cases: [(&str, &str, &[u8], &str); 3] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                b"\x72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                b"\xaf\x82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (secret_hex, public_hex, message, signature_hex) in cases {
            let signing = SigningKey::from_bytes(&hex_bytes(secret_hex)).unwrap();
            assert_eq!(
                signing.verifying_key().to_bytes().as_slice(),
                hex_bytes(public_hex).as_slice()
            );
            assert_eq!(
                signing.sign(message).as_slice(),
                hex_bytes(signature_hex).as_slice()
            );
            let verifying = VerifyingKey::from_bytes(&hex_bytes(public_hex)).unwrap();
            verifying
                .verify(message, &hex_bytes(signature_hex))
                .unwrap();
            verifying
                .verify_base64(message, &signing.sign_base64(message))
                .unwrap();
        }
    }

    #[test]
    fn tampered_message_or_signature_fails() {
        let signing = SigningKey::from_bytes(&[7u8; 32]).unwrap();
        let verifying = signing.verifying_key();
        let mut digest = [3u8; 32];
        let sig = signing.sign(&digest);
        verifying.verify(&digest, &sig).unwrap();
        digest[0] ^= 1;
        assert!(matches!(
            verifying.verify(&digest, &sig),
            Err(CryptoError::VerificationFailed)
        ));
        let mut bad_sig = sig;
        bad_sig[10] ^= 1;
        assert!(matches!(
            verifying.verify(&[3u8; 32], &bad_sig),
            Err(CryptoError::VerificationFailed)
        ));
        // Wrong key also fails.
        let other = SigningKey::from_bytes(&[9u8; 32]).unwrap().verifying_key();
        assert!(matches!(
            other.verify(&[3u8; 32], &sig),
            Err(CryptoError::VerificationFailed)
        ));
    }

    #[test]
    fn malformed_inputs_are_typed_errors() {
        assert!(matches!(
            SigningKey::from_bytes(&[0u8; 31]),
            Err(CryptoError::InvalidSecretKeyLength(31))
        ));
        assert!(VerifyingKey::from_bytes(&[0u8; 31]).is_err());
        let verifying = SigningKey::from_bytes(&[1u8; 32]).unwrap().verifying_key();
        assert!(matches!(
            verifying.verify(b"x", &[0u8; 63]),
            Err(CryptoError::InvalidSignatureLength(63))
        ));
        assert!(matches!(
            verifying.verify_base64(b"x", "!!!not-base64!!!"),
            Err(CryptoError::InvalidBase64(_))
        ));
    }
}
