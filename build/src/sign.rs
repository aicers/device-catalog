//! The Ed25519 signature over a pack file.

use std::fmt;

use anyhow::{Context, Result, anyhow};
use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// The private key packs are signed with.
pub struct PackKey(SigningKey);

impl fmt::Debug for PackKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PackKey(<redacted>)")
    }
}

impl PackKey {
    /// Reads a key from the standard base64 of its 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns an error if `text` is anything else. The error says nothing
    /// about what `text` holds.
    pub fn from_base64(text: &str) -> Result<Self> {
        // The decoder's own error quotes a byte of its input.
        let seed = BASE64_STANDARD
            .decode(text.trim_ascii())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| anyhow!("the signing key is not the base64 of a 32-byte seed"))?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// Returns the public key that verifies this key's signatures.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    /// Signs a pack file and returns the content of its `.sig` file.
    #[must_use]
    pub fn sign(&self, pack: &[u8]) -> String {
        let signature = self.0.sign(pack);
        format!("{}\n", BASE64_STANDARD.encode(signature.to_bytes()))
    }
}

/// Verifies a pack file against the content of its `.sig` file.
///
/// # Errors
///
/// Returns an error if `sig` is not the base64 of a 64-byte signature with
/// at most one newline after it, or if it is not `key`'s signature of
/// `pack`.
pub fn verify(key: &VerifyingKey, pack: &[u8], sig: &str) -> Result<()> {
    let bytes = BASE64_STANDARD
        .decode(sig.strip_suffix('\n').unwrap_or(sig))
        .context("the signature is not base64")?;
    let signature = Signature::from_slice(&bytes).context("the signature is not 64 bytes")?;
    key.verify_strict(pack, &signature)
        .context("the signature does not match the pack")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The first two vectors of RFC 8032, section 7.1. Not a key anything is
    // released with.
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    fn key() -> PackKey {
        PackKey::from_base64(&BASE64_STANDARD.encode(SEED)).unwrap()
    }

    #[test]
    fn a_signature_verifies_with_the_public_key_alone() {
        let public = VerifyingKey::from_bytes(&PUBLIC).unwrap();
        let sig = key().sign(b"pack");
        assert_eq!(sig.len(), 89);
        verify(&public, b"pack", &sig).unwrap();
        verify(&public, b"pack", sig.trim_end()).unwrap();

        assert!(verify(&public, b"pacK", &sig).is_err());
        assert!(verify(&public, b"pack", &format!("{sig}\n")).is_err());
        let other = PackKey::from_base64(&BASE64_STANDARD.encode([7; 32])).unwrap();
        assert!(verify(&other.verifying_key(), b"pack", &sig).is_err());
    }

    #[test]
    fn a_malformed_key_is_refused_and_not_shown() {
        let short = BASE64_STANDARD.encode([1; 31]);
        for text in ["", "!secret!", short.as_str()] {
            let error = format!("{:?}", PackKey::from_base64(text).unwrap_err());
            assert!(text.is_empty() || !error.contains(text));
            assert!(!error.contains('!'), "{error}");
        }
        assert_eq!(format!("{:?}", key()), "PackKey(<redacted>)");
    }
}
