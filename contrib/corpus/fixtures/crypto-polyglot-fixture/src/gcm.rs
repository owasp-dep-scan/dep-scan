//! The negative control of the Rust sources.
//!
//! The seal is AES-256-GCM with a nonce drawn from the system's random
//! source, exactly the way the standard prescribes. No cryptographic
//! finding may fire in this file; a producer that reports one has
//! confused a random nonce for a fixed one, or a correct seal for a weak
//! cipher.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use rand::RngCore;

/// Seal encrypts plaintext under key with a fresh random nonce.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    cipher.encrypt(&nonce.into(), Payload { msg: plaintext, aad: &[] })
}
