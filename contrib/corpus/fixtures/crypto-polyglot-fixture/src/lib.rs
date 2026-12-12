//! The fixture's Rust library.
//!
//! The weak hashes live in their own modules so each labelled use keeps
//! one file: the background job's in job.rs, the dead code's in
//! dead_hash.rs, and the correct seal in gcm.rs, the negative control.
//! The digest here is a correct use; the label expects it in the
//! inventory, not in the findings.

use md5::Digest;
use sha2::{Digest as _Sha256Digest, Sha256};

/// Correct use: SHA-256 over the stored blob.
pub fn file_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_tail(&hasher.finalize())
}

fn hex_tail(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

mod dead_hash;
mod gcm;
mod job;
