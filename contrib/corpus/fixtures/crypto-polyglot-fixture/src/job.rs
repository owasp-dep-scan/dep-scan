//! The fixture's Rust background job.
//!
//! The nightly export calls these two hashes. Both are weak-hash
//! occurrences on non-security uses and the label records them as one:
//! the content id imitates git's SHA-1 object ids, and the dedup key
//! only spreads rows across buckets.

use md5::Digest;
use sha1::Sha1;

/// The content id imitates git's object ids, which are SHA-1; the id
/// guards nothing.
pub fn content_id(bytes: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(bytes);
    hex_tail(&hasher.finalize())
}

/// The dedup key spreads rows across buckets and never protects data.
pub fn dedup_key(row: &[u8]) -> String {
    let mut hasher = md5::Md5::new();
    hasher.update(row);
    hex_tail(&hasher.finalize())
}

/// Reach: the nightly export job calls this, which calls both weak
/// hashes above.
pub fn nightly_export(rows: &[Vec<u8>]) -> Vec<String> {
    let mut keys = Vec::new();
    for row in rows {
        keys.push(format!("{}:{}", content_id(row), dedup_key(row)));
    }
    keys
}

fn hex_tail(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
