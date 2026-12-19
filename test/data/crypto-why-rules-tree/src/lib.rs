use sha1::{Digest, Sha1};

/// A content id taken from SHA-1.
pub fn content_id(bytes: &[u8]) -> Vec<u8> {
    Sha1::digest(bytes).to_vec()
}
