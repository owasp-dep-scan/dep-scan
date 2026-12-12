//! Dead code: nothing in the tree calls this module, and the compiler
//! drops it. The weak hash inside is still a weak-hash occurrence in the
//! source and the label records it with the dead reach class.

use md5::Digest;
use md5::Md5;

#[allow(dead_code)]
pub fn legacy_checksum(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
