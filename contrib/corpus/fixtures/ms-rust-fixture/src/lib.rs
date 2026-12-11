//! The application crate: one unsafe block of its own, and a call into the
//! FFI crate it depends on.

/// Reads the first byte of a slice without a bounds check.
pub fn first_byte(data: &[u8]) -> Option<u8> {
    if data.is_empty() {
        return None;
    }
    // SAFETY: the slice holds at least one byte.
    Some(unsafe { *data.get_unchecked(0) })
}

/// Measures a string through the C library.
pub fn measured(text: &str) -> usize {
    ffi_shim::c_length(text)
}

/// Plain safe code: no boundary here.
pub fn doubled(value: u32) -> u32 {
    value.saturating_mul(2)
}
