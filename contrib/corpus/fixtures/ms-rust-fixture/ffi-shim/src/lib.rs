//! A crate that crosses into C: the dependency's native boundary.

use std::ffi::CString;
use std::os::raw::c_char;

extern "C" {
    fn strlen(text: *const c_char) -> usize;
}

/// The length of `text` as C's `strlen` measures it.
pub fn c_length(text: &str) -> usize {
    let owned = CString::new(text).unwrap_or_default();
    // SAFETY: `owned` is a valid NUL-terminated string for the call.
    unsafe { strlen(owned.as_ptr()) }
}
