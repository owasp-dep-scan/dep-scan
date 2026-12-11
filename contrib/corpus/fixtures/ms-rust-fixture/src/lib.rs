//! Hand-written fixtures for RUSI-MS-PANIC-001, PANIC-002 and PANIC-003:
//! an invariant broken before a call that may unwind, a drop type that
//! reads `MaybeUninit` fields while such a call is pending, and the
//! allocator-only arm of the same shape.

use std::alloc::{Allocator, Layout};
use std::mem::MaybeUninit;

/// Reads one byte through a bounds check, so the call may unwind.
fn reader(data: &[u8], index: usize) -> u8 {
    data[index]
}

/// PANIC-001: the length invariant is broken and the reader may unwind
/// into the drop of the vector.
pub fn bad_len_across_unwind(data: &[u8], index: usize) -> u8 {
    let mut filled: Vec<u8> = Vec::with_capacity(data.len());
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), filled.as_mut_ptr(), data.len());
    }
    unsafe { filled.set_len(data.len()) };
    reader(&filled, index) // @expect rule=RUSI-MS-PANIC-001 cwe=415
}

/// PANIC-001, good twin: the call that may unwind runs first, so nothing
/// broken survives across it.
pub fn good_len_before_break(data: &[u8], index: usize) -> u8 {
    let mut filled: Vec<u8> = Vec::with_capacity(data.len());
    let out = reader(data, index);
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), filled.as_mut_ptr(), data.len());
    }
    unsafe { filled.set_len(data.len()) };
    out
}

/// A guard that restores the length when it drops: the SetLenOnDrop
/// pattern the walk suppresses on.
struct LenOnDrop {
    vec: Vec<u8>,
}

impl Drop for LenOnDrop {
    fn drop(&mut self) {
        let cap = self.vec.capacity();
        unsafe { self.vec.set_len(cap) };
    }
}

/// PANIC-001, good twin: the vector moves into a drop guard before the
/// call that may unwind, so unwinding restores the invariant.
pub fn good_len_guarded_unwind(data: &[u8], index: usize) -> u8 {
    let mut filled: Vec<u8> = Vec::with_capacity(data.len());
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), filled.as_mut_ptr(), data.len());
    }
    unsafe { filled.set_len(data.len()) };
    let held = LenOnDrop { vec: filled };
    let out = reader(&held.vec, index); // @nofinding
    out
}

/// PANIC-003: the same broken invariant across a generic `Allocator`
/// call, which the pass reports at low confidence.
pub fn bad_alloc_across_unwind<A: Allocator>(
    vec: &mut Vec<u8, A>,
    alloc: &A,
    n: usize,
) -> Result<std::ptr::NonNull<[u8]>, std::alloc::AllocError> {
    unsafe { vec.set_len(n) };
    let layout = Layout::array::<u8>(n).unwrap_or(Layout::new::<u8>());
    alloc.allocate(layout) // @expect rule=RUSI-MS-PANIC-003 cwe=415
}

/// PANIC-003, good twin: the allocator call runs while nothing is broken,
/// and the length is set after it with no unwind crossing.
pub fn good_alloc_before_break<A: Allocator>(
    vec: &mut Vec<u8, A>,
    alloc: &A,
    n: usize,
) -> Result<std::ptr::NonNull<[u8]>, std::alloc::AllocError> {
    let layout = Layout::array::<u8>(n).unwrap_or(Layout::new::<u8>());
    let block = alloc.allocate(layout)?;
    unsafe { vec.set_len(n) };
    Ok(block)
}

/// A drop type that reads its `MaybeUninit` field as initialised: exactly
/// the drop the PANIC-002 pre-pass looks for.
pub struct UninitSlot {
    slot: MaybeUninit<String>,
}

impl Drop for UninitSlot {
    fn drop(&mut self) {
        let taken = std::mem::replace(&mut self.slot, MaybeUninit::uninit());
        unsafe { drop(taken.assume_init()) };
    }
}

/// PANIC-002: the slot is armed, nothing writes it, and the call that may
/// unwind drops it on the cleanup path.
pub fn bad_uninit_across_unwind(input: usize) -> usize {
    let packed = UninitSlot {
        slot: MaybeUninit::uninit(),
    };
    let out = filler(input); // @expect rule=RUSI-MS-PANIC-002 cwe=457
    drop(packed);
    out
}

/// PANIC-002, good twin: the slot is written before the call that may
/// unwind, so the drop reads initialised memory.
pub fn good_uninit_filled_before_unwind(input: usize) -> usize {
    let mut packed = UninitSlot {
        slot: MaybeUninit::uninit(),
    };
    packed.slot = MaybeUninit::new(String::from("written"));
    let out = filler(input); // @nofinding
    drop(packed);
    out
}

/// A bounds-checked read, so `filler` may unwind.
fn filler(input: usize) -> usize {
    let table = [0u8; 8];
    table[input] as usize
}
