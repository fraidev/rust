//! Mutex PAL for Horizon, built on `svcArbitrateLock` (0x1A) +
//! `svcArbitrateUnlock` (0x1B).
//!
//! The tag word format is the same one libnx and aarch64-switch-rs/nx use:
//!
//! ```text
//!     bit 30   : WAIT_MASK — set when at least one thread is blocked on
//!                the kernel arbiter for this mutex.
//!     bits 0..29: owner thread handle (raw `Handle` value), or `0` when
//!                unlocked.
//! ```
//!
//! The kernel only intervenes on the contended path; the uncontended
//! lock/unlock fast paths are a single `compare_exchange` / `swap` on the
//! tag word and never enter the kernel.

use crate::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use crate::sync::atomic::{Atomic, AtomicU32};

const WAIT_MASK: u32 = 0x4000_0000;
const UNLOCKED: u32 = 0;

unsafe extern "Rust" {
    /// Returns the current thread's raw Horizon `Handle` (`u32`).
    fn __switch_current_thread_handle() -> u32;

    /// `svcArbitrateLock(holding_thread_handle, tag_location, self_handle)`.
    /// Blocks until the kernel hands the lock to this thread. Aborts on
    /// kernel error (the only documented failure modes are programmer
    /// errors — invalid address, invalid handle).
    fn __switch_arbitrate_lock(holding_thread: u32, tag_location: *const u32, self_handle: u32);

    /// `svcArbitrateUnlock(tag_location)`. Wakes one waiter and gives them
    /// ownership of the lock atomically. Caller must have set WAIT_MASK in
    /// the tag word before invoking this.
    fn __switch_arbitrate_unlock(tag_location: *const u32);
}

pub struct Mutex {
    pub(crate) tag: Atomic<u32>,
}

impl Mutex {
    #[inline]
    pub const fn new() -> Self {
        Self { tag: AtomicU32::new(UNLOCKED) }
    }

    #[inline]
    #[cfg_attr(not(test), rustc_diagnostic_item = "sys_mutex_try_lock")]
    pub fn try_lock(&self) -> bool {
        let current = unsafe { __switch_current_thread_handle() };
        self.tag.compare_exchange(UNLOCKED, current, Acquire, Relaxed).is_ok()
    }

    #[inline]
    #[cfg_attr(not(test), rustc_diagnostic_item = "sys_mutex_lock")]
    pub fn lock(&self) {
        let current = unsafe { __switch_current_thread_handle() };
        if self.tag.compare_exchange(UNLOCKED, current, Acquire, Relaxed).is_err() {
            self.lock_contended(current);
        }
    }

    #[cold]
    fn lock_contended(&self, current: u32) {
        loop {
            let state = self.tag.load(Relaxed);

            if state == UNLOCKED {
                if self.tag.compare_exchange(UNLOCKED, current, Acquire, Relaxed).is_ok() {
                    return;
                }
                continue;
            }

            if state & WAIT_MASK == 0 {
                // Mark the lock as contended before parking with the kernel.
                // If the bit was added by someone else first the kernel
                // arbiter still handles us correctly on the next pass.
                if self
                    .tag
                    .compare_exchange(state, state | WAIT_MASK, Relaxed, Relaxed)
                    .is_err()
                {
                    continue;
                }
            }

            // Park in the kernel until the current owner unlocks. On
            // success the kernel has written `current` into the tag (with
            // WAIT_MASK preserved if there are more waiters).
            unsafe {
                __switch_arbitrate_lock(
                    state & !WAIT_MASK,
                    self.addr(),
                    current,
                );
            }

            if self.tag.load(Acquire) & !WAIT_MASK == current {
                return;
            }
            // Spurious wake / stolen wake: retry from scratch.
        }
    }

    #[inline]
    #[cfg_attr(not(test), rustc_diagnostic_item = "sys_mutex_unlock")]
    pub unsafe fn unlock(&self) {
        if self.tag.swap(UNLOCKED, Release) & WAIT_MASK != 0 {
            // SAFETY: WAIT_MASK was set, so at least one thread is
            // blocked in `svcArbitrateLock` and the kernel must be told
            // to wake it.
            unsafe { __switch_arbitrate_unlock(self.addr()) }
        }
    }

    #[inline]
    pub(crate) fn addr(&self) -> *const u32 {
        &self.tag as *const Atomic<u32> as *const u32
    }
}
