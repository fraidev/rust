//! Condvar PAL for Horizon, built on `svcWaitProcessWideKeyAtomic` (0x1C) +
//! `svcSignalProcessWideKey` (0x1D).
//!
//! The Horizon kernel ties the condvar wait to the supplied mutex's tag
//! location: it atomically performs an `arbitrate_unlock` on the mutex,
//! parks on the cv word, and on wake re-runs `arbitrate_lock` with the
//! caller's thread handle. Re-acquisition is the kernel's job — we never
//! call `Mutex::lock` on the wake path ourselves.
//!
//! The cv word is a 32-bit counter the kernel uses internally for ordering;
//! we initialise it to 0 and otherwise never touch it from user space.

use crate::sync::atomic::{Atomic, AtomicU32};
use crate::sys::sync::Mutex;
use crate::time::Duration;

unsafe extern "Rust" {
    fn __switch_current_thread_handle() -> u32;

    /// `svcWaitProcessWideKeyAtomic(cv_addr, tag_addr, self_handle, timeout_ns)`.
    /// Returns `true` when woken by a `signal_process_wide_key` call,
    /// `false` when the timeout elapsed. Aborts on any other kernel error.
    fn __switch_wait_process_wide_key_atomic(
        cv: *const u32,
        tag: *const u32,
        self_handle: u32,
        timeout_ns: i64,
    ) -> bool;

    /// `svcSignalProcessWideKey(cv_addr, count)`. `count = -1` wakes all
    /// waiters; otherwise the lesser of `count` and the queue length.
    fn __switch_signal_process_wide_key(cv: *const u32, count: i32);
}

pub struct Condvar {
    cv: Atomic<u32>,
}

impl Condvar {
    #[inline]
    pub const fn new() -> Self {
        Self { cv: AtomicU32::new(0) }
    }

    #[inline]
    pub fn notify_one(&self) {
        unsafe { __switch_signal_process_wide_key(self.addr(), 1) }
    }

    #[inline]
    pub fn notify_all(&self) {
        unsafe { __switch_signal_process_wide_key(self.addr(), -1) }
    }

    pub unsafe fn wait(&self, mutex: &Mutex) {
        let current = unsafe { __switch_current_thread_handle() };
        unsafe {
            __switch_wait_process_wide_key_atomic(self.addr(), mutex.addr(), current, -1);
        }
    }

    pub unsafe fn wait_timeout(&self, mutex: &Mutex, dur: Duration) -> bool {
        let current = unsafe { __switch_current_thread_handle() };
        let nanos: i64 = dur.as_nanos().try_into().unwrap_or(i64::MAX);
        unsafe {
            __switch_wait_process_wide_key_atomic(self.addr(), mutex.addr(), current, nanos)
        }
    }

    #[inline]
    fn addr(&self) -> *const u32 {
        &self.cv as *const Atomic<u32> as *const u32
    }
}
