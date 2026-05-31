//! Parker PAL for Horizon: per-Parker kernel `Event` handle + atomic state
//! machine.
//!
//! `svcCreateEvent` (0x45) returns a (writable, readable) pair of handles.
//! The readable side is the one waited on with `svcWaitSynchronization`
//! (0x18) and cleared via `svcClearEvent` (0x12); the writable side is
//! signalled with `svcSignalEvent` (0x11). Both handles must outlive the
//! Parker and are closed in `Drop`.
//!
//! Handles are lazily created on the first park or unpark and protected
//! by an atomic CAS race for first-write. After that the Parker is pinned
//! and the handle values never change.
//!
//! State machine (`EMPTY` / `PARKED` / `NOTIFIED`) mirrors the standard
//! pthread/futex parker; the kernel event is just the underlying wait
//! primitive.

use crate::pin::Pin;
use crate::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use crate::sync::atomic::{Atomic, AtomicI8, AtomicU32};
use crate::time::Duration;

const EMPTY: i8 = 0;
const PARKED: i8 = -1;
const NOTIFIED: i8 = 1;

/// Sentinel: no kernel handle published yet. Real Horizon handles are
/// never zero (svc returns 0xCAFEnnnn-shaped values), so 0 is safe.
const HANDLE_UNINIT: u32 = 0;

#[repr(C)]
pub struct ParkerHandles {
    pub write_handle: u32,
    pub read_handle: u32,
}

unsafe extern "Rust" {
    /// Wraps `svcCreateEvent`. Returns `(write_handle, read_handle)`;
    /// both fields are non-zero on success, both zero on failure (the
    /// caller treats failure as fatal — there is no recovery path for a
    /// thread that can't be parked).
    fn __switch_parker_create() -> ParkerHandles;

    /// Wraps `svcWaitSynchronization(handle, -1)` then `svcClearEvent(handle)`.
    fn __switch_parker_wait(read_handle: u32);

    /// Wraps `svcWaitSynchronization(handle, timeout)` then `svcClearEvent`.
    fn __switch_parker_wait_timeout(read_handle: u32, timeout_ns: i64);

    /// Wraps `svcSignalEvent(handle)`.
    fn __switch_parker_signal(write_handle: u32);

    /// Wraps two `svcCloseHandle` calls.
    fn __switch_parker_destroy(write_handle: u32, read_handle: u32);
}

pub struct Parker {
    state: Atomic<i8>,
    write_handle: Atomic<u32>,
    read_handle: Atomic<u32>,
}

impl Parker {
    /// Constructs the parker in-place. The kernel event is created lazily
    /// on the first park / unpark to keep `Thread::new` allocation-free
    /// for threads that never park.
    ///
    /// # Safety
    /// The constructed parker must never be moved.
    pub unsafe fn new_in_place(parker: *mut Parker) {
        unsafe {
            parker.write(Parker {
                state: AtomicI8::new(EMPTY),
                write_handle: AtomicU32::new(HANDLE_UNINIT),
                read_handle: AtomicU32::new(HANDLE_UNINIT),
            });
        }
    }

    /// Ensures the underlying kernel event is created. Returns
    /// `(write, read)`. Races between concurrent first calls are
    /// resolved by CAS — losers close their handles and use the winner's.
    fn ensure_handles(&self) -> (u32, u32) {
        let mut write = self.write_handle.load(Acquire);
        if write != HANDLE_UNINIT {
            let mut read = self.read_handle.load(Acquire);
            while read == HANDLE_UNINIT {
                // The winning writer of `write_handle` publishes
                // `read_handle` immediately after — a brief spin.
                crate::hint::spin_loop();
                read = self.read_handle.load(Acquire);
            }
            return (write, read);
        }

        let handles = unsafe { __switch_parker_create() };
        assert!(
            handles.write_handle != HANDLE_UNINIT && handles.read_handle != HANDLE_UNINIT,
            "svcCreateEvent failed",
        );

        match self.write_handle.compare_exchange(
            HANDLE_UNINIT,
            handles.write_handle,
            Release,
            Acquire,
        ) {
            Ok(_) => {
                self.read_handle.store(handles.read_handle, Release);
                (handles.write_handle, handles.read_handle)
            }
            Err(prev_write) => {
                // Race lost: close our handles and use the winner's.
                unsafe {
                    __switch_parker_destroy(handles.write_handle, handles.read_handle);
                }
                write = prev_write;
                let mut read = self.read_handle.load(Acquire);
                while read == HANDLE_UNINIT {
                    crate::hint::spin_loop();
                    read = self.read_handle.load(Acquire);
                }
                (write, read)
            }
        }
    }

    pub unsafe fn park(self: Pin<&Self>) {
        // Fast path: a prior `unpark` already left us notified.
        if self.state.compare_exchange(NOTIFIED, EMPTY, Acquire, Relaxed).is_ok() {
            return;
        }

        let (_, read) = self.ensure_handles();

        loop {
            match self.state.compare_exchange(EMPTY, PARKED, Relaxed, Acquire) {
                Ok(_) => {
                    unsafe { __switch_parker_wait(read) };
                    // After a wake, we may be either NOTIFIED (real wake)
                    // or PARKED (spurious — the kernel event was cleared
                    // by something else, which shouldn't happen but is
                    // defensive). Either way reset to EMPTY.
                    if self.state.swap(EMPTY, Acquire) == NOTIFIED {
                        return;
                    }
                    // Spurious wake — loop and re-park.
                }
                Err(NOTIFIED) => {
                    // unpark beat us to it; consume the notification.
                    self.state.store(EMPTY, Relaxed);
                    return;
                }
                Err(_) => unreachable!("parker state must be EMPTY or NOTIFIED on entry"),
            }
        }
    }

    pub unsafe fn park_timeout(self: Pin<&Self>, dur: Duration) {
        if self.state.compare_exchange(NOTIFIED, EMPTY, Acquire, Relaxed).is_ok() {
            return;
        }

        let (_, read) = self.ensure_handles();

        match self.state.compare_exchange(EMPTY, PARKED, Relaxed, Acquire) {
            Ok(_) => {}
            Err(NOTIFIED) => {
                self.state.store(EMPTY, Relaxed);
                return;
            }
            Err(_) => return,
        }

        let nanos: i64 = dur.as_nanos().try_into().unwrap_or(i64::MAX);
        unsafe { __switch_parker_wait_timeout(read, nanos) };

        // Whether the wait elapsed or was woken, reset to EMPTY and
        // (implicitly) consume any pending notification.
        self.state.swap(EMPTY, Acquire);
    }

    pub fn unpark(self: Pin<&Self>) {
        // Fast publish a notification; only signal the kernel if a
        // thread is actually parked.
        match self.state.swap(NOTIFIED, Release) {
            EMPTY => {}
            NOTIFIED => {}
            PARKED => {
                // The parked thread set state=PARKED *after*
                // ensure_handles published the write handle, so we can
                // load it directly here.
                let write = self.write_handle.load(Acquire);
                debug_assert!(write != HANDLE_UNINIT, "parker signalled before handles initted");
                unsafe { __switch_parker_signal(write) }
            }
            _ => unreachable!("parker state must be EMPTY / NOTIFIED / PARKED"),
        }
    }
}

impl Drop for Parker {
    fn drop(&mut self) {
        let write = *self.write_handle.get_mut();
        let read = *self.read_handle.get_mut();
        if write != HANDLE_UNINIT {
            unsafe { __switch_parker_destroy(write, read) };
        }
    }
}
