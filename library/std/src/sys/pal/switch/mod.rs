//! PAL for Nintendo Switch (Horizon kernel, aarch64).
//!
//! The PAL surface is intentionally tiny — most subsystems (stdio, alloc,
//! time, …) live under `library/std/src/sys/<subsystem>/switch.rs` and are
//! wired in by patching the corresponding `mod.rs`.
//!
//! Anything not implemented falls through to `unsupported` and surfaces as
//! `io::ErrorKind::Unsupported` at runtime.

#![deny(unsafe_op_in_unsafe_fn)]

use crate::io as std_io;

// SAFETY: must be called only once during runtime initialization.
// hbloader hands us a config-entry list in x0 at `_start`; the C runtime in
// vendor/nx (rrt0) consumes it before main runs. Nothing to do here yet.
pub unsafe fn init(_argc: isize, _argv: *const *const u8, _sigpipe: u8) {}

// SAFETY: must be called only once during runtime cleanup.
pub unsafe fn cleanup() {}

pub fn unsupported<T>() -> std_io::Result<T> {
    Err(unsupported_err())
}

pub fn unsupported_err() -> std_io::Error {
    std_io::Error::UNSUPPORTED_PLATFORM
}

pub fn abort_internal() -> ! {
    // TODO: route to svcBreak (0x26) with reason=panic for cleaner Ryujinx
    // crash reports; intrinsics::abort is fine for now.
    core::intrinsics::abort();
}
