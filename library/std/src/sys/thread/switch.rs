//! Thread PAL for Horizon.
//!
//! `Thread::new` allocates a page-aligned stack via the global allocator and
//! defers thread creation/start to the user crate (`__switch_thread_spawn`),
//! which wraps `svcCreateThread` + `svcStartThread`. The thread entrypoint is
//! a trampoline defined here in std that calls `ThreadInit::init()` and
//! issues `svcExitThread` (0x06) on return.
//!
//! `Thread::join` defers to `__switch_thread_join` (wraps
//! `svcWaitSynchronization` + `svcCloseHandle`). `sleep`/`yield_now` issue
//! `svcSleepThread` (0xB) inline. `available_parallelism` defers to
//! `__switch_thread_core_mask` (`svcGetInfo(CoreMask, ...)`) and returns
//! popcount(mask) — typically 3 for hbloader-launched homebrew (cores
//! 0/1/2; core 3 is reserved by the OS).

use crate::alloc::{Layout, alloc, dealloc};
use crate::ffi::CStr;
use crate::io;
use crate::num::NonZero;
use crate::thread::ThreadInit;
use crate::time::Duration;

pub const DEFAULT_MIN_STACK_SIZE: usize = 256 * 1024;
const STACK_ALIGN: usize = 0x1000; // Horizon page size

unsafe extern "Rust" {
    /// User-crate bridge: wraps `svcCreateThread` + `svcStartThread`.
    /// Returns the resulting kernel handle as a non-negative `i64`, or a
    /// negative error code if either svc failed.
    fn __switch_thread_spawn(
        entry: unsafe extern "C" fn(*mut u8) -> !,
        entry_arg: *mut u8,
        stack_top: *mut u8,
    ) -> i64;

    /// User-crate bridge: `svcWaitSynchronization(handle, -1)` followed by
    /// `svcCloseHandle(handle)`.
    fn __switch_thread_join(handle: u32);

    /// User-crate bridge: `svcGetInfo(CoreMask, CURRENT_PROCESS_PSEUDO_HANDLE, 0)`.
    /// Returns the raw bitmask of allowed CPU cores, or 0 on failure.
    fn __switch_thread_core_mask() -> u64;
}

unsafe extern "C" fn thread_start(arg: *mut u8) -> ! {
    // SAFETY: `arg` was produced by `Box::into_raw` in `Thread::new` below.
    let init: Box<ThreadInit> = unsafe { Box::from_raw(arg as *mut ThreadInit) };
    let rust_start = init.init();
    rust_start();
    unsafe {
        core::arch::asm!("svc 0x6", options(nomem, nostack, noreturn));
    }
}

pub struct Thread {
    handle: u32,
}

unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

impl Thread {
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Thread> {
        // Honor `Builder::stack_size` verbatim (lifecycle.rs already fills in
        // `DEFAULT_MIN_STACK_SIZE` when unset); just enforce the kernel's
        // page-alignment requirement and a one-page minimum.
        let stack_size = align_up(stack.max(STACK_ALIGN), STACK_ALIGN);
        let layout = Layout::from_size_align(stack_size, STACK_ALIGN)
            .map_err(|_| io::const_error!(io::ErrorKind::InvalidInput, "invalid stack layout"))?;
        // SAFETY: `layout` has non-zero size.
        let stack_ptr = unsafe { alloc(layout) };
        if stack_ptr.is_null() {
            return Err(io::const_error!(io::ErrorKind::OutOfMemory, "thread stack alloc failed"));
        }
        // Horizon expects `stack_top` to point one past the last byte.
        let stack_top = unsafe { stack_ptr.add(stack_size) };

        let arg = Box::into_raw(init) as *mut u8;
        // SAFETY: bridge ABI matches the `extern "Rust"` declaration above;
        // implementation provided by the user crate at link time.
        let result = unsafe { __switch_thread_spawn(thread_start, arg, stack_top) };
        if result < 0 {
            unsafe {
                drop(Box::from_raw(arg as *mut ThreadInit));
                dealloc(stack_ptr, layout);
            }
            return Err(io::const_error!(io::ErrorKind::Other, "svcCreateThread failed"));
        }
        // Stack memory is intentionally retained for the lifetime of the
        // kernel thread; `svcExitThread` returns to no joiner that could
        // reclaim it. Process teardown via `svcExitProcess` releases all
        // mappings at once.
        Ok(Thread { handle: result as u32 })
    }

    pub fn join(self) {
        // SAFETY: `self.handle` is a live thread handle that we own.
        unsafe { __switch_thread_join(self.handle) };
    }
}

pub fn available_parallelism() -> io::Result<NonZero<usize>> {
    // SAFETY: bridge has no preconditions.
    let mask = unsafe { __switch_thread_core_mask() };
    NonZero::new(mask.count_ones() as usize)
        .ok_or_else(|| io::const_error!(io::ErrorKind::Other, "no cores available"))
}

pub fn current_os_id() -> Option<u64> {
    None
}

pub fn set_name(_name: &CStr) {
    // svcSetThreadName doesn't exist on Horizon — names are bookkeeping
    // owned by libnx/libstratosphere, not by the kernel. No-op for now.
}

pub fn sleep(dur: Duration) {
    let nanos = dur.as_nanos().min(i64::MAX as u128) as i64;
    unsafe { svc_sleep_thread(nanos) };
}

pub fn yield_now() {
    // svcSleepThread(-1) — yield with core migration.
    unsafe { svc_sleep_thread(-1) };
}

#[inline]
unsafe fn svc_sleep_thread(nanos: i64) {
    unsafe {
        core::arch::asm!(
            "svc 0xB",
            in("x0") nanos,
            lateout("x0") _,
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
const fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}
