//! Allocator for Switch. Uses dlmalloc over a 16 MiB static heap.
//!
//! Switch's real heap is set up by hbloader at launch and can be grown via
//! svcSetHeapSize (SVC 0x01). A static buffer is sufficient for first-cut
//! programs; replace with svc-backed sbrk once vendor/nx is wired into rrt0.
//!
//! Threading note: a tiny spinlock guards `DLMALLOC` so that the per-thread
//! TLS lazy-init path (which allocates a boxed `Value<T>` per `thread_local!`)
//! does not race when two worker threads call `with(...)` for the first time
//! concurrently. dlmalloc is not internally synchronised.

// FIXME(static_mut_refs): allow until the dlmalloc state moves into a cell.
#![allow(static_mut_refs)]

use crate::alloc::{GlobalAlloc, Layout, System};
use crate::hint;
use crate::ptr;
use crate::sync::atomic::{AtomicBool, Ordering};

const HEAP_SIZE: usize = 16 * 1024 * 1024;

#[repr(align(16))]
struct Heap([u8; HEAP_SIZE]);

static mut HEAP: Heap = Heap([0; HEAP_SIZE]);
static mut DLMALLOC: dlmalloc::Dlmalloc<Switch> = dlmalloc::Dlmalloc::new_with_allocator(Switch);

struct Switch;

unsafe impl dlmalloc::Allocator for Switch {
    fn alloc(&self, _size: usize) -> (*mut u8, usize, u32) {
        static INIT: AtomicBool = AtomicBool::new(false);
        if !INIT.swap(true, Ordering::Relaxed) {
            unsafe { ((&raw mut HEAP.0) as *mut u8, HEAP_SIZE, 0) }
        } else {
            (ptr::null_mut(), 0, 0)
        }
    }

    fn remap(&self, _ptr: *mut u8, _old: usize, _new: usize, _can_move: bool) -> *mut u8 {
        ptr::null_mut()
    }

    fn free_part(&self, _ptr: *mut u8, _old: usize, _new: usize) -> bool {
        false
    }

    fn free(&self, _ptr: *mut u8, _size: usize) -> bool {
        false
    }

    fn can_release_part(&self, _flags: u32) -> bool {
        false
    }

    fn allocates_zeros(&self) -> bool {
        // BSS-backed static buffer is zero-initialized once at startup, but
        // dlmalloc carves it up internally and reuses freed regions, so we
        // can't promise zeroing post-init.
        false
    }

    fn page_size(&self) -> usize {
        0x1000
    }
}

static DLMALLOC_LOCK: AtomicBool = AtomicBool::new(false);

struct DlmallocGuard;

impl DlmallocGuard {
    #[inline]
    fn acquire() -> Self {
        while DLMALLOC_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            hint::spin_loop();
        }
        DlmallocGuard
    }
}

impl Drop for DlmallocGuard {
    #[inline]
    fn drop(&mut self) {
        DLMALLOC_LOCK.store(false, Ordering::Release);
    }
}

#[stable(feature = "alloc_system_type", since = "1.28.0")]
unsafe impl GlobalAlloc for System {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _g = DlmallocGuard::acquire();
        unsafe { DLMALLOC.malloc(layout.size(), layout.align()) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _g = DlmallocGuard::acquire();
        unsafe { DLMALLOC.calloc(layout.size(), layout.align()) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _g = DlmallocGuard::acquire();
        unsafe { DLMALLOC.free(ptr, layout.size(), layout.align()) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _g = DlmallocGuard::acquire();
        unsafe { DLMALLOC.realloc(ptr, layout.size(), layout.align(), new_size) }
    }
}
