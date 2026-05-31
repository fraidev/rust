//! Thread-local storage PAL for Horizon.
//!
//! Mirrors the API shape of `sys/thread_local/os.rs` (lazy `Key`-backed
//! `Storage<T, ALIGN>` + `LocalPointer`) but delegates the per-thread slot
//! table to the user crate via `__switch_tls_*` bridge symbols. The user
//! crate implements the slot table on top of Horizon's `ThreadLocalRegion`
//! reachable through `TPIDRRO_EL0`.
//!
//! Switch has no thread-exit callback so TLS destructors never fire. The
//! `destroy_value` shim is kept for ABI parity with `os.rs` but is dead code
//! today — `Value<T>` boxes leak on thread exit. The kernel reclaims them as
//! part of process teardown.

use crate::alloc::{self, GlobalAlloc, Layout, System};
use crate::cell::Cell;
use crate::marker::PhantomData;
use crate::mem::ManuallyDrop;
use crate::ops::Deref;
use crate::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use crate::ptr::{self, NonNull};
use crate::sync::atomic::{Atomic, AtomicU32, Ordering};

use super::{abort_on_dtor_unwind, guard};

#[doc(hidden)]
#[allow_internal_unstable(thread_local_internals)]
#[allow_internal_unsafe]
#[unstable(feature = "thread_local_internals", issue = "none")]
#[rustc_macro_transparency = "semiopaque"]
pub macro thread_local_inner {
    // used to generate the `LocalKey` value for `thread_local!`.
    (@key $t:ty, $($(#[$($align_attr:tt)*])+)?, $init:expr) => {{
        #[inline]
        fn __rust_std_internal_init_fn() -> $t { $init }

        unsafe {
            $crate::thread::LocalKey::new(|__rust_std_internal_init| {
                static __RUST_STD_INTERNAL_VAL: $crate::thread::local_impl::Storage<$t, {
                    $({
                        $(#[$($align_attr)*])+
                        #[allow(unused)]
                        static DUMMY: () = ();
                    })?

                    #[allow(unused_mut)]
                    let mut final_align = $crate::thread::local_impl::value_align::<$t>();
                    $($($crate::thread::local_impl::thread_local_inner!(@align final_align, $($align_attr)*);)+)?
                    final_align
                }>
                    = $crate::thread::local_impl::Storage::new();
                __RUST_STD_INTERNAL_VAL.get(__rust_std_internal_init, __rust_std_internal_init_fn)
            })
        }
    }},

    (@align $final_align:ident, rustc_align_static($($align:tt)*) $(, $($attr_rest:tt)+)?) => {
        let new_align: $crate::primitive::usize = $($align)*;
        if new_align > $final_align {
            $final_align = new_align;
        }

        $($crate::thread::local_impl::thread_local_inner!(@align $final_align, $($attr_rest)+);)?
    },

    (@align $final_align:ident, cfg_attr($cfg_pred:expr, $($cfg_rhs:tt)*) $(, $($attr_rest:tt)+)?) => {
        #[cfg($cfg_pred)]
        {
            $crate::thread::local_impl::thread_local_inner!(@align $final_align, $($cfg_rhs)*);
        }

        $($crate::thread::local_impl::thread_local_inner!(@align $final_align, $($attr_rest)+);)?
    },
}

/// Per-`thread_local!` storage; the state lives in the per-thread slot
/// keyed by `LazyKey`.
/// INVARIANT: `ALIGN` is no less than `value_align::<T>()`.
#[allow(missing_debug_implementations)]
pub struct Storage<T, const ALIGN: usize> {
    key: LazyKey,
    marker: PhantomData<Cell<T>>,
}

unsafe impl<T, const ALIGN: usize> Sync for Storage<T, ALIGN> {}

#[repr(C)]
struct Value<T: 'static> {
    // First field — `#[rustc_align_static]` aligns on `Value<T>`.
    value: T,
    key: Key,
}

pub const fn value_align<T: 'static>() -> usize {
    crate::mem::align_of::<Value<T>>()
}

/// `Box<Value<T>, System>`-equivalent that respects a const `ALIGN`.
struct AlignedSystemBox<T: 'static, const ALIGN: usize> {
    ptr: NonNull<Value<T>>,
}

impl<T: 'static, const ALIGN: usize> AlignedSystemBox<T, ALIGN> {
    #[inline]
    fn new(v: Value<T>) -> Self {
        let layout = Layout::new::<Value<T>>().align_to(ALIGN).unwrap();
        let ptr: *mut Value<T> = (unsafe { System.alloc(layout) }).cast();
        let Some(ptr) = NonNull::new(ptr) else {
            alloc::handle_alloc_error(layout);
        };
        unsafe { ptr.write(v) };
        Self { ptr }
    }

    #[inline]
    fn into_raw(b: Self) -> *mut Value<T> {
        let md = ManuallyDrop::new(b);
        md.ptr.as_ptr()
    }

    #[inline]
    unsafe fn from_raw(ptr: *mut Value<T>) -> Self {
        Self { ptr: unsafe { NonNull::new_unchecked(ptr) } }
    }
}

impl<T: 'static, const ALIGN: usize> Deref for AlignedSystemBox<T, ALIGN> {
    type Target = Value<T>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { &*(self.ptr.as_ptr()) }
    }
}

impl<T: 'static, const ALIGN: usize> Drop for AlignedSystemBox<T, ALIGN> {
    #[inline]
    fn drop(&mut self) {
        let layout = Layout::new::<Value<T>>().align_to(ALIGN).unwrap();
        unsafe {
            let unwind_result = catch_unwind(AssertUnwindSafe(|| self.ptr.drop_in_place()));
            System.dealloc(self.ptr.as_ptr().cast(), layout);
            if let Err(payload) = unwind_result {
                resume_unwind(payload);
            }
        }
    }
}

impl<T: 'static, const ALIGN: usize> Storage<T, ALIGN> {
    pub const fn new() -> Storage<T, ALIGN> {
        Storage { key: LazyKey::new(Some(destroy_value::<T, ALIGN>)), marker: PhantomData }
    }

    /// Gets a pointer to the TLS value, initializing if needed. Returns null
    /// if the TLS value's destructor is running (cannot happen on switch
    /// today since destructors don't fire).
    pub fn get(&'static self, i: Option<&mut Option<T>>, f: impl FnOnce() -> T) -> *const T {
        let key = self.key.force();
        let ptr = unsafe { get(key) as *mut Value<T> };
        if ptr.addr() > 1 {
            // SAFETY: pointer non-sentinel + owned by this `Storage`.
            unsafe { &(*ptr).value }
        } else {
            unsafe { Self::try_initialize(key, ptr, i, f) }
        }
    }

    /// # Safety
    /// * `key` must be the result of calling `self.key.force()`
    /// * `ptr` must be the current value associated with `key`.
    unsafe fn try_initialize(
        key: Key,
        ptr: *mut Value<T>,
        i: Option<&mut Option<T>>,
        f: impl FnOnce() -> T,
    ) -> *const T {
        if ptr.addr() == 1 {
            // Destructor running — bail.
            return ptr::null();
        }

        let value = AlignedSystemBox::<T, ALIGN>::new(Value {
            value: i.and_then(Option::take).unwrap_or_else(f),
            key,
        });
        let ptr = AlignedSystemBox::into_raw(value);

        let old = unsafe {
            let old = get(key) as *mut Value<T>;
            set(key, ptr as *mut u8);
            old
        };

        if !old.is_null() {
            // Recursive init replaced an old box — drop it now.
            drop(unsafe { AlignedSystemBox::<T, ALIGN>::from_raw(old) });
        }

        unsafe { &(*ptr).value }
    }
}

unsafe extern "C" fn destroy_value<T: 'static, const ALIGN: usize>(ptr: *mut u8) {
    // Dead code on Switch (no thread-exit hook) — kept for ABI parity with
    // `os.rs`. If a future US wires up a real thread-exit callback that
    // walks the slot table and invokes destructors, this routine becomes
    // live.
    abort_on_dtor_unwind(|| {
        let ptr = unsafe { AlignedSystemBox::<T, ALIGN>::from_raw(ptr as *mut Value<T>) };
        let key = ptr.key;
        unsafe { set(key, ptr::without_provenance_mut(1)) };
        drop(ptr);
        unsafe { set(key, ptr::null_mut()) };
        guard::enable();
    });
}

#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro local_pointer {
    () => {},
    ($vis:vis static $name:ident; $($rest:tt)*) => {
        $vis static $name: $crate::sys::thread_local::LocalPointer = $crate::sys::thread_local::LocalPointer::__new();
        $crate::sys::thread_local::local_pointer! { $($rest)* }
    },
}

pub(crate) struct LocalPointer {
    key: LazyKey,
}

impl LocalPointer {
    pub const fn __new() -> LocalPointer {
        LocalPointer { key: LazyKey::new(None) }
    }

    pub fn get(&'static self) -> *mut () {
        unsafe { get(self.key.force()) as *mut () }
    }

    pub fn set(&'static self, p: *mut ()) {
        unsafe { set(self.key.force(), p as *mut u8) }
    }
}

// -----------------------------------------------------------------------
// Key impl — racy `LazyKey` over the user-crate slot bridge.
// -----------------------------------------------------------------------

type Key = u32;

const KEY_SENTVAL: u32 = 0;

struct LazyKey {
    key: Atomic<u32>,
    dtor: Option<unsafe extern "C" fn(*mut u8)>,
}

impl LazyKey {
    const fn new(dtor: Option<unsafe extern "C" fn(*mut u8)>) -> LazyKey {
        LazyKey { key: AtomicU32::new(KEY_SENTVAL), dtor }
    }

    #[inline]
    fn force(&self) -> Key {
        match self.key.load(Ordering::Acquire) {
            KEY_SENTVAL => self.lazy_init(),
            n => n,
        }
    }

    #[cold]
    fn lazy_init(&self) -> Key {
        // The user-crate allocator never returns `KEY_SENTVAL` (0), so a
        // single allocation suffices — no `os.rs`-style "alloc twice" dance.
        let key = unsafe { __switch_tls_alloc_slot(self.dtor) };
        rtassert!(key != KEY_SENTVAL);
        match self.key.compare_exchange(
            KEY_SENTVAL,
            key,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(_) => key,
            // CAS lost: keep the racing winner. Slots are never recycled on
            // Switch (no `__switch_tls_destroy_slot`), so the extra key
            // simply remains unused for the rest of the process lifetime.
            Err(n) => n,
        }
    }
}

#[inline]
unsafe fn get(key: Key) -> *mut u8 {
    unsafe { __switch_tls_get(key) }
}

#[inline]
unsafe fn set(key: Key, val: *mut u8) {
    unsafe { __switch_tls_set(key, val) }
}

unsafe extern "Rust" {
    /// Allocates a fresh slot index. The user crate guarantees the returned
    /// key is never `0` and is stable for the process lifetime. `dtor` is
    /// recorded against the key for a hypothetical future thread-exit hook;
    /// today it is never invoked on Switch.
    fn __switch_tls_alloc_slot(dtor: Option<unsafe extern "C" fn(*mut u8)>) -> u32;
    /// Reads the current thread's value at `key`. Returns null if unset.
    fn __switch_tls_get(key: u32) -> *mut u8;
    /// Writes `val` to the current thread's slot at `key`.
    fn __switch_tls_set(key: u32, val: *mut u8);
}
