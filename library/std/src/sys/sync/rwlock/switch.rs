//! Writer-preferring RwLock for Horizon, built on the Switch Mutex +
//! Condvar PAL.
//!
//! Layout:
//!
//! ```text
//!   lock          : Mutex            — guards `state`
//!   state.readers : u32              — active reader count
//!   state.writer  : bool             — true if a writer holds the lock
//!   state.writers_waiting : u32      — number of writers in the wait queue
//!   reader_ok     : Condvar          — readers wait here when a writer
//!                                       is active or has priority
//!   writer_ok     : Condvar          — writers wait here while either
//!                                       readers or another writer hold
//!                                       the lock
//! ```
//!
//! Writer-preference avoids reader starvation when there's a steady stream
//! of readers and at least one writer pending. The cost is that a reader
//! arriving while writers are queued has to wait, even if the lock is
//! currently held only by readers.

use crate::cell::UnsafeCell;
use crate::sys::sync::{Condvar, Mutex};

struct RwState {
    readers: u32,
    writer: bool,
    writers_waiting: u32,
}

pub struct RwLock {
    lock: Mutex,
    state: UnsafeCell<RwState>,
    reader_ok: Condvar,
    writer_ok: Condvar,
}

unsafe impl Send for RwLock {}
unsafe impl Sync for RwLock {}

impl RwLock {
    #[inline]
    pub const fn new() -> Self {
        Self {
            lock: Mutex::new(),
            state: UnsafeCell::new(RwState { readers: 0, writer: false, writers_waiting: 0 }),
            reader_ok: Condvar::new(),
            writer_ok: Condvar::new(),
        }
    }

    #[inline]
    pub fn read(&self) {
        self.lock.lock();
        // SAFETY: `lock` guards `state`.
        unsafe {
            let s = &mut *self.state.get();
            while s.writer || s.writers_waiting > 0 {
                self.reader_ok.wait(&self.lock);
            }
            s.readers = s.readers.checked_add(1).expect("rwlock overflowed read locks");
            self.lock.unlock();
        }
    }

    #[inline]
    pub fn try_read(&self) -> bool {
        if !self.lock.try_lock() {
            return false;
        }
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            let granted = !(s.writer || s.writers_waiting > 0);
            if granted {
                s.readers = s.readers.checked_add(1).expect("rwlock overflowed read locks");
            }
            self.lock.unlock();
            granted
        }
    }

    #[inline]
    pub fn write(&self) {
        self.lock.lock();
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            s.writers_waiting += 1;
            while s.writer || s.readers > 0 {
                self.writer_ok.wait(&self.lock);
            }
            s.writers_waiting -= 1;
            s.writer = true;
            self.lock.unlock();
        }
    }

    #[inline]
    pub fn try_write(&self) -> bool {
        if !self.lock.try_lock() {
            return false;
        }
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            let granted = !s.writer && s.readers == 0;
            if granted {
                s.writer = true;
            }
            self.lock.unlock();
            granted
        }
    }

    #[inline]
    pub unsafe fn read_unlock(&self) {
        self.lock.lock();
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            debug_assert!(s.readers > 0, "rwlock read_unlock with no readers");
            s.readers -= 1;
            if s.readers == 0 && s.writers_waiting > 0 {
                self.writer_ok.notify_one();
            }
            self.lock.unlock();
        }
    }

    #[inline]
    pub unsafe fn write_unlock(&self) {
        self.lock.lock();
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            debug_assert!(s.writer, "rwlock write_unlock with no writer");
            s.writer = false;
            if s.writers_waiting > 0 {
                self.writer_ok.notify_one();
            } else {
                self.reader_ok.notify_all();
            }
            self.lock.unlock();
        }
    }

    #[inline]
    pub unsafe fn downgrade(&self) {
        self.lock.lock();
        // SAFETY: we hold `lock`.
        unsafe {
            let s = &mut *self.state.get();
            debug_assert!(s.writer, "rwlock downgrade with no writer");
            s.writer = false;
            s.readers = 1;
            // Other readers may now proceed; queued writers stay queued.
            self.reader_ok.notify_all();
            self.lock.unlock();
        }
    }
}
