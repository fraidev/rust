//! Time PAL for Horizon.
//!
//! `Instant` reads `cntpct_el0` — the ARM generic counter, accessible from
//! EL0 on Switch. Frequency is fixed at 19.2 MHz on every retail unit.
//!
//! `SystemTime` defers to a user-crate bridge symbol `__switch_system_time_now`
//! that opens `time:u` and calls `ISystemClock::GetCurrentTime`. Same pattern
//! as the random PAL: std stays IPC-marshalling-free, nx owns the protocol.

use crate::time::Duration;

#[repr(C)]
pub struct SwitchSystemTime {
    pub seconds: i64,
    pub nanos: u32,
}

unsafe extern "Rust" {
    /// User-crate bridge: returns POSIX seconds since the UNIX epoch and an
    /// optional sub-second nanos component. Implemented by the executable on
    /// top of `time:u`. Must not panic and must not allocate beyond what the
    /// global allocator can already satisfy at call time.
    fn __switch_system_time_now() -> SwitchSystemTime;
}

const TICKS_PER_SECOND: u64 = 19_200_000;

#[inline]
fn read_cntpct() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!("mrs {0}, cntpct_el0", out(reg) val, options(nomem, nostack));
    }
    val
}

fn ticks_to_duration(ticks: u64) -> Duration {
    let secs = ticks / TICKS_PER_SECOND;
    let rem = ticks % TICKS_PER_SECOND;
    let nanos = (rem * 1_000_000_000) / TICKS_PER_SECOND;
    Duration::new(secs, nanos as u32)
}

fn duration_to_ticks(d: &Duration) -> Option<u64> {
    let secs_ticks = d.as_secs().checked_mul(TICKS_PER_SECOND)?;
    let nanos_ticks = (d.subsec_nanos() as u64).checked_mul(TICKS_PER_SECOND)? / 1_000_000_000;
    secs_ticks.checked_add(nanos_ticks)
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Instant(u64);

impl Instant {
    pub fn now() -> Instant {
        Instant(read_cntpct())
    }

    pub fn checked_sub_instant(&self, other: &Instant) -> Option<Duration> {
        let diff = self.0.checked_sub(other.0)?;
        Some(ticks_to_duration(diff))
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_add(duration_to_ticks(other)?)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<Instant> {
        Some(Instant(self.0.checked_sub(duration_to_ticks(other)?)?))
    }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SystemTime(Duration);

pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::from_secs(0));

impl SystemTime {
    pub const MAX: SystemTime = SystemTime(Duration::MAX);
    pub const MIN: SystemTime = SystemTime(Duration::ZERO);

    pub fn now() -> SystemTime {
        // SAFETY: `__switch_system_time_now` is provided by the user crate
        // (typically a thin wrapper over `nx::time` → `time:u`) at link
        // time and must obey the `fn() -> SwitchSystemTime` ABI declared
        // above.
        let raw = unsafe { __switch_system_time_now() };
        // The kernel's RTC can legitimately be unset (returns 0) on factory
        // images; clamp negatives to UNIX_EPOCH rather than panicking.
        let secs = raw.seconds.max(0) as u64;
        SystemTime(Duration::new(secs, raw.nanos.min(999_999_999)))
    }

    pub fn sub_time(&self, other: &SystemTime) -> Result<Duration, Duration> {
        self.0.checked_sub(other.0).ok_or_else(|| other.0 - self.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_add(*other)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_sub(*other)?))
    }
}
