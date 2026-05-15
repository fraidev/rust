//! Time PAL for Horizon.
//!
//! `Instant` reads `cntpct_el0` — the ARM generic counter, accessible from
//! EL0 on Switch. Frequency is fixed at 19.2 MHz on every retail unit.
//!
//! `SystemTime` is not implemented yet; it requires the `time:s` /
//! `psc:m` services from vendor/nx, which need an IPC session established
//! after `_start` runs (TODO).

use crate::time::Duration;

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

// SystemTime: not implemented. Re-use the unsupported scaffolding semantics —
// the type compiles, but `now()` panics. Matches what other tier-3 targets
// do until their RTC service is wired up.

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SystemTime(Duration);

pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::from_secs(0));

impl SystemTime {
    pub const MAX: SystemTime = SystemTime(Duration::MAX);
    pub const MIN: SystemTime = SystemTime(Duration::ZERO);

    pub fn now() -> SystemTime {
        panic!("SystemTime not yet implemented on Switch (needs time:s service)")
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
