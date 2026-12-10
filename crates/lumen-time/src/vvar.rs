//! Shared, pointer-free clock state for the x86-64 vDSO.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

pub const CLOCK_OK: u32 = 1;
pub const GETCPU_RDPID: u32 = 2;
pub const GETCPU_RDTSCP: u32 = 4;

/// The user-readable page's ABI. All bytes after this structure are zero.
#[repr(C)]
pub struct VvarData {
    pub seq: AtomicU32,
    pub flags: AtomicU32,
    pub tsc_hz: AtomicU64,
    pub realtime_sec: AtomicU64,
    pub realtime_mono_ns: AtomicU64,
}

/// A coherent clock configuration, with no addresses or kernel-only data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub flags: u32,
    pub tsc_hz: u64,
    pub realtime_sec: u64,
    pub realtime_mono_ns: u64,
}

impl VvarData {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            tsc_hz: AtomicU64::new(0),
            realtime_sec: AtomicU64::new(0),
            realtime_mono_ns: AtomicU64::new(0),
        }
    }

    /// Publish a configuration. Callers must serialize writers and prevent
    /// interruption by a reader on the writing CPU until publication finishes.
    pub fn publish(&self, value: Snapshot) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.flags.store(value.flags, Ordering::Relaxed);
        self.tsc_hz.store(value.tsc_hz, Ordering::Relaxed);
        self.realtime_sec.store(value.realtime_sec, Ordering::Relaxed);
        self.realtime_mono_ns.store(value.realtime_mono_ns, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Read a coherent configuration and a counter sample taken inside its
    /// sequence interval. `counter` must keep its read after the acquire load.
    #[inline(always)]
    pub fn read(&self, counter: impl FnMut() -> u64) -> (Snapshot, u64) {
        self.read_steps(counter, |_| {})
    }

    #[inline(always)]
    fn read_steps(&self, mut counter: impl FnMut() -> u64, mut step: impl FnMut(u8)) -> (Snapshot, u64) {
        loop {
            step(0);
            let seq = self.seq.load(Ordering::Acquire);
            step(1);
            if seq & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let flags = self.flags.load(Ordering::Relaxed);
            step(2);
            let tsc_hz = self.tsc_hz.load(Ordering::Relaxed);
            step(3);
            let realtime_sec = self.realtime_sec.load(Ordering::Relaxed);
            step(4);
            let realtime_mono_ns = self.realtime_mono_ns.load(Ordering::Relaxed);
            step(5);
            let ticks = counter();
            step(6);
            fence(Ordering::Acquire);
            step(7);
            if self.seq.load(Ordering::Relaxed) == seq {
                return (Snapshot { flags, tsc_hz, realtime_sec, realtime_mono_ns }, ticks);
            }
        }
    }
}

impl Default for VvarData {
    fn default() -> Self {
        Self::new()
    }
}

/// Realtime from the RTC's whole-second anchor and monotonic nanoseconds.
/// A zero anchor gives time since the counter reset. Arithmetic saturates.
#[inline(always)]
pub fn realtime(mono_ns: u64, anchor_sec: u64, anchor_ns: u64) -> (u64, u64) {
    let delta = mono_ns.saturating_sub(anchor_ns);
    (anchor_sec.saturating_add(delta / crate::NS_PER_SEC), delta % crate::NS_PER_SEC)
}

/// Ticks lost when an ordered cross-CPU counter sample runs backwards.
pub fn warp_ticks(first: u64, second: u64) -> u64 {
    first.saturating_sub(second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vvar_retries_a_write_during_the_counter_sample() {
        let page = VvarData::new();
        let a = Snapshot { flags: CLOCK_OK, tsc_hz: 17, realtime_sec: 23, realtime_mono_ns: 42 };
        page.publish(a);
        let b = Snapshot { flags: 7, tsc_hz: 31, realtime_sec: 53, realtime_mono_ns: 64 };
        let mut calls = 0;
        let got = page.read(|| {
            calls += 1;
            if calls == 1 {
                page.publish(b);
            }
            calls
        });
        assert_eq!(got, (b, 2));
        assert_eq!(page.seq.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn vvar_sequence_wraps_to_even() {
        let page = VvarData::new();
        page.seq.store(u32::MAX - 1, Ordering::Relaxed);
        page.publish(Snapshot::default());
        assert_eq!(page.seq.load(Ordering::Relaxed), 0);
        assert_eq!(page.read(|| 9), (Snapshot::default(), 9));
        assert_eq!(core::mem::size_of::<VvarData>(), 32);
    }

    #[test]
    fn shared_clock_matches_the_kernel_formula() {
        let mut seed = 718u64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let hz = (seed >> 32) + 1;
            let n = crate::Clock::new(hz).unwrap().ns(seed);
            assert_eq!(n, ((u128::from(seed) * 1_000_000_000 / u128::from(hz)).min(u64::MAX as u128)) as u64);
            let anchor = n / 2;
            assert_eq!(realtime(n, 1234, anchor), (1234 + (n - anchor) / 1_000_000_000, (n - anchor) % 1_000_000_000));
        }
        assert_eq!(realtime(5, 7, 9), (7, 0));
        assert_eq!(realtime(u64::MAX, u64::MAX, 0).0, u64::MAX);
        assert_eq!(crate::Clock::new(0), None);
    }

    #[test]
    fn warp_decision_accepts_stalls_but_not_backwards_reads() {
        assert_eq!(warp_ticks(9, 8), 1);
        assert_eq!(warp_ticks(9, 9), 0);
        assert_eq!(warp_ticks(9, u64::MAX), 0);
        assert_eq!(warp_ticks(u64::MAX, 0), u64::MAX);
    }
}

#[cfg(test)]
mod interleavings {
    use super::*;

    #[test]
    fn vvar_writer_interleaved_at_every_reader_step() {
        let a = Snapshot { flags: 1, tsc_hz: 2, realtime_sec: 3, realtime_mono_ns: 4 };
        let b = Snapshot { flags: 5, tsc_hz: 6, realtime_sec: 7, realtime_mono_ns: 8 };
        for boundary in 0..=7 {
            let page = VvarData::new();
            page.publish(a);
            let mut wrote = false;
            let mut attempts = 0;
            let (value, _) = page.read_steps(
                || 99,
                |step| {
                    if step == 0 {
                        attempts += 1;
                        assert!(attempts <= 2);
                    }
                    if step == boundary && !wrote {
                        page.publish(b);
                        wrote = true;
                    }
                },
            );
            assert_eq!(value, b, "write at step {boundary}");
            assert_eq!(attempts, if boundary == 0 { 1 } else { 2 });
        }
    }

    #[test]
    fn vvar_odd_sequence_is_retried() {
        let page = VvarData::new();
        page.seq.store(1, Ordering::Relaxed);
        let mut attempts = 0;
        let mut samples = 0;
        page.read_steps(
            || {
                samples += 1;
                0
            },
            |step| {
                if step == 0 {
                    attempts += 1;
                    assert!(attempts <= 2);
                    if attempts == 2 {
                        page.seq.store(2, Ordering::Release);
                    }
                }
            },
        );
        assert_eq!((attempts, samples), (2, 1));
    }
}

#[cfg(test)]
mod partial_writes {
    use super::*;

    #[test]
    fn vvar_never_returns_a_partially_published_configuration() {
        let old = Snapshot { flags: 1, tsc_hz: 2, realtime_sec: 3, realtime_mono_ns: 4 };
        let new = Snapshot { flags: 5, tsc_hz: 6, realtime_sec: 7, realtime_mono_ns: 8 };
        // A writer begins at every reader boundary and advances one atomic
        // operation every one to four reader boundaries, including retries.
        for begin in 0..=7 {
            for spacing in 1..=4 {
                let page = VvarData::new();
                page.publish(old);
                let mut boundary = 0;
                let mut writer_step = 0;
                let (got, _) = page.read_steps(
                    || 99,
                    |_| {
                        assert!(boundary < 100, "reader failed to make progress");
                        if boundary >= begin && (boundary - begin) % spacing == 0 {
                            match writer_step {
                                0 => {
                                    page.seq.store(3, Ordering::Relaxed);
                                    fence(Ordering::Release);
                                }
                                1 => page.flags.store(new.flags, Ordering::Relaxed),
                                2 => page.tsc_hz.store(new.tsc_hz, Ordering::Relaxed),
                                3 => page.realtime_sec.store(new.realtime_sec, Ordering::Relaxed),
                                4 => page.realtime_mono_ns.store(new.realtime_mono_ns, Ordering::Relaxed),
                                5 => page.seq.store(4, Ordering::Release),
                                _ => (),
                            }
                            writer_step += 1;
                        }
                        boundary += 1;
                    },
                );
                assert_eq!(got, new, "begin={begin}, spacing={spacing}");
                assert!(writer_step >= 6);
            }
        }
    }
}
