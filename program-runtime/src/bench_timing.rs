//! Benchmark-only timestamps shared by the runtime and the `sol_bench_timestamp`
//! syscall (see `solana_syscalls::syscall_timing`).
//!
//! Timestamps are `(tag, ticks)` pairs recorded into a thread-local buffer.
//! Besides the guest-issued stamps, the runtime brackets the execution of every
//! nested (CPI callee) program with two [`CALLEE_EXECUTE_TAG`] stamps, so a
//! benchmark can separate the cost of a CPI from the callee's own execution.
//! Those runtime stamps are only recorded after [`enable_callee_stamps`], so
//! that other tests built with this feature do not accumulate them.
//!
//! This must never be enabled in production builds.
#![cfg(feature = "dev-context-only-utils")]

use std::cell::{Cell, RefCell};

/// Tag of the stamps the runtime records right before and right after
/// executing a CPI callee (`EbpfVm::execute_program`).
pub const CALLEE_EXECUTE_TAG: u64 = u64::MAX;

thread_local! {
    static STAMPS: RefCell<Vec<(u64, u64)>> = RefCell::new(Vec::with_capacity(1 << 20));
    static CALLEE_STAMPS: Cell<bool> = const { Cell::new(false) };
}

#[cfg(target_arch = "x86_64")]
fn invariant_tsc() -> bool {
    use {
        core::arch::x86_64::{__cpuid, __get_cpuid_max},
        std::sync::OnceLock,
    };

    static INVARIANT: OnceLock<bool> = OnceLock::new();
    *INVARIANT.get_or_init(|| {
        // Check the extended leaf exists before querying it.
        let (max_ext, _) = __get_cpuid_max(0x8000_0000);
        max_ext >= 0x8000_0007 && (__cpuid(0x8000_0007).edx & (1 << 8)) != 0
    })
}

/// Reads a monotonic tick counter.
///
/// On x86_64 this is the (invariant) TSC, serialized with `lfence` so the read
/// is not reordered with surrounding instructions. Elsewhere it falls back to
/// nanoseconds from `Instant`.
#[inline(always)]
pub fn read_ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    if invariant_tsc() {
        return unsafe {
            use core::arch::x86_64::{_mm_lfence, _rdtsc};
            _mm_lfence();
            let t = _rdtsc();
            _mm_lfence();
            t
        };
    }

    use std::{sync::OnceLock, time::Instant};
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Estimates how many ticks of [`read_ticks`] elapse per nanosecond.
pub fn calibrate_ticks_per_ns() -> f64 {
    #[cfg(target_arch = "x86_64")]
    {
        let start = std::time::Instant::now();
        let t0 = read_ticks();
        while start.elapsed() < std::time::Duration::from_millis(200) {
            core::hint::spin_loop();
        }
        let t1 = read_ticks();
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        (t1.wrapping_sub(t0)) as f64 / elapsed_ns
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        1.0
    }
}

/// Records `(tag, ticks)` on the current thread.
#[inline(always)]
pub fn record(tag: u64) {
    let ticks = read_ticks();
    STAMPS.with(|s| s.borrow_mut().push((tag, ticks)));
}

/// Makes the runtime bracket CPI callee executions with [`CALLEE_EXECUTE_TAG`]
/// stamps on the current thread.
pub fn enable_callee_stamps(enabled: bool) {
    CALLEE_STAMPS.with(|c| c.set(enabled));
}

/// Records a [`CALLEE_EXECUTE_TAG`] stamp if enabled on this thread.
#[inline(always)]
pub(crate) fn record_callee_execute() {
    if CALLEE_STAMPS.with(Cell::get) {
        record(CALLEE_EXECUTE_TAG);
    }
}

/// Removes and returns every timestamp recorded on the current thread.
pub fn take_stamps() -> Vec<(u64, u64)> {
    STAMPS.with(|s| std::mem::replace(&mut *s.borrow_mut(), Vec::with_capacity(1 << 20)))
}

/// Clears every timestamp recorded on the current thread.
pub fn clear_stamps() {
    STAMPS.with(|s| s.borrow_mut().clear());
}
