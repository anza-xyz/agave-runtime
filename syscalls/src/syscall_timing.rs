//! Benchmark-only instrumentation for measuring syscall round trips.
//!
//! Enabled by the `syscall-timing` cargo feature. It registers an extra
//! syscall, `sol_bench_timestamp`, which records `(tag, ticks)` into a
//! thread-local buffer. A guest program can bracket another syscall with two
//! timestamps:
//!
//! ```text
//! stamp(tag); target_syscall(..); stamp(tag);   // measured
//! stamp(tag'); stamp(tag');                     // baseline
//! ```
//!
//! Subtracting the baseline from the measured interval leaves exactly the cost
//! of the target syscall's full round trip: leaving the VM (JIT or
//! interpreter), running the Rust body, and re-entering the VM. The
//! timestamp syscall's own entry/exit cost appears in both intervals and
//! cancels out.
//!
//! This must never be enabled in production builds.

use {
    crate::Error,
    solana_program_runtime::invoke_context::InvokeContext,
    solana_sbpf::program::BuiltinFunctionDefinition,
    std::cell::RefCell,
};

thread_local! {
    static STAMPS: RefCell<Vec<(u64, u64)>> = RefCell::new(Vec::with_capacity(1 << 20));
}

/// Reads a monotonic tick counter.
///
/// On x86_64 this is the (invariant) TSC, serialized with `lfence` so the read
/// is not reordered with surrounding instructions. Elsewhere it falls back to
/// nanoseconds from `Instant`.
#[inline(always)]
pub fn read_ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use core::arch::x86_64::{_mm_lfence, _rdtsc};
        _mm_lfence();
        let t = _rdtsc();
        _mm_lfence();
        t
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        use std::{sync::OnceLock, time::Instant};
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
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

/// Removes and returns every timestamp recorded on the current thread.
pub fn take_stamps() -> Vec<(u64, u64)> {
    STAMPS.with(|s| std::mem::replace(&mut *s.borrow_mut(), Vec::with_capacity(1 << 20)))
}

/// Clears every timestamp recorded on the current thread.
pub fn clear_stamps() {
    STAMPS.with(|s| s.borrow_mut().clear());
}

/// `sol_bench_timestamp(tag)`: records `(tag, ticks)`; consumes no compute units.
pub struct SyscallBenchTimestamp {}
impl BuiltinFunctionDefinition<InvokeContext<'_, '_>> for SyscallBenchTimestamp {
    type Error = Error;
    #[inline(always)]
    fn rust(
        _invoke_context: &mut InvokeContext<'_, '_>,
        tag: u64,
        _arg2: u64,
        _arg3: u64,
        _arg4: u64,
        _arg5: u64,
    ) -> Result<u64, Error> {
        let ticks = read_ticks();
        STAMPS.with(|s| s.borrow_mut().push((tag, ticks)));
        Ok(0)
    }
}
