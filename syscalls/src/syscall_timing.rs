//! Benchmark-only instrumentation for measuring syscall round trips.
//!
//! Enabled by the `dev-context-only-utils` cargo feature. It registers an extra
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
#![cfg(feature = "dev-context-only-utils")]

pub use solana_program_runtime::bench_timing::{
    CALLEE_EXECUTE_TAG, calibrate_ticks_per_ns, clear_stamps, enable_callee_stamps, read_ticks,
    record, take_stamps,
};
use {
    crate::Error, solana_program_runtime::invoke_context::InvokeContext,
    solana_sbpf::program::BuiltinFunctionDefinition,
};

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
        record(tag);
        Ok(0)
    }
}
