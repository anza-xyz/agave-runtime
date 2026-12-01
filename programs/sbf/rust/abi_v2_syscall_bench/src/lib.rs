//! Benchmark program for ABIv2 syscalls (`sol_assign_owner`, `sol_transfer_lamports`).
//!
//! Requires a runtime built with the `solana-syscalls/syscall-timing` feature,
//! which provides `sol_bench_timestamp(tag)`. Each measured operation is
//! bracketed by two timestamps sharing a tag. For every account the program
//! first records `TAG_BASELINE` (nothing between the timestamps), then the
//! mode's measured syscalls, and finally `TAG_TRIVIAL`
//! (`sol_remaining_compute_units`, a reference for an almost empty syscall),
//! which also marks the end of that account's group.
//!
//! Instruction data: `[mode: u8, ..]`
//!
//! * `MODE_ASSIGN_OWNER` (`[0, new_owner: [u8; 32]]`): every instruction
//!   account must be writable, owned by this program, and have empty data.
//!   - `TAG_ASSIGN_CHANGE`: `sol_assign_owner` that changes the owner
//!     (owner check, `set_owner`, memory region made read-only)
//!   - `TAG_ASSIGN_SAME`: `sol_assign_owner` with the account's current owner
//!     (early-out path, no region replacement)
//! * `MODE_TRANSFER_LAMPORTS` (`[1]`): instruction account 0 is the source
//!   (writable, owned by this program); every other account is a writable
//!   destination. 1 lamport is moved per call.
//!   - `TAG_TRANSFER_FIRST`: first transfer into this destination
//!   - `TAG_TRANSFER_REPEAT`: second transfer between the same accounts

#![allow(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::arithmetic_side_effects)]

use {
    core::{alloc::Layout, ptr::null_mut},
    solana_pubkey::Pubkey,
    solana_transaction_context::instruction::InstructionFrame,
};

pub const TAG_WARMUP: u64 = 0;
pub const TAG_BASELINE: u64 = 1;
pub const TAG_ASSIGN_CHANGE: u64 = 2;
pub const TAG_ASSIGN_SAME: u64 = 3;
pub const TAG_TRIVIAL: u64 = 4;
pub const TAG_TRANSFER_FIRST: u64 = 5;
pub const TAG_TRANSFER_REPEAT: u64 = 6;

pub const MODE_ASSIGN_OWNER: u8 = 0;
pub const MODE_TRANSFER_LAMPORTS: u8 = 1;

// Syscall identifiers are the murmur3-32 hashes of the symbol names.
const SOL_LOG: u64 = 544561597; // "sol_log_"
const SOL_ASSIGN_OWNER: u64 = 4042720265; // "sol_assign_owner"
const SOL_TRANSFER_LAMPORTS: u64 = 410538403; // "sol_transfer_lamports"
const SOL_BENCH_TIMESTAMP: u64 = 3386957410; // "sol_bench_timestamp"
const SOL_REMAINING_COMPUTE_UNITS: u64 = 3991886574; // "sol_remaining_compute_units"

#[inline(always)]
fn sol_log(message: &[u8]) {
    unsafe {
        let syscall: extern "C" fn(*const u8, u64) = core::mem::transmute(SOL_LOG);
        syscall(message.as_ptr(), message.len() as u64)
    }
}

#[inline(always)]
fn stamp(tag: u64) {
    unsafe {
        let syscall: extern "C" fn(u64) -> u64 = core::mem::transmute(SOL_BENCH_TIMESTAMP);
        syscall(tag);
    }
}

#[inline(always)]
fn assign_owner(account_idx_in_tx: u64, new_owner: *const Pubkey) -> u64 {
    unsafe {
        let syscall: extern "C" fn(u64, *const Pubkey) -> u64 =
            core::mem::transmute(SOL_ASSIGN_OWNER);
        syscall(account_idx_in_tx, new_owner)
    }
}

#[inline(always)]
fn transfer_lamports(to_idx_in_tx: u64, from_idx_in_tx: u64, lamports: u64) -> u64 {
    unsafe {
        let syscall: extern "C" fn(u64, u64, u64) -> u64 =
            core::mem::transmute(SOL_TRANSFER_LAMPORTS);
        syscall(to_idx_in_tx, from_idx_in_tx, lamports)
    }
}

#[inline(always)]
fn remaining_compute_units() -> u64 {
    unsafe {
        let syscall: extern "C" fn() -> u64 = core::mem::transmute(SOL_REMAINING_COMPUTE_UNITS);
        syscall()
    }
}

#[global_allocator]
static A: BumpAllocator =
    unsafe { BumpAllocator::with_fixed_address_range(0x300000000, 32 * 1024) };

pub struct BumpAllocator {
    start: usize,
    len: usize,
}

impl BumpAllocator {
    pub const unsafe fn with_fixed_address_range(start: usize, len: usize) -> Self {
        Self { start, len }
    }
}

unsafe impl std::alloc::GlobalAlloc for BumpAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pos_ptr = self.start as *mut usize;
        let mut pos = *pos_ptr;
        if pos == 0 {
            pos = self.start + self.len;
        }
        pos = pos.saturating_sub(layout.size());
        pos &= !(layout.align().wrapping_sub(1));
        if pos < self.start + size_of::<*mut u8>() {
            return null_mut();
        }
        *pos_ptr = pos;
        pos as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[unsafe(no_mangle)]
extern "C" fn custom_panic(info: &core::panic::PanicInfo<'_>) {
    let formatted = format!("{info:?}");
    sol_log(formatted.as_bytes());
}

#[inline(always)]
fn measure_baseline() {
    stamp(TAG_BASELINE);
    stamp(TAG_BASELINE);
}

/// Also closes the per-account group (see module docs).
#[inline(always)]
fn measure_trivial() {
    stamp(TAG_TRIVIAL);
    let r = remaining_compute_units();
    stamp(TAG_TRIVIAL);
    core::hint::black_box(r);
}

unsafe fn bench_assign_owner(current_ix: &InstructionFrame, new_owner: &[u8]) {
    // Keep the new owner on the stack (aligned, in a plain read-write region).
    let new_owner = Pubkey::new_from_array(new_owner.try_into().unwrap());
    for ix_account in current_ix.instruction_accounts.as_slice() {
        let idx = ix_account.index_in_transaction as u64;
        measure_baseline();

        stamp(TAG_ASSIGN_CHANGE);
        let r = assign_owner(idx, &new_owner);
        stamp(TAG_ASSIGN_CHANGE);
        assert_eq!(r, 0);

        stamp(TAG_ASSIGN_SAME);
        let r = assign_owner(idx, &new_owner);
        stamp(TAG_ASSIGN_SAME);
        assert_eq!(r, 0);

        measure_trivial();
    }
}

unsafe fn bench_transfer_lamports(current_ix: &InstructionFrame) {
    let ix_accounts = current_ix.instruction_accounts.as_slice();
    let (source, destinations) = ix_accounts.split_first().unwrap();
    let from = source.index_in_transaction as u64;
    for destination in destinations {
        let to = destination.index_in_transaction as u64;
        measure_baseline();

        stamp(TAG_TRANSFER_FIRST);
        let r = transfer_lamports(to, from, 1);
        stamp(TAG_TRANSFER_FIRST);
        assert_eq!(r, 0);

        stamp(TAG_TRANSFER_REPEAT);
        let r = transfer_lamports(to, from, 1);
        stamp(TAG_TRANSFER_REPEAT);
        assert_eq!(r, 0);

        measure_trivial();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn entrypoint(
    ix_metadata: u64,
    _ix_accounts_ptr: u64,
    _ix_accounts_len: u64,
    _ix_payload_ptr: u64,
    _ix_payload_len: u64,
) -> u64 {
    let current_ix = &*(ix_metadata as *const InstructionFrame);
    let data = current_ix.instruction_data.as_slice();

    // Warm up the stamp path and the trivial syscall.
    stamp(TAG_WARMUP);
    stamp(TAG_WARMUP);
    stamp(TAG_WARMUP);
    remaining_compute_units();
    stamp(TAG_WARMUP);

    match data {
        [MODE_ASSIGN_OWNER, new_owner @ ..] if new_owner.len() == 32 => {
            bench_assign_owner(current_ix, new_owner)
        }
        [MODE_TRANSFER_LAMPORTS] => bench_transfer_lamports(current_ix),
        _ => panic!("invalid instruction data"),
    }
    0
}
