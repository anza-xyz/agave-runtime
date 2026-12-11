//! Benchmark program for ABIv2 syscalls (`sol_assign_owner`, `sol_transfer_lamports`,
//! `sol_set_buffer_length`, `sol_invoke_signed_abi_v2`).
//!
//! Requires a runtime built with the `solana-syscalls/dev-context-only-utils` feature,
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
//! * `MODE_RESIZE_ACCOUNT` (`[2]`): every instruction account must be writable
//!   and owned by this program. Its payload is resized to `RESIZE_LEN` four
//!   times; the account ends with `RESIZE_LEN` bytes.
//!   - `TAG_RESIZE_FIRST`: first resize to `RESIZE_LEN`, while the payload is
//!     still shared with the accounts DB (grow: clone + zero-fill; shrink:
//!     copy of the retained prefix) and the account is touched for the first
//!     time
//!   - `TAG_RESIZE_SAME`: `RESIZE_LEN` -> `RESIZE_LEN` on the owned payload
//!   - `TAG_RESIZE_SHRINK`: `RESIZE_LEN` -> 0 on the owned payload
//!   - `TAG_RESIZE_GROW`: 0 -> `RESIZE_LEN` on the owned payload (capacity
//!     already available, zero-fill only)
//! * `MODE_RESIZE_SCRATCHPAD` (`[3, region, iterations]`): resizes a
//!   transaction-wide scratchpad (`SCRATCHPAD_*`), `iterations` times. Each
//!   iteration is one group (`TAG_BASELINE`, measured tags, `TAG_TRIVIAL`).
//!   - `TAG_RESIZE_FIRST`: 0 -> `RESIZE_LEN` in the first iteration (the
//!     backing `Vec` has no capacity yet, so this allocates)
//!   - `TAG_RESIZE_GROW`: 0 -> `RESIZE_LEN` in later iterations (capacity reused)
//!   - `TAG_RESIZE_SAME`: `RESIZE_LEN` -> `RESIZE_LEN`
//!   - `TAG_RESIZE_SHRINK`: `RESIZE_LEN` -> 0
//! * `MODE_CPI` (`[4, iterations]`): instruction account 0 is an ABIv2 noop
//!   program; every other instruction account is forwarded in
//!   `TAG_CPI_ACCOUNTS`. Each iteration is one group and performs two CPIs
//!   into the noop program, so `iterations` is bounded by the instruction
//!   trace length (`2 * iterations + 1 <= 64`).
//!   - `TAG_CPI_FIRST`: first CPI of the transaction, no accounts or data
//!   - `TAG_CPI_EMPTY`: later CPIs with no accounts or data
//!   - `TAG_CPI_ACCOUNTS`: CPI forwarding every other instruction account
//!     (with the caller's privileges) and `CPI_DATA_LEN` bytes of data

#![allow(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::arithmetic_side_effects)]

use {
    core::{alloc::Layout, ptr::null_mut},
    solana_pubkey::Pubkey,
    solana_transaction_context::{
        instruction::InstructionFrame,
        instruction_accounts::InstructionAccount,
        transaction::TransactionFrame,
        transaction_accounts::AccountSharedFields,
        vm_addresses::{ACCOUNT_METADATA_AREA, RETURN_DATA_SCRATCHPAD, TRANSACTION_FRAME_ADDRESS},
    },
};

pub const TAG_WARMUP: u64 = 0;
pub const TAG_BASELINE: u64 = 1;
pub const TAG_ASSIGN_CHANGE: u64 = 2;
pub const TAG_ASSIGN_SAME: u64 = 3;
pub const TAG_TRIVIAL: u64 = 4;
pub const TAG_TRANSFER_FIRST: u64 = 5;
pub const TAG_TRANSFER_REPEAT: u64 = 6;
pub const TAG_RESIZE_FIRST: u64 = 7;
pub const TAG_RESIZE_SAME: u64 = 8;
pub const TAG_RESIZE_SHRINK: u64 = 9;
pub const TAG_RESIZE_GROW: u64 = 10;
pub const TAG_CPI_FIRST: u64 = 11;
pub const TAG_CPI_EMPTY: u64 = 12;
pub const TAG_CPI_ACCOUNTS: u64 = 13;

pub const MODE_ASSIGN_OWNER: u8 = 0;
pub const MODE_TRANSFER_LAMPORTS: u8 = 1;
pub const MODE_RESIZE_ACCOUNT: u8 = 2;
pub const MODE_RESIZE_SCRATCHPAD: u8 = 3;
pub const MODE_CPI: u8 = 4;

/// Instruction data length of the `TAG_CPI_ACCOUNTS` CPI.
pub const CPI_DATA_LEN: u64 = 32;

pub const SCRATCHPAD_RETURN_DATA: u8 = 0;
pub const SCRATCHPAD_CPI_DATA: u8 = 1;
pub const SCRATCHPAD_CPI_ACCOUNTS: u8 = 2;

/// Target length of every `sol_set_buffer_length` benchmark. A multiple of
/// `size_of::<InstructionAccount>()` (4) so it is valid for the CPI accounts
/// scratchpad (125 accounts).
pub const RESIZE_LEN: u64 = 500;

// Syscall identifiers are the murmur3-32 hashes of the symbol names.
const SOL_LOG: u64 = 544561597; // "sol_log_"
const SOL_ASSIGN_OWNER: u64 = 4042720265; // "sol_assign_owner"
const SOL_TRANSFER_LAMPORTS: u64 = 410538403; // "sol_transfer_lamports"
const SOL_BENCH_TIMESTAMP: u64 = 3386957410; // "sol_bench_timestamp"
const SOL_REMAINING_COMPUTE_UNITS: u64 = 3991886574; // "sol_remaining_compute_units"
const SOL_SET_BUFFER_LENGTH: u64 = 0x713026f5; // "sol_set_buffer_length"
const SOL_INVOKE_SIGNED_ABI_V2: u64 = 1722204972; // "sol_invoke_signed_abi_v2"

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
fn set_buffer_length(region_base_address: u64, new_len: u64) -> u64 {
    unsafe {
        let syscall: extern "C" fn(u64, u64) -> u64 = core::mem::transmute(SOL_SET_BUFFER_LENGTH);
        syscall(region_base_address, new_len)
    }
}

#[inline(always)]
fn invoke_signed_abi_v2(program_idx_in_tx: u64, seeds_addr: u64, seeds_len: u64) -> u64 {
    unsafe {
        let syscall: extern "C" fn(u64, u64, u64) -> u64 =
            core::mem::transmute(SOL_INVOKE_SIGNED_ABI_V2);
        syscall(program_idx_in_tx, seeds_addr, seeds_len)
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

/// One `sol_set_buffer_length` call bracketed by stamps of `tag`.
#[inline(always)]
fn measure_resize(tag: u64, region_base_address: u64, new_len: u64) {
    stamp(tag);
    let r = set_buffer_length(region_base_address, new_len);
    stamp(tag);
    assert_eq!(r, 0);
}

unsafe fn bench_resize_account(current_ix: &InstructionFrame) {
    let tx_frame = &*(TRANSACTION_FRAME_ADDRESS as *const TransactionFrame);
    let metadata = core::slice::from_raw_parts(
        ACCOUNT_METADATA_AREA as *const AccountSharedFields,
        tx_frame.number_of_transaction_accounts as usize,
    );
    for ix_account in current_ix.instruction_accounts.as_slice() {
        let payload = &metadata[ix_account.index_in_transaction as usize].payload;
        let addr = payload.ptr();
        measure_baseline();

        measure_resize(TAG_RESIZE_FIRST, addr, RESIZE_LEN);
        measure_resize(TAG_RESIZE_SAME, addr, RESIZE_LEN);
        measure_resize(TAG_RESIZE_SHRINK, addr, 0);
        measure_resize(TAG_RESIZE_GROW, addr, RESIZE_LEN);

        measure_trivial();
        assert_eq!(core::ptr::read_volatile(payload).len(), RESIZE_LEN);
    }
}

unsafe fn bench_resize_scratchpad(region: u8, iterations: u8) {
    let tx_frame = &*(TRANSACTION_FRAME_ADDRESS as *const TransactionFrame);
    let addr = match region {
        SCRATCHPAD_RETURN_DATA => RETURN_DATA_SCRATCHPAD,
        SCRATCHPAD_CPI_DATA => tx_frame.cpi_data_scratchpad.ptr(),
        SCRATCHPAD_CPI_ACCOUNTS => tx_frame.cpi_accounts_scratchpad.ptr(),
        _ => panic!("invalid scratchpad"),
    };
    for i in 0..iterations {
        measure_baseline();

        let grow_tag = if i == 0 {
            TAG_RESIZE_FIRST
        } else {
            TAG_RESIZE_GROW
        };
        measure_resize(grow_tag, addr, RESIZE_LEN);
        measure_resize(TAG_RESIZE_SAME, addr, RESIZE_LEN);
        measure_resize(TAG_RESIZE_SHRINK, addr, 0);

        measure_trivial();
    }
}

/// One unsigned CPI into `program_idx` bracketed by stamps of `tag`.
#[inline(always)]
fn measure_cpi(tag: u64, program_idx: u64) {
    stamp(tag);
    let r = invoke_signed_abi_v2(program_idx, 0, 0);
    stamp(tag);
    assert_eq!(r, 0);
}

unsafe fn bench_cpi(current_ix: &InstructionFrame, iterations: u8) {
    // Every CPI moves the scratchpads to the next instruction slot, so the
    // frame must be re-read after each one.
    let tx_frame = TRANSACTION_FRAME_ADDRESS as *const TransactionFrame;
    let (program, forwarded) = current_ix
        .instruction_accounts
        .as_slice()
        .split_first()
        .unwrap();
    let program_idx = program.index_in_transaction as u64;
    for i in 0..iterations {
        measure_baseline();

        // The scratchpads of a fresh slot are empty: no accounts, no data.
        let tag = if i == 0 { TAG_CPI_FIRST } else { TAG_CPI_EMPTY };
        measure_cpi(tag, program_idx);

        let accounts_len = (forwarded.len() * size_of::<InstructionAccount>()) as u64;
        let accounts_addr = core::ptr::read_volatile(tx_frame)
            .cpi_accounts_scratchpad
            .ptr();
        assert_eq!(set_buffer_length(accounts_addr, accounts_len), 0);
        let data_addr = core::ptr::read_volatile(tx_frame).cpi_data_scratchpad.ptr();
        assert_eq!(set_buffer_length(data_addr, CPI_DATA_LEN), 0);
        core::ptr::copy_nonoverlapping(
            forwarded.as_ptr(),
            accounts_addr as *mut InstructionAccount,
            forwarded.len(),
        );
        core::ptr::write_bytes(data_addr as *mut u8, 0x5A, CPI_DATA_LEN as usize);
        measure_cpi(TAG_CPI_ACCOUNTS, program_idx);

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
        [MODE_RESIZE_ACCOUNT] => bench_resize_account(current_ix),
        [MODE_RESIZE_SCRATCHPAD, region, iterations] => {
            bench_resize_scratchpad(*region, *iterations)
        }
        [MODE_CPI, iterations] => bench_cpi(current_ix, *iterations),
        _ => panic!("invalid instruction data"),
    }
    0
}
