//! ABIv2 noop program: accepts any instruction and returns success.
//!
//! Must be built with `cargo-build-sbf --abi-v2`.

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint(
    _ix_metadata: u64,
    _ix_accounts_ptr: u64,
    _ix_accounts_len: u64,
    _ix_payload_ptr: u64,
    _ix_payload_len: u64,
) -> u64 {
    0
}
