//! Measures the round-trip cost of ABIv2 syscalls (`sol_assign_owner`,
//! `sol_transfer_lamports`): leaving the VM, running the syscall body, and
//! returning to the VM.
//!
//! Each syscall is bracketed by two `sol_bench_timestamp` calls; a back-to-back
//! pair of timestamps recorded right before it on the same account is
//! subtracted, so the timestamp syscall's own entry/exit cost cancels out.
//!
//! On x86_64 the program runs in the JIT; elsewhere it runs in the interpreter.
//!
//! Build the program and run:
//!
//! ```text
//! cd programs/sbf
//! cargo-build-sbf --arch v3 --abi-v2 --manifest-path rust/abi_v2_syscall_bench/Cargo.toml
//! SBF_OUT_DIR=target/deploy cargo bench --features=abi-v2,syscall-timing --bench abi_v2_syscalls
//! ```
//!
//! Optional environment variables:
//! * `SYSCALL_BENCH_ROUNDS`: transactions per syscall (default 500)
//! * `SYSCALL_BENCH_ACCOUNTS`: accounts per transaction (default 24)
//! * `SYSCALL_BENCH_FILTER`: only run sections whose name contains this string

use {
    solana_account::{AccountSharedData, ReadableAccount},
    solana_client_traits::SyncClient,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::Message,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        bank_client::BankClient,
        genesis_utils::{GenesisConfigInfo, create_genesis_config_with_default_rent},
        loader_utils::load_upgradeable_program_and_advance_slot,
    },
    solana_sdk_ids::system_program,
    solana_signer::Signer,
    solana_svm::transaction_processor::ExecutionRecordingConfig,
    solana_svm_timings::ExecuteTimings,
    solana_syscalls::syscall_timing,
    solana_transaction::Transaction,
    std::{collections::BTreeMap, sync::Arc},
};

// Must match `rust/abi_v2_syscall_bench`.
const TAG_WARMUP: u64 = 0;
const TAG_BASELINE: u64 = 1;
const TAG_ASSIGN_CHANGE: u64 = 2;
const TAG_ASSIGN_SAME: u64 = 3;
const TAG_TRIVIAL: u64 = 4;
const TAG_TRANSFER_FIRST: u64 = 5;
const TAG_TRANSFER_REPEAT: u64 = 6;
const MODE_ASSIGN_OWNER: u8 = 0;
const MODE_TRANSFER_LAMPORTS: u8 = 1;

const MINT_LAMPORTS: u64 = 1_000_000_000_000_000;
const ACCOUNT_LAMPORTS: u64 = 1_000_000_000;

fn tag_name(tag: u64) -> &'static str {
    match tag {
        TAG_BASELINE => "baseline (empty)",
        TAG_ASSIGN_CHANGE => "assign_owner (owner changes)",
        TAG_ASSIGN_SAME => "assign_owner (same owner)",
        TAG_TRIVIAL => "sol_remaining_compute_units",
        TAG_TRANSFER_FIRST => "transfer_lamports (first)",
        TAG_TRANSFER_REPEAT => "transfer_lamports (repeat)",
        _ => "unknown",
    }
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

struct Env {
    bank: Arc<Bank>,
    mint_keypair: Keypair,
    program_id: Pubkey,
    ticks_per_ns: f64,
}

impl Env {
    fn new() -> Self {
        let GenesisConfigInfo {
            genesis_config,
            mint_keypair,
            ..
        } = create_genesis_config_with_default_rent(MINT_LAMPORTS);
        let (bank, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        let mut bank_client = BankClient::new_shared(bank.clone());
        let authority_keypair = Keypair::new();
        let (bank, program_id) = load_upgradeable_program_and_advance_slot(
            &mut bank_client,
            &bank_forks,
            &mint_keypair,
            &authority_keypair,
            "solana_sbf_rust_abi_v2_syscall_bench",
        );
        assert!(bank_client.get_account(&program_id).unwrap().is_some());
        Self {
            bank,
            mint_keypair,
            program_id,
            ticks_per_ns: syscall_timing::calibrate_ticks_per_ns(),
        }
    }

    fn new_account(&self, owner: Pubkey) -> Pubkey {
        let key = Pubkey::new_unique();
        let account = AccountSharedData::create_from_existing_shared_data(
            ACCOUNT_LAMPORTS,
            Arc::new(Vec::new()),
            owner,
            false,
            0,
        );
        self.bank.store_account(&key, &account);
        key
    }

    /// Executes one instruction and returns the recorded `(tag, ticks)` stamps.
    fn execute(&self, data: &[u8], metas: Vec<AccountMeta>) -> Vec<(u64, u64)> {
        let ix = Instruction::new_with_bytes(self.program_id, data, metas);
        let message = Message::new(&[ix], Some(&self.mint_keypair.pubkey()));
        let tx = Transaction::new(&[&self.mint_keypair], message, self.bank.last_blockhash());
        let batch = self.bank.prepare_batch_for_tests(vec![tx]);

        syscall_timing::clear_stamps();
        let mut results = self
            .bank
            .load_execute_and_commit_transactions(
                &batch,
                ExecutionRecordingConfig {
                    enable_cpi_recording: false,
                    enable_log_recording: true,
                    enable_return_data_recording: false,
                    enable_transaction_balance_recording: false,
                },
                &mut ExecuteTimings::default(),
                None,
            )
            .0;
        let stamps = syscall_timing::take_stamps();

        let committed = results.pop().unwrap().expect("transaction was not committed");
        let logs = committed.log_messages.unwrap_or_default().join("\n");
        if let Err(err) = committed.status {
            panic!("transaction failed: {err:?}\n{logs}");
        }
        assert!(
            !stamps.is_empty(),
            "no timestamps recorded; was the program executed on this thread?\n{logs}"
        );
        stamps
    }
}

#[derive(Default)]
struct Samples {
    /// Raw interval between the two stamps, per tag (ns).
    raw: BTreeMap<u64, Vec<f64>>,
    /// Interval minus the baseline recorded for the same account, per tag (ns).
    net: BTreeMap<u64, Vec<f64>>,
}

impl Samples {
    fn record(&mut self, stamps: &[(u64, u64)], ticks_per_ns: f64) {
        assert_eq!(stamps.len() % 2, 0, "odd number of timestamps");
        let mut group: BTreeMap<u64, f64> = BTreeMap::new();
        for pair in stamps.chunks_exact(2) {
            let ((tag, t0), (tag1, t1)) = (pair[0], pair[1]);
            assert_eq!(tag, tag1, "unbalanced timestamps");
            if tag == TAG_WARMUP {
                continue;
            }
            let ns = t1.wrapping_sub(t0) as f64 / ticks_per_ns;
            self.raw.entry(tag).or_default().push(ns);
            group.insert(tag, ns);
            // TAG_TRIVIAL closes the group recorded for one account.
            if tag == TAG_TRIVIAL {
                let base = group[&TAG_BASELINE];
                for (&tag, &ns) in group.iter().filter(|(t, _)| **t != TAG_BASELINE) {
                    self.net.entry(tag).or_default().push(ns - base);
                }
                group.clear();
            }
        }
        assert!(group.is_empty(), "incomplete account group");
    }

    fn print(&self, title: &str) {
        println!();
        println!("== {title} ==");
        println!("Raw intervals between two sol_bench_timestamp calls (ns):");
        print_header();
        for (tag, v) in &self.raw {
            print_row(tag_name(*tag), v);
        }
        println!("Net syscall round trip = interval - baseline (paired per account, ns):");
        print_header();
        for (tag, v) in &self.net {
            print_row(tag_name(*tag), v);
        }
    }
}

fn print_header() {
    println!(
        "  {:<34} {:>7} {:>9} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "", "n", "min", "p10", "median", "p90", "p99", "mean"
    );
}

fn print_row(label: &str, v: &[f64]) {
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    println!(
        "  {label:<34} {:>7} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
        v.len(),
        v[0],
        q(0.10),
        q(0.50),
        q(0.90),
        q(0.99),
        mean
    );
}

/// Every account is fresh, owned by the program, and gets a new owner.
fn bench_assign_owner(env: &Env, rounds: usize, accounts: usize) -> Samples {
    let new_owner = Pubkey::new_unique();
    let mut data = vec![MODE_ASSIGN_OWNER];
    data.extend_from_slice(new_owner.as_ref());

    let mut samples = Samples::default();
    for round in 0..rounds {
        let keys: Vec<Pubkey> = (0..accounts)
            .map(|_| env.new_account(env.program_id))
            .collect();
        let metas = keys.iter().map(|k| AccountMeta::new(*k, false)).collect();
        let stamps = env.execute(&data, metas);
        if round == 0 {
            for key in &keys {
                assert_eq!(env.bank.get_account(key).unwrap().owner(), &new_owner);
            }
        }
        samples.record(&stamps, env.ticks_per_ns);
    }
    samples
}

/// A fresh program-owned source and `accounts - 1` fresh system-owned destinations
/// per transaction; each destination receives 1 lamport twice.
fn bench_transfer_lamports(env: &Env, rounds: usize, accounts: usize) -> Samples {
    assert!(accounts >= 2, "need a source and at least one destination");
    let mut samples = Samples::default();
    for round in 0..rounds {
        let source = env.new_account(env.program_id);
        let destinations: Vec<Pubkey> = (1..accounts)
            .map(|_| env.new_account(system_program::id()))
            .collect();
        let metas = std::iter::once(AccountMeta::new(source, false))
            .chain(destinations.iter().map(|k| AccountMeta::new(*k, false)))
            .collect();
        let stamps = env.execute(&[MODE_TRANSFER_LAMPORTS], metas);
        if round == 0 {
            let sent = 2 * destinations.len() as u64;
            assert_eq!(
                env.bank.get_account(&source).unwrap().lamports(),
                ACCOUNT_LAMPORTS - sent
            );
            for key in &destinations {
                assert_eq!(
                    env.bank.get_account(key).unwrap().lamports(),
                    ACCOUNT_LAMPORTS + 2
                );
            }
        }
        samples.record(&stamps, env.ticks_per_ns);
    }
    samples
}

fn main() {
    let rounds: usize = env_or("SYSCALL_BENCH_ROUNDS", 500);
    let accounts: usize = env_or("SYSCALL_BENCH_ACCOUNTS", 24);
    let filter: String = env_or("SYSCALL_BENCH_FILTER", String::new());

    let env = Env::new();
    println!();
    println!(
        "ABIv2 syscall round-trip benchmark ({}; {rounds} txs x {accounts} accounts per syscall)",
        if cfg!(target_arch = "x86_64") {
            "x86_64, JIT, rdtsc"
        } else {
            "non-x86_64, interpreter, Instant"
        },
    );
    if cfg!(target_arch = "x86_64") {
        println!("TSC calibrated at {:.3} ticks/ns", env.ticks_per_ns);
    }

    type Bench = fn(&Env, usize, usize) -> Samples;
    let benches: [(&str, Bench); 2] = [
        ("sol_assign_owner", bench_assign_owner),
        ("sol_transfer_lamports", bench_transfer_lamports),
    ];
    for (name, bench) in benches {
        if name.contains(&filter) {
            bench(&env, rounds, accounts).print(name);
        }
    }
}
