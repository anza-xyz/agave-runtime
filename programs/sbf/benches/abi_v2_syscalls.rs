//! Measures the round-trip cost of ABIv2 syscalls (`sol_assign_owner`,
//! `sol_transfer_lamports`, `sol_set_buffer_length`): leaving the VM, running
//! the syscall body, and returning to the VM.
//!
//! `sol_set_buffer_length` resizes to `RESIZE_LEN` (500) bytes in every region
//! kind it supports: account payloads (starting from several shared sizes, so
//! both the clone-and-grow and the prefix-copy shrink paths run), the return
//! data scratchpad, and the CPI instruction data and accounts scratchpads.
//!
//! `sol_invoke_signed_abi_v2` calls an ABIv2 noop program (`rust/abi_v2_noop`),
//! with no accounts or data, and forwarding the caller's accounts plus data.
//! The runtime stamps the callee's own execution (`EbpfVm::execute_program`,
//! see `solana_program_runtime::bench_timing`), and the CPI sections also
//! report the round trip with that time subtracted.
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
//! cargo-build-sbf --arch v3 --abi-v2 --manifest-path rust/abi_v2_noop/Cargo.toml
//! SBF_OUT_DIR=target/deploy cargo bench --features=abi-v2,dev-context-only-utils --bench abi_v2_syscalls
//! ```
//!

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
        bank_forks::BankForks,
        genesis_utils::{GenesisConfigInfo, create_genesis_config_with_default_rent},
        loader_utils::load_upgradeable_program_and_advance_slot,
    },
    solana_sdk_ids::system_program,
    solana_signer::Signer,
    solana_svm::transaction_processor::ExecutionRecordingConfig,
    solana_svm_timings::ExecuteTimings,
    solana_syscalls::syscall_timing::{self, CALLEE_EXECUTE_TAG},
    solana_transaction::Transaction,
    std::{
        collections::BTreeMap,
        sync::{Arc, RwLock},
    },
};

// Must match `rust/abi_v2_syscall_bench`.
const TAG_WARMUP: u64 = 0;
const TAG_BASELINE: u64 = 1;
const TAG_ASSIGN_CHANGE: u64 = 2;
const TAG_ASSIGN_SAME: u64 = 3;
const TAG_TRIVIAL: u64 = 4;
const TAG_TRANSFER_FIRST: u64 = 5;
const TAG_TRANSFER_REPEAT: u64 = 6;
const TAG_RESIZE_FIRST: u64 = 7;
const TAG_RESIZE_SAME: u64 = 8;
const TAG_RESIZE_SHRINK: u64 = 9;
const TAG_RESIZE_GROW: u64 = 10;
const TAG_CPI_FIRST: u64 = 11;
const TAG_CPI_EMPTY: u64 = 12;
const TAG_CPI_ACCOUNTS: u64 = 13;
const MODE_ASSIGN_OWNER: u8 = 0;
const MODE_TRANSFER_LAMPORTS: u8 = 1;
const MODE_RESIZE_ACCOUNT: u8 = 2;
const MODE_RESIZE_SCRATCHPAD: u8 = 3;
const MODE_CPI: u8 = 4;
const SCRATCHPAD_RETURN_DATA: u8 = 0;
const SCRATCHPAD_CPI_DATA: u8 = 1;
const SCRATCHPAD_CPI_ACCOUNTS: u8 = 2;
const RESIZE_LEN: usize = 500;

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
        TAG_RESIZE_FIRST => "set_buffer_length (first -> 500)",
        TAG_RESIZE_SAME => "set_buffer_length (500 -> 500)",
        TAG_RESIZE_SHRINK => "set_buffer_length (500 -> 0)",
        TAG_RESIZE_GROW => "set_buffer_length (0 -> 500, warm)",
        TAG_CPI_FIRST => "invoke noop (first, empty)",
        TAG_CPI_EMPTY => "invoke noop (empty)",
        TAG_CPI_ACCOUNTS => "invoke noop (accounts + 32B data)",
        _ => "unknown",
    }
}

struct Env {
    bank: Arc<Bank>,
    mint_keypair: Keypair,
    program_id: Pubkey,
    noop_program_id: Pubkey,
    ticks_per_ns: f64,
    /// The program cache upgrades a weak reference to the fork graph when it
    /// loads a program deployed after the root (e.g. the CPI callee), so the
    /// forks must outlive every transaction.
    _bank_forks: Arc<RwLock<BankForks>>,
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
        let (_, program_id) = load_upgradeable_program_and_advance_slot(
            &mut bank_client,
            &bank_forks,
            &mint_keypair,
            &authority_keypair,
            "solana_sbf_rust_abi_v2_syscall_bench",
        );
        let (bank, noop_program_id) = load_upgradeable_program_and_advance_slot(
            &mut bank_client,
            &bank_forks,
            &mint_keypair,
            &authority_keypair,
            "solana_sbf_rust_abi_v2_noop",
        );
        assert!(bank_client.get_account(&program_id).unwrap().is_some());
        assert!(bank_client.get_account(&noop_program_id).unwrap().is_some());
        let env = Self {
            bank,
            mint_keypair,
            program_id,
            noop_program_id,
            _bank_forks: bank_forks,
            ticks_per_ns: syscall_timing::calibrate_ticks_per_ns(),
        };
        syscall_timing::enable_callee_stamps(true);
        env
    }

    fn new_account(&self, owner: Pubkey) -> Pubkey {
        self.new_account_with_data(owner, 0)
    }

    fn new_account_with_data(&self, owner: Pubkey, data_len: usize) -> Pubkey {
        let key = Pubkey::new_unique();
        let account = AccountSharedData::create_from_existing_shared_data(
            ACCOUNT_LAMPORTS,
            Arc::new(vec![0xAB; data_len]),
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

        let committed = results
            .pop()
            .unwrap()
            .expect("transaction was not committed");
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
    /// Host time spent executing CPI callees inside the interval, per tag (ns).
    /// Only tags whose intervals contain a CPI appear here.
    callee: BTreeMap<u64, Vec<f64>>,
    /// `net` minus `callee`, per tag (ns).
    net_without_callee: BTreeMap<u64, Vec<f64>>,
}

impl Samples {
    /// Pairs the guest stamps (`tag, ticks`) into intervals. Runtime stamps
    /// tagged `CALLEE_EXECUTE_TAG` bracket each CPI callee execution and
    /// appear inside the guest interval of the CPI that triggered it.
    fn record(&mut self, stamps: &[(u64, u64)], ticks_per_ns: f64) {
        let to_ns = |ticks: u64| ticks as f64 / ticks_per_ns;
        // (tag, ns, callee ns if the interval contained a CPI)
        let mut group: BTreeMap<u64, (f64, Option<f64>)> = BTreeMap::new();
        let mut open: Option<(u64, u64)> = None;
        let mut callee_start: Option<u64> = None;
        let mut callee_ticks: Option<u64> = None;
        for &(tag, t) in stamps {
            if tag == CALLEE_EXECUTE_TAG {
                assert!(open.is_some(), "CPI callee executed outside an interval");
                match callee_start.take() {
                    None => callee_start = Some(t),
                    Some(start) => {
                        *callee_ticks.get_or_insert(0) += t.wrapping_sub(start);
                    }
                }
                continue;
            }
            let Some((tag0, t0)) = open.take() else {
                open = Some((tag, t));
                callee_ticks = None;
                continue;
            };
            assert_eq!(tag0, tag, "unbalanced timestamps");
            assert!(callee_start.is_none(), "unbalanced callee timestamps");
            if tag == TAG_WARMUP {
                continue;
            }
            let ns = to_ns(t.wrapping_sub(t0));
            let callee_ns = callee_ticks.map(to_ns);
            self.raw.entry(tag).or_default().push(ns);
            if let Some(callee_ns) = callee_ns {
                self.callee.entry(tag).or_default().push(callee_ns);
            }
            group.insert(tag, (ns, callee_ns));
            // TAG_TRIVIAL closes the group recorded for one account.
            if tag == TAG_TRIVIAL {
                let base = group[&TAG_BASELINE].0;
                for (&tag, &(ns, callee_ns)) in group.iter().filter(|(t, _)| **t != TAG_BASELINE) {
                    self.net.entry(tag).or_default().push(ns - base);
                    if let Some(callee_ns) = callee_ns {
                        self.net_without_callee
                            .entry(tag)
                            .or_default()
                            .push(ns - base - callee_ns);
                    }
                }
                group.clear();
            }
        }
        assert!(open.is_none(), "odd number of timestamps");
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
        if self.callee.is_empty() {
            return;
        }
        println!("CPI callee execution (host time in EbpfVm::execute_program, ns):");
        print_header();
        for (tag, v) in &self.callee {
            print_row(tag_name(*tag), v);
        }
        println!("Net round trip without callee execution = net - callee (ns):");
        print_header();
        for (tag, v) in &self.net_without_callee {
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

/// Fresh program-owned accounts holding `initial_len` bytes. Each payload is
/// resized to `RESIZE_LEN` (first, still shared), then `RESIZE_LEN`, 0 and
/// `RESIZE_LEN` again.
fn bench_resize_account(env: &Env, rounds: usize, accounts: usize, initial_len: usize) -> Samples {
    let mut samples = Samples::default();
    for round in 0..rounds {
        let keys: Vec<Pubkey> = (0..accounts)
            .map(|_| env.new_account_with_data(env.program_id, initial_len))
            .collect();
        let metas = keys.iter().map(|k| AccountMeta::new(*k, false)).collect();
        let stamps = env.execute(&[MODE_RESIZE_ACCOUNT], metas);
        if round == 0 {
            // The payload was shrunk to 0 and regrown, so only zeros remain.
            for key in &keys {
                assert_eq!(env.bank.get_account(key).unwrap().data(), &[0; RESIZE_LEN]);
            }
        }
        samples.record(&stamps, env.ticks_per_ns);
    }
    samples
}

/// Resizes one transaction-wide scratchpad `iterations` times per transaction.
/// Accounts are irrelevant; `iterations` plays the role of the account count.
fn bench_resize_scratchpad(env: &Env, rounds: usize, iterations: usize, region: u8) -> Samples {
    let iterations = u8::try_from(iterations).unwrap();
    let mut samples = Samples::default();
    for _ in 0..rounds {
        // A unique (unused) account keeps the transactions distinct, otherwise
        // the bank rejects every repeat as `AlreadyProcessed`.
        let metas = vec![AccountMeta::new_readonly(Pubkey::new_unique(), false)];
        let stamps = env.execute(&[MODE_RESIZE_SCRATCHPAD, region, iterations], metas);
        samples.record(&stamps, env.ticks_per_ns);
    }
    samples
}

/// `iterations` groups per transaction, each with two CPIs into the noop
/// program: one empty, one forwarding `accounts` fresh writable accounts.
fn bench_cpi(env: &Env, rounds: usize, iterations: usize, accounts: usize) -> Samples {
    let iterations = u8::try_from(iterations).unwrap();
    let mut samples = Samples::default();
    for _ in 0..rounds {
        let metas = std::iter::once(AccountMeta::new_readonly(env.noop_program_id, false))
            .chain((0..accounts).map(|_| AccountMeta::new(env.new_account(env.program_id), false)))
            .collect();
        let stamps = env.execute(&[MODE_CPI, iterations], metas);
        samples.record(&stamps, env.ticks_per_ns);
    }
    samples
}

/// Instruction trace limit is 64: one top-level instruction plus two CPIs per group.
const CPI_ITERATIONS: usize = 24;

const ROUNDS: usize = 500;
const ACCOUNTS: usize = 24;

fn main() {
    println!();
    println!(
        "ABIv2 syscall round-trip benchmark ({}; {ROUNDS} txs x {ACCOUNTS} accounts per syscall)",
        if cfg!(target_arch = "x86_64") {
            "x86_64, JIT, rdtsc"
        } else {
            "non-x86_64, interpreter, Instant"
        },
    );

    let env = Env::new();
    if cfg!(target_arch = "x86_64") {
        println!("TSC calibrated at {:.3} ticks/ns", env.ticks_per_ns);
    }

    type Bench = fn(&Env, usize, usize) -> Samples;
    let benches: [(&str, Bench); 2] = [
        ("sol_assign_owner", bench_assign_owner),
        ("sol_transfer_lamports", bench_transfer_lamports),
    ];

    for (name, bench) in benches {
        bench(&env, ROUNDS, ACCOUNTS).print(name);
    }

    // Shared payloads: smaller ones are cloned then zero-extended, larger ones
    // only have their retained prefix copied, an equal one is copied whole.
    for initial_len in [0, 250, RESIZE_LEN, 1000, 10 * 1024] {
        bench_resize_account(&env, ROUNDS, ACCOUNTS, initial_len).print(&format!(
            "sol_set_buffer_length: account payload, shared {initial_len} bytes -> {RESIZE_LEN}"
        ));
    }
    for (region, name) in [
        (SCRATCHPAD_RETURN_DATA, "return data scratchpad"),
        (SCRATCHPAD_CPI_DATA, "CPI instruction data scratchpad"),
        (
            SCRATCHPAD_CPI_ACCOUNTS,
            "CPI instruction accounts scratchpad",
        ),
    ] {
        bench_resize_scratchpad(&env, ROUNDS, ACCOUNTS, region)
            .print(&format!("sol_set_buffer_length: {name} -> {RESIZE_LEN}"));
    }

    for accounts in [1, ACCOUNTS - 1] {
        bench_cpi(&env, ROUNDS, CPI_ITERATIONS, accounts).print(&format!(
            "sol_invoke_signed_abi_v2: noop program, {accounts} forwarded writable account(s)"
        ));
    }
}
