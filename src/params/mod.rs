// src/params/mod.rs
use crate::types::Hash32;

// -------------------- chain identity (CONSENSUS) --------------------
//
// keep a human-readable string for display, hash is sha256(string)
pub const CHAIN_ID: &str = "compute-substrate-mainnet";
pub const CHAIN_ID_HASH: Hash32 = [
    0x1b, 0x17, 0xc7, 0xb0, 0x4d, 0x05, 0x39, 0x46, 0x74, 0xca, 0x2c, 0x8e, 0x24, 0xf7, 0x43, 0x3e,
    0x25, 0x1a, 0x19, 0x73, 0xca, 0xc2, 0x00, 0x0c, 0x7b, 0x60, 0x96, 0x65, 0x46, 0xe0, 0xb8, 0x75,
];

pub const CHAIN_NAME: &str = "Compute Substrate";
pub const TICKER: &str = "CSD";

pub const GENESIS_EPIGRAPH: &str =
    "Reuters 2026-02-05: Britain to work with Microsoft to build deepfake detection system.";

pub const TARGET_BLOCK_SECS: u64 = 120;

// Initial difficulty target (compact bits).
// This sets the starting difficulty at genesis; subsequent blocks follow the difficulty adjustment rules in code.
pub const INITIAL_BITS: u32 = 0x1e00ffff;

// -----------------------------------------------------------------------------
// Difficulty / PoW (LWMA per-block retarget)
// -----------------------------------------------------------------------------

// --- Mainnet consensus limits (anti-DoS) ---
pub const MAX_TX_BYTES: usize = 100_000; // 100 KB
pub const MAX_TX_INPUTS: usize = 512;
pub const MAX_TX_OUTPUTS: usize = 512;
pub const MAX_SCRIPTSIG_BYTES: usize = 99; // exact scriptsig format for NON-coinbase
pub const MAX_DOMAIN_BYTES: usize = 128;
pub const MAX_URI_BYTES: usize = 512;

// Block limits
pub const MAX_BLOCK_TXS: usize = 2_000; // count cap
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

// Maximum target (easiest difficulty).
pub const POW_LIMIT_BITS: u32 = 0x1e00ffff;

pub const LWMA_WINDOW: usize = 45;

// Clamp solve times to reduce timestamp gaming impact and prevent instability.
// Standard LWMA uses max_solvetime = 6*T (and min 1 second).
pub const LWMA_SOLVETIME_MAX_FACTOR: u64 = 12;

// Legacy retarget params (kept so existing code/notes compile, but NOT used by LWMA):
pub const RETARGET_INTERVAL: u64 = 360;
pub const RETARGET_CLAMP_FACTOR: u64 = 4; // legacy (unused)

// -----------------------------------------------------------------------------
// Timestamp policy params 
// -----------------------------------------------------------------------------
pub const MAX_FUTURE_DRIFT_SECS: u64 = 2 * 60 * 60;
pub const MTP_WINDOW: usize = 11;
pub const MIN_BLOCK_SPACING_SECS: u64 = 60;

// App-layer epoching 
pub const EPOCH_LEN: u64 = 30;
pub const TOP_K: usize = 25;

// Fees (in base units)
pub const MIN_FEE_PROPOSE: u64 = 25_000_000;
pub const MIN_FEE_ATTEST: u64 = 5_000_000;

pub const COIN: u64 = 100_000_000; // 1 CSD = 1e8 base units

pub const INITIAL_REWARD: u64 = 50 * COIN;
pub const HALVING_INTERVAL: u64 = 1_051_200; // ~4 years at 120s blocks
pub const MAX_HALVINGS: u64 = 64;

pub const GENESIS_HASH: [u8; 32] = [
    0x00, 0x00, 0x00, 0x52, 0xc2, 0x82, 0x1f, 0x71,
    0xb1, 0x9c, 0x3d, 0x79, 0xdf, 0xab, 0xfb, 0x12,
    0xd4, 0x07, 0x6b, 0xa1, 0x5d, 0x83, 0xb4, 0x7d,
    0x00, 0x8e, 0x58, 0x2a, 0xad, 0x6c, 0x0d, 0x52,
];

pub fn block_reward(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= MAX_HALVINGS {
        return 0;
    }
    INITIAL_REWARD >> (halvings as u32)
}

// -----------------------------------------------------------------------------
// The post-quantum rule change (CONSENSUS, dormant)
//
// Everything in this section comes into force at PQ_ACTIVATION_HEIGHT, written H in the spec.
// While that is u64::MAX none of it is reachable and every block is checked exactly as before.
// -----------------------------------------------------------------------------

/// H. Not chosen yet.
pub const PQ_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// SLH-DSA-SHA2-128s (FIPS 205): the only new signature.
pub const SLH_PUB_BYTES: usize = 32;
pub const SLH_SIG_BYTES: usize = 7_856;

/// The FIPS 205 context every transaction signature is made under. Anything else the same key
/// signs (a sign-in, a grant) uses a different context, so neither can pass as the other.
pub const SLH_TX_CONTEXT: &[u8] = b"csd/tx/v1";

/// Signature-area forms from H. The old form is the 99 bytes of before, whose first byte is 64.
/// New: [1][pub32][sig7856], on the first input in a transaction that spends from an address.
/// Same: the single byte [2], on every later input of that same address.
pub const SCRIPTSIG_NEW_TAG: u8 = 1;
pub const SCRIPTSIG_NEW_BYTES: usize = 1 + SLH_PUB_BYTES + SLH_SIG_BYTES; // 7,889
pub const SCRIPTSIG_SAME_TAG: u8 = 2;

/// A key record: a Propose in this topic whose payload_hash is `crypto::key_commitment(pub32)`
/// and whose uri is exactly KEY_RECORD_URI.
pub const KEY_RECORD_DOMAIN: &str = "csd.key";
pub const KEY_RECORD_URI: &str = "slh-dsa-sha2-128s";
pub const KEY_COMMIT_TAG: &[u8] = b"CSD/key/v1";

/// From H a reward can be spent this many blocks after its block (about 3.3 hours).
pub const COINBASE_MATURITY: u64 = 100;

/// Fee floor from H, replacing MIN_FEE_PROPOSE and MIN_FEE_ATTEST: every transaction pays at least
/// MIN_FEE_TX and at least MIN_FEE_PER_BYTE for each byte of its whole encoding, signatures
/// included. The two meet at 10,000 bytes. A new output holds at least MIN_OUTPUT_VALUE.
///
/// These are set low so that they never have to be chosen again. One base unit is the smallest
/// rate a byte can pay. The flat floor is just above what a transaction with one signature of the
/// new form pays by its bytes (about 8,000), so that such a transaction costs the same with an old
/// key as with a new one, and nothing is saved by staying on an old key. A floor in the rules can
/// be exceeded and never undercut: if it is too low, people outbid each other when blocks fill,
/// and every node can ask for more on its own; if it is too high, only a change of the rules
/// lowers it, and over the years the worth of a unit will move by far more than any margin chosen
/// here. So the price of a transaction is not kept in the rules. What a node passes on and mines
/// has its own floor, ten times these by default, which is that node's to set (`net::mempool`).
///
/// A transaction has at least one output, so spending takes coins worth the fee and
/// MIN_OUTPUT_VALUE together: 0.0002 at these floors.
pub const MIN_FEE_TX: u64 = 10_000; // 0.0001
pub const MIN_FEE_PER_BYTE: u64 = 1;
pub const MIN_OUTPUT_VALUE: u64 = 10_000; // 0.0001

/// From H a transaction's version is exactly this (every transaction so far already carries it).
pub const TX_VERSION: u32 = 1;

#[cfg(any(test, feature = "test-bypass"))]
thread_local! {
    static PQ_HEIGHT_FOR_TESTS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// H as the rules read it. In a release build this is PQ_ACTIVATION_HEIGHT and nothing else: the
/// ways to move it exist only in test builds (`test-bypass` and `test-height` cannot be built for
/// release).
pub fn pq_activation_height() -> u64 {
    #[cfg(any(test, feature = "test-bypass"))]
    {
        if let Some(h) = PQ_HEIGHT_FOR_TESTS.with(|c| c.get()) {
            return h;
        }
    }
    // `test-height` reads the environment and nothing else: a local network of real nodes, with
    // real proof of work, taken through the height (scripts/height.sh).
    #[cfg(any(test, feature = "test-bypass", feature = "test-height"))]
    {
        static FROM_ENV: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
        let from_env = FROM_ENV
            .get_or_init(|| std::env::var("CSD_TEST_PQ_HEIGHT").ok().and_then(|v| v.parse().ok()));
        if let Some(h) = from_env {
            return *h;
        }
    }
    PQ_ACTIVATION_HEIGHT
}

#[cfg(any(test, feature = "test-bypass"))]
thread_local! {
    static SIG_WORKERS_FOR_TESTS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-bypass"))]
thread_local! {
    static RANK_PER_RECORD_FOR_TESTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests only: make block validation on this thread rank a topic after every record, as the node
/// did before it ranked once per block, so that the two can be compared byte for byte.
#[cfg(any(test, feature = "test-bypass"))]
pub fn set_rank_per_record_for_tests(on: bool) {
    RANK_PER_RECORD_FOR_TESTS.with(|c| c.set(on));
}

/// Whether a block ranks a topic after every record. Always false outside tests.
pub fn rank_per_record() -> bool {
    #[cfg(any(test, feature = "test-bypass"))]
    {
        RANK_PER_RECORD_FOR_TESTS.with(|c| c.get())
    }
    #[cfg(not(any(test, feature = "test-bypass")))]
    {
        false
    }
}

/// Tests only: how many threads check a block's signatures, for the calling thread.
#[cfg(any(test, feature = "test-bypass"))]
pub fn set_sig_workers_for_tests(n: Option<usize>) {
    SIG_WORKERS_FOR_TESTS.with(|c| c.set(n));
}

/// How many threads check a block's signatures from H: every core but one, eight at most, so a
/// heavy block leaves room for the network and the miner. Not a rule: the verdict on a block is
/// the same on one thread as on many.
pub fn sig_workers() -> usize {
    #[cfg(any(test, feature = "test-bypass"))]
    {
        if let Some(n) = SIG_WORKERS_FOR_TESTS.with(|c| c.get()) {
            return n.max(1);
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).saturating_sub(1).clamp(1, 8)
}

/// Whether the block at `height` is checked under the new rules.
pub fn pq_active(height: u64) -> bool {
    height >= pq_activation_height()
}

/// Tests only: set H for the calling thread (a test's own thread), or clear it with None. A local
/// network of test builds sets it for the whole process with CSD_TEST_PQ_HEIGHT instead.
#[cfg(any(test, feature = "test-bypass"))]
pub fn set_pq_activation_height_for_tests(h: Option<u64>) {
    PQ_HEIGHT_FOR_TESTS.with(|c| c.set(h));
}

/// Room from H. 8 MiB is the aim; the test on the reference machines may lower it before a height
/// is chosen. A block may also spend at most MAX_BLOCK_INPUTS_PQ coins, which is what old-form
/// inputs reach in 8 MiB, so the one-byte form adds no heavier block of its own.
pub const MAX_BLOCK_BYTES_PQ: usize = 8 * 1024 * 1024;
pub const MAX_BLOCK_INPUTS_PQ: usize = 58_000;

pub fn max_block_bytes(height: u64) -> usize {
    if pq_active(height) {
        MAX_BLOCK_BYTES_PQ
    } else {
        MAX_BLOCK_BYTES
    }
}

/// From H a block header's version is exactly this, so a header alone says which rules its block
/// was made under. Before H the version is 1 on every header and is not checked.
pub const HEADER_VERSION_PQ: u32 = 2;

/// The coinbase's signature area from H: the block's height (8 bytes, little endian), one version
/// byte, the 32-byte root of the signature tree (`crypto::sig_tree_root`), then the miner's own
/// bytes. 256 bytes at most in all.
pub const COINBASE_VERSION_PQ: u8 = 1;
pub const COINBASE_FIXED_BYTES_PQ: usize = 8 + 1 + 32;
pub const MAX_COINBASE_SCRIPTSIG_BYTES_PQ: usize = 256;

/// The largest block any height allows under this build's rules: 2 MiB while no switch-on height
/// is set, 8 MiB once one is. For bounds on a stored or received body whose height is not known.
pub fn largest_block_bytes() -> usize {
    if pq_activation_height() == u64::MAX {
        MAX_BLOCK_BYTES
    } else {
        MAX_BLOCK_BYTES_PQ
    }
}

/// From H the node's own miner builds blocks up to this size by default. The rules allow more;
/// ordinary releases raise this as nodes learn to carry heavier blocks.
pub const DEFAULT_TEMPLATE_BYTES_PQ: usize = 2 * 1024 * 1024;
