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
