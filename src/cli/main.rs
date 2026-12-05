// src/cli/main.rs
use anyhow::{Context, Result};
use clap::{ArgAction, Parser, Subcommand};
use std::sync::Arc;

use crate::state::db::Stores;

#[derive(Parser)]
#[command(
    name = "csd",
    version = env!("CARGO_PKG_VERSION"),   // tracks Cargo.toml
    about = "Compute Substrate node and wallet CLI",
    long_about = "Compute Substrate node and wallet CLI.\n\nUse `csd node` to run a node or miner.\nUse `csd wallet` to create keys, inspect balances, build transactions, and submit proposals or attestations.",
    arg_required_else_help = true
)]
pub struct Cmd {
    #[command(subcommand)]
    pub cmd: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Create a genesis block file
    Genesis {
        /// Output path for the genesis file
        #[arg(long, default_value = "genesis.bin")]
        out: String,

        /// 20-byte burn address used in genesis
        #[arg(long, default_value = "0x0000000000000000000000000000000000000000")]
        burn_addr20: String,
    },

    /// Chain inspection helpers
    Chain {
        #[command(subcommand)]
        c: ChainCmd,
    },

    /// Database inspection helpers
    Db {
        #[command(subcommand)]
        d: DbCmd,
    },

    /// Build, sign, and submit a proposal transaction (easy path)
    Propose {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs for an
        /// existing address bound to it); falls back to wallet config if omitted
        #[arg(long)]
        privkey: Option<String>,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet if no --input is provided
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using auto input; defaults to fee when omitted
        #[arg(long)]
        min_input: Option<u64>,

        /// Database directory for auto-input; falls back to wallet config if omitted
        #[arg(long)]
        datadir: Option<String>,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20 or wallet config
        #[arg(long)]
        change: Option<String>,

        /// Proposal domain
        #[arg(long)]
        domain: String,

        /// Raw payload text; if provided, payload_hash is computed automatically
        #[arg(long)]
        payload: Option<String>,

        /// 32-byte payload hash
        #[arg(long)]
        payload_hash: Option<String>,

        /// Payload URI; defaults to payload text if --payload is used and --uri is omitted
        #[arg(long)]
        uri: Option<String>,

        /// Expiry epoch; if omitted, defaults to current_epoch + 24
        #[arg(long)]
        expires_epoch: Option<u64>,

        /// Node RPC base URL; falls back to wallet config if omitted
        #[arg(long)]
        rpc_url: Option<String>,
    },

    /// Build, sign, and submit an attestation transaction (easy path)
    Attest {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs for an
        /// existing address bound to it); falls back to wallet config if omitted
        #[arg(long)]
        privkey: Option<String>,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet if no --input is provided
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using auto input; defaults to fee when omitted
        #[arg(long)]
        min_input: Option<u64>,

        /// Database directory for auto-input; falls back to wallet config if omitted
        #[arg(long)]
        datadir: Option<String>,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20 or wallet config
        #[arg(long)]
        change: Option<String>,

        /// Proposal txid / proposal id
        #[arg(long)]
        proposal_id: String,

        /// Attestation score
        #[arg(long)]
        score: u32,

        /// Attestation confidence
        #[arg(long)]
        confidence: u32,

        /// Node RPC base URL; falls back to wallet config if omitted
        #[arg(long)]
        rpc_url: Option<String>,
    },

    /// Build and sign a plain spend transaction (easy path)
    Spend {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs for an
        /// existing address bound to it); falls back to wallet config if omitted
        #[arg(long)]
        privkey: Option<String>,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet if no --input is provided
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using auto input
        #[arg(long)]
        min_input: Option<u64>,

        /// Database directory for auto-input; falls back to wallet config if omitted
        #[arg(long)]
        datadir: Option<String>,

        /// Output pair: <addr20>:<value>
        #[arg(long, action = ArgAction::Append)]
        output: Vec<String>,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20 or wallet config
        #[arg(long)]
        change: Option<String>,

        /// Node RPC base URL; falls back to wallet config if omitted
        #[arg(long)]
        rpc_url: Option<String>,
    },

    /// Run a node or miner
    Node {
        /// Database directory
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// RPC listen address
        #[arg(long, default_value = "127.0.0.1:8789")]
        rpc: String,

        /// Enable mining
        #[arg(long)]
        mine: bool,

        /// Miner payout address (required with --mine)
        #[arg(long, default_value = "")]
        miner_addr20: String,

        /// Genesis block file
        #[arg(long, default_value = "genesis.bin")]
        genesis: String,

        /// P2P listen multiaddr
        #[arg(long, default_value = "/ip4/0.0.0.0/tcp/17999")]
        p2p_listen: String,

        /// Comma-separated bootnode multiaddrs
        #[arg(long, default_value = "")]
        bootnodes: String,
        
        /// Run in bootnode mode: prioritize fresh syncing peers and evict old idle near-tip peers
        #[arg(long)]
        bootnode: bool,

        /// Let web pages on any site use this node's RPC from a visitor's browser (CORS headers).
        /// For a node on your own computer that sites like Commonplace should be able to read.
        #[arg(long)]
        rpc_allow_any_origin: bool,

        /// Shut down cleanly when standard input closes. For an app that runs the node as its
        /// child: closing the pipe stops the node the same way on every OS, Windows included,
        /// where there is no SIGTERM.
        #[arg(long)]
        stop_on_stdin_close: bool,

        /// The lowest fee this node passes on and mines, in base units, once the new rules apply.
        /// This node's own choice and no rule of the network, whose floor is 10000.
        #[arg(long, default_value_t = crate::net::mempool::DEFAULT_MIN_FEE_TX)]
        min_fee: u64,

        /// The same for each byte of a transaction. The network's floor is 1.
        #[arg(long, default_value_t = crate::net::mempool::DEFAULT_MIN_FEE_PER_BYTE)]
        min_fee_per_byte: u64,
    },

    /// Wallet and transaction tools
    Wallet {
        #[command(subcommand)]
        w: WalletCmd,
    },

    /// Print the UTXO/app state fingerprint of a datadir. Does not modify chain state.
    ///
    /// Use it before replacing a running node: sync a spare node from genesis, run
    /// this against both datadirs, and compare. Identical fingerprints mean the running node's
    /// state matches a from-genesis replay. A divergence means the running node's set carries
    /// something a fresh node does not (an output a replay never creates), which a fixed build
    /// will later refuse to spend.
    ///
    /// The node must be STOPPED: sled takes an exclusive lock on the datadir. Note that opening
    /// a datadir is not a pure read (sled may run log recovery and will CREATE a database if the
    /// path is not one), which is why a path with no chain tip is refused rather than reported.
    Fingerprint {
        /// Database directory to read
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Print one field per line instead of a single line
        #[arg(long)]
        long: bool,
    },

    /// Compare the address index with a scan of the UTXO tree for every address of a datadir.
    ///
    /// Reads every address the UTXO tree, the index or a coinbase names twice, as /utxos reads it
    /// from the index and as the scan and the block walk read it, and checks that the index holds
    /// exactly the UTXO tree's outputs. Exit status 0 only when every answer agrees. Does not
    /// modify chain state; `--build-index` first runs the index reconciler to the tip, which
    /// writes that datadir's idx tree, so use it on a copy, and stops, naming the block, at a
    /// canonical block whose body the datadir lacks. The node must be STOPPED, as for
    /// `fingerprint`, and a path with no chain tip is refused the same way.
    UtxoIndexCheck {
        /// Database directory to read (a copy of a stopped node's datadir)
        #[arg(long)]
        datadir: String,

        /// Build the index to the tip first when it is not current there (writes the idx tree)
        #[arg(long)]
        build_index: bool,
    },
}

#[derive(Subcommand)]
pub enum WalletCmd {
    /// Generate a new private key, pubkey, and addr20
    New,

    /// Generate a key of the new kind (SLH-DSA-SHA2-128s), with its commitment and own address.
    /// The network takes its signatures from the height the rules change
    NewKey,

    /// Bind an address to a new key: publish the key record that commits to it. Sign with the
    /// key the address has now. An address's first record counts; before the rules change no
    /// later one does
    KeyRecord {
        /// The key the address has now: its old key (32 bytes hex), or the new key it is
        /// already bound to, as <48 bytes hex>@<addr20>
        #[arg(long)]
        privkey: String,

        /// The new key to bind the address to: the 48 bytes hex that `wallet new-key` printed
        #[arg(long)]
        newkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Fee in native units: a record's fee, 25000000 until the rules change
        #[arg(long)]
        fee: u64,

        /// Expiry epoch of the record. It has no effect on the key; it has to fit 32 bits
        #[arg(long, default_value_t = 10_000_000)]
        expires_epoch: u64,

        /// Node RPC base URL
        #[arg(long, default_value = "http://127.0.0.1:8789")]
        rpc_url: String,
    },

    /// Recover pubkey and addr20 from a private key of either kind
    Recover {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, optionally @<addr20>)
        #[arg(long)]
        privkey: String,
    },

    /// Initialize wallet defaults with a private key
    Init {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Optional default RPC URL
        #[arg(long)]
        rpc_url: Option<String>,

        /// Optional default datadir
        #[arg(long)]
        datadir: Option<String>,
    },

    /// Set the default RPC URL
    SetRpc {
        #[arg(long)]
        rpc_url: String,
    },

    /// Set the default datadir
    SetDatadir {
        #[arg(long)]
        datadir: String,
    },

    /// Show current wallet config
    Config,

    /// Find a spendable input in the local UTXO set
    Input {
        /// Private key to derive addr20 from
        #[arg(long)]
        privkey: Option<String>,

        /// Addr20 to search for directly
        #[arg(long)]
        address: Option<String>,

        /// Database directory
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Minimum input value
        #[arg(long, default_value_t = 0)]
        min: u64,

        /// Pick smallest sufficient UTXO instead of largest
        #[arg(long)]
        smallest: bool,
    },

    /// Show balance summary for an addr20
    Balance {
        /// 20-byte address hex
        #[arg(long)]
        address: String,

        /// Database directory
        #[arg(long, default_value = "cs.db")]
        datadir: String,
    },

    /// Build and sign a plain spend transaction
    Spend {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Output pair: <addr20>:<value>
        #[arg(long, action = ArgAction::Append)]
        output: Vec<String>,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20
        #[arg(long)]
        change: Option<String>,

    },


    /// Build and sign a proposal transaction without submitting it
    ProposeBuild {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20
        #[arg(long)]
        change: Option<String>,

        /// Proposal domain
        #[arg(long)]
        domain: String,

        /// 32-byte payload hash
        #[arg(long)]
        payload_hash: String,

        /// Payload URI
        #[arg(long)]
        uri: String,

        /// Expiry epoch
        #[arg(long)]
        expires_epoch: u64,
    },

    /// Build and sign an attestation transaction without submitting it
    AttestBuild {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20
        #[arg(long)]
        change: Option<String>,

        /// Proposal txid / proposal id
        #[arg(long)]
        proposal_id: String,

        /// Attestation score
        #[arg(long)]
        score: u32,

        /// Attestation confidence
        #[arg(long)]
        confidence: u32,
    },

    /// Build, sign, and submit a proposal transaction
    Propose {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20
        #[arg(long)]
        change: Option<String>,

        /// Proposal domain
        #[arg(long)]
        domain: String,

        /// 32-byte payload hash
        #[arg(long)]
        payload_hash: String,

        /// Payload URI
        #[arg(long)]
        uri: String,

        /// Expiry epoch
        #[arg(long)]
        expires_epoch: u64,

        /// Node RPC base URL
        #[arg(long, default_value = "http://127.0.0.1:8789")]
        rpc_url: String,
    },

    /// Build, sign, and submit an attestation transaction
    Attest {
        /// An old key (32 bytes hex), or a new key (48 bytes hex, with @<addr20> when it signs
        /// for an existing address bound to it)
        #[arg(long)]
        privkey: String,

        /// Input triple: <txid>:<vout>:<value>
        #[arg(long, action = ArgAction::Append)]
        input: Vec<String>,

        /// Auto-pick one local input from the wallet
        #[arg(long)]
        auto_input: bool,

        /// Minimum value when using --auto-input
        #[arg(long, default_value_t = 0)]
        min_input: u64,

        /// Database directory for --auto-input
        #[arg(long, default_value = "cs.db")]
        datadir: String,

        /// Fee in native units
        #[arg(long)]
        fee: u64,

        /// Optional change addr20; defaults to sender addr20
        #[arg(long)]
        change: Option<String>,

        /// Proposal txid / proposal id
        #[arg(long)]
        proposal_id: String,

        /// Attestation score
        #[arg(long)]
        score: u32,

        /// Attestation confidence
        #[arg(long)]
        confidence: u32,

        /// Node RPC base URL
        #[arg(long, default_value = "http://127.0.0.1:8789")]
        rpc_url: String,
    },
}

#[derive(Subcommand)]
pub enum ChainCmd {
    /// Sum block rewards from height 0..=height
    ExpectedSupply {
        /// Inclusive chain height
        #[arg(long)]
        height: u64,
    },
}

#[derive(Subcommand)]
pub enum DbCmd {
    /// Sum all current UTXO values in a datadir
    SumUtxos {
        /// Database directory
        #[arg(long, default_value = "cs.db")]
        datadir: String,
    },
}

/// Keep mempool consistent with the current canonical UTXO set.
fn prune_mempool(db: &Arc<Stores>, mempool: &Arc<crate::net::mempool::Mempool>) {
    let n = mempool.prune(db.as_ref());
    if n > 0 {
        eprintln!(
            "[mempool] pruned {} txs (mempool_len={}, spent_outpoints={})",
            n,
            mempool.len(),
            mempool.spent_len()
        );
    }
}

fn require_value<T>(v: Option<T>, msg: &str) -> Result<T> {
    v.ok_or_else(|| anyhow::anyhow!("{}", msg))
}

fn resolve_rpc_url(
    cli: Option<String>,
    cfg: &crate::cli::config::CliConfig,
) -> String {
    cli.or_else(|| cfg.default_rpc_url.clone())
        .unwrap_or_else(|| "http://127.0.0.1:8789".to_string())
}

fn resolve_datadir(
    cli: Option<String>,
    cfg: &crate::cli::config::CliConfig,
) -> String {
    cli.or_else(|| cfg.default_datadir.clone())
        .unwrap_or_else(|| "cs.db".to_string())
}
fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_privkey(
    cli: Option<String>,
    cfg: &crate::cli::config::CliConfig,
) -> Result<String> {
    cli.or_else(|| cfg.default_privkey.clone()).ok_or_else(|| {
        anyhow::anyhow!(
            "no private key provided and no default configured; run `csd wallet init --privkey ...` or pass --privkey"
        )
    })
}

fn resolve_change(
    cli: Option<String>,
    cfg: &crate::cli::config::CliConfig,
) -> Option<String> {
    cli.or_else(|| cfg.default_change_addr20.clone())
}

fn compute_payload_hash_hex(payload: &str) -> String {
    let h = crate::crypto::sha256d(payload.as_bytes());
    format!("0x{}", hex::encode(h))
}

fn current_epoch_from_rpc(rpc_url: &str) -> Result<u64> {
    #[derive(serde::Deserialize)]
    struct TipResp {
        height: u64,
    }

    let url = format!("{}/tip", rpc_url.trim_end_matches('/'));
    let resp = ureq::get(&url)
        .call()
        .map_err(|e| anyhow::anyhow!("failed GET {}: {}", url, e))?;

    let body = resp
        .into_string()
        .map_err(|e| anyhow::anyhow!("failed reading {}: {}", url, e))?;

    let tip: TipResp = serde_json::from_str(&body)
        .map_err(|e| anyhow::anyhow!("failed parsing {} JSON: {}", url, e))?;

    Ok(tip.height / crate::params::EPOCH_LEN)
}

/// The address a key signs for, for the commands that pick their own coins: an old key's own
/// address, a new key's own, or the existing address named after the @ (`wallet::Signer`).
fn privkey_to_addr20_hex(privkey: &str) -> Result<String> {
    let signer = crate::cli::wallet::Signer::parse(privkey)?;
    Ok(format!("0x{}", hex::encode(signer.addr())))
}

fn normalize_hex_0x(s: &str) -> String {
    if s.starts_with("0x") || s.starts_with("0X") {
        s.to_ascii_lowercase()
    } else {
        format!("0x{}", s.to_ascii_lowercase())
    }
}

fn pick_input_from_rpc(
    rpc_url: &str,
    addr20: &str,
    min_value: u64,
    smallest: bool,
) -> Result<String> {
    #[derive(serde::Deserialize, Clone)]
    struct RpcUtxo {
        txid: String,
        vout: u32,
        value: u64,
    }

    #[derive(serde::Deserialize)]
    struct UtxosResp {
        utxos: Vec<RpcUtxo>,
    }

    let addr20 = normalize_hex_0x(addr20);

    let url = format!(
        "{}/utxos/{}?available=true&min_value={}&smallest={}&limit=1",
        rpc_url.trim_end_matches('/'),
        addr20,
        min_value,
        if smallest { "true" } else { "false" },
    );

    let resp = ureq::get(&url)
        .call()
        .map_err(|e| anyhow::anyhow!("failed GET {}: {}", url, e))?;

    let body = resp
        .into_string()
        .map_err(|e| anyhow::anyhow!("failed reading {}: {}", url, e))?;

    let parsed: UtxosResp = serde_json::from_str(&body)
        .map_err(|e| anyhow::anyhow!("failed parsing {} JSON: {}", url, e))?;

    let Some(picked) = parsed.utxos.first() else {
        anyhow::bail!(
            "no spendable input found via RPC for addr20={} min={}",
            addr20,
            min_value
        );
    };

    Ok(format!(
        "{}:{}:{}",
        normalize_hex_0x(&picked.txid),
        picked.vout,
        picked.value
    ))
}

fn output_sum_from_pairs(outputs: &[String]) -> Result<u64> {
    let mut sum = 0u64;

    for o in outputs {
        let parts: Vec<&str> = o.split(':').collect();
        if parts.len() != 2 {
            anyhow::bail!("output must be <addr20>:<value>");
        }

        let value = parts[1]
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("bad output value in {}: {}", o, e))?;

        sum = sum
            .checked_add(value)
            .ok_or_else(|| anyhow::anyhow!("output sum overflow"))?;
    }

    Ok(sum)
}

fn pick_inputs_from_rpc(
    rpc_url: &str,
    addr20: &str,
    min_total: u64,
) -> Result<Vec<String>> {
    #[derive(serde::Deserialize, Clone)]
    struct RpcUtxo {
        txid: String,
        vout: u32,
        value: u64,
    }

    #[derive(serde::Deserialize)]
    struct UtxosResp {
        utxos: Vec<RpcUtxo>,
    }

    let addr20 = normalize_hex_0x(addr20);

    let url = format!(
        "{}/utxos/{}?available=true&min_value=0&smallest=false&limit=1000",
        rpc_url.trim_end_matches('/'),
        addr20,
    );

    let resp = ureq::get(&url)
        .call()
        .map_err(|e| anyhow::anyhow!("failed GET {}: {}", url, e))?;

    let body = resp
        .into_string()
        .map_err(|e| anyhow::anyhow!("failed reading {}: {}", url, e))?;

    let parsed: UtxosResp = serde_json::from_str(&body)
        .map_err(|e| anyhow::anyhow!("failed parsing {} JSON: {}", url, e))?;

    let mut picked = Vec::new();
    let mut total = 0u64;

    for u in parsed.utxos {
        picked.push(format!(
            "{}:{}:{}",
            normalize_hex_0x(&u.txid),
            u.vout,
            u.value
        ));

        total = total
            .checked_add(u.value)
            .ok_or_else(|| anyhow::anyhow!("input sum overflow"))?;

        if total >= min_total {
            return Ok(picked);
        }
    }

    anyhow::bail!(
        "insufficient spendable balance via RPC for addr20={} need={} got={}",
        addr20,
        min_total,
        total
    );
}


/// Opens a synced node datadir for a command that reads it, refusing a path that is not a sled
/// database or has no chain tip.
///
/// REFUSING A PATH THAT IS NOT A DATADIR IS LOAD-BEARING. `sled::open` CREATES a database when the
/// path is not one, so without this guard a mistyped path, a wrong working directory, or the parent
/// of the real datadir all read as an empty state with exit status 0. Two such mistakes compare
/// EQUAL in `fingerprint`, and the operator applies the rule "identical fingerprints
/// => safe to rotate" to a comparison that never looked at any chain state. A safety check that can
/// manufacture its own pass is worse than no check.
fn open_synced_datadir(datadir: &str) -> Result<(Stores, crate::types::Hash32)> {
    let dir = std::path::Path::new(datadir);
    if !dir.exists() {
        anyhow::bail!("datadir does not exist: {datadir}");
    }
    // Probe for sled's own files BEFORE opening. `sled::open` creates a database, so opening
    // first and validating afterwards would already have written to the operator's mistyped path
    // by the time we refuse. Checking first keeps the "does not modify chain state" claim true.
    if !dir.join("conf").is_file() || !dir.join("db").is_file() {
        anyhow::bail!(
            "{datadir} does not contain a database (no sled conf/db files). Nothing was read or \
             written. Check the path: a wrong one would otherwise be reported as an empty state, \
             and two wrong paths would compare equal."
        );
    }
    let db = Stores::open(datadir)
        .with_context(|| format!("open {datadir} (is a node still running against it?)"))?;
    let Some(tip) = crate::state::db::get_tip(&db).context("read chain tip")? else {
        anyhow::bail!(
            "no chain tip in {datadir}: this is not a synced node datadir. \
             Nothing was compared. (Opening the path may have created an empty database there.)"
        );
    };
    Ok((db, tip))
}

/// Take the chain lock, flush, report, and exit the process WITHOUT releasing the lock.
///
/// Exiting while still holding the lock is the point. Block apply spans five sled trees with no
/// batch (utxo, utxo_meta, app, undo, then meta via set_tip), so the only way to guarantee no
/// half-written block at process death is to make sure nothing can start one between the flush
/// and the exit. Releasing the guard first leaves exactly that window.
///
/// It also removes a hang. `mine_one` runs on the blocking pool and only ends when it solves or
/// when its watcher sees the tip move; once the p2p task stops, the tip cannot move, and tokio's
/// runtime drop WAITS for in-flight blocking tasks. Returning normally from a mining process
/// would therefore park until it solved a block solo, blow through the 90 s, and be SIGKILLed
/// right after printing that the shutdown was clean. `process::exit` does not wait, and the held
/// lock means the miner cannot be mid-write when it happens.
///
/// The lock wait uses `try_lock_for`, not `tokio::time::timeout`. A timeout around a
/// `spawn_blocking` handle cancels the WAIT, never the task: the blocking task would stay parked
/// on the lock and runtime drop would then wait for it forever, which is the opposite of a bound.
async fn seal_and_exit(db: Arc<Stores>, chain_lock: crate::chain::lock::ChainLock) -> ! {
    const SHUTDOWN_LOCK_WAIT_SECS: u64 = 30;

    let _ = tokio::task::spawn_blocking(move || {
        let guard = chain_lock.try_lock_for(std::time::Duration::from_secs(SHUTDOWN_LOCK_WAIT_SECS));
        if guard.is_none() {
            eprintln!(
                "[node] chain lock still held after {SHUTDOWN_LOCK_WAIT_SECS}s: this shutdown is NOT clean, expect recovery on next start"
            );
        }
        match db.db.flush() {
            Ok(bytes) => {
                let height = crate::state::db::get_tip(db.as_ref())
                    .ok()
                    .flatten()
                    .and_then(|t| crate::chain::index::get_hidx(db.as_ref(), &t).ok().flatten())
                    .map(|hi| hi.height);
                match (guard.is_some(), height) {
                    (true, Some(h)) => {
                        println!("[node] clean shutdown at height {h} ({bytes} bytes flushed)")
                    }
                    (true, None) => println!("[node] clean shutdown ({bytes} bytes flushed)"),
                    (false, _) => eprintln!("[node] best-effort flush: {bytes} bytes"),
                }
            }
            Err(e) => eprintln!("[node] FLUSH FAILED on shutdown: {e:#}"),
        }
        // Still holding `guard` (when we got it). Nothing can start an apply between here and
        // process death.
        std::process::exit(0);
    })
    .await;

    // spawn_blocking only fails if the runtime is already shutting down; exit anyway.
    std::process::exit(0);
}

pub async fn run() -> Result<()> {
    let cmd = Cmd::parse();

    // Upstream runs `load_config()` here, before the
    // command match, so a present-but-malformed `~/.csd/config.json` refuses to start `csd node`,
    // and equally `csd genesis`, `csd chain`, `csd db` and `csd fingerprint`, none of which read
    // the wallet config at all. Each arm that actually consumes `cfg` loads it itself, with
    // the identical error. This removes a refusal and adds none.
    let load_cfg = crate::cli::config::load_config;

    match cmd.cmd {

        Commands::Chain { c } => {
            match c {
                ChainCmd::ExpectedSupply { height } => {
                    let mut total: u128 = 0;
                    for h in 0..=height {
                        total = total
                            .checked_add(crate::params::block_reward(h) as u128)
                            .ok_or_else(|| anyhow::anyhow!("expected supply overflow"))?;
                    }
                    println!("{}", total);
                    Ok(())
                }
            }
        }

        Commands::Db { d } => {
            match d {
                DbCmd::SumUtxos { datadir } => {
                    let db = Stores::open(&datadir)?;
                    let c = crate::codec::consensus_bincode();

                    let mut total: u128 = 0;

                    for item in db.utxo.iter() {
                        let (_k, v) = item?;
                        let out: crate::types::TxOut = c.deserialize(&v)?;
                        total = total
                            .checked_add(out.value as u128)
                            .ok_or_else(|| anyhow::anyhow!("utxo sum overflow"))?;
                    }

                    println!("{}", total);
                    Ok(())
                }
            }
        }

        Commands::Spend {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            output,
            fee,
            change,
            rpc_url,
        } => {
            use crate::cli::wallet::*;

            let cfg = load_cfg().context("failed to load CLI config")?;

            let privkey = resolve_privkey(privkey, &cfg)?;

            let rpc_url = resolve_rpc_url(rpc_url, &cfg);
            let _datadir = resolve_datadir(datadir, &cfg);
            let change = resolve_change(change, &cfg);

            if input.is_empty() || auto_input {
                if !input.is_empty() && auto_input {
                    anyhow::bail!("--auto-input cannot be combined with explicit --input");
                }
let output_sum = output_sum_from_pairs(&output)?;
let need = output_sum
    .checked_add(fee)
    .ok_or_else(|| anyhow::anyhow!("output_sum + fee overflow"))?;

let min_needed = min_input.unwrap_or(need).max(need);

let addr20 = privkey_to_addr20_hex(&privkey)?;
let picked = pick_inputs_from_rpc(&rpc_url, &addr20, min_needed)?;
input.extend(picked);
            }

wallet_spend_submit(&rpc_url, &privkey, input, output, fee, change)?;
            Ok(())
        }

        Commands::Propose {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            domain,
            payload,
            payload_hash,
            uri,
            expires_epoch,
            rpc_url,
        } => {
            use crate::cli::wallet::*;

            let cfg = load_cfg().context("failed to load CLI config")?;

            let privkey = resolve_privkey(privkey, &cfg)?;

            let rpc_url = resolve_rpc_url(rpc_url, &cfg);
            let _datadir = resolve_datadir(datadir, &cfg);
            let change = resolve_change(change, &cfg);

            if input.is_empty() || auto_input {
                if !input.is_empty() && auto_input {
                    anyhow::bail!("--auto-input cannot be combined with explicit --input");
                }
                let min_needed = min_input.unwrap_or(fee);
                let addr20 = privkey_to_addr20_hex(&privkey)?;
                let picked = pick_input_from_rpc(&rpc_url, &addr20, min_needed, false)?;
                input.push(picked);
            }

            let payload_hash = match (payload.as_deref(), payload_hash.as_deref()) {
                (Some(p), None) => compute_payload_hash_hex(p),
                (None, Some(h)) => h.to_string(),
                (Some(_), Some(_)) => {
                    anyhow::bail!("provide either --payload or --payload-hash, not both")
                }
                (None, None) => {
                    anyhow::bail!("missing payload; provide --payload or --payload-hash")
                }
            };

            let uri = match (uri, payload) {
                (Some(u), _) => u,
                (None, Some(p)) => p,
                (None, None) => anyhow::bail!("missing uri; provide --uri or use --payload"),
            };

            let expires_epoch = match expires_epoch {
                Some(e) => e,
                None => current_epoch_from_rpc(&rpc_url)? + 24,
            };

            wallet_propose_submit(
                &rpc_url,
                &privkey,
                input,
                fee,
                change,
                domain,
                payload_hash,
                uri,
                expires_epoch,
            )?;
            Ok(())
        }


        Commands::Attest {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            proposal_id,
            score,
            confidence,
            rpc_url,
        } => {
            use crate::cli::wallet::*;

            let cfg = load_cfg().context("failed to load CLI config")?;

            let privkey = resolve_privkey(privkey, &cfg)?;

            let rpc_url = resolve_rpc_url(rpc_url, &cfg);
            let _datadir = resolve_datadir(datadir, &cfg);
            let change = resolve_change(change, &cfg);

            if input.is_empty() || auto_input {
                if !input.is_empty() && auto_input {
                    anyhow::bail!("--auto-input cannot be combined with explicit --input");
                }
                let min_needed = min_input.unwrap_or(fee);
                let addr20 = privkey_to_addr20_hex(&privkey)?;
                let picked = pick_input_from_rpc(&rpc_url, &addr20, min_needed, false)?;
                input.push(picked);
            }

            wallet_attest_submit(
                &rpc_url,
                &privkey,
                input,
                fee,
                change,
                proposal_id,
                score,
                confidence,
            )?;
            Ok(())
        }

Commands::Fingerprint { datadir, long } => {
    // Opens the datadir, hashes the consensus-state trees, prints, exits. No network, no
    // recovery, no genesis check, no chain-state write.
    let (db, tip) = open_synced_datadir(&datadir)?;

    let fp = crate::state::fingerprint::fingerprint(&db)
        .context("compute state fingerprint")?;
    debug_assert_eq!(fp.tip, tip);

    let height = crate::chain::index::get_hidx(&db, &fp.tip)
        .ok()
        .flatten()
        .map(|hi| hi.height);

    if long {
        println!("datadir       {datadir}");
        println!("tip           {}", crate::state::fingerprint::fmt32(&fp.tip));
        match height {
            Some(h) => println!("height        {h}"),
            None => println!("height        unknown (no header index for tip)"),
        }
        println!("utxo          {}", crate::state::fingerprint::fmt32(&fp.utxo_root));
        println!("utxo_meta     {}", crate::state::fingerprint::fmt32(&fp.utxo_meta_root));
        println!("app           {}", crate::state::fingerprint::fmt32(&fp.app_root));
        println!(
            "keys          {}",
            crate::state::fingerprint::fmt32(&crate::state::fingerprint::keys_root(&db)?)
        );
        println!("utxo_entries  {}", db.utxo.len());
        println!("bad_marks     {}", crate::state::db::bad_mark_count(&db)?);
        match crate::state::fingerprint::local_chain_undo_root(&db)? {
            Some(root) => println!(
                "undo          {}  (local chain only; compare between nodes on one version)",
                crate::state::fingerprint::fmt32(&root)
            ),
            None => println!("undo          unknown (a header index on the chain is missing)"),
        }
    } else {
        println!(
            "height={} {}",
            height.map(|h| h.to_string()).unwrap_or_else(|| "?".to_string()),
            crate::state::fingerprint::fmt_fp(&fp)
        );
    }
    Ok(())
}

Commands::UtxoIndexCheck { datadir, build_index } => {
    let (db, tip) = open_synced_datadir(&datadir)?;
    if build_index && !crate::state::tx_scan::idx_fresh(&db) {
        use crate::state::tx_scan::{idx_tip, reconcile_tick_planned, ReconcilePlan, RECONCILE_BUDGET_PER_TICK};
        let t = std::time::Instant::now();
        let mut plan: Option<ReconcilePlan> = None;
        let position = |plan: &Option<ReconcilePlan>| (idx_tip(&db), plan.as_ref().map(|p| (p.anchor_tip(), p.remaining())));
        loop {
            let before = position(&plan);
            if reconcile_tick_planned(&db, RECONCILE_BUDGET_PER_TICK, &mut plan)? {
                break;
            }
            // A tick that moved neither the marker nor the plan stalled on a missing body, which
            // the node would wait for from its peers; offline nothing supplies it.
            if position(&plan) == before {
                let at = match plan.as_ref().and_then(ReconcilePlan::next_block) {
                    Some((h, hash)) => format!("height {h}, block {}", crate::state::fingerprint::fmt32(&hash)),
                    None => "an unnamed block".to_string(),
                };
                anyhow::bail!(
                    "{datadir}: the index build stalls at {at}: its body is not in the datadir. Nothing was compared."
                );
            }
        }
        db.flush_all()?;
        println!("index built   to the tip in {:.1} s", t.elapsed().as_secs_f64());
    }
    let t = std::time::Instant::now();
    let check = crate::state::addr_index::check_against_scan(&db).with_context(|| {
        format!("{datadir}: nothing was compared (run with --build-index on a copy to build the index first)")
    })?;
    debug_assert_eq!(check.tip, tip);
    println!("datadir       {datadir}");
    println!("tip           {}", crate::state::fingerprint::fmt32(&check.tip));
    println!("height        {}", check.height);
    println!("addresses     {}", check.addresses);
    println!("utxo_rows     {}", check.utxo_rows);
    println!("index_entries {}", check.index_entries);
    println!("lifetime      {}", check.lifetime_addresses);
    println!("mismatches    {}", check.mismatches.len());
    for m in &check.mismatches {
        println!("mismatch      {m}");
    }
    if !check.mismatches.is_empty() {
        anyhow::bail!("the address index disagrees with the scan ({} mismatches)", check.mismatches.len());
    }
    println!("ok            every address reads the same from the index and the scan ({:.1} s)", t.elapsed().as_secs_f64());
    Ok(())
}

Commands::Wallet { w } => {
    use crate::cli::wallet::*;

    let cfg = load_cfg().context("failed to load CLI config")?;

    match w {
        WalletCmd::New => wallet_new()?,

        WalletCmd::NewKey => wallet_new_key()?,

        WalletCmd::KeyRecord {
            privkey,
            newkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            expires_epoch,
            rpc_url,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }
            wallet_key_record_submit(&rpc_url, &privkey, &newkey, input, fee, expires_epoch)?
        }

        WalletCmd::Init {
            privkey,
            rpc_url,
            datadir,
        } => {
            let mut next = cfg.clone();
            next.default_privkey = Some(privkey);
            if let Some(r) = rpc_url {
                next.default_rpc_url = Some(r);
            }
            if let Some(d) = datadir {
                next.default_datadir = Some(d);
            }
            crate::cli::config::save_config(&next)?;
            println!(
                "saved wallet config to {}",
                crate::cli::config::config_path()?.display()
            );
        }

        WalletCmd::SetRpc { rpc_url } => {
            let mut next = cfg.clone();
            next.default_rpc_url = Some(rpc_url);
            crate::cli::config::save_config(&next)?;
            println!("updated wallet config");
        }

        WalletCmd::SetDatadir { datadir } => {
            let mut next = cfg.clone();
            next.default_datadir = Some(datadir);
            crate::cli::config::save_config(&next)?;
            println!("updated wallet config");
        }

        WalletCmd::Config => {
            // `default_privkey` is not printed in the clear:
            // `csd wallet config` is run in terminals, captured by scrollback and shell history,
            // and pasted into issues. Print a placeholder instead; the key is still on disk.
            println!(
                "{}",
                serde_json::to_string_pretty(&crate::cli::config::redacted_config(&cfg))
                    .context("failed to serialize config")?
            );
        }

        WalletCmd::Recover { privkey } => wallet_addr(&privkey)?,

        WalletCmd::Input {
            privkey,
            address,
            datadir,
            min,
            smallest,
        } => {
            let datadir = if datadir == "cs.db" {
                resolve_datadir(None, &cfg)
            } else {
                datadir
            };

            let privkey_owned = privkey.or_else(|| cfg.default_privkey.clone());
            let address_owned = address.or_else(|| cfg.default_change_addr20.clone());

            wallet_input(
                &datadir,
                privkey_owned.as_deref(),
                address_owned.as_deref(),
                min,
                smallest,
            )?
        },

        WalletCmd::Balance { address, datadir } => wallet_balance(&datadir, &address)?,

        WalletCmd::Spend {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            output,
            fee,
            change,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }
            wallet_spend(&privkey, input, output, fee, change)?
        }

        WalletCmd::ProposeBuild {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            domain,
            payload_hash,
            uri,
            expires_epoch,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }

            wallet_propose(
                &privkey,
                input,
                fee,
                change,
                domain,
                payload_hash,
                uri,
                expires_epoch,
            )?
        }

        WalletCmd::AttestBuild {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            proposal_id,
            score,
            confidence,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }

            wallet_attest(&privkey, input, fee, change, proposal_id, score, confidence)?
        }

        WalletCmd::Propose {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            domain,
            payload_hash,
            uri,
            expires_epoch,
            rpc_url,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }

            wallet_propose_submit(
                &rpc_url,
                &privkey,
                input,
                fee,
                change,
                domain,
                payload_hash,
                uri,
                expires_epoch,
            )?
        }

        WalletCmd::Attest {
            privkey,
            mut input,
            auto_input,
            min_input,
            datadir,
            fee,
            change,
            proposal_id,
            score,
            confidence,
            rpc_url,
        } => {
            if auto_input {
                if !input.is_empty() {
                    anyhow::bail!("--auto-input cannot be combined with --input");
                }
                let picked = wallet_pick_input(&datadir, &privkey, min_input, false)?;
                input.push(picked);
            }

            wallet_attest_submit(
                &rpc_url,
                &privkey,
                input,
                fee,
                change,
                proposal_id,
                score,
                confidence,
            )?
        }
    }

    Ok(())
}

        Commands::Genesis { out, burn_addr20 } => {
            let s = burn_addr20.strip_prefix("0x").unwrap_or(&burn_addr20);
            let bytes = hex::decode(s)?;
            if bytes.len() != 20 {
                anyhow::bail!("burn_addr20 must be 20 bytes hex");
            }
            let mut burn = [0u8; 20];
            burn.copy_from_slice(&bytes);

            let genesis = crate::chain::genesis::make_genesis_block(burn)?;
            let c = crate::codec::consensus_bincode();
            std::fs::write(&out, c.serialize(&genesis)?)?;
            println!("wrote genesis to {out}");
            let gh = crate::chain::index::header_hash(&genesis.header);
            println!("genesis_hash: 0x{}", hex::encode(gh));
            Ok(())
        }

Commands::Node {
    datadir,
    rpc,
    mine,
    miner_addr20,
    genesis,
    p2p_listen,
    bootnodes,
    bootnode,
    rpc_allow_any_origin,
    stop_on_stdin_close,
    min_fee,
    min_fee_per_byte,
} => {

            
            std::fs::create_dir_all(&datadir)?;
            let db = Arc::new(Stores::open(&datadir)?);

            // Arm shutdown BEFORE genesis and recovery.
            //
            // systemd stops a unit with SIGTERM and by default waits TimeoutStopUSec (90 s) before
            // SIGKILL. Installing the handler only when axum first polls its
            // graceful-shutdown future would leave the whole of startup on the default
            // disposition. That is the worst window to be killed in: `recover_if_needed` ->
            // `rebuild_state_to_tip` CLEARS the utxo/utxo_meta/undo/app trees before it replays,
            // so a signal there kills the process partway through a destructive rebuild. An
            // operator restarts right after an upgrade, and an upgrade can force an index rebuild
            // on first boot, so this is a likely moment to be signalled, not an exotic one.
            //
            // A `watch` channel rather than a Notify: it latches, so a signal that arrives before
            // anyone is waiting is still observed. During recovery the signal is DEFERRED, not
            // honoured, because a rebuild cannot be safely interrupted halfway; it is acted on as
            // soon as recovery returns, still far inside the 90 s.
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            // `--stop-on-stdin-close`: a thread reads stdin until it closes, then asks for the same
            // shutdown a signal would. Without the flag the sender is dropped at once, and that
            // branch below never fires.
            let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            if stop_on_stdin_close {
                std::thread::spawn(move || {
                    use std::io::Read;
                    let mut buf = [0u8; 256];
                    let mut stdin = std::io::stdin();
                    while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
                    let _ = stdin_tx.send(());
                });
            } else {
                drop(stdin_tx);
            }
            tokio::spawn(async move {
                #[cfg(unix)]
                let mut sigterm =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        Ok(s) => Some(s),
                        Err(e) => {
                            eprintln!("[node] could not install SIGTERM handler: {e}");
                            None
                        }
                    };
                // no SIGTERM off Unix: Ctrl-C (or a closed stdin) only
                #[cfg(not(unix))]
                let mut sigterm: Option<NoSignal> = None;
                // Stay alive after the first signal. Selecting once and
                // returning would drop the Signal handle; tokio does not deregister the
                // process-wide handler, so every later SIGTERM would be silently swallowed and an
                // operator's second Ctrl-C or `systemctl stop` would do nothing while the first
                // shutdown was stuck draining.
                let mut count: u32 = 0;
                loop {
                    match sigterm.as_mut() {
                        Some(sig) => {
                            tokio::select! {
                                _ = sig.recv() => {}
                                _ = tokio::signal::ctrl_c() => {}
                                Some(()) = stdin_rx.recv() => { println!("[node] stdin closed"); }
                            }
                        }
                        None => {
                            tokio::select! {
                                _ = tokio::signal::ctrl_c() => {}
                                Some(()) = stdin_rx.recv() => { println!("[node] stdin closed"); }
                            }
                        }
                    }
                    count += 1;
                    if count == 1 {
                        println!("[node] shutdown signal received");
                        let _ = shutdown_tx.send(true);
                    } else {
                        eprintln!(
                            "[node] shutdown signal #{count} while already shutting down; exiting immediately without a final flush"
                        );
                        std::process::exit(1);
                    }
                }
            });

            let gbytes = std::fs::read(&genesis)?;
            let c = crate::codec::consensus_bincode();
            let gblock: crate::types::Block = c.deserialize(&gbytes)?;
            crate::chain::genesis::ensure_genesis(db.clone(), gblock.clone())?;
            let genesis_hash = crate::chain::index::header_hash(&gblock.header);

            let mempool = Arc::new(crate::net::mempool::Mempool::new().with_min_fee(min_fee, min_fee_per_byte));

            let chain_lock = crate::chain::lock::new_chain_lock();

            {
                let _g = chain_lock.lock();
                crate::chain::reorg::recover_if_needed(db.as_ref(), Some(mempool.as_ref()))
                    .expect("reorg recovery failed");
                db.flush_meta().expect("db.flush_meta failed");
            }

            // A signal that arrived while the rebuild was running is honoured here, at the first
            // point where stopping is safe.
            if *shutdown_rx.borrow() {
                println!("[node] shutdown was requested during startup recovery; stopping now");
                seal_and_exit(db.clone(), chain_lock.clone()).await;
            }

            // The txid index is kept converged by a bounded BACKGROUND reconciler
            // (spawned below, after the RPC comes up), never by a blocking startup rebuild.
            // No .expect here: a panic in this window would crash-loop the node under its
            // process supervisor, and the read path degrades to the
            // scan fallback whenever the index marker is stale, so index trouble costs
            // performance, never correctness.

            let (tx_gossip_tx, tx_gossip_rx) =
                tokio::sync::mpsc::unbounded_channel::<crate::net::GossipTxEvent>();
            let (mined_hdr_tx, mined_hdr_rx) =
                tokio::sync::mpsc::unbounded_channel::<crate::net::MinedHeaderEvent>();

            let listen_ma: libp2p::Multiaddr = p2p_listen.parse()?;
            let boots: Vec<libp2p::Multiaddr> = if bootnodes.trim().is_empty() {
                vec![]
            } else {
                bootnodes
                    .split(',')
                    .map(|s| s.trim().parse())
                    .collect::<std::result::Result<Vec<_>, _>>()?
            };


            let is_bootnode = bootnode || env_flag("CSD_BOOTNODE");
    
            let net_cfg = crate::net::node::NetConfig {
                datadir: datadir.clone(),
                listen: listen_ma,
                bootnodes: boots,
                genesis_hash,
                is_bootnode,
                #[cfg(feature = "test-bypass")]
                test_mode: crate::net::node::TestPeerMode::Normal,
            };
    

println!("[p2p] bootnode mode: {}", is_bootnode);

            // Start P2P and keep a handle for miner gating
            let net = crate::net::node::spawn_p2p(
                db.clone(),
                mempool.clone(),
                net_cfg,
                mined_hdr_rx,
                tx_gossip_rx,
                chain_lock.clone(),
            )
            .await?;

            let app = crate::api::router(
                db.clone(),
                mempool.clone(),
                tx_gossip_tx.clone(),
                net.connected_peers.clone(),
                net.outbound_peers.clone(),
                      net.known_peers.clone(),
                net.peer_id,
                net.best_peer_height_gauge(),
                net.tip_activity_gauge(),
            );

            let app = if rpc_allow_any_origin { crate::api::allow_any_origin(app) } else { app };

            let listener = tokio::net::TcpListener::bind(&rpc).await?;
            println!("RPC on http://{}", rpc);

            // Bounded background txid-index reconciler (~64 blocks/tick, unindex-then-
            // index on reorgs, completeness marker idx:tip_hash). Loops forever, logs and
            // retries on error; it must never panic the node.
            {
                let db_idx = db.clone();
                crate::state::subsystem::spawn_supervised(
                    "tx-index reconciler",
                    &crate::state::subsystem::SUBSYSTEMS.txidx,
                    crate::state::tx_scan::run_reconciler(db_idx),
                );
            }

            if mine {
                if miner_addr20.trim().is_empty() {
                    anyhow::bail!("--mine requires --miner-addr20 20-byte hex");
                }

                let mut addr = [0u8; 20];
                let s = miner_addr20.strip_prefix("0x").unwrap_or(&miner_addr20);
                let bytes = hex::decode(s)?;
                if bytes.len() != 20 {
                    anyhow::bail!("miner_addr20 must be 20 bytes hex");
                }
                addr.copy_from_slice(&bytes);

                let db2 = db.clone();
                let mp2 = mempool.clone();
                let mined_tx = mined_hdr_tx.clone();
                let chain_lock2 = chain_lock.clone();

                // Gating constants:
                const TIP_FRESH_SECS: u64 = 30;
                const PEER_STABLE_SECS: u64 = 3;

                let net2 = net.clone();

                crate::state::subsystem::spawn_supervised(
                    "miner",
                    &crate::state::subsystem::SUBSYSTEMS.miner,
                    async move {
                    let max_mempool_txs: usize = 500;

                    let mut last_gate_log =
                        std::time::Instant::now() - std::time::Duration::from_secs(10);

                    loop {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

let peers = net2.connected_peers();
let tip_fresh = net2.is_tip_fresh(TIP_FRESH_SECS);
let peer_stable = net2.is_peer_stable(PEER_STABLE_SECS);
let best_peer_height = net2.best_peer_height();
let best_peer_work = net2.best_peer_work().await;

let local_tip = crate::state::db::get_tip(db2.as_ref())
    .ok()
    .flatten()
    .unwrap_or([0u8; 32]);

let local_hi = crate::chain::index::get_hidx(db2.as_ref(), &local_tip)
    .ok()
    .flatten();

let local_height = local_hi.as_ref().map(|h| h.height).unwrap_or(0);

let local_work: u128 = local_hi
    .as_ref()
    .map(|h| h.chainwork)
    .unwrap_or(0);

let sync_lag = best_peer_height.saturating_sub(local_height);
let best_peer_tip = net2.best_peer_tip().await;

// Mine if no peer has more proven/indexed chainwork than us.
// Do NOT gate on want_blocks, same tip, or height equality.
let sync_close_enough = best_peer_work <= local_work;

if peers < 1 || !tip_fresh || !sync_close_enough {
    if last_gate_log.elapsed() >= std::time::Duration::from_secs(30) {
        let last_tip = net2.last_tip_seen_unix();
        let last_peer_change = net2.last_peer_change_unix();

eprintln!(
    "[miner] gate: NOT mining (peers={}, effective_peers={}, tip_fresh={}, peer_stable={}, local_height={}, best_peer_height={}, sync_lag={}, sync_close_enough={}, local_tip=0x{}, best_peer_tip=0x{}, local_work={}, best_peer_work={}, last_tip_seen_unix={}, last_peer_change_unix={})",
    peers,
    peers,
    tip_fresh,
    peer_stable,
    local_height,
    best_peer_height,
    sync_lag,
    sync_close_enough,
    hex::encode(local_tip),
    hex::encode(best_peer_tip),
    local_work,
    best_peer_work,
    last_tip,
    last_peer_change
);

        last_gate_log = std::time::Instant::now();
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    continue;
}

eprintln!(
    "[miner] gate: MINING (peers={}, tip_fresh={}, peer_stable={}, local_height={}, best_peer_height={}, local_work={}, best_peer_work={})",
    peers,
    tip_fresh,
    peer_stable,
    local_height,
    best_peer_height,
    local_work,
    best_peer_work,
);

                        prune_mempool(&db2, &mp2);

                        let db3 = db2.clone();
                        let mp3 = mp2.clone();
                        let chain_lock3 = chain_lock2.clone();

                        let mined_join = tokio::task::spawn_blocking(move || {
                            crate::chain::mine::mine_one(
                                db3.as_ref(),
                                mp3.as_ref(),
                                addr,
                                max_mempool_txs,
                                &chain_lock3,
                            )
                        })
                        .await;

                        let mined_res = match mined_join {
                            Ok(res) => res,
                            Err(e) => {
                                eprintln!("[miner] mine_one JOIN ERR (panic/cancel?): {e}");
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                continue;
                            }
                        };

                        let bh = match mined_res {
                            Ok(h) => h,
                            Err(e) => {
                                let msg = e.to_string();
                                if msg.contains("stale template")
                                    || msg.contains("solved stale block")
                                    || msg.contains("oversized block template")
                                {
                                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                                    continue;
                                }

                                eprintln!("[miner] mine_one ERR: {:?}", e);
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                continue;
                            }
                        };

                        let tip_now = crate::state::db::get_tip(db2.as_ref())
                            .ok()
                            .flatten()
                            .unwrap_or([0u8; 32]);
                        let accepted = tip_now == bh;

                        let mut txs_in_block = 0usize;

                        match db2.blocks.get(crate::state::db::k_block(&bh)) {
                            Ok(Some(v)) => {
                                let c = crate::codec::consensus_bincode();
                                match c.deserialize::<crate::types::Block>(&v) {
                                    Ok(blk) => {
                                        txs_in_block = blk.txs.len();
                                        let _ = mined_tx.send(crate::net::MinedHeaderEvent {
                                            hash: bh,
                                            header: blk.header.clone(),
                                        });
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "[mine] warning: failed to deserialize block {}: {e}",
                                            hex::encode(bh)
                                        );
                                    }
                                }
                            }
                            Ok(None) => {
                                eprintln!(
                                    "[mine] warning: missing block bytes for {}",
                                    hex::encode(bh)
                                );
                            }
                            Err(e) => {
                                eprintln!(
                                    "[mine] warning: db.blocks.get failed for {}: {e}",
                                    hex::encode(bh)
                                );
                            }
                        }

                        if accepted {
                            prune_mempool(&db2, &mp2);
                        }

                        println!(
                            "[mine] new block 0x{} (accepted_as_tip={}, txs_in_block={}, mempool_len={}, spent_outpoints={})",
                            hex::encode(bh),
                            accepted,
                            txs_in_block,
                            mp2.len(),
                            mp2.spent_len(),
                        );
                    }
                });
            }

            // Drain on signal, then seal. `shutdown_rx` was armed at the TOP of this command,
            // before genesis and recovery ran, so a signal arriving during the destructive
            // startup rebuild is caught rather than killing the process mid-clear.
            {
                // Bound the drain. `with_graceful_shutdown` waits for every open connection with
                // no timeout of its own, and there is no request-timeout layer, so a client that
                // simply stops reading a large response holds the process open until systemd's
                // 90 s SIGKILL. Sealing at 15 s and dropping the stragglers is strictly better
                // than being killed mid-write.
                const DRAIN_DEADLINE_SECS: u64 = 15;
                let mut rx = shutdown_rx.clone();
                let serve = axum::serve(listener, app).with_graceful_shutdown(async move {
                    let _ = rx.wait_for(|stop| *stop).await;
                    println!("[node] shutdown signal received, draining in-flight requests");
                });
                let mut stop_rx = shutdown_rx.clone();
                tokio::select! {
                    r = serve => { r?; }
                    _ = async {
                        let _ = stop_rx.wait_for(|stop| *stop).await;
                        tokio::time::sleep(std::time::Duration::from_secs(DRAIN_DEADLINE_SECS)).await;
                    } => {
                        eprintln!("[node] drain did not finish in {DRAIN_DEADLINE_SECS}s; sealing anyway");
                    }
                }
            }

            seal_and_exit(db.clone(), chain_lock.clone()).await
        }
    }
}

/// Stands in for tokio's Unix signal stream where there is none, so the shutdown loop reads the same
/// on every OS. It never fires.
#[cfg(not(unix))]
struct NoSignal;
#[cfg(not(unix))]
impl NoSignal {
    async fn recv(&mut self) -> Option<()> {
        std::future::pending().await
    }
}

#[cfg(test)]
mod key_arg_tests {
    use super::privkey_to_addr20_hex;

    // The commands that pick their own coins take the address from the key they are given, of
    // either kind: until now only a 32-byte key was read here.
    #[test]
    fn the_address_a_key_of_either_kind_signs_for() {
        let old = "0x0000000000000000000000000000000000000000000000000000000000000001";
        assert_eq!(privkey_to_addr20_hex(old).unwrap(), "0x751e76e8199196d454941c45d1b3a323f1433bd6");
        let new: String = (0u8..48).map(|b| format!("{b:02x}")).collect();
        assert_eq!(privkey_to_addr20_hex(&new).unwrap(), "0x03fc4f4d486941c2f49ad355e968e44df4f3083e");
        let bound = format!("{new}@0x751e76e8199196d454941c45d1b3a323f1433bd6");
        assert_eq!(privkey_to_addr20_hex(&bound).unwrap(), "0x751e76e8199196d454941c45d1b3a323f1433bd6");
        assert!(privkey_to_addr20_hex("0x1234").is_err());
    }
}
