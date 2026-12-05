// src/cli/wallet.rs
use anyhow::{bail, Context, Result};
use rand::rngs::OsRng;
use secp256k1::{ecdsa::Signature, PublicKey, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;

use crate::crypto::{
    hash160, hash160_new, key_commitment, sha256d, sighash, sign_slh_digest, slh_keypair_from_seed,
    verify_slh_digest,
};
use crate::params::{
    KEY_RECORD_DOMAIN, KEY_RECORD_URI, MIN_OUTPUT_VALUE, SCRIPTSIG_NEW_TAG, SCRIPTSIG_SAME_TAG,
    SLH_PUB_BYTES,
};
use crate::state::db::Stores;
use crate::types::{AppPayload, Hash32, OutPoint, Transaction, TxIn, TxOut};

/// The least the wallet puts into an output: what a new output must hold from the height the
/// rules change. Change smaller than this goes to the fee, before that height as well.
const DUST_LIMIT: u64 = MIN_OUTPUT_VALUE;
const TX_SUBMIT_PATH: &str = "/tx/submit";

fn c() -> crate::codec::ConsensusBincode {
    crate::codec::consensus_bincode()
}

fn hex_strip(s: &str) -> &str {
    s.strip_prefix("0x").unwrap_or(s)
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    let stripped = hex_strip(trimmed);

    if stripped.is_empty() {
        bail!(
            "empty hex string (did you pass an empty env var like 0x$PAYLOAD_HASH?). \
             Provide hex like 0x<...>."
        );
    }

    let bytes = hex::decode(stripped)
        .with_context(|| format!("hex decode failed (len={}): {}", stripped.len(), stripped))?;
    Ok(bytes)
}

fn parse_hash32(s: &str) -> Result<Hash32> {
    let b = parse_hex_bytes(s)?;
    if b.len() != 32 {
        bail!("expected 32-byte hex (hash32), got {} bytes", b.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn parse_addr20(s: &str) -> Result<[u8; 20]> {
    let b = parse_hex_bytes(s)?;
    if b.len() != 20 {
        bail!("expected 20-byte hex (addr20), got {} bytes", b.len());
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&b);
    Ok(out)
}

/// scriptsig format (matches utxo.rs parser):
/// [sig_len u8][sig64][pub_len u8][pub33]
fn make_scriptsig(sig64: &[u8; 64], pub33: &[u8; 33]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + 64 + 1 + 33);
    v.push(64u8);
    v.extend_from_slice(sig64);
    v.push(33u8);
    v.extend_from_slice(pub33);
    v
}

/// Parse input triple: "<txid>:<vout>:<value>"
fn parse_input_triple(s: &str) -> Result<(OutPoint, u64)> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        bail!("input must be <txid>:<vout>:<value>");
    }
    let txid = parse_hash32(parts[0])
        .with_context(|| format!("bad txid in input triple: {}", parts[0]))?;
    let vout = parts[1].parse::<u32>().with_context(|| "bad vout")?;
    let value = parts[2].parse::<u64>().with_context(|| "bad value")?;
    Ok((OutPoint { txid, vout }, value))
}

/// Parse output pair: "<addr20>:<value>"
fn parse_output_pair(s: &str) -> Result<([u8; 20], u64)> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        bail!("output must be <addr20>:<value>");
    }
    let addr = parse_addr20(parts[0])?;
    let value = parts[1]
        .parse::<u64>()
        .with_context(|| "bad output value")?;
    Ok((addr, value))
}

fn sk_from_hex(privkey_hex: &str) -> Result<SecretKey> {
    let b = parse_hex_bytes(privkey_hex)?;
    if b.len() != 32 {
        bail!("privkey must be 32 bytes hex");
    }
    Ok(SecretKey::from_slice(&b)?)
}

fn pub_from_sk(sk: &SecretKey) -> ([u8; 33], [u8; 20]) {
    let secp = Secp256k1::new();
    let pk = PublicKey::from_secret_key(&secp, sk);
    let pk33 = pk.serialize();
    let addr20 = hash160(&pk33);
    (pk33, addr20)
}

/// A key the wallet signs with, and the address it signs for. `--privkey` takes either kind:
///
///   64 hex characters             an old key. Its address is the hash of its public key.
///   96 hex characters             a new key, given as the 48 bytes it is made from
///                                 (`wallet new-key`). It signs for its own new address.
///   96 hex characters@<addr20>    a new key signing for an existing address: one whose key
///                                 record commits to this key (`wallet key-record`).
///
/// A new key signs in the new form, which the network takes from the height the rules change.
pub enum Signer {
    Old { sk: SecretKey, pub33: [u8; 33], addr: [u8; 20] },
    New { sk64: Box<[u8; 64]>, pub32: [u8; SLH_PUB_BYTES], addr: [u8; 20] },
}

/// The 48 bytes a new key is made from, as hex.
fn new_key_seed(seed_hex: &str) -> Result<[u8; 48]> {
    let b = parse_hex_bytes(seed_hex)?;
    b.try_into().map_err(|_| anyhow::anyhow!("a new key is 48 bytes hex (96 characters)"))
}

impl Signer {
    pub fn parse(key: &str) -> Result<Signer> {
        let (key, for_addr) = match key.split_once('@') {
            Some((k, a)) => (k, Some(parse_addr20(a)?)),
            None => (key, None),
        };
        match parse_hex_bytes(key)?.len() {
            32 if for_addr.is_none() => {
                let sk = sk_from_hex(key)?;
                let (pub33, addr) = pub_from_sk(&sk);
                Ok(Signer::Old { sk, pub33, addr })
            }
            32 => bail!("an old key signs for its own address only: leave out the @<addr20>"),
            48 => {
                let (sk64, pub32) = slh_keypair_from_seed(&new_key_seed(key)?);
                let addr = for_addr.unwrap_or_else(|| hash160_new(&pub32));
                Ok(Signer::New { sk64: Box::new(sk64), pub32, addr })
            }
            _ => bail!("privkey must be 32 bytes hex (an old key) or 48 bytes hex (a new key)"),
        }
    }

    /// The address this key signs for: whose coins it spends, and where change goes by default.
    pub fn addr(&self) -> [u8; 20] {
        match self {
            Signer::Old { addr, .. } | Signer::New { addr, .. } => *addr,
        }
    }

    /// Signs every input as this key's address. An old key repeats its 99 bytes on every input.
    /// A new key signs once: the full form on the first input, the single byte 2 on the others.
    pub fn sign(&self, tx: &mut Transaction) -> Result<()> {
        match self {
            Signer::Old { sk, pub33, .. } => sign_tx_all_inputs(tx, sk, pub33),
            Signer::New { sk64, pub32, .. } => {
                for i in tx.inputs.iter_mut() {
                    i.script_sig.clear();
                }
                let digest = sighash(tx);
                let sig = sign_slh_digest(&digest, sk64, true)?;
                // Never hand out a signature this node itself would not take.
                verify_slh_digest(&digest, &sig, pub32).context("the new signature does not verify")?;
                let mut full = Vec::with_capacity(1 + pub32.len() + sig.len());
                full.push(SCRIPTSIG_NEW_TAG);
                full.extend_from_slice(pub32);
                full.extend_from_slice(&sig);
                for (n, i) in tx.inputs.iter_mut().enumerate() {
                    i.script_sig = if n == 0 { std::mem::take(&mut full) } else { vec![SCRIPTSIG_SAME_TAG] };
                }
                Ok(())
            }
        }
    }
}

/// What is left of the coins after the fee, for a record's one output. A transaction needs an
/// output, and from the height the rules change an output holds at least `DUST_LIMIT`.
fn change_after_fee(in_sum: u64, fee: u64) -> Result<u64> {
    let change = in_sum.checked_sub(fee).ok_or_else(|| anyhow::anyhow!("fee exceeds input sum"))?;
    if change < DUST_LIMIT {
        bail!(
            "the input leaves {change} after the fee: a transaction needs one output of at least \
             {DUST_LIMIT}. Use a larger input."
        );
    }
    Ok(change)
}

/// V1 signing model: sign the same tx digest, stamp same scriptsig into every input.
fn sign_tx_all_inputs(tx: &mut Transaction, sk: &SecretKey, pub33: &[u8; 33]) -> Result<()> {
    // signatures must be computed with script_sig cleared
    for i in tx.inputs.iter_mut() {
        i.script_sig.clear();
    }

    let digest = sighash(tx);
    let msg = secp256k1::Message::from_digest_slice(&digest)?;

let mut sig: Signature = Secp256k1::new().sign_ecdsa(&msg, sk);
sig.normalize_s();

let sig64 = sig.serialize_compact();

    for i in tx.inputs.iter_mut() {
        i.script_sig = make_scriptsig(&sig64, pub33);
    }

    Ok(())
}

fn checked_sum_u64<I: IntoIterator<Item = u64>>(it: I) -> Result<u64> {
    let mut s: u64 = 0;
    for v in it {
        s = s
            .checked_add(v)
            .ok_or_else(|| anyhow::anyhow!("u64 overflow"))?;
    }
    Ok(s)
}

fn build_base_tx(
    inputs: &[(OutPoint, u64)],
    outputs: &[([u8; 20], u64)],
    fee: u64,
    locktime: u32,
) -> Result<(Transaction, u64, u64)> {
    if inputs.is_empty() {
        bail!("need at least one input");
    }
    if outputs.is_empty() {
        bail!("need at least one output");
    }

    for (_a, v) in outputs.iter() {
        if *v == 0 {
            bail!("zero-value output not allowed (remove this check if intentional)");
        }
        if *v < DUST_LIMIT {
            bail!("output below dust limit ({}): value={}", DUST_LIMIT, v);
        }
    }

    let in_sum = checked_sum_u64(inputs.iter().map(|(_, v)| *v))?;
    let out_sum = checked_sum_u64(outputs.iter().map(|(_, v)| *v))?;

    let need = out_sum
        .checked_add(fee)
        .ok_or_else(|| anyhow::anyhow!("overflow out_sum+fee"))?;
    if need > in_sum {
        bail!(
            "insufficient input sum: in_sum={} out_sum={} fee={}",
            in_sum,
            out_sum,
            fee
        );
    }

    let tx_inputs = inputs
        .iter()
        .map(|(op, _v)| TxIn {
            prevout: *op,
            script_sig: vec![],
        })
        .collect::<Vec<_>>();

    let tx_outputs = outputs
        .iter()
        .map(|(addr20, v)| TxOut {
            value: *v,
            script_pubkey: *addr20,
        })
        .collect::<Vec<_>>();

    let tx = Transaction {
        version: 1,
        inputs: tx_inputs,
        outputs: tx_outputs,
        locktime,
        app: AppPayload::None,
    };

    Ok((tx, in_sum, out_sum))
}

/// ------------------------------
/// DB UTXO scanning (best-effort)
/// ------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UtxoValueCompat {
    txout: TxOut,
    height: u64,
    coinbase: bool,
}

fn parse_outpoint_from_key(k: &[u8]) -> Option<OutPoint> {
    let start = if k.len() == 1 + 32 + 4 && (k[0] == b'U' || k[0] == b'u') {
        1usize
    } else if k.len() == 32 + 4 {
        0usize
    } else {
        return None;
    };

    let txid_bytes = &k[start..start + 32];
    let vout_bytes = &k[start + 32..start + 32 + 4];

    let mut txid = [0u8; 32];
    txid.copy_from_slice(txid_bytes);

    let vout = u32::from_le_bytes([vout_bytes[0], vout_bytes[1], vout_bytes[2], vout_bytes[3]]);
    Some(OutPoint { txid, vout })
}

fn parse_txout_from_value(v: &[u8]) -> Option<TxOut> {
    // Current format: raw TxOut under consensus codec.
    if let Ok(txout) = c().deserialize::<TxOut>(v) {
        return Some(txout);
    }

    // Legacy fallbacks (old DBs only):
    if let Ok(txout) = bincode::deserialize::<TxOut>(v) {
        return Some(txout);
    }
    if let Ok((txout, _h)) = bincode::deserialize::<(TxOut, u64)>(v) {
        return Some(txout);
    }
    if let Ok(uv) = bincode::deserialize::<UtxoValueCompat>(v) {
        return Some(uv.txout);
    }

    None
}

/// Whether `op` is a reward the next block cannot spend yet: from the height the rules change a
/// reward waits COINBASE_MATURITY blocks. A coin picked while it waits is refused.
fn reward_still_waits(db: &Stores, op: &OutPoint) -> bool {
    let Ok(next) = crate::state::utxo::next_block_height(db) else { return false };
    if !crate::params::pq_active(next) {
        return false;
    }
    match crate::state::db::get_utxo_meta(db, op) {
        Ok(Some(meta)) => meta.coinbase && next < meta.height.saturating_add(crate::params::COINBASE_MATURITY),
        _ => false,
    }
}

/// Pick one input for addr20.
/// - smallest=false => pick largest (default)
/// - smallest=true  => pick smallest sufficient
fn pick_input_from_db(
    datadir: &str,
    addr20: [u8; 20],
    min_value: u64,
    smallest: bool,
) -> Result<(OutPoint, u64)> {
    let db = Stores::open(datadir).with_context(|| format!("open db at {datadir}"))?;
    let iter = db.utxo.iter();

    let mut best: Option<(OutPoint, u64)> = None;

    for item in iter {
        let (k, v) = item?;
        let Some(op) = parse_outpoint_from_key(&k) else {
            continue;
        };
        let Some(txout) = parse_txout_from_value(&v) else {
            continue;
        };

        if txout.script_pubkey != addr20 {
            continue;
        }

        let value = txout.value;
        if value < min_value {
            continue;
        }
        if reward_still_waits(&db, &op) {
            continue;
        }

        best = match best {
            None => Some((op, value)),
            Some((bop, bval)) => {
                if smallest {
                    if value < bval {
                        Some((op, value))
                    } else {
                        Some((bop, bval))
                    }
                } else if value > bval {
                    Some((op, value))
                } else {
                    Some((bop, bval))
                }
            }
        };
    }

    best.ok_or_else(|| {
        anyhow::anyhow!(
            "no spendable input found for addr20=0x{} min={} in datadir=/path/here
hint: pass --datadir or run `csd wallet set-datadir --datadir <path>`",
            hex::encode(addr20),
            min_value
        )
    })
}

/// (all coins, those the next block can spend, how many coins).
fn sum_balance_from_db(datadir: &str, addr20: [u8; 20]) -> Result<(u64, u64, usize)> {
    let db = Stores::open(datadir).with_context(|| format!("open db at {datadir}"))?;
    let iter = db.utxo.iter();

    let mut sum: u64 = 0;
    let mut spendable: u64 = 0;
    let mut count: usize = 0;

    for item in iter {
        let (k, v) = item?;
        let Some(txout) = parse_txout_from_value(&v) else {
            continue;
        };
        if txout.script_pubkey != addr20 {
            continue;
        }
        sum = sum.saturating_add(txout.value);
        count += 1;
        let waits = parse_outpoint_from_key(&k).is_some_and(|op| reward_still_waits(&db, &op));
        if !waits {
            spendable = spendable.saturating_add(txout.value);
        }
    }

    Ok((sum, spendable, count))
}

/// ------------------------------
/// HTTP submit to /tx/submit
/// ------------------------------

fn parse_http_url(url: &str) -> Result<(String, u16)> {
    let u = url.trim();

    if u.starts_with("https://") {
        bail!("https:// URLs not supported by this minimal submitter; terminate TLS in nginx and use http upstream.");
    }

    let u = u.strip_prefix("http://").unwrap_or(u);
    let mut parts = u.split('/');
    let hostport = parts.next().unwrap_or(u);

    let mut hp = hostport.split(':');
    let host = hp.next().unwrap_or("127.0.0.1").to_string();
    let port = hp
        .next()
        .map(|p| p.parse::<u16>())
        .transpose()?
        .unwrap_or(80);

    Ok((host, port))
}

fn http_post_json(host: &str, port: u16, path: &str, body: &str) -> Result<String> {
    let mut stream =
        TcpStream::connect((host, port)).with_context(|| format!("connect {}:{}", host, port))?;

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        host,
        body.len(),
        body
    );

    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

fn extract_http_body(resp: &str) -> &str {
    match resp.split_once("\r\n\r\n") {
        Some((_hdr, body)) => body,
        None => resp,
    }
}

fn http_status_ok(resp: &str) -> bool {
    let line1 = resp.lines().next().unwrap_or("");
    line1.contains(" 200 ") || line1.contains(" 201 ")
}

fn submit_tx(rpc_url: &str, tx: &Transaction) -> Result<serde_json::Value> {
    let (host, port) = parse_http_url(rpc_url)?;
    let tx_json = serde_json::to_value(tx)?;

    let body = serde_json::to_string(&json!({ "tx": tx_json }))?;
    let resp = http_post_json(&host, port, TX_SUBMIT_PATH, &body)?;

    let ok_http = http_status_ok(&resp);
    let body = extract_http_body(&resp);

    let parsed =
        serde_json::from_str::<serde_json::Value>(body).unwrap_or_else(|_| json!({ "raw": body }));
    Ok(json!({
        "http_ok": ok_http,
        "path": TX_SUBMIT_PATH,
        "resp": parsed
    }))
}

fn tx_hex_bincode(tx: &Transaction) -> Result<String> {
    let bytes = c().serialize(tx)?;
    Ok(format!("0x{}", hex::encode(bytes)))
}

fn mk_receipt(
    tx: &Transaction,
    spent: &[(OutPoint, u64)],
    fee: u64,
    change_addr20: Option<[u8; 20]>,
    submit: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    let txid = crate::crypto::txid(tx);

    let spent_vec = spent
        .iter()
        .map(|(op, v)| format!("0x{}:{}:{}", hex::encode(op.txid), op.vout, v))
        .collect::<Vec<_>>();

    let change_s = change_addr20.map(|a| format!("0x{}", hex::encode(a)));
    let tx_hex = tx_hex_bincode(tx)?;

    Ok(json!({
        "txid": format!("0x{}", hex::encode(txid)),
        "tx_hex": tx_hex,
        "fee": fee,
        "spent": spent_vec,
        "change": change_s,
        "app": tx.app,
        "tx": tx,
        "submit": submit,
    }))
}

/// --- Public commands ---

pub fn wallet_new() -> Result<()> {
    let secp = Secp256k1::new();
    let sk = SecretKey::new(&mut OsRng);
    let pk = PublicKey::from_secret_key(&secp, &sk);
    let pk33 = pk.serialize();
    let addr = hash160(&pk33);

    println!("privkey: 0x{}", hex::encode(sk.secret_bytes()));
    println!("pubkey:  0x{}", hex::encode(pk33));
    println!("addr20:  0x{}", hex::encode(addr));
    Ok(())
}

/// Print addr20/pubkey from privkey
pub fn wallet_addr(privkey: &str) -> Result<()> {
    match Signer::parse(privkey)? {
        Signer::Old { pub33, addr, .. } => {
            println!("pubkey:  0x{}", hex::encode(pub33));
            println!("addr20:  0x{}", hex::encode(addr));
        }
        Signer::New { pub32, addr, .. } => {
            println!("pubkey:     0x{}", hex::encode(pub32));
            println!("commitment: 0x{}", hex::encode(key_commitment(&pub32)));
            println!("addr20:     0x{}", hex::encode(addr));
        }
    }
    Ok(())
}

/// A new key: 48 random bytes, and what follows from them.
pub fn wallet_new_key() -> Result<()> {
    use rand::RngCore;
    let mut seed = [0u8; 48];
    OsRng.fill_bytes(&mut seed);
    let (_sk64, pub32) = slh_keypair_from_seed(&seed);
    println!("newkey:     0x{}", hex::encode(seed));
    println!("pubkey:     0x{}", hex::encode(pub32));
    println!("commitment: 0x{}", hex::encode(key_commitment(&pub32)));
    println!("addr20:     0x{}", hex::encode(hash160_new(&pub32)));
    println!();
    println!("newkey is the key itself: whoever has those 96 characters has the key. Keep them where");
    println!("you keep a private key, in two places. addr20 is this key's own new address. To bind an");
    println!("address you already have to this key instead, use `wallet key-record`.");
    Ok(())
}

/// The key record that binds `signer`'s address to the key made from `new_seed`: a record in the
/// topic csd.key whose payload hash commits to the key, signed with the key the address has now.
/// Before the height the rules change an address's first record counts and no later one; from
/// that height its key signs nothing else, and only that key can replace it.
///
/// Before anything is signed the new key is made twice from its 48 bytes and signs and verifies
/// a test value: a record that commits to a key nobody can use locks the address at that height.
pub fn key_record_tx(
    signer: &Signer,
    new_seed: &[u8; 48],
    inputs: &[(OutPoint, u64)],
    fee: u64,
    expires_epoch: u64,
) -> Result<Transaction> {
    let (sk64, pub32) = slh_keypair_from_seed(new_seed);
    let (sk64_again, pub32_again) = slh_keypair_from_seed(new_seed);
    if sk64 != sk64_again || pub32 != pub32_again {
        bail!("the new key came out differently the second time it was made: nothing was signed");
    }
    let probe = sha256d(b"csd wallet: a new key signs before its record is published");
    let sig = sign_slh_digest(&probe, &sk64, true)?;
    verify_slh_digest(&probe, &sig, &pub32).context("the new key does not verify its own signature")?;
    if let Signer::New { pub32: current, .. } = signer {
        if *current == pub32 {
            bail!("this address already answers to that key");
        }
    }
    if expires_epoch > u32::MAX as u64 {
        bail!("a key record's expiry has to fit 32 bits");
    }
    if inputs.is_empty() {
        bail!("need at least one input");
    }

    let in_sum = checked_sum_u64(inputs.iter().map(|(_, v)| *v))?;
    let change = change_after_fee(in_sum, fee)?;
    let mut tx = Transaction {
        version: 1,
        inputs: inputs.iter().map(|(op, _)| TxIn { prevout: *op, script_sig: vec![] }).collect(),
        outputs: vec![TxOut { value: change, script_pubkey: signer.addr() }],
        locktime: 0,
        app: AppPayload::Propose {
            domain: KEY_RECORD_DOMAIN.to_string(),
            payload_hash: key_commitment(&pub32),
            uri: KEY_RECORD_URI.to_string(),
            expires_epoch,
        },
    };
    signer.sign(&mut tx)?;
    Ok(tx)
}

fn http_get_json(rpc_url: &str, path: &str) -> Result<serde_json::Value> {
    let (host, port) = parse_http_url(rpc_url)?;
    let mut stream = TcpStream::connect((host.as_str(), port)).with_context(|| format!("connect {host}:{port}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    if !http_status_ok(&resp) {
        bail!("GET {path}: {}", resp.lines().next().unwrap_or(""));
    }
    Ok(serde_json::from_str(extract_http_body(&resp))?)
}

/// What the node at `rpc_url` knows of a key record for an address.
#[derive(Debug, PartialEq)]
pub enum KeyRecordOnNode {
    None,
    /// In a block: the txid of the record the address answers to.
    Bound(String),
    /// Waiting in the node's pool: its txid.
    Waiting(String),
}

/// Reads the node's answer to /key/<addr20>. Only an answer that says `ok` and names neither a
/// record nor a waiting one means "none": anything else is an error, and nothing gets signed on
/// it (an older node has no such answer; a failing one says ok: false).
pub fn key_record_in_answer(j: &serde_json::Value) -> Result<KeyRecordOnNode> {
    if j.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        bail!("the node did not answer about this address: {}", j.get("err").and_then(|e| e.as_str()).unwrap_or("no reason given"));
    }
    let txid_of = |v: &serde_json::Value| v.get("txid").and_then(|t| t.as_str()).unwrap_or("").to_string();
    match (j.get("key").filter(|k| !k.is_null()), j.get("pending").filter(|k| !k.is_null())) {
        (Some(k), _) => Ok(KeyRecordOnNode::Bound(txid_of(k))),
        (None, Some(p)) => Ok(KeyRecordOnNode::Waiting(txid_of(p))),
        (None, None) if j.get("key").is_some() => Ok(KeyRecordOnNode::None),
        (None, None) => bail!("the node's answer names no key at all: it is not a node that keeps key records"),
    }
}

fn key_record_on_node(rpc_url: &str, addr: &[u8; 20]) -> Result<KeyRecordOnNode> {
    key_record_in_answer(&http_get_json(rpc_url, &format!("/key/{}", hex::encode(addr)))?)
}

/// Build + sign + SUBMIT a key record (one-shot).
pub fn wallet_key_record_submit(
    rpc_url: &str,
    privkey: &str,
    newkey: &str,
    inputs: Vec<String>,
    fee: u64,
    expires_epoch: u64,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let new_seed = new_key_seed(newkey)?;
    let ins = inputs.iter().map(|s| parse_input_triple(s.as_str())).collect::<Result<Vec<_>>>()?;

    // Look first. With its old key an address makes its first key record and no other: before
    // the rules change a second one is ignored and its fee is gone, and from then on the node
    // refuses it. Only the key the address is bound to changes its record.
    // A record still waiting to be mined counts too, for either kind of key: a second one signed
    // now would be judged after the first has taken effect.
    match key_record_on_node(rpc_url, &signer.addr()) {
        Ok(KeyRecordOnNode::Waiting(txid)) => bail!(
            "a key record for this address is already waiting to be mined ({txid}). Nothing was \
             signed: wait for it to be in a block."
        ),
        Ok(KeyRecordOnNode::Bound(txid)) if matches!(signer, Signer::Old { .. }) => bail!(
            "this address already has a key record ({txid}). Its old key cannot make another: \
             sign with the key that record commits to, as --privkey <newkey>@<addr20>."
        ),
        Ok(_) => {}
        Err(e) => bail!(
            "could not ask the node whether this address already has a key record ({e:#}). \
             Nothing was signed: a second record would cost its fee and change nothing."
        ),
    }

    let tx = key_record_tx(&signer, &new_seed, &ins, fee, expires_epoch)?;
    let submit = submit_tx(rpc_url, &tx).unwrap_or_else(|e| json!({ "http_ok": false, "error": e.to_string() }));
    let receipt = mk_receipt(&tx, &ins, fee, Some(signer.addr()), Some(submit))?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

/// Pick a single spendable input and print it as: <txid>:<vout>:<value>
pub fn wallet_input(
    datadir: &str,
    privkey: Option<&str>,
    address: Option<&str>,
    min: u64,
    smallest: bool,
) -> Result<()> {
    let addr20 = match (privkey, address) {
        (Some(pk), None) => Signer::parse(pk)?.addr(),
        (None, Some(a)) => parse_addr20(a)?,
        (Some(_), Some(_)) => bail!("provide either --privkey or --address, not both"),
        (None, None) => bail!("provide --privkey or --address"),
    };

    let (op, value) = pick_input_from_db(datadir, addr20, min, smallest)?;
    println!("0x{}:{}:{}", hex::encode(op.txid), op.vout, value);
    Ok(())
}

/// Show a minimal balance summary.
pub fn wallet_balance(datadir: &str, address: &str) -> Result<()> {
    let addr20 = parse_addr20(address)?;
    let (sum, spendable, count) = sum_balance_from_db(datadir, addr20)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "addr20": format!("0x{}", hex::encode(addr20)),
            "confirmed": sum,
            "spendable": spendable,
            "utxo_count": count
        }))?
    );
    Ok(())
}

/// Helper used by CLI --auto-input (returns "<txid>:<vout>:<value>")
pub fn wallet_pick_input(
    datadir: &str,
    privkey: &str,
    min_value: u64,
    smallest: bool,
) -> Result<String> {
    let addr20 = Signer::parse(privkey)?.addr();
    let (op, value) = pick_input_from_db(datadir, addr20, min_value, smallest)?;
    Ok(format!("0x{}:{}:{}", hex::encode(op.txid), op.vout, value))
}

/// Build + sign a plain spend tx.
pub fn wallet_spend(
    privkey: &str,
    inputs: Vec<String>,
    outputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let outs0 = outputs
        .iter()
        .map(|s| parse_output_pair(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let (mut tx, in_sum, out_sum) = build_base_tx(&ins, &outs0, fee, 0)?;

    let ch20 = match change_addr20 {
        Some(ch) => parse_addr20(&ch)?,
        None => self_addr,
    };

    let leftover = in_sum
        .checked_sub(out_sum)
        .ok_or_else(|| anyhow::anyhow!("underflow computing (in_sum - out_sum)"))?;

    if leftover < fee {
        bail!(
            "insufficient funds: in_sum={} out_sum={} fee={} (leftover={})",
            in_sum,
            out_sum,
            fee,
            leftover
        );
    }

    let change = leftover
        .checked_sub(fee)
        .ok_or_else(|| anyhow::anyhow!("underflow computing change"))?;

    let (actual_fee, change20) = if change >= DUST_LIMIT {
        tx.outputs.push(TxOut {
            value: change,
            script_pubkey: ch20,
        });
        (fee, Some(ch20))
    } else {
        let actual_fee = fee
            .checked_add(change)
            .ok_or_else(|| anyhow::anyhow!("fee overflow"))?;
        (actual_fee, None)
    };

    signer.sign(&mut tx)?;

    let receipt = mk_receipt(&tx, &ins, actual_fee, change20, None)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}


pub fn wallet_spend_submit(
    rpc_url: &str,
    privkey: &str,
    inputs: Vec<String>,
    outputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let outs0 = outputs
        .iter()
        .map(|s| parse_output_pair(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let (mut tx, in_sum, out_sum) = build_base_tx(&ins, &outs0, fee, 0)?;


    let ch20 = match change_addr20 {
        Some(ch) => parse_addr20(&ch)?,
        None => self_addr,
    };

    let leftover = in_sum
        .checked_sub(out_sum)
        .ok_or_else(|| anyhow::anyhow!("underflow computing (in_sum - out_sum)"))?;

    if leftover < fee {
        bail!(
            "insufficient funds: in_sum={} out_sum={} fee={} leftover={}",
            in_sum,
            out_sum,
            fee,
            leftover
        );
    }

    let change = leftover
        .checked_sub(fee)
        .ok_or_else(|| anyhow::anyhow!("underflow computing change"))?;

    let (actual_fee, change20) = if change >= DUST_LIMIT {
        tx.outputs.push(TxOut {
            value: change,
            script_pubkey: ch20,
        });
        (fee, Some(ch20))
    } else {
        let actual_fee = fee
            .checked_add(change)
            .ok_or_else(|| anyhow::anyhow!("fee overflow"))?;
        (actual_fee, None)
    };

    signer.sign(&mut tx)?;

    let submit = submit_tx(rpc_url, &tx)
        .unwrap_or_else(|e| json!({ "http_ok": false, "error": e.to_string() }));

    let receipt = mk_receipt(&tx, &ins, actual_fee, change20, Some(submit))?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

fn payload_hash_must_not_be_zero(h: &Hash32) -> Result<()> {
    if *h == [0u8; 32] {
        bail!(
            "payload_hash is all-zero. This usually means your shell variable was empty. \
             Generate a real hash and pass --payload-hash 0x<64 hex chars>."
        );
    }
    Ok(())
}

/// Build + sign a PROPOSE transaction.
pub fn wallet_propose(
    privkey: &str,
    inputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
    domain: String,
    payload_hash: String,
    uri: String,
    expires_epoch: u64,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let in_sum = checked_sum_u64(ins.iter().map(|(_, v)| *v))?;
    if fee > in_sum {
        bail!("fee exceeds input sum");
    }

    let ph = parse_hash32(&payload_hash)?;
    payload_hash_must_not_be_zero(&ph)?;

    let addr20 = if let Some(ch) = change_addr20.as_deref() {
        parse_addr20(ch)?
    } else {
        self_addr
    };

    let change_value = change_after_fee(in_sum, fee)?;

    let mut tx = Transaction {
        version: 1,
        inputs: ins
            .iter()
            .map(|(op, _)| TxIn {
                prevout: *op,
                script_sig: vec![],
            })
            .collect(),
        outputs: if change_value > 0 {
            vec![TxOut {
                value: change_value,
                script_pubkey: addr20,
            }]
        } else {
            vec![]
        },
        locktime: 0,
        app: AppPayload::Propose {
            domain,
            payload_hash: ph,
            uri,
            expires_epoch,
        },
    };

    signer.sign(&mut tx)?;

    let actual_fee = if change_value == 0 { in_sum } else { fee };
    let change_for_receipt = if change_value > 0 { Some(addr20) } else { None };
    let receipt = mk_receipt(&tx, &ins, actual_fee, change_for_receipt, None)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

/// Build + sign an ATTEST transaction.
pub fn wallet_attest(
    privkey: &str,
    inputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
    proposal_id: String,
    score: u32,
    confidence: u32,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let in_sum = checked_sum_u64(ins.iter().map(|(_, v)| *v))?;
    if fee > in_sum {
        bail!("fee exceeds input sum");
    }

    let addr20 = if let Some(ch) = change_addr20.as_deref() {
        parse_addr20(ch)?
    } else {
        self_addr
    };

    let change_value = change_after_fee(in_sum, fee)?;

    let mut tx = Transaction {
        version: 1,
        inputs: ins
            .iter()
            .map(|(op, _)| TxIn {
                prevout: *op,
                script_sig: vec![],
            })
            .collect(),
        outputs: if change_value > 0 {
            vec![TxOut {
                value: change_value,
                script_pubkey: addr20,
            }]
        } else {
            vec![]
        },
        locktime: 0,
        app: AppPayload::Attest {
            proposal_id: parse_hash32(&proposal_id)?,
            score,
            confidence,
        },
    };

    signer.sign(&mut tx)?;

    let actual_fee = if change_value == 0 { in_sum } else { fee };
    let change_for_receipt = if change_value > 0 { Some(addr20) } else { None };
    let receipt = mk_receipt(&tx, &ins, actual_fee, change_for_receipt, None)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

/// Build + sign + SUBMIT a PROPOSE transaction (one-shot).
pub fn wallet_propose_submit(
    rpc_url: &str,
    privkey: &str,
    inputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
    domain: String,
    payload_hash: String,
    uri: String,
    expires_epoch: u64,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let in_sum = checked_sum_u64(ins.iter().map(|(_, v)| *v))?;
    if fee > in_sum {
        bail!("fee exceeds input sum");
    }

    let addr20 = if let Some(ch) = change_addr20.as_deref() {
        parse_addr20(ch)?
    } else {
        self_addr
    };

    let ph = parse_hash32(&payload_hash)?;
    payload_hash_must_not_be_zero(&ph)?;

    let change_value = change_after_fee(in_sum, fee)?;

    let mut tx = Transaction {
        version: 1,
        inputs: ins
            .iter()
            .map(|(op, _)| TxIn {
                prevout: *op,
                script_sig: vec![],
            })
            .collect(),
        outputs: if change_value > 0 {
            vec![TxOut {
                value: change_value,
                script_pubkey: addr20,
            }]
        } else {
            vec![]
        },
        locktime: 0,
        app: AppPayload::Propose {
            domain,
            payload_hash: ph,
            uri,
            expires_epoch,
        },
    };

    signer.sign(&mut tx)?;

    let submit = submit_tx(rpc_url, &tx)
        .unwrap_or_else(|e| json!({ "http_ok": false, "error": e.to_string() }));

    let actual_fee = if change_value == 0 { in_sum } else { fee };
    let change_for_receipt = if change_value > 0 { Some(addr20) } else { None };
    let receipt = mk_receipt(&tx, &ins, actual_fee, change_for_receipt, Some(submit))?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

/// Build + sign + SUBMIT an ATTEST transaction (one-shot).
pub fn wallet_attest_submit(
    rpc_url: &str,
    privkey: &str,
    inputs: Vec<String>,
    fee: u64,
    change_addr20: Option<String>,
    proposal_id: String,
    score: u32,
    confidence: u32,
) -> Result<()> {
    let signer = Signer::parse(privkey)?;
    let self_addr = signer.addr();

    let ins = inputs
        .iter()
        .map(|s| parse_input_triple(s.as_str()))
        .collect::<Result<Vec<_>>>()?;

    let in_sum = checked_sum_u64(ins.iter().map(|(_, v)| *v))?;
    if fee > in_sum {
        bail!("fee exceeds input sum");
    }

    let addr20 = if let Some(ch) = change_addr20.as_deref() {
        parse_addr20(ch)?
    } else {
        self_addr
    };

    let change_value = change_after_fee(in_sum, fee)?;

    let mut tx = Transaction {
        version: 1,
        inputs: ins
            .iter()
            .map(|(op, _)| TxIn {
                prevout: *op,
                script_sig: vec![],
            })
            .collect(),
        outputs: if change_value > 0 {
            vec![TxOut {
                value: change_value,
                script_pubkey: addr20,
            }]
        } else {
            vec![]
        },
        locktime: 0,
        app: AppPayload::Attest {
            proposal_id: parse_hash32(&proposal_id)?,
            score,
            confidence,
        },
    };

    signer.sign(&mut tx)?;

    let submit = submit_tx(rpc_url, &tx)
        .unwrap_or_else(|e| json!({ "http_ok": false, "error": e.to_string() }));

    let actual_fee = if change_value == 0 { in_sum } else { fee };
    let change_for_receipt = if change_value > 0 { Some(addr20) } else { None };
    let receipt = mk_receipt(&tx, &ins, actual_fee, change_for_receipt, Some(submit))?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

// Optional helper: compute a payload hash locally from bytes.
#[allow(dead_code)]
fn payload_hash_from_bytes(bytes: &[u8]) -> Hash32 {
    sha256d(bytes)
}

#[cfg(test)]
mod key_tests {
    use super::*;

    const OLD_TEST_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    /// The 48 bytes 00 .. 2f: vector A of the key record file (tests/pq_key_record_vectors.rs).
    fn seed_a() -> String {
        hex::encode((0u8..48).collect::<Vec<u8>>())
    }

    // `--privkey` takes an old key, a new key, or a new key and the existing address it signs for.
    #[test]
    fn a_key_of_either_kind_and_the_address_it_signs_for() {
        let old = Signer::parse(OLD_TEST_KEY).unwrap();
        assert!(matches!(old, Signer::Old { .. }));
        assert_eq!(hex::encode(old.addr()), "751e76e8199196d454941c45d1b3a323f1433bd6");

        let new = Signer::parse(&format!("0x{}", seed_a())).unwrap();
        let Signer::New { pub32, .. } = &new else { panic!("a new key") };
        assert_eq!(hex::encode(pub32), "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c");
        assert_eq!(hex::encode(new.addr()), "03fc4f4d486941c2f49ad355e968e44df4f3083e", "its own new address");

        let bound = Signer::parse(&format!("{}@0x751e76e8199196d454941c45d1b3a323f1433bd6", seed_a())).unwrap();
        assert_eq!(bound.addr(), old.addr(), "the existing address it is told");

        assert!(Signer::parse(&format!("{OLD_TEST_KEY}@751e76e8199196d454941c45d1b3a323f1433bd6")).is_err());
        assert!(Signer::parse(&seed_a()[..94]).is_err(), "47 bytes are no key");
        assert!(Signer::parse(&format!("{}@1234", seed_a())).is_err(), "nor is that an address");
    }

    // The wallet's key record for the old test key and vector A is, byte for byte, the whole
    // binding transaction of the frozen vectors: 279 bytes, the same txid.
    #[test]
    fn the_wallets_key_record_is_the_one_in_the_vectors() {
        let signer = Signer::parse(OLD_TEST_KEY).unwrap();
        let seed: [u8; 48] = std::array::from_fn(|i| i as u8);
        let coin = (OutPoint { txid: [0x11; 32], vout: 0 }, 100_000_000u64);
        let tx = key_record_tx(&signer, &seed, &[coin], 25_000_000, 10_000_000).unwrap();
        let bytes = c().serialize(&tx).unwrap();
        assert_eq!(bytes.len(), 279);
        assert_eq!(
            hex::encode(crate::crypto::txid(&tx)),
            "ecc7849813477114d2510cbd90163947bb6c1c5990571874fd0e2e8064bf430c"
        );
        assert_eq!(
            hex::encode(&tx.inputs[0].script_sig),
            "40278d0bb62a4361edb7ca8b02e5de07dfc7c43489bba6cab8a8a2c1cbf244ecf51ed17a9a895f803b564c1cd3b0e54d91a59e19a72b62fa2cbd9680ffbdeb3dcc210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(crate::state::keys::key_record_commitment(&tx), Some(key_commitment(&slh_keypair_from_seed(&seed).1)));
    }

    // What the wallet will not sign: a record whose output would be under the floor, an expiry
    // that makes it no key record, and a "change" to the key the address already answers to.
    #[test]
    fn a_key_record_the_wallet_refuses_to_make() {
        let signer = Signer::parse(OLD_TEST_KEY).unwrap();
        let seed: [u8; 48] = std::array::from_fn(|i| i as u8);
        let coin = |v: u64| (OutPoint { txid: [0x11; 32], vout: 0 }, v);
        assert!(key_record_tx(&signer, &seed, &[coin(25_000_000 + DUST_LIMIT - 1)], 25_000_000, 10_000_000).is_err());
        assert!(key_record_tx(&signer, &seed, &[coin(25_000_000 + DUST_LIMIT)], 25_000_000, 10_000_000).is_ok());
        assert!(key_record_tx(&signer, &seed, &[coin(100_000_000)], 25_000_000, u32::MAX as u64 + 1).is_err());
        assert!(key_record_tx(&signer, &seed, &[], 25_000_000, 10_000_000).is_err());
        let already = Signer::parse(&format!("{}@751e76e8199196d454941c45d1b3a323f1433bd6", seed_a())).unwrap();
        assert!(key_record_tx(&already, &seed, &[coin(100_000_000)], 100_000, 10_000_000).is_err());
    }

    // Look first: what the wallet reads from the node before it signs a key record. Only a plain
    // "none" lets it go on. A node that says ok: false, or that is too old to answer, is no
    // "none", and a record that still waits to be mined counts.
    #[test]
    fn what_the_node_says_of_a_key_record() {
        use serde_json::json;
        let none = json!({ "ok": true, "address": "0x51", "key": null, "pending": null });
        assert_eq!(key_record_in_answer(&none).unwrap(), KeyRecordOnNode::None);
        let bound = json!({ "ok": true, "key": { "commitment": "0xc0", "txid": "0xdd", "height": 7 }, "pending": null });
        assert_eq!(key_record_in_answer(&bound).unwrap(), KeyRecordOnNode::Bound("0xdd".into()));
        let waiting = json!({ "ok": true, "key": null, "pending": { "commitment": "0xc1", "txid": "0xee" } });
        assert_eq!(key_record_in_answer(&waiting).unwrap(), KeyRecordOnNode::Waiting("0xee".into()));
        assert!(key_record_in_answer(&json!({ "ok": false, "err": "the database could not be read" })).is_err());
        assert!(key_record_in_answer(&json!({ "ok": true })).is_err(), "an answer that names no key at all");
        assert!(key_record_in_answer(&json!({})).is_err());
    }

    // A new key signs once for all its coins: the full form, then the single byte 2.
    #[test]
    fn a_new_key_signs_once_for_every_coin() {
        let signer = Signer::parse(&seed_a()).unwrap();
        let input = |n: u8| TxIn { prevout: OutPoint { txid: [n; 32], vout: 0 }, script_sig: vec![9, 9] };
        let mut tx = Transaction {
            version: 1,
            inputs: vec![input(1), input(2), input(3)],
            outputs: vec![TxOut { value: 1_000_000, script_pubkey: [0x77; 20] }],
            locktime: 0,
            app: AppPayload::None,
        };
        signer.sign(&mut tx).unwrap();
        assert_eq!(tx.inputs[0].script_sig.len(), crate::params::SCRIPTSIG_NEW_BYTES);
        assert_eq!(tx.inputs[1].script_sig, vec![2u8]);
        assert_eq!(tx.inputs[2].script_sig, vec![2u8]);
        let Signer::New { pub32, .. } = &signer else { panic!() };
        let sig: [u8; crate::params::SLH_SIG_BYTES] = tx.inputs[0].script_sig[33..].try_into().unwrap();
        verify_slh_digest(&sighash(&tx), &sig, pub32).unwrap();
    }
}
