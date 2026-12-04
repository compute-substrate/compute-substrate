// src/state/keys.rs
//
// Key records (CONSENSUS): which key may spend from an address.
//
// An address is the 20-byte hash it has always been. A key record is an ordinary Propose in the
// topic "csd.key" whose payload_hash commits to an SLH-DSA public key (`crypto::key_commitment`)
// and whose text is exactly "slh-dsa-sha2-128s". The key itself is not in the record: it shows at
// the address's first spend with it, where it is checked against the commitment.
//
// One rule, applied from the first block: a key record takes effect when its transaction was
// signed with the address's current key, from the next transaction on.
//   - Before H every transaction is signed with the old curve key, and that is an address's
//     current key only while it has no record. So the first record of an address binds it and a
//     later one changes nothing.
//   - From H an address with a record is spent with the committed key only (state/utxo.rs), so a
//     record that reaches this code was signed with it, and replaces the one before.
// The author of a record is the owner of the coin its first input spends.
//
// Before H this state decides nothing: it is only gathered, so that a record made today is
// honoured at H. It lives in a tree of its own.

use anyhow::Result;

use crate::params::{pq_active, KEY_RECORD_DOMAIN, KEY_RECORD_URI};
use crate::state::app_state::AppUndo;
use crate::state::db::Stores;
use crate::types::{AppPayload, Hash20, Hash32, Transaction};

/// What the `keys` tree holds for an address: the commitment, and the record that set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    pub commitment: Hash32,
    pub txid: Hash32,
    pub height: u64,
}

const VALUE_BYTES: usize = 32 + 32 + 8;

fn decode(v: &[u8]) -> Result<KeyState> {
    if v.len() != VALUE_BYTES {
        anyhow::bail!("bad key state length {}", v.len());
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&v[..32]);
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&v[32..64]);
    let mut h = [0u8; 8];
    h.copy_from_slice(&v[64..]);
    Ok(KeyState { commitment, txid, height: u64::from_be_bytes(h) })
}

pub fn get_key_state(db: &Stores, addr: &Hash20) -> Result<Option<KeyState>> {
    match db.keys.get(addr)? {
        Some(v) => Ok(Some(decode(&v)?)),
        None => Ok(None),
    }
}

/// The commitment an address is bound to, if it has a key record.
pub fn get_key(db: &Stores, addr: &Hash20) -> Result<Option<Hash32>> {
    Ok(get_key_state(db, addr)?.map(|k| k.commitment))
}

/// Whether a payload sits in the key topic at all. From H such a payload must be a key record
/// exactly, or its transaction is refused.
pub fn in_key_topic(tx: &Transaction) -> bool {
    matches!(&tx.app, AppPayload::Propose { domain, .. } if domain == KEY_RECORD_DOMAIN)
}

/// The commitment a transaction names, if its payload is a key record exactly: the topic, the
/// text, and an expiry that fits 32 bits. Anything else in the topic is not one.
pub fn key_record_commitment(tx: &Transaction) -> Option<Hash32> {
    match &tx.app {
        AppPayload::Propose { domain, payload_hash, uri, expires_epoch }
            if domain == KEY_RECORD_DOMAIN
                && uri == KEY_RECORD_URI
                && *expires_epoch <= u32::MAX as u64 =>
        {
            Some(*payload_hash)
        }
        _ => None,
    }
}

/// Apply a transaction's key record, if it carries one, for `author`: the owner of the coin its
/// first input spends. Called in block order, right after the transaction itself was checked, so
/// the next transaction in the same block already sees it.
pub fn apply_key_record(
    db: &Stores,
    tx: &Transaction,
    author: &Hash20,
    height: u64,
    txid: &Hash32,
    undos: &mut Vec<AppUndo>,
) -> Result<()> {
    let Some(commitment) = key_record_commitment(tx) else {
        return Ok(());
    };
    let prev = db.keys.get(author)?.map(|v| v.to_vec());

    // Before H the transaction was signed with the old key, which is no longer the address's
    // current key once it has a record: the first one binds, a later one changes nothing.
    if !pq_active(height) && prev.is_some() {
        return Ok(());
    }

    let mut val = Vec::with_capacity(VALUE_BYTES);
    val.extend_from_slice(&commitment);
    val.extend_from_slice(txid);
    val.extend_from_slice(&height.to_be_bytes());

    undos.push(AppUndo::PutKey { key: author.to_vec(), prev });
    db.keys.insert(author, val)?;
    Ok(())
}
