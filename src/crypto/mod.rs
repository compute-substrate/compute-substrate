// src/crypto/mod.rs
//
// Consensus hashing + signature rules. DO NOT TOUCH

use anyhow::{bail, Result};
use ripemd::Ripemd160;
use secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1};
use sha2::{Digest, Sha256};

use crate::params::CHAIN_ID_HASH;
use crate::types::{Hash20, Hash32, Transaction};

pub fn sha256d(data: &[u8]) -> Hash32 {
    let h1 = Sha256::digest(data);
    let h2 = Sha256::digest(&h1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h2);
    out
}

pub fn sha256(data: &[u8]) -> Hash32 {
    let h = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h);
    out
}

pub fn hash160(pubkey_bytes: &[u8]) -> Hash20 {
    let s = Sha256::digest(pubkey_bytes);
    let r = Ripemd160::digest(&s);
    let mut out = [0u8; 20];
    out.copy_from_slice(&r);
    out
}

/// Whether an input is a coinbase input. Every other input's script_sig is outside the txid, so
/// a block hash does not commit to it (see `stripped_tx`).
pub fn is_coinbase_input(prevout: &crate::types::OutPoint) -> bool {
    prevout.txid == [0u8; 32] && prevout.vout == u32::MAX
}

/// Return tx clone with normal script_sig cleared.
/// Coinbase script_sig is NOT stripped because it is not a signature;
/// it is consensus coinbase data and must affect txid/merkle.
fn stripped_tx(tx: &Transaction) -> Transaction {
    let mut stripped = tx.clone();

    for i in stripped.inputs.iter_mut() {
        if !is_coinbase_input(&i.prevout) {
            i.script_sig.clear();
        }
    }

    stripped
}

/// Transaction identifier (consensus object id).
/// Deterministic and does NOT include signatures.
///
/// NOTE:
/// - txid() strips script_sig.
/// - Coinbase uniqueness must therefore be ensured by some other committed field
///   (we do locktime = height in mine.rs, and also script_sig commits height for policy).
pub fn txid(tx: &Transaction) -> Hash32 {
    let stripped = stripped_tx(tx);
    let bytes = crate::codec::consensus_bincode()
        .serialize(&stripped)
        .expect("consensus serialize(txid)");
    sha256d(&bytes)
}

/// Tagged-hash helper (BIP340-style): sha256( sha256(tag)||sha256(tag)||msg )
fn tagged_hash(tag: &[u8], msg: &[u8]) -> Hash32 {
    let tag_hash = sha256(tag);
    let mut buf = Vec::with_capacity(32 + 32 + msg.len());
    buf.extend_from_slice(&tag_hash);
    buf.extend_from_slice(&tag_hash);
    buf.extend_from_slice(msg);
    sha256(&buf)
}

/// Stable signature hash rule (FROZEN: CSD_SIG_V1)
///
/// 1) strip all script_sig
/// 2) preimage = bincode(stripped_tx) || CHAIN_ID_HASH
/// 3) sighash = sha256d( tagged_hash("CSD_SIG_V1", preimage) )
///
/// Notes:
/// - domain-separated via CHAIN_ID_HASH (frozen constant)
/// - signature does not cover itself
/// - tagged hash prevents cross-protocol collisions
pub fn sighash(tx: &Transaction) -> Hash32 {
    let stripped = stripped_tx(tx);
    let mut pre = crate::codec::consensus_bincode()
        .serialize(&stripped)
        .expect("consensus serialize(sighash)");
    pre.extend_from_slice(&CHAIN_ID_HASH);
    let th = tagged_hash(b"CSD_SIG_V1", &pre);
    sha256d(&th)
}

/// Verify compact 64-byte ECDSA signature over sighash(tx).
///
/// Consensus rules:
/// - pubkey must be 33-byte compressed secp256k1 pubkey
/// - signature must be compact 64-byte ECDSA
/// - signature must be LOW-S canonical (reject high-S)
pub fn verify_sig(tx: &Transaction, sig64: &[u8; 64], pub33: &[u8]) -> Result<()> {
    let Ok(pub33) = <&[u8; 33]>::try_from(pub33) else {
        bail!("pubkey must be 33 bytes compressed");
    };
    verify_sig_digest(&sighash(tx), sig64, pub33)
}

/// `verify_sig`'s checks, in its order, against `digest = sighash(tx)` computed by the caller.
/// Only where the digest is computed moves, so what a signature check accepts is unchanged.
pub fn verify_sig_digest(digest: &Hash32, sig64: &[u8; 64], pub33: &[u8; 33]) -> Result<()> {
    let msg = Message::from_digest_slice(digest)?;

    let pk = PublicKey::from_slice(pub33)?;

    // Parse compact sig
    let sig = Signature::from_compact(sig64)?;

    // Enforce LOW-S canonicality as a consensus rule.
    // If normalizing would change the signature, it was high-S => reject.
    let mut norm = sig;
    norm.normalize_s();
    if norm.serialize_compact() != sig.serialize_compact() {
        bail!("non-canonical signature (high-S)");
    }

    Secp256k1::verification_only().verify_ecdsa(&msg, &sig, &pk)?;
    Ok(())
}

/// The signature checks of one transaction's inputs, with the sighash
/// computed once per tx. `sighash(tx)` is a function of the tx alone (it takes no input index), so
/// all inputs of a tx sign the same digest; `verify_sig` per input recomputed it (a serialization
/// and two hashes of the whole tx) for every input, quadratic in a wide tx.
/// The digest is computed at the first `verify`, so a tx refused before any signature check
/// costs no sighash, as with `verify_sig`. Accept and reject are those of `verify_sig` per
/// input, so block validity is unchanged.
pub struct TxSigChecker<'a> {
    tx: &'a Transaction,
    digest: Option<Hash32>,
}

impl<'a> TxSigChecker<'a> {
    pub fn new(tx: &'a Transaction) -> Self {
        Self { tx, digest: None }
    }

    pub fn verify(&mut self, sig64: &[u8; 64], pub33: &[u8; 33]) -> Result<()> {
        let tx = self.tx;
        let digest = *self.digest.get_or_insert_with(|| sighash(tx));
        verify_sig_digest(&digest, sig64, pub33)
    }

    /// The digest every input of this transaction signs, computed once.
    pub fn digest(&mut self) -> Hash32 {
        let tx = self.tx;
        *self.digest.get_or_insert_with(|| sighash(tx))
    }

    /// The new form's check against the same digest (`verify_slh_digest`).
    pub fn verify_slh(
        &mut self,
        sig: &[u8; crate::params::SLH_SIG_BYTES],
        pub32: &[u8; crate::params::SLH_PUB_BYTES],
    ) -> Result<()> {
        let tx = self.tx;
        let digest = *self.digest.get_or_insert_with(|| sighash(tx));
        verify_slh_digest(&digest, sig, pub32)
    }
}


pub fn sign_tx_compact_secp256k1(
    tx: &crate::types::Transaction,
    sk32: [u8; 32],
) -> ([u8; 64], [u8; 33]) {
    use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

    let digest = sighash(tx);
    let msg = Message::from_digest_slice(&digest).expect("valid 32-byte sighash");

    let secp = Secp256k1::signing_only();

    let sk = SecretKey::from_slice(&sk32).expect("bad sk32");
    let pk = PublicKey::from_secret_key(&secp, &sk);

    let mut sig = secp.sign_ecdsa(&msg, &sk);
    sig.normalize_s();

    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(&sig.serialize_compact());

    let mut pub33 = [0u8; 33];
    pub33.copy_from_slice(&pk.serialize());

    (sig64, pub33)
}


// ---------------------------------------------------------------------------
// The post-quantum rule change (dormant until params::PQ_ACTIVATION_HEIGHT).
// Nothing above this line changes, and nothing below is reached before H.
// ---------------------------------------------------------------------------

use crate::params::{
    KEY_COMMIT_TAG, SCRIPTSIG_NEW_TAG, SLH_PUB_BYTES, SLH_SIG_BYTES, SLH_TX_CONTEXT,
};

/// The byte 1 followed by the 32-byte SLH-DSA public key: what a new address and a key record's
/// commitment are both made from. A compressed secp256k1 key is also 33 bytes but begins 0x02 or
/// 0x03, so an old address and a new one can never share a preimage.
fn tagged_pub(pub32: &[u8; SLH_PUB_BYTES]) -> [u8; 1 + SLH_PUB_BYTES] {
    let mut buf = [0u8; 1 + SLH_PUB_BYTES];
    buf[0] = SCRIPTSIG_NEW_TAG;
    buf[1..].copy_from_slice(pub32);
    buf
}

/// A new address: hash160(1 || pub32).
pub fn hash160_new(pub32: &[u8; SLH_PUB_BYTES]) -> Hash20 {
    hash160(&tagged_pub(pub32))
}

/// What a key record commits to: tagged_hash("CSD/key/v1", 1 || pub32).
pub fn key_commitment(pub32: &[u8; SLH_PUB_BYTES]) -> Hash32 {
    tagged_hash(KEY_COMMIT_TAG, &tagged_pub(pub32))
}

/// Verify an SLH-DSA-SHA2-128s signature over `digest = sighash(tx)`.
///
/// Consensus rules:
/// - FIPS 205 pure signing (never the pre-hash variant), context SLH_TX_CONTEXT
/// - the message is the same 32-byte digest the old form signs
pub fn verify_slh_digest(
    digest: &Hash32,
    sig: &[u8; SLH_SIG_BYTES],
    pub32: &[u8; SLH_PUB_BYTES],
) -> Result<()> {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{SerDes, Verifier};

    let Ok(pk) = slh::PublicKey::try_from_bytes(*pub32) else {
        bail!("bad slh-dsa public key");
    };
    if !pk.verify(digest, sig, SLH_TX_CONTEXT) {
        bail!("bad slh-dsa signature");
    }
    Ok(())
}

/// The key pair FIPS 205 derives from SK.seed, SK.prf and PK.seed (16 bytes each, in that order:
/// the 48 bytes a wallet keeps). Returns (secret key 64 bytes, public key 32 bytes).
pub fn slh_keypair_from_seed(seed48: &[u8; 48]) -> ([u8; 64], [u8; SLH_PUB_BYTES]) {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{KeyGen, SerDes};

    let part = |i: usize| -> [u8; 16] {
        let mut p = [0u8; 16];
        p.copy_from_slice(&seed48[i * 16..(i + 1) * 16]);
        p
    };
    let (pk, sk) = slh::KG::keygen_from_seed(&part(0), &part(1), &part(2));
    (sk.into_bytes(), pk.into_bytes())
}

/// Sign `digest = sighash(tx)` under SLH_TX_CONTEXT. `hedged` mixes fresh randomness in, which is
/// what a wallet wants; `false` is FIPS 205's deterministic variant, for known-answer tests.
pub fn sign_slh_digest(
    digest: &Hash32,
    sk64: &[u8; 64],
    hedged: bool,
) -> Result<[u8; SLH_SIG_BYTES]> {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{SerDes, Signer};

    let Ok(sk) = slh::PrivateKey::try_from_bytes(*sk64) else {
        bail!("bad slh-dsa secret key");
    };
    sk.try_sign_with_rng(&mut rand::rngs::OsRng, digest, SLH_TX_CONTEXT, hedged)
        .map_err(|e| anyhow::anyhow!(e))
}

/// The hash of a whole transaction: computed as `txid` is, with nothing emptied, so every
/// signature area is inside it. One value with three uses: the entry of the signature tree, the
/// name a transaction is relayed and remembered by, and the 32 bytes a node keeps when it drops a
/// signature.
pub fn wtxid(tx: &Transaction) -> Hash32 {
    let bytes = crate::codec::consensus_bincode()
        .serialize(tx)
        .expect("consensus serialize(wtxid)");
    sha256d(&bytes)
}

/// One leaf of the signature tree: SHA-256(0x00 || entry), RFC 9162 section 2.1.1.
pub fn sig_tree_leaf(entry: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// RFC 9162's Merkle Tree Hash over leaf hashes: a pair is SHA-256(0x01 || left || right), the
/// split is at the largest power of two below the count, an odd entry is never doubled, and the
/// empty tree is SHA-256 of nothing.
pub fn sig_tree_root_of(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves[0],
        n => {
            let mut k = 1usize;
            while k * 2 < n {
                k *= 2;
            }
            let mut buf = [0u8; 65];
            buf[0] = 1;
            buf[1..33].copy_from_slice(&sig_tree_root_of(&leaves[..k]));
            buf[33..].copy_from_slice(&sig_tree_root_of(&leaves[k..]));
            sha256(&buf)
        }
    }
}

/// The root the coinbase carries from H: one entry for each transaction after the coinbase, in
/// block order, each the transaction's `wtxid`. The coinbase is left out because it holds the root.
/// A block with nothing but its coinbase has the root of the empty tree.
pub fn sig_tree_root(txs: &[Transaction]) -> Hash32 {
    let leaves: Vec<Hash32> = txs.iter().skip(1).map(|tx| sig_tree_leaf(&wtxid(tx))).collect();
    sig_tree_root_of(&leaves)
}

/// One signature check, put off until a block's transactions have all been read, so that a
/// block's signatures can be checked on several cores. What it checks is exactly what
/// `verify_sig_digest` and `verify_slh_digest` check.
pub enum SigJob {
    Old { digest: Hash32, sig64: [u8; 64], pub33: [u8; 33] },
    New { digest: Hash32, sig: Box<[u8; SLH_SIG_BYTES]>, pub32: [u8; SLH_PUB_BYTES] },
}

impl SigJob {
    pub fn check(&self) -> Result<()> {
        match self {
            SigJob::Old { digest, sig64, pub33 } => verify_sig_digest(digest, sig64, pub33),
            SigJob::New { digest, sig, pub32 } => verify_slh_digest(digest, sig, pub32),
        }
    }
}

/// Checks every job, on up to `workers` threads. The verdict is the verdict of checking them one
/// after another: all pass, or the error of the first that fails, by its place in the list.
pub fn verify_sig_jobs(jobs: &[SigJob], workers: usize) -> Result<()> {
    let workers = workers.max(1).min(jobs.len().max(1));
    if workers == 1 {
        for j in jobs {
            j.check()?;
        }
        return Ok(());
    }
    let chunk = jobs.len().div_ceil(workers);
    // Each thread reports its first failure, as (place in the whole list, error).
    let firsts: Vec<Option<(usize, anyhow::Error)>> = std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .chunks(chunk)
            .enumerate()
            .map(|(c, part)| {
                s.spawn(move || {
                    part.iter()
                        .enumerate()
                        .find_map(|(i, j)| j.check().err().map(|e| (c * chunk + i, e)))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("a signature check does not panic")).collect()
    });
    match firsts.into_iter().flatten().min_by_key(|(i, _)| *i) {
        Some((_, e)) => Err(e),
        None => Ok(()),
    }
}
