#![cfg(feature = "test-bypass")] // toy-chain fixture: needs the PoW/genesis bypass (cargo test --features test-bypass)
//
// The post-quantum rule change, on both sides of H: the three signature forms and one signature
// per address, key records, the author rule, the fee floor, the output floor, the rewards wait,
// the record rules and the transaction version. H is set per test thread
// (`params::set_pq_activation_height_for_tests`); in a release build it is a constant.

use anyhow::{Context, Result};
use tempfile::TempDir;

use csd::chain::body_fault::first_body_fault;
use csd::chain::index::{get_hidx, header_hash, index_header};
use csd::chain::mine::{build_template_for_tests, coinbase, coinbase_pq, COINBASE_WORKER_BYTES};
use csd::chain::reorg::recover_if_needed;
use csd::chain::reorg_journal::{journal_write, Phase, ReorgJournal};
use csd::crypto::{
    hash160, hash160_new, key_commitment, sig_tree_root, sighash, sign_slh_digest,
    sign_tx_compact_secp256k1, slh_keypair_from_seed, txid,
};
use csd::net::mempool::{Mempool, DEFAULT_MIN_FEE_PER_BYTE, DEFAULT_MIN_FEE_TX};
use csd::params::{
    block_reward, pq_active, set_pq_activation_height_for_tests, set_rank_per_record_for_tests,
    set_sig_workers_for_tests, COIN, MIN_FEE_ATTEST,
    COINBASE_MATURITY, MAX_BLOCK_INPUTS_PQ,
    HEADER_VERSION_PQ, KEY_RECORD_DOMAIN, KEY_RECORD_URI, MAX_BLOCK_BYTES, MIN_FEE_PROPOSE,
    MIN_FEE_PER_BYTE, MIN_FEE_TX, SCRIPTSIG_NEW_BYTES,
};
use csd::state::app_state::{epoch_of, get_proposal, record_author, AppUndo};
use csd::state::db::{
    get_tip, get_utxo_meta, k_block, k_meta_keys_gathered, k_undo, put_utxo, put_utxo_meta, set_tip,
    Stores, UtxoMeta,
};
use csd::state::fingerprint::{fingerprint, keys_root};
use csd::state::keys::get_key;
use csd::state::utxo::{
    recheck_tx_for_next_block, undo_block, validate_and_apply_block, validate_tx_for_mempool, UndoLog,
};
use csd::types::{AppPayload, Block, Hash20, Hash32, OutPoint, Transaction, TxIn, TxOut};

mod testutil_chain;
use testutil_chain::{build_base_chain_with_miner, make_test_header, open_db};

const MINER_SK: [u8; 32] = [21u8; 32];
const A_SK: [u8; 32] = [22u8; 32];
const B_SK: [u8; 32] = [23u8; 32];
const D_SK: [u8; 32] = [24u8; 32];
const FAR: u64 = 10_000_000;

type Slh = ([u8; 64], [u8; 32]);

fn old_pub(sk: [u8; 32]) -> [u8; 33] {
    let dummy = Transaction { version: 1, inputs: vec![], outputs: vec![], locktime: 0, app: AppPayload::None };
    sign_tx_compact_secp256k1(&dummy, sk).1
}
fn old_addr(sk: [u8; 32]) -> Hash20 {
    hash160(&old_pub(sk))
}
fn slh(n: u8) -> Slh {
    slh_keypair_from_seed(&[n; 48])
}

fn tx_of(inputs: &[OutPoint], outputs: &[(Hash20, u64)], app: AppPayload) -> Transaction {
    Transaction {
        version: 1,
        inputs: inputs.iter().map(|p| TxIn { prevout: *p, script_sig: vec![] }).collect(),
        outputs: outputs.iter().map(|(a, v)| TxOut { value: *v, script_pubkey: *a }).collect(),
        locktime: 0,
        app,
    }
}
/// The old form: [64][sig64][33][pub33].
fn old_sig(tx: &Transaction, sk: [u8; 32]) -> Vec<u8> {
    let (sig64, pub33) = sign_tx_compact_secp256k1(tx, sk);
    let mut s = vec![64u8];
    s.extend_from_slice(&sig64);
    s.push(33);
    s.extend_from_slice(&pub33);
    s
}
/// The new form: [1][pub32][sig7856].
fn new_sig(tx: &Transaction, key: &Slh) -> Vec<u8> {
    let sig = sign_slh_digest(&sighash(tx), &key.0, true).unwrap();
    let mut s = vec![1u8];
    s.extend_from_slice(&key.1);
    s.extend_from_slice(&sig);
    s
}
fn key_record(commitment: Hash32, uri: &str) -> AppPayload {
    AppPayload::Propose { domain: KEY_RECORD_DOMAIN.to_string(), payload_hash: commitment, uri: uri.to_string(), expires_epoch: 1_000_000 }
}
fn note(domain: &str, uri: &str, expires_epoch: u64) -> AppPayload {
    AppPayload::Propose { domain: domain.to_string(), payload_hash: [5u8; 32], uri: uri.to_string(), expires_epoch }
}

struct Net {
    _tmp: TempDir,
    db: Stores,
    tip: Hash32,
    next: u64,
    /// Coins paid by the funding block, by owner: (outpoint, value).
    coins: Vec<(Hash20, OutPoint, u64)>,
}

impl Net {
    /// Heights 0..4 pay the miner; height 4 pays `to` one coin of 1 unit each from the reward of
    /// block 1, so every test starts with ordinary coins that no rewards wait holds back.
    fn new(h: u64, to: &[Hash20]) -> Result<Self> {
        Self::with_value(h, to, COIN)
    }
    fn with_value(h: u64, to: &[Hash20], value: u64) -> Result<Self> {
        set_pq_activation_height_for_tests(Some(h));
        let tmp = TempDir::new()?;
        let db = open_db(&tmp)?;
        let miner = old_addr(MINER_SK);
        let chain = build_base_chain_with_miner(&db, 4, 1_701_700_000, miner)?;
        let mut net = Net { _tmp: tmp, db, tip: chain[3], next: 4, coins: vec![] };

        let reward1 = net.block_at(&chain[1])?.txs[0].clone();
        let src = OutPoint { txid: txid(&reward1), vout: 0 };
        let mut outs: Vec<(Hash20, u64)> = to.iter().map(|a| (*a, value)).collect();
        outs.push((miner, reward1.outputs[0].value - value * to.len() as u64));
        let mut fund = tx_of(&[src], &outs, AppPayload::None);
        fund.inputs[0].script_sig = old_sig(&fund, MINER_SK);
        let id = txid(&fund);
        net.block(vec![fund], 0).context("funding block")?;
        net.coins = to.iter().enumerate().map(|(i, a)| (*a, OutPoint { txid: id, vout: i as u32 }, value)).collect();
        Ok(net)
    }
    fn block_at(&self, hash: &Hash32) -> Result<Block> {
        let bytes = self.db.blocks.get(k_block(hash))?.context("block bytes")?;
        Ok(csd::codec::consensus_bincode().deserialize(&bytes)?)
    }
    /// The next unspent funded coin of `who`.
    fn coin(&mut self, who: Hash20) -> OutPoint {
        let i = self.coins.iter().position(|c| c.0 == who).expect("a funded coin for this address");
        self.coins.remove(i).1
    }
    /// The block of `txs` at the next height, as an honest miner builds it: from H its coinbase
    /// carries the signature root and its header the new version. `tweak` may then change the
    /// transactions (the coinbase is the first) or the header's version, before the header is made.
    fn assemble(
        &self,
        txs: Vec<Transaction>,
        fees: u64,
        tweak: impl FnOnce(&mut Vec<Transaction>, &mut u32),
    ) -> Result<Block> {
        let height = self.next;
        let value = block_reward(height) + fees;
        let mut all = vec![coinbase([0x99; 20], value, height, None)];
        all.extend(txs);
        let mut version = 1;
        if pq_active(height) {
            let root = sig_tree_root(&all);
            all[0] = coinbase_pq([0x99; 20], value, height, &root, None);
            version = HEADER_VERSION_PQ;
        }
        tweak(&mut all, &mut version);
        let mut header = make_test_header(&self.db, self.tip, &all, height)?;
        header.version = version;
        Ok(Block { header, txs: all })
    }
    /// Validate and apply a block of `txs` whose fees sum to `fees`. On refusal nothing changes.
    fn block(&mut self, txs: Vec<Transaction>, fees: u64) -> Result<Hash32> {
        let blk = self.assemble(txs, fees, |_, _| {})?;
        self.apply(blk)
    }
    fn apply(&mut self, blk: Block) -> Result<Hash32> {
        let height = self.next;
        validate_and_apply_block(&self.db, &blk, epoch_of(height), height)?;
        let bh = header_hash(&blk.header);
        self.db.blocks.insert(k_block(&bh), csd::codec::consensus_bincode().serialize(&blk)?)?;
        let parent = get_hidx(&self.db, &self.tip)?;
        index_header(&self.db, &blk.header, parent.as_ref())?;
        set_tip(&self.db, &bh)?;
        self.tip = bh;
        self.next += 1;
        Ok(bh)
    }
    /// A block of `txs` is refused, and for `reason`: a part of the node's own words for the rule
    /// that `why` names. A block refused by another rule than the one under test fails here.
    fn refused(&mut self, txs: Vec<Transaction>, fees: u64, why: &str, reason: &str) {
        let blk = self.assemble(txs, fees, |_, _| {}).expect("assemble");
        self.refused_block(blk, why, reason)
    }
    fn refused_block(&mut self, blk: Block, why: &str, reason: &str) {
        let before = self.keys();
        let err = self.apply(blk).expect_err(why);
        let said = format!("{err:#}");
        assert!(said.contains(reason), "{why}: refused, but for another reason than {reason:?}: {said}");
        assert_eq!(before, self.keys(), "a refused block leaves the key state alone ({why}): {said}");
    }
    /// Takes the newest block back off the chain, as a reorganization does.
    fn undo_tip(&mut self) -> Result<Block> {
        let blk = self.block_at(&self.tip)?;
        undo_block(&self.db, &self.tip)?;
        set_tip(&self.db, &blk.header.prev)?;
        self.tip = blk.header.prev;
        self.next -= 1;
        Ok(blk)
    }
    /// Empty blocks up to, not including, `height`.
    fn mine_to(&mut self, height: u64) -> Result<()> {
        while self.next < height {
            self.block(vec![], 0)?;
        }
        Ok(())
    }
    fn keys(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.db.keys.iter().map(|kv| kv.unwrap()).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
    }
}

/// One coin of `from` sent on, fee `fee`, signed by `sign`.
fn pay(coin: OutPoint, fee: u64, app: AppPayload, sign: impl Fn(&Transaction) -> Vec<u8>) -> Transaction {
    let mut t = tx_of(&[coin], &[([0x77; 20], COIN - fee)], app);
    t.inputs[0].script_sig = sign(&t);
    t
}

/// The pool of a node whose operator asks for no more than the rules do. The tests of what the
/// rules do to a waiting transaction use it, so that only a rule removes one; what a node asks
/// on its own has its test (`from_h_a_node_asks_more_than_the_rules_do`).
fn pool_at_the_rules_floor() -> Mempool {
    Mempool::new().with_min_fee(MIN_FEE_TX, MIN_FEE_PER_BYTE)
}

/// What the kit and the node's wallet paid in the two files they share: the fee a node passes on
/// by default, ten times the floor of the rules.
const SHARED_FEE: u64 = DEFAULT_MIN_FEE_TX;

#[test]
fn before_h_nothing_new_is_valid_and_key_records_are_gathered() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let n_key = slh(3);
    let n = hash160_new(&n_key.1);
    let mut net = Net::new(FAR, &[a, a, a, b, b, b, n])?;
    let (k1, k2) = (slh(1), slh(2));

    // A new-form signature is not a signature before H, on any address.
    let c = net.coin(n);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key))], MIN_FEE_TX, "new form before H", "bad scriptsig len");
    net.coins.push((n, c, COIN));

    // A record in the key topic with other text binds nothing and does not use up the first place.
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k2.1), "slh-dsa-sha2-128S"), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    assert_eq!(get_key(&net.db, &b)?, None);

    // The first exact record binds. A second changes nothing: before H it is signed with the old
    // key, which is no longer the address's current key.
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)));
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k2.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)));

    // Until H the old key still spends from a bound address, and old rules are the rules: a plain
    // payment may pay less than the new floor, and a reward is spendable at once.
    assert_eq!(get_key(&net.db, &a)?, None);
    let c = net.coin(a);
    net.block(vec![pay(c, 1, AppPayload::None, |t| old_sig(t, A_SK))], 1)?;

    // Nobody checks a header's version before H: a block below H that carries the new one is
    // valid, as it is today. A reader therefore keys its rules on the height, never on the version.
    let blk = net.assemble(vec![], 0, |_, version| *version = HEADER_VERSION_PQ)?;
    net.apply(blk).context("a header of version 2 before H")?;
    assert!(!pq_active(net.next - 1));
    Ok(())
}

#[test]
fn from_h_the_three_forms_and_one_signature_per_address() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let (k1, n_key, other) = (slh(1), slh(3), slh(9));
    let n = hash160_new(&n_key.1);
    let h = 7;
    let mut net = Net::new(h, &[a, a, a, a, a, b, b, b, b, n, n, n, n, n, n, n, n])?;

    // Before H: B binds to K1 with its old key.
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h - 1)?;

    // A waiting transaction is judged by the rules of the next block. With the tip at H minus 2
    // that is still the old rules; with the tip at H minus 1 the next block is H.
    let c = net.coin(n);
    let first_new = pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key));
    let early = validate_tx_for_mempool(&net.db, &first_new).expect_err("new form two blocks before H");
    assert!(format!("{early:#}").contains("bad scriptsig len"), "{early:#}");
    net.mine_to(h)?;
    validate_tx_for_mempool(&net.db, &first_new).context("new form waiting for block H")?;
    net.block(vec![first_new], MIN_FEE_TX).context("new form, new address")?;

    // An unbound old address goes on as before.
    let c = net.coin(a);
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX).context("old form, unbound")?;

    // A bound address: its old key signs nothing, another new key is refused, its own is accepted.
    let c = net.coin(b);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, B_SK))], MIN_FEE_TX, "old key on a bound address", "its old key signs nothing");
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &other))], MIN_FEE_TX, "another key on a bound address", "not the key this address's key record commits to");
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1))], MIN_FEE_TX).context("the bound key")?;

    // A new key that does not hash to the address it spends from.
    let c = net.coin(n);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &other))], MIN_FEE_TX, "new key of another address", "pubkey hash mismatch");
    net.coins.push((n, c, COIN));

    // One signature per address. Two coins of N: full form then the single byte 2.
    let (c1, c2) = (net.coin(n), net.coin(n));
    // Two full signatures are 15,922 bytes, so these pay by the byte: the fee is not what refuses.
    let big = 2 * MIN_FEE_TX;
    let two = |second: &dyn Fn(&Transaction) -> Vec<u8>, first_same: bool, fee: u64| {
        let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - fee)], AppPayload::None);
        let full = new_sig(&t, &n_key);
        t.inputs[1].script_sig = second(&t);
        t.inputs[0].script_sig = if first_same { vec![2u8] } else { full };
        t
    };
    net.refused(vec![two(&|t| new_sig(t, &n_key), false, big)], big, "a second full signature for one address", "carries the single byte 2");
    net.refused(vec![two(&|t| new_sig(t, &n_key), true, big)], big, "the byte 2 before its address's full signature", "bad signature form on the first input of an address");
    net.refused(vec![two(&|_| vec![3u8], false, MIN_FEE_TX)], MIN_FEE_TX, "a single byte that is not 2", "carries the single byte 2");
    net.block(vec![two(&|_| vec![2u8], false, MIN_FEE_TX)], MIN_FEE_TX).context("full then the byte 2")?;

    // Old keys repeat their 99 bytes: the byte 2 after an old-form signature is refused.
    let (c1, c2) = (net.coin(a), net.coin(a));
    let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    t.inputs[1].script_sig = vec![2u8];
    net.refused(vec![t.clone()], MIN_FEE_TX, "the byte 2 after an old-form signature", "repeats its 99 bytes");
    t.inputs[1].script_sig = old_sig(&t, A_SK);
    net.block(vec![t], MIN_FEE_TX).context("old form on every input")?;

    // Two addresses interleaved, old and new forms mixed: N, A, N. About 8 KB of signature, so the
    // flat minimum still covers it.
    let (n1, a1, n2) = (net.coin(n), net.coin(a), net.coin(n));
    let mut t = tx_of(&[n1, a1, n2], &[([0x77; 20], 3 * COIN - MIN_FEE_TX)], AppPayload::None);
    let (full, old) = (new_sig(&t, &n_key), old_sig(&t, A_SK));
    t.inputs[0].script_sig = full;
    t.inputs[1].script_sig = old;
    t.inputs[2].script_sig = vec![2u8];
    net.block(vec![t], MIN_FEE_TX).context("interleaved addresses, mixed forms")?;

    // The byte 2 on an input of an address that has not signed in this transaction.
    let (n1, b1) = (net.coin(n), net.coin(b));
    let mut t = tx_of(&[n1, b1], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    t.inputs[0].script_sig = new_sig(&t, &n_key);
    t.inputs[1].script_sig = vec![2u8];
    net.refused(vec![t], MIN_FEE_TX, "the byte 2 on another address's input", "bad signature form on the first input of an address");
    Ok(())
}

#[test]
fn from_h_fees_outputs_versions_and_the_rewards_wait() -> Result<()> {
    let a = old_addr(A_SK);
    let (n_key, m_key) = (slh(3), slh(4));
    let (n, m) = (hash160_new(&n_key.1), hash160_new(&m_key.1));
    let h = 6;
    let mut net = Net::new(h, &[a, a, a, a, n, m])?;
    net.mine_to(h)?;

    // The flat minimum, to the base unit.
    let c = net.coin(a);
    net.refused(vec![pay(c, MIN_FEE_TX - 1, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX - 1, "one base unit under the flat minimum", &format!("fee {} is below the floor of {MIN_FEE_TX}", MIN_FEE_TX - 1));
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX)?;

    // The minimum per byte: two new-form signatures make a transaction over 10,000 bytes, where
    // the minimum per byte is the larger of the two.
    let (c1, c2) = (net.coin(n), net.coin(m));
    let build = |fee: u64| {
        let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - fee)], AppPayload::None);
        let (s1, s2) = (new_sig(&t, &n_key), new_sig(&t, &m_key));
        t.inputs[0].script_sig = s1;
        t.inputs[1].script_sig = s2;
        t
    };
    let bytes = csd::codec::consensus_bincode().serialized_size(&build(MIN_FEE_TX))?;
    assert!(bytes > 10_000, "two signatures are {bytes} bytes");
    let floor = bytes * MIN_FEE_PER_BYTE;
    assert!(floor > MIN_FEE_TX);
    net.refused(vec![build(floor - 1)], floor - 1, "one base unit under the minimum per byte", &format!("fee {} is below the floor of {floor}", floor - 1));
    net.block(vec![build(floor)], floor)?;

    // A new output under the floor, and a version other than 1.
    let c = net.coin(a);
    let mut t = tx_of(&[c], &[([0x77; 20], COIN - MIN_FEE_TX - 9_999), ([0x78; 20], 9_999)], AppPayload::None);
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    net.refused(vec![t], MIN_FEE_TX, "an output under the floor", "output below the floor");
    let mut t = tx_of(&[c], &[([0x77; 20], COIN - MIN_FEE_TX)], AppPayload::None);
    t.version = 2;
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    net.refused(vec![t], MIN_FEE_TX, "a transaction version other than 1", "tx version must be 1");

    // A reward waits COINBASE_MATURITY blocks, whichever block made it. The miner's reward of
    // block 2 was mined before H and is spent after it.
    let tip_chain_block2 = {
        let mut cur = net.tip;
        loop {
            let hi = get_hidx(&net.db, &cur)?.context("hidx")?;
            if hi.height == 2 { break cur; }
            cur = hi.parent;
        }
    };
    let reward2 = net.block_at(&tip_chain_block2)?.txs[0].clone();
    let spend = || {
        let mut t = tx_of(&[OutPoint { txid: txid(&reward2), vout: 0 }], &[([0x77; 20], reward2.outputs[0].value - MIN_FEE_TX)], AppPayload::None);
        t.inputs[0].script_sig = old_sig(&t, MINER_SK);
        t
    };
    net.mine_to(2 + COINBASE_MATURITY - 1)?;
    net.refused(vec![spend()], MIN_FEE_TX, "a reward spent one block early", "is not spendable before block");
    net.mine_to(2 + COINBASE_MATURITY)?;
    net.block(vec![spend()], MIN_FEE_TX).context("a reward spent on time")?;
    Ok(())
}

#[test]
fn from_h_key_records_change_keys_in_order_and_name_the_author_by_the_coin() -> Result<()> {
    let (a, b, d) = (old_addr(A_SK), old_addr(B_SK), old_addr(D_SK));
    let (k1, k2) = (slh(1), slh(2));
    let h = 7;
    let mut net = Net::new(h, &[a, a, a, b, b, b, b, b, b, d, d])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h)?;

    // A record is an ordinary record, and its author is the owner of the coin its first input
    // spends: B, though the key in the signature area does not hash to B.
    let c = net.coin(b);
    let rec = pay(c, MIN_FEE_TX, note("csd.talk", "hello", 1_000_000), |t| new_sig(t, &k1));
    let rec_id = txid(&rec);
    net.block(vec![rec], MIN_FEE_TX)?;
    assert_eq!(get_proposal(&net.db, &rec_id)?.context("the record")?.proposer, b);

    // In one block, in order: a spend with K1, the record that changes B's key to K2, a spend
    // with K2. Then the same with a K1 spend placed after the record: refused.
    let (c1, c2, c3) = (net.coin(b), net.coin(b), net.coin(b));
    let with_k1 = pay(c1, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1));
    let change = pay(c2, MIN_FEE_TX, key_record(key_commitment(&k2.1), KEY_RECORD_URI), |t| new_sig(t, &k1));
    let with_k2 = pay(c3, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k2));
    let late_k1 = pay(c3, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1));
    net.refused(vec![with_k1.clone(), change.clone(), late_k1.clone()], 3 * MIN_FEE_TX, "the replaced key after the record, in the same block", "not the key this address's key record commits to");
    net.refused(vec![with_k2.clone(), change.clone()], 2 * MIN_FEE_TX, "the next key before its record", "not the key this address's key record commits to");
    let bh = net.block(vec![with_k1, change, with_k2], 3 * MIN_FEE_TX).context("spend, change of key, spend")?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k2.1)));

    // Undoing that block puts K1 back, exactly.
    let after = net.keys();
    undo_block(&net.db, &bh)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)));
    let parent = get_hidx(&net.db, &bh)?.context("hidx")?.parent;
    set_tip(&net.db, &parent)?;
    let blk = net.block_at(&bh)?;
    validate_and_apply_block(&net.db, &blk, epoch_of(net.next - 1), net.next - 1).context("the same block again")?;
    set_tip(&net.db, &bh)?;
    assert_eq!(after, net.keys());

    // An address with no record at H makes its first one with its old key, and from the next
    // transaction on that key signs nothing for it. Two addresses may name one key.
    let (c1, c2) = (net.coin(d), net.coin(d));
    net.block(vec![pay(c1, MIN_FEE_TX, key_record(key_commitment(&k2.1), KEY_RECORD_URI), |t| old_sig(t, D_SK))], MIN_FEE_TX)?;
    net.refused(vec![pay(c2, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, D_SK))], MIN_FEE_TX, "the old key after the address's first record", "its old key signs nothing");
    net.block(vec![pay(c2, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k2))], MIN_FEE_TX).context("two addresses, one key")?;

    // From H the key topic holds key records and nothing else.
    let c = net.coin(a);
    net.refused(vec![pay(c, MIN_FEE_TX, key_record(key_commitment(&k1.1), "slh-dsa-sha2-128s "), |t| old_sig(t, A_SK))], MIN_FEE_TX, "a key record with one trailing byte", "must have the text slh-dsa-sha2-128s exactly");
    assert_eq!(get_key(&net.db, &a)?, None);
    Ok(())
}

#[test]
fn from_h_the_record_rules() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 6;
    let mut net = Net::new(h, &[a, a])?;
    net.mine_to(h)?;
    let c = net.coin(a);
    let mut no = |app: AppPayload, why: &str, reason: &str| net.refused(vec![pay(c, MIN_FEE_TX, app, |t| old_sig(t, A_SK))], MIN_FEE_TX, why, reason);
    no(note("csd talk", "x", 10), "a space in a topic", "character outside");
    no(note("csd.t\u{e4}lk", "x", 10), "a letter outside the set in a topic", "character outside");
    no(note("csd.talk", "line\r\nline", 1_000_000), "a carriage return in the text", "control character");
    no(note("csd.talk", "nul\0", 1_000_000), "a NUL in the text", "control character");
    no(note("csd.talk", "x", u32::MAX as u64 + 1), "an expiry that does not fit 32 bits", "does not fit 32 bits");
    // Line feeds, tabs and letters of any language are text. A record costs the flat minimum.
    net.block(vec![pay(c, MIN_FEE_TX, note("Csd.talk_1:a/b-c", "line\nline\ttab \u{e4}\u{4e16}", u32::MAX as u64), |t| old_sig(t, A_SK))], MIN_FEE_TX)?;
    Ok(())
}

#[test]
fn from_h_the_coinbase_commits_to_the_signatures_and_the_header_names_the_rules() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 6;
    let mut net = Net::new(h, &[a, a, a])?;
    net.mine_to(h)?;
    let height = net.next;
    let c = net.coin(a);
    let good = pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));

    {
        let no = |why: &str, reason: &str, tweak: &dyn Fn(&mut Vec<Transaction>, &mut u32)| {
            let blk = net.assemble(vec![good.clone()], MIN_FEE_TX, |t, v| tweak(t, v)).unwrap();
            let err = validate_and_apply_block(&net.db, &blk, epoch_of(height), height).expect_err(why);
            let said = format!("{err:#}");
            assert!(said.contains(reason), "{why}: refused, but for another reason than {reason:?}: {said}");
        };
        no("a coinbase with the height alone", "coinbase script_sig must be", &|t, _| t[0].inputs[0].script_sig.truncate(8));
        no("a root that is not the block's", "root does not match", &|t, _| t[0].inputs[0].script_sig[20] ^= 1);
        no("another version byte", "coinbase version byte must be", &|t, _| t[0].inputs[0].script_sig[8] = 2);
        no("another height", "must start with height", &|t, _| t[0].inputs[0].script_sig[0] ^= 1);
        no("a coinbase of 257 bytes", "coinbase script_sig must be", &|t, _| t[0].inputs[0].script_sig.resize(257, 7));
        no("a header of version 1", "header version", &|_, v| *v = 1);
        no("a signature the root does not cover", "root does not match", &|t, _| t[1].inputs[0].script_sig[10] ^= 1);
        // From H every transaction's version is 1, the coinbase's included.
        no("a coinbase whose transaction version is 2", "coinbase tx version must be 1", &|t, _| t[0].version = 2);
    }
    // 256 bytes are allowed: the miner's own bytes after the root.
    let blk = net.assemble(vec![good], MIN_FEE_TX, |t, _| t[0].inputs[0].script_sig.resize(256, 7))?;
    net.apply(blk).context("a coinbase of 256 bytes")?;

    // A bad copy or a bad block. An honest block, and a copy of it whose signature bytes changed
    // on the way: same header, and the signatures no longer give the root, so the copy is at fault.
    let c = net.coin(a);
    let tx = pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    let honest = net.assemble(vec![tx.clone()], MIN_FEE_TX, |_, _| {})?;
    let mut copy = honest.clone();
    copy.txs[1].inputs[0].script_sig[10] ^= 1;
    assert_eq!(header_hash(&honest.header), header_hash(&copy.header));
    let parent = get_hidx(&net.db, &net.tip)?;
    // Judged by the height its caller gives, with or without a header index for the block.
    assert!(first_body_fault(&net.db, &copy, net.next)?.is_some(), "a copy, before its header is indexed");
    // The network side refuses the copy before it is stored, and stores the honest block.
    use csd::net::node::{store_block_bytes_checked, BlockStoreOutcome};
    let bh = header_hash(&honest.header);
    assert_eq!(store_block_bytes_checked(&net.db, &bh, &copy)?, BlockStoreOutcome::RejectedSigRoot);
    assert!(net.db.blocks.get(k_block(&bh))?.is_none(), "a bad copy is not stored");
    assert_eq!(store_block_bytes_checked(&net.db, &bh, &honest)?, BlockStoreOutcome::Stored);
    net.db.blocks.remove(k_block(&bh))?;
    index_header(&net.db, &honest.header, parent.as_ref())?;
    assert!(first_body_fault(&net.db, &copy, net.next)?.is_some(), "a copy whose signatures do not give the root");
    assert!(first_body_fault(&net.db, &honest, net.next)?.is_none());

    // A block whose own miner committed to a bad signature: the root covers it, so no other copy
    // can do better, and the block is at fault.
    let mut bad_tx = tx;
    bad_tx.inputs[0].script_sig[10] ^= 1;
    let bad = net.assemble(vec![bad_tx], MIN_FEE_TX, |_, _| {})?;
    index_header(&net.db, &bad.header, parent.as_ref())?;
    let err = validate_and_apply_block(&net.db, &bad, epoch_of(net.next), net.next).expect_err("a bad signature");
    assert!(format!("{err:#}").contains("signature"), "{err:#}");
    assert!(first_body_fault(&net.db, &bad, net.next)?.is_none(), "the root covers the bad signature");

    net.apply(honest).context("the honest block")?;
    Ok(())
}

/// 150 transactions of 512 outputs each: a little over 2 MiB.
fn heavy(net: &mut Net, who: Hash20, sk: [u8; 32]) -> (Vec<Transaction>, u64) {
    let (mut txs, mut fees) = (Vec::new(), 0u64);
    for _ in 0..150 {
        let i = net.coins.iter().position(|c| c.0 == who).unwrap();
        let (_, coin, value) = net.coins.remove(i);
        let each = (value - 200_000) / 512;
        let outs: Vec<(Hash20, u64)> = (0..512u32).map(|n| ([(n % 251) as u8; 20], each)).collect();
        let mut t = tx_of(&[coin], &outs, AppPayload::None);
        t.inputs[0].script_sig = old_sig(&t, sk);
        fees += value - each * 512;
        txs.push(t);
    }
    (txs, fees)
}

#[test]
fn room_before_and_from_h() -> Result<()> {
    let a = old_addr(A_SK);

    let mut net = Net::with_value(FAR, &vec![a; 150], COIN / 4)?;
    let (txs, fees) = heavy(&mut net, a, A_SK);
    let blk = net.assemble(txs, fees, |_, _| {})?;
    let bytes = csd::codec::consensus_bincode().serialized_size(&blk)? as usize;
    assert!(bytes > MAX_BLOCK_BYTES, "the block is {bytes} bytes");
    let err = net.apply(blk).expect_err("over 2 MiB before H");
    assert!(format!("{err:#}").contains("block too large"), "{err:#}");

    let h = 6;
    let mut net = Net::with_value(h, &vec![a; 150], COIN / 4)?;
    net.mine_to(h)?;
    let (txs, fees) = heavy(&mut net, a, A_SK);
    net.block(txs, fees).context("over 2 MiB from H")?;
    Ok(())
}

#[test]
fn the_miner_and_the_pool_follow_the_height_and_key_changes() -> Result<()> {
    let b = old_addr(B_SK);
    let (k1, k2) = (slh(1), slh(2));
    let h = 7;
    let a = old_addr(A_SK);
    let mut net = Net::new(h, &[b, b, b, b, a, a])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h - 1)?;

    // Two blocks before H the old rules still judge a waiting transaction. Three wait, each
    // differing from a transaction that stays in one thing only: B's old key with a full fee (B
    // is bound), a small fee from an address with no key record, and that address paying in full.
    let pool = pool_at_the_rules_floor();
    let (cb, ca1, ca2) = (net.coin(b), net.coin(a), net.coin(a));
    let bound_old = pay(cb, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, B_SK));
    let cheap = pay(ca1, 1_000, AppPayload::None, |t| old_sig(t, A_SK));
    let stays = pay(ca2, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    for t in [&bound_old, &cheap, &stays] {
        assert!(pool.insert_checked(&net.db, t.clone())?);
    }
    assert_eq!(pool.prune(&net.db), 0);
    // With the newest block at H minus 1 the next block is H, and the pool drops what H refuses,
    // each for its own reason.
    net.mine_to(h)?;
    let why = |t: &Transaction| format!("{:#}", recheck_tx_for_next_block(&net.db, t).expect_err("refused at H"));
    assert!(why(&bound_old).contains("its old key signs nothing"), "{}", why(&bound_old));
    assert!(why(&cheap).contains("is below the floor"), "{}", why(&cheap));
    recheck_tx_for_next_block(&net.db, &stays).context("an unbound old key paying the minimum")?;
    assert_eq!(pool.prune(&net.db), 2, "the pool at the height");
    assert!(pool.contains(&txid(&stays)));
    let pool = pool_at_the_rules_floor();

    // A change of key and a spend with the key it replaces, both waiting, both valid against the
    // newest block. A record sorts first, so the miner leaves the spend out: after the record the
    // replaced key signs nothing.
    let (c1, c2) = (net.coin(b), net.coin(b));
    let change = pay(c1, MIN_FEE_TX, key_record(key_commitment(&k2.1), KEY_RECORD_URI), |t| new_sig(t, &k1));
    let spend = pay(c2, 5 * MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1));
    assert!(pool.insert_checked(&net.db, change.clone())?);
    assert!(pool.insert_checked(&net.db, spend)?);
    let (txs, _ids, _fees) = build_template_for_tests(&net.db, &pool, [0x99; 20], net.next, 100, 1_000_000)?;
    assert_eq!(txs.len(), 2, "the coinbase and the record");
    assert_eq!(txid(&txs[1]), txid(&change));

    // What the miner built is a valid block, and once it is in, the pool drops the waiting spend.
    let mut header = make_test_header(&net.db, net.tip, &txs, net.next)?;
    header.version = HEADER_VERSION_PQ;
    let blk = Block { header, txs };
    net.apply(blk.clone()).context("the miner's own block")?;
    pool.remove_mined_block(&blk);
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.prune(&net.db), 1, "a waiting spend signed with the replaced key");
    Ok(())
}

// The Cairn developer's key record file, section 5: the whole binding transaction of his section 3
// mined before H, then the three spends from the address it binds, and his six wrong texts on both
// sides of H. The values themselves are checked in tests/pq_key_record_vectors.rs.
#[test]
fn the_cairn_vectors_on_a_chain() -> Result<()> {
    const WHOLE_TX: &str = "010000000100000000000000111111111111111111111111111111111111111111111111111111111111111100000000630000000000000040278d0bb62a4361edb7ca8b02e5de07dfc7c43489bba6cab8a8a2c1cbf244ecf51ed17a9a895f803b564c1cd3b0e54d91a59e19a72b62fa2cbd9680ffbdeb3dcc210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980100000000000000c068780400000000751e76e8199196d454941c45d1b3a323f1433bd6000000000100000007000000000000006373642e6b65791dff318c4115043acd991f5f299e0883fcecc829c526ba24ce55ae8682dffeda1100000000000000736c682d6473612d736861322d313238738096980000000000";
    const TEXTS: [&str; 6] = [
        "534c482d4453412d534841322d31323873",
        "736c682d6473612d736861322d3132387320",
        "736c682d6473612d736861322d313238730a",
        "736c682d6473612d736861322d3132387300",
        "736c682d6473612d736861322d313238",
        "736c682d6473612d736861322d31323866",
    ];
    let binding: Transaction = csd::codec::consensus_bincode().deserialize(&hex::decode(WHOLE_TX)?)?;
    let key_a: Slh = slh_keypair_from_seed(&std::array::from_fn(|i| i as u8));
    let key_b = slh(0xff);
    let author: Hash20 = hex::decode("751e76e8199196d454941c45d1b3a323f1433bd6")?.try_into().unwrap();
    let mut test_sk = [0u8; 32];
    test_sk[31] = 1;
    assert_eq!(old_addr(test_sk), author);

    let a = old_addr(A_SK);
    let h = 14;
    let mut net = Net::new(h, &vec![a; 7])?;
    // His invented coin: 1 unit at the outpoint 1111...11:0, owned by the test key's address.
    let invented = OutPoint { txid: [0x11; 32], vout: 0 };
    put_utxo(&net.db, &invented, &TxOut { value: COIN, script_pubkey: author })?;
    put_utxo_meta(&net.db, &invented, &UtxoMeta { height: 1, coinbase: false })?;

    // Before H a record with any of the six texts binds nothing and does not use up the first place.
    for text in TEXTS {
        let text = String::from_utf8(hex::decode(text)?)?;
        let c = net.coin(a);
        net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&key_a.1), &text), |t| old_sig(t, A_SK))], MIN_FEE_PROPOSE)?;
        assert_eq!(get_key(&net.db, &a)?, None, "{text:?} before H");
    }

    // His transaction, byte for byte, is a valid block's transaction today, and binds its author.
    net.block(vec![binding.clone()], 25_000_000).context("the binding transaction of section 3")?;
    assert_eq!(get_key(&net.db, &author)?, Some(key_commitment(&key_a.1)));
    net.mine_to(h)?;

    // From H each of the six texts is refused.
    let c = net.coin(a);
    for text in TEXTS {
        let text = String::from_utf8(hex::decode(text)?)?;
        // Five are refused as a key record with another text; the one with a trailing zero byte
        // is refused sooner, as a text with a control character.
        let reason = if text.contains('\0') { "control character" } else { "must have the text slh-dsa-sha2-128s exactly" };
        net.refused(vec![pay(c, MIN_FEE_TX, key_record(key_commitment(&key_a.1), &text), |t| old_sig(t, A_SK))], MIN_FEE_TX, "a wrong text from H", reason);
    }

    // The rule everything rests on. The address is bound to the key of vector A.
    let coin = OutPoint { txid: txid(&binding), vout: 0 };
    let spend = |sign: &dyn Fn(&Transaction) -> Vec<u8>| {
        let mut t = tx_of(&[coin], &[([0x77; 20], 75_000_000 - MIN_FEE_TX)], AppPayload::None);
        t.inputs[0].script_sig = sign(&t);
        t
    };
    net.refused(vec![spend(&|t| old_sig(t, test_sk))], MIN_FEE_TX, "the old form with the test key, which hashes to the address", "its old key signs nothing");
    net.refused(vec![spend(&|t| new_sig(t, &key_b))], MIN_FEE_TX, "the new form with the key of vector B", "not the key this address's key record commits to");
    net.block(vec![spend(&|t| new_sig(t, &key_a))], MIN_FEE_TX).context("the new form with the key of vector A")?;
    Ok(())
}

// From H a block's signatures are checked together on several cores. One core or many: the same
// verdict on a block with a bad signature in it, and the same state after a good one.
#[test]
fn one_core_or_many_the_same_verdict_and_the_same_state() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let n_key = slh(3);
    let n = hash160_new(&n_key.1);
    let h = 6;
    let setup = || -> Result<Net> {
        let mut net = Net::new(h, &[a, a, a, b, n, n])?;
        net.mine_to(h)?;
        Ok(net)
    };
    let (mut one, mut many) = (setup()?, setup()?);
    assert_eq!(one.tip, many.tip, "two nodes at the same block");

    let (a1, a2, a3, b1, n1, n2) = (one.coin(a), one.coin(a), one.coin(a), one.coin(b), one.coin(n), one.coin(n));
    let mut sweep = tx_of(&[n1, n2], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    sweep.inputs[0].script_sig = new_sig(&sweep, &n_key);
    sweep.inputs[1].script_sig = vec![2u8];
    let mut two = tx_of(&[a2, a3], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    let s = old_sig(&two, A_SK);
    two.inputs[0].script_sig = s.clone();
    two.inputs[1].script_sig = s;
    let txs = vec![
        pay(a1, MIN_FEE_TX, note("csd.talk", "one", 1_000_000), |t| old_sig(t, A_SK)),
        sweep,
        pay(b1, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, B_SK)),
        two,
    ];
    let fees = 4 * MIN_FEE_TX;
    let good = one.assemble(txs.clone(), fees, |_, _| {})?;

    // A bad signature in the third transaction, of each kind in turn, covered by the block's root.
    for (which, at) in [(2usize, 10usize), (1, 4000)] {
        let mut t = txs.clone();
        t[which].inputs[0].script_sig[at] ^= 1;
        let bad = one.assemble(t, fees, |_, _| {})?;
        let before = (fingerprint(&one.db)?, keys_root(&one.db)?);
        for workers in [1usize, 4] {
            set_sig_workers_for_tests(Some(workers));
            let err = validate_and_apply_block(&one.db, &bad, epoch_of(one.next), one.next).expect_err("a bad signature");
            assert!(format!("{err:#}").contains("signature"), "{workers} threads: refused for its signature: {err:#}");
            assert_eq!(before, (fingerprint(&one.db)?, keys_root(&one.db)?), "a refused block leaves nothing behind");
        }
    }

    set_sig_workers_for_tests(Some(1));
    one.apply(good.clone())?;
    set_sig_workers_for_tests(Some(4));
    many.apply(good)?;
    set_sig_workers_for_tests(None);
    assert_eq!(fingerprint(&one.db)?, fingerprint(&many.db)?);
    assert_eq!(keys_root(&one.db)?, keys_root(&many.db)?);
    Ok(())
}

// From H a block spends at most MAX_BLOCK_INPUTS_PQ coins: that many is a block, one more is not.
#[test]
fn from_h_a_block_spends_a_bounded_number_of_coins() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 7;
    let mut net = Net::with_value(h, &vec![a; 114], COIN / 4)?;

    // Before H: each of 114 coins becomes 512, more than the cap in all.
    let (mut small, mut funding, mut fees) = (Vec::new(), Vec::new(), 0u64);
    for _ in 0..114 {
        let i = net.coins.iter().position(|c| c.0 == a).unwrap();
        let (_, coin, value) = net.coins.remove(i);
        let each = value / 512;
        let outs: Vec<(Hash20, u64)> = (0..512).map(|_| (a, each)).collect();
        let mut t = tx_of(&[coin], &outs, AppPayload::None);
        t.inputs[0].script_sig = old_sig(&t, A_SK);
        let id = txid(&t);
        small.extend((0..512u32).map(|vout| (OutPoint { txid: id, vout }, each)));
        fees += value - each * 512;
        funding.push(t);
    }
    net.block(funding, fees).context("114 coins into 512 each, before H")?;
    net.mine_to(h)?;
    assert!(small.len() > MAX_BLOCK_INPUTS_PQ);

    // `count` of them spent, 512 to a transaction, each transaction paying ten a byte and more.
    let spend = |count: usize| -> (Vec<Transaction>, u64) {
        let (mut txs, mut fees) = (Vec::new(), 0u64);
        for chunk in small[..count].chunks(512) {
            let total: u64 = chunk.iter().map(|c| c.1).sum();
            let fee = 1_000_000.min(total - 10_000);
            let ops: Vec<OutPoint> = chunk.iter().map(|c| c.0).collect();
            let mut t = tx_of(&ops, &[([0x77; 20], total - fee)], AppPayload::None);
            let s = old_sig(&t, A_SK);
            for inp in t.inputs.iter_mut() {
                inp.script_sig = s.clone();
            }
            fees += fee;
            txs.push(t);
        }
        (txs, fees)
    };
    let (over, over_fees) = spend(MAX_BLOCK_INPUTS_PQ + 1);
    let blk = net.assemble(over, over_fees, |_, _| {})?;
    let err = net.apply(blk).expect_err("one coin more than a block may spend");
    assert!(format!("{err:#}").contains("too many inputs"), "{err:#}");

    let (at, at_fees) = spend(MAX_BLOCK_INPUTS_PQ);
    net.block(at, at_fees).context("exactly as many coins as a block may spend")?;
    Ok(())
}

// The one way a coinbase can still repeat: mined before H, when nothing checks its layout, and
// already reading as the coinbase of a later block X. At X the same bytes are a valid coinbase.
// The node overwrites the earlier reward and puts it back on undo, so every node ends in the same
// state, with or without the repeat.
#[test]
fn a_coinbase_from_before_h_repeated_at_the_height_it_names() -> Result<()> {
    let (h, x) = (6u64, 8u64);
    let mut net = Net::new(h, &[])?;
    let twin = coinbase_pq([0x99; 20], block_reward(x), x, &sig_tree_root(&[]), None);
    let coin = OutPoint { txid: txid(&twin), vout: 0 };

    let early = net.next;
    assert!(early < h);
    let blk = net.assemble(vec![], 0, |t, _| t[0] = twin.clone())?;
    net.apply(blk).context("before H, a coinbase that names a later height")?;
    net.mine_to(x)?;
    assert_eq!(get_utxo_meta(&net.db, &coin)?.context("the early reward")?.height, early);
    let before = (fingerprint(&net.db)?, keys_root(&net.db)?);
    let parent = net.tip;

    let again = net.assemble(vec![], 0, |t, _| t[0] = twin.clone())?;
    let bh = net.apply(again).context("the same bytes at the height they name")?;
    assert_eq!(get_utxo_meta(&net.db, &coin)?.context("the reward")?.height, x, "the repeat took the earlier reward's place");

    undo_block(&net.db, &bh)?;
    set_tip(&net.db, &parent)?;
    assert_eq!(get_utxo_meta(&net.db, &coin)?.context("the early reward, back")?.height, early);
    assert_eq!(before, (fingerprint(&net.db)?, keys_root(&net.db)?), "as if the repeat had never been seen");
    Ok(())
}

// A node that restarts replays the chain. The key records are state like the rest and are gathered
// again from the first block: left as they were, the replay met its own later records. From H that
// took a restarted node off the chain at the first block signed with a key its address had since
// replaced; the Cairn developer found it and ran it (tip 8 back to 6).
#[test]
fn a_restart_gathers_the_key_records_again() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let (k1, k2, k3) = (slh(1), slh(2), slh(3));
    let h = 6;
    let mut net = Net::new(h, &[a, a, b, b, b])?;
    // Before H: B binds to K1 with its old key.
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h)?;
    // From H: A, unbound until now, makes its first record with its old key; B changes its key
    // with the key it has. Then each spends with its new key.
    let (ca, cb) = (net.coin(a), net.coin(b));
    net.block(
        vec![
            pay(ca, MIN_FEE_TX, key_record(key_commitment(&k3.1), KEY_RECORD_URI), |t| old_sig(t, A_SK)),
            pay(cb, MIN_FEE_TX, key_record(key_commitment(&k2.1), KEY_RECORD_URI), |t| new_sig(t, &k1)),
        ],
        2 * MIN_FEE_TX,
    )?;
    let (ca, cb) = (net.coin(a), net.coin(b));
    net.block(
        vec![
            pay(ca, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k3)),
            pay(cb, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k2)),
        ],
        2 * MIN_FEE_TX,
    )?;

    let before = (net.tip, fingerprint(&net.db)?, net.keys());
    recover_if_needed(&net.db, None).context("the restart")?;
    assert_eq!(get_tip(&net.db)?, Some(net.tip), "the restarted node is at the same tip");
    assert_eq!(before, (net.tip, fingerprint(&net.db)?, net.keys()));
    recover_if_needed(&net.db, None).context("a second restart")?;
    assert_eq!(before, (net.tip, fingerprint(&net.db)?, net.keys()));
    Ok(())
}

// Before H, so on today's network: a binding in a block that is undone after a restart is gone,
// as on a node that never restarted. With the key records left in place the replay found the
// address bound, wrote no undo for the record, and the binding outlived its block.
#[test]
fn a_binding_undone_after_a_restart_is_gone() -> Result<()> {
    let b = old_addr(B_SK);
    let k1 = slh(1);
    let mut net = Net::new(FAR, &[b, b])?;
    net.block(vec![], 0)?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)));

    recover_if_needed(&net.db, None).context("the restart")?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)), "the binding is there after the restart");
    net.undo_tip()?;
    assert_eq!(get_key(&net.db, &b)?, None, "and gone with its block");
    assert!(net.keys().is_empty());
    Ok(())
}

// A database written by a node that gathered no key records, started the one way that does not
// replay the chain (a journal whose new tip is already the tip): the key records are gathered all
// the same, once. Without that, this node would hold state at its tip and no bindings, and at H
// it would disagree with every other node about who is bound.
#[test]
fn a_database_without_key_records_is_replayed_however_it_starts() -> Result<()> {
    let b = old_addr(B_SK);
    let k1 = slh(1);
    let mut net = Net::new(FAR, &[b, b])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    let parent = net.tip;
    net.block(vec![], 0)?;
    let state = fingerprint(&net.db)?;

    // As the older node left it: blocks and state, no key records, nothing that says they were
    // gathered; and a finished reorganization's journal still on disk.
    net.db.keys.clear()?;
    net.db.meta.remove(k_meta_keys_gathered())?;
    let stale = ReorgJournal {
        seq: 0,
        old_tip: parent,
        new_tip: net.tip,
        ancestor: parent,
        phase: Phase::Apply,
        cursor: 1,
        undo_path: vec![],
        apply_path: vec![net.tip],
    };
    journal_write(&net.db, &stale)?;

    recover_if_needed(&net.db, None).context("the first start of the new node")?;
    assert_eq!(get_tip(&net.db)?, Some(net.tip));
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&k1.1)), "the binding made before the update");
    assert_eq!(fingerprint(&net.db)?, state);
    assert!(net.db.meta.get(k_meta_keys_gathered())?.is_some());
    Ok(())
}

// From H the key of the old form begins with the byte 2 or 3. A new address is the hash of the
// byte 1 and a new public key: 33 bytes that hash to it exactly as an old key would. They are
// refused as an old key by rule, whatever is put where the signature goes.
#[test]
fn from_h_the_33_bytes_of_a_new_address_are_no_old_key() -> Result<()> {
    let n_key = slh(3);
    let n = hash160_new(&n_key.1);
    let h = 6;
    let mut net = Net::new(h, &[n])?;
    net.mine_to(h)?;
    let c = net.coin(n);
    let mut as_old_key = vec![1u8];
    as_old_key.extend_from_slice(&n_key.1);
    assert_eq!(hash160(&as_old_key), n);
    let forged = pay(c, MIN_FEE_TX, AppPayload::None, |_| {
        let mut s = vec![64u8];
        s.extend_from_slice(&[0x11; 64]);
        s.push(33);
        s.extend_from_slice(&as_old_key);
        s
    });
    let rule = "the key of the old form begins with the byte 2 or 3";
    let waiting = validate_tx_for_mempool(&net.db, &forged).expect_err("in the pool");
    assert!(format!("{waiting:#}").contains(rule), "{waiting:#}");
    net.refused(vec![forged], MIN_FEE_TX, "the 33 bytes of a new address as an old key", rule);
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key))], MIN_FEE_TX).context("its own key")?;
    Ok(())
}

/// A record or an attestation paid from one coin of `value`, signed with the old key `sk`.
fn rec(coin: OutPoint, value: u64, fee: u64, app: AppPayload, sk: [u8; 32]) -> Transaction {
    let mut t = tx_of(&[coin], &[([0x77; 20], value - fee)], app);
    t.inputs[0].script_sig = old_sig(&t, sk);
    t
}

// A topic's ranking is computed once a block, after its last record, and no longer after every
// record. The same blocks applied both ways give the same application state byte for byte, after
// every block and after blocks are undone again: in two epochs, on both sides of H, with records
// and attestations that reorder a topic inside one block.
#[test]
fn ranking_once_a_block_gives_the_bytes_of_ranking_after_every_record() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 31;
    let value = COIN / 2;
    let (mut once, mut each) = (Net::with_value(h, &vec![a; 60], value)?, Net::with_value(h, &vec![a; 60], value)?);
    let app = |n: &Net| -> Vec<(Vec<u8>, Vec<u8>)> {
        n.db.app.iter().map(|kv| kv.unwrap()).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
    };
    let rankings = |n: &Net, bh: &Hash32| -> Result<usize> {
        let bytes = n.db.undo.get(k_undo(bh))?.context("undo log")?;
        let undo: UndoLog = csd::codec::consensus_bincode().deserialize(&bytes)?;
        Ok(undo.app_undo.iter().filter(|u| matches!(u, AppUndo::PutTopK { .. })).count())
    };
    // The same block on both nodes: one ranks once, the other after every record.
    let mut both = |once: &mut Net, each: &mut Net, txs: Vec<Transaction>, fees: u64| -> Result<Hash32> {
        let blk = once.assemble(txs, fees, |_, _| {})?;
        set_rank_per_record_for_tests(false);
        let bh = once.apply(blk.clone())?;
        set_rank_per_record_for_tests(true);
        let same = each.apply(blk);
        set_rank_per_record_for_tests(false);
        assert_eq!(same?, bh);
        Ok(bh)
    };

    let mut earlier: Vec<Hash32> = vec![];
    let mut before_last_two = None;
    let heights = [5u64, 6, 29, 30, 31, 32];
    for (round, height) in heights.into_iter().enumerate() {
        while once.next < height {
            both(&mut once, &mut each, vec![], 0)?;
        }
        if round == heights.len() - 2 {
            before_last_two = Some(app(&once));
        }
        let from_h = pq_active(height);
        let (record_fee, vote_fee) = if from_h { (MIN_FEE_TX, MIN_FEE_TX) } else { (MIN_FEE_PROPOSE, MIN_FEE_ATTEST) };
        let mut txs = vec![];
        let mut fees = 0;
        let mut made: Vec<Hash32> = vec![];
        for (i, topic) in ["t.one", "t.one", "t.one", "t.two", "t.two", "t.three"].into_iter().enumerate() {
            let t = rec(once.coin(a), value, record_fee, note(topic, &format!("r{round}.{i}"), FAR), A_SK);
            each.coin(a);
            made.push(txid(&t));
            fees += record_fee;
            txs.push(t);
        }
        // Votes on this block's records and on earlier ones, of different weights: the second and
        // third of this block's first topic change places, and an earlier record moves up.
        let mut votes = vec![(made[2], 3u64), (made[1], 1), (made[4], 2)];
        if let Some(old) = earlier.last() {
            votes.push((*old, 5));
        }
        for (proposal_id, times) in votes {
            let fee = vote_fee * times;
            let t = rec(once.coin(a), value, fee, AppPayload::Attest { proposal_id, score: 7, confidence: 9 }, A_SK);
            each.coin(a);
            fees += fee;
            txs.push(t);
        }
        let bh = both(&mut once, &mut each, txs, fees)?;
        assert_eq!(app(&once), app(&each), "the application state after the block at {height}");
        assert_eq!(fingerprint(&once.db)?, fingerprint(&each.db)?);
        // One ranking for each topic the block touched, against one for each record.
        // (An earlier record voted on again is in one of the same three topics.)
        assert_eq!(rankings(&once, &bh)?, 3, "one ranking a topic at {height}");
        assert!(rankings(&each, &bh)? >= 9, "one ranking a record at {height}");
        earlier.extend(made);
    }

    // The last two blocks undone on both: the same bytes again, and the bytes from before them.
    for _ in 0..2 {
        once.undo_tip()?;
        each.undo_tip()?;
        assert_eq!(app(&once), app(&each));
    }
    assert_eq!(Some(app(&once)), before_last_two);
    Ok(())
}

// The Cairn developer's measurement (2026-12-05): many cheap records in one topic, block after
// block in one epoch. With a ranking after every record a block's time grew with every block
// before it; ranked once a block it stays flat. Not part of the suite: run it for the numbers.
//   CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test --locked --features test-bypass --test pq_rules \
//     measure_many_records -- --ignored --nocapture --test-threads=1
// PER_BLOCK and BLOCKS change the load (1999 and 8); RANK=each ranks after every record.
#[test]
#[ignore]
fn measure_many_records_in_one_topic() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 6;
    let env = |name: &str, default: usize| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let (per_block, blocks) = (env("PER_BLOCK", 1999), env("BLOCKS", 8));
    let each = std::env::var("RANK").is_ok_and(|v| v == "each");
    let mut net = Net::with_value(h, &[a], 40 * COIN)?;
    net.mine_to(30)?; // the first block of an epoch of 30
    set_rank_per_record_for_tests(each);
    let mut prev = net.coin(a);
    let mut value = 40 * COIN;
    for b in 0..blocks {
        let mut txs = Vec::with_capacity(per_block);
        for _ in 0..per_block {
            value -= MIN_FEE_TX;
            let mut t = tx_of(&[prev], &[(a, value)], note("t", "x", FAR));
            t.inputs[0].script_sig = old_sig(&t, A_SK);
            prev = OutPoint { txid: txid(&t), vout: 0 };
            txs.push(t);
        }
        let bytes: usize = txs.iter().map(|t| csd::codec::consensus_bincode().serialized_size(t).unwrap() as usize).sum();
        let t0 = std::time::Instant::now();
        net.block(txs, per_block as u64 * MIN_FEE_TX)?;
        println!(
            "MEASURE {} block {} at height {}: {} records, {} bytes, checked and applied in {:.2} s",
            if each { "ranking after every record" } else { "ranking once a block" },
            b + 1,
            net.next - 1,
            per_block,
            bytes,
            t0.elapsed().as_secs_f64()
        );
    }
    set_rank_per_record_for_tests(false);
    Ok(())
}

// The tip was at H minus 1, so the pool took what the new rules admit; then a heavier branch left
// the tip lower and the next block is before H again. What only the new rules admit leaves the
// pool, and the coins are free for transactions the old rules take, one of them with the very
// txid of a transaction that left.
#[test]
fn after_a_reorganization_to_below_h_the_pool_judges_by_the_old_rules_again() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let (k1, n_key) = (slh(1), slh(3));
    let n = hash160_new(&n_key.1);
    let h = 8;
    let mut net = Net::new(h, &[a, a, b, b, n])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h)?;

    let pool = pool_at_the_rules_floor();
    let (ca, ca2, cb, cn) = (net.coin(a), net.coin(a), net.coin(b), net.coin(n));
    let cheap_record = pay(ca, MIN_FEE_TX, note("csd.talk", "x", FAR), |t| old_sig(t, A_SK));
    let new_address = pay(cn, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key));
    let bound_new = pay(cb, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1));
    let either_side = pay(ca2, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    for t in [&cheap_record, &new_address, &bound_new, &either_side] {
        assert!(pool.insert_checked(&net.db, t.clone())?);
    }
    assert_eq!(pool.prune(&net.db), 0, "all four wait for block H");

    net.undo_tip()?;
    assert!(!pq_active(net.next));
    let why = |t: &Transaction| format!("{:#}", recheck_tx_for_next_block(&net.db, t).expect_err("refused before H"));
    assert!(why(&cheap_record).contains("fee too low for propose"), "{}", why(&cheap_record));
    assert!(why(&new_address).contains("bad scriptsig len"), "{}", why(&new_address));
    assert!(why(&bound_new).contains("bad scriptsig len"), "{}", why(&bound_new));
    assert_eq!(pool.prune(&net.db), 3, "what only the new rules admit leaves the pool");
    assert!(pool.contains(&txid(&either_side)));

    // B's old key still spends before H: the same transaction in the old form, the same txid.
    let bound_old = pay(cb, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, B_SK));
    assert_eq!(txid(&bound_old), txid(&bound_new));
    assert!(pool.insert_checked(&net.db, bound_old)?, "the old form of a transaction that left");
    assert!(pool.insert_checked(&net.db, pay(ca, MIN_FEE_PROPOSE, note("csd.talk", "x", FAR), |t| old_sig(t, A_SK)))?);
    Ok(())
}

// From H the whole of a coinbase's signature area is at most 256 bytes, and the miner's workers
// add to it after the template is built. However long the host name and the miner's id, the
// template leaves them the room, and the block they finish is valid.
#[test]
fn from_h_the_miners_coinbase_keeps_room_for_what_its_workers_add() -> Result<()> {
    let a = old_addr(A_SK);
    let h = 6;
    let mut net = Net::new(h, &[a])?;
    net.mine_to(h)?;
    std::env::set_var("CSD_MINER_ID", "m".repeat(400));
    let built = build_template_for_tests(&net.db, &Mempool::new(), [0x99; 20], net.next, 100, 1_000_000);
    std::env::remove_var("CSD_MINER_ID");
    let (mut txs, _ids, _fees) = built?;
    assert_eq!(txs[0].inputs[0].script_sig.len(), 256 - COINBASE_WORKER_BYTES);
    // The most a worker adds: a zero and its name, then a zero and its counter.
    let area = &mut txs[0].inputs[0].script_sig;
    area.push(0);
    area.extend_from_slice(format!("worker:{}", u64::MAX).as_bytes());
    area.push(0);
    area.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(area.len(), 256);
    let mut header = make_test_header(&net.db, net.tip, &txs, net.next)?;
    header.version = HEADER_VERSION_PQ;
    net.apply(Block { header, txs }).context("the block the workers finished")?;
    Ok(())
}

// ── transactions exchanged with the kit ─────────────────────────────────────
// The kit is the JavaScript library every site and Doorway sign with (kit/src/core.ts on main).
// Two files are the same bytes in both places, tests/fixtures here and kit/test/fixtures there:
// a transaction the kit signed, which this node has to take, and one this node's signer made,
// which the kit's own check has to take. Each side tests both files.

fn shared(name: &str) -> std::collections::HashMap<String, String> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_once(' ').expect("name, a space, value"))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect()
}
// From H the rules ask little and a node asks more. The floor of the rules is set low, once, so
// that it never has to be lowered. The price of a transaction is each node's own: ten times that floor
// unless its operator says otherwise. So a block may carry a transaction at the rules' floor; a
// node at its default does not keep one, and says so before it checks a signature; a node told to
// ask no more than the rules takes it and mines it; and before H a node has no floor of its own.
#[test]
fn from_h_a_node_asks_more_than_the_rules_do() -> Result<()> {
    assert_eq!((DEFAULT_MIN_FEE_TX, DEFAULT_MIN_FEE_PER_BYTE), (10 * MIN_FEE_TX, 10 * MIN_FEE_PER_BYTE));
    let a = old_addr(A_SK);
    let (n_key, m_key) = (slh(3), slh(4));
    let (n, m) = (hash160_new(&n_key.1), hash160_new(&m_key.1));
    let h = 7;
    let mut net = Net::new(h, &[a, a, a, a, n, m])?;
    net.mine_to(h - 1)?;
    let (default, asks_less) = (Mempool::new(), pool_at_the_rules_floor());
    assert_eq!(default.min_fee(), (DEFAULT_MIN_FEE_TX, DEFAULT_MIN_FEE_PER_BYTE));
    assert_eq!(Mempool::new().with_min_fee(0, 0).min_fee(), (MIN_FEE_TX, MIN_FEE_PER_BYTE), "asking for less than the rules changes nothing");
    let refused = |pool: &Mempool, net: &Net, t: &Transaction| format!("{:#}", pool.insert_checked(&net.db, t.clone()).expect_err("refused"));
    let own_floor = |floor: u64| format!("below what this node passes on ({floor} for this transaction)");

    // Two blocks before H a payment with a small fee waits at any node, as it does today.
    let early = pay(net.coin(a), 2 * MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    assert!(default.insert_checked(&net.db, early.clone())?, "before H a node has no floor of its own");
    assert_eq!(default.prune(&net.db), 0);
    // At H the rules still allow it, and the node no longer keeps what it would not take now.
    net.mine_to(h)?;
    recheck_tx_for_next_block(&net.db, &early).context("the rules allow twice their floor")?;
    assert_eq!(default.prune(&net.db), 1, "a node does not keep, or mine, what is below its own floor");

    // The flat floor. The rules take 0.0001; a node at its default takes 0.001, to the base unit.
    let (c, c_bent) = (net.coin(a), net.coin(a));
    let at_rules = pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    validate_tx_for_mempool(&net.db, &at_rules).context("the rules take their own floor")?;
    assert!(refused(&default, &net, &at_rules).contains(&own_floor(DEFAULT_MIN_FEE_TX)), "{}", refused(&default, &net, &at_rules));
    let under = pay(c, DEFAULT_MIN_FEE_TX - 1, AppPayload::None, |t| old_sig(t, A_SK));
    assert!(refused(&default, &net, &under).contains(&own_floor(DEFAULT_MIN_FEE_TX)));
    assert!(asks_less.insert_checked(&net.db, at_rules.clone())?, "a node told to ask no more than the rules");

    // The node's floor comes first: a transaction it would not keep buys no signature check.
    let mut bent = pay(c_bent, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    bent.inputs[0].script_sig[10] ^= 1;
    assert!(refused(&default, &net, &bent).contains("below what this node passes on"), "{}", refused(&default, &net, &bent));
    assert!(!refused(&asks_less, &net, &bent).contains("below what this node passes on"), "at the rules' floor it is the signature that fails");

    // The floor per byte, with two new-form signatures: over 10,000 bytes.
    let (c1, c2) = (net.coin(n), net.coin(m));
    let build = |fee: u64| {
        let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - fee)], AppPayload::None);
        let (s1, s2) = (new_sig(&t, &n_key), new_sig(&t, &m_key));
        t.inputs[0].script_sig = s1;
        t.inputs[1].script_sig = s2;
        t
    };
    let bytes = csd::codec::consensus_bincode().serialized_size(&build(MIN_FEE_TX))?;
    let (rules, node) = (bytes * MIN_FEE_PER_BYTE, bytes * DEFAULT_MIN_FEE_PER_BYTE);
    assert!(rules > MIN_FEE_TX && node > DEFAULT_MIN_FEE_TX);
    let wide = build(rules);
    validate_tx_for_mempool(&net.db, &wide).context("the rules take one base unit a byte")?;
    assert!(refused(&default, &net, &wide).contains(&own_floor(node)), "{}", refused(&default, &net, &wide));
    assert!(refused(&default, &net, &build(node - 1)).contains(&own_floor(node)));
    assert!(default.insert_checked(&net.db, build(node))?, "ten base units a byte");
    assert!(default.insert_checked(&net.db, pay(c, DEFAULT_MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK)))?, "0.001");

    // The node that asks less mines what it holds, and its block is a block like any other.
    assert!(asks_less.insert_checked(&net.db, wide.clone())?);
    let (txs, _ids, fees) = build_template_for_tests(&net.db, &asks_less, [0x99; 20], net.next, 100, 1_000_000)?;
    assert_eq!((txs.len(), fees), (3, MIN_FEE_TX + rules), "the coinbase and both transactions at the rules' floor");
    net.block(vec![at_rules, wide], MIN_FEE_TX + rules).context("a block of transactions at the rules' floor")?;
    Ok(())
}

fn coin_text(c: &OutPoint) -> String {
    format!("{}:{}", hex::encode(c.txid), c.vout)
}
fn tx_from_hex(h: &str) -> Result<Transaction> {
    Ok(csd::codec::consensus_bincode().deserialize(&hex::decode(h)?)?)
}

/// Vector A of the key record file: the key from the 48 bytes 00 .. 2f.
fn key_a() -> Slh {
    slh_keypair_from_seed(&std::array::from_fn(|i| i as u8))
}

/// The kit's scene: a new address, the hash of vector A's key, holding two coins, at H.
fn kit_scene() -> Result<(Net, OutPoint, OutPoint)> {
    let n = hash160_new(&key_a().1);
    let h = 6;
    let mut net = Net::new(h, &[n, n])?;
    net.mine_to(h)?;
    let (c1, c2) = (net.coin(n), net.coin(n));
    Ok((net, c1, c2))
}

/// The node's scene: B, an old address, bound before H to the key of 48 bytes of 01, with one
/// coin left at H.
fn node_scene() -> Result<(Net, Hash20, Slh, OutPoint)> {
    let b = old_addr(B_SK);
    let k1 = slh(1);
    let h = 6;
    let mut net = Net::new(h, &[b, b])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h)?;
    let c = net.coin(b);
    Ok((net, b, k1, c))
}

// A signature made by the kit is accepted by the node. The kit signed this transaction with
// vector A's key: two coins of the key's own new address, one signature and the single byte 2.
#[test]
fn a_transaction_the_kit_signed_is_taken_by_the_node() -> Result<()> {
    let (mut net, c1, c2) = kit_scene()?;
    let file = shared("pq_kit_tx.txt");
    assert_eq!((coin_text(&c1), coin_text(&c2)), (file["coin1"].clone(), file["coin2"].clone()), "the coins the kit was given");
    let tx = tx_from_hex(&file["tx"])?;
    assert_eq!((tx.inputs[0].prevout, tx.inputs[1].prevout), (c1, c2));
    assert_eq!(tx.inputs[0].script_sig.len(), SCRIPTSIG_NEW_BYTES);
    assert_eq!(tx.inputs[1].script_sig, vec![2u8]);
    assert_eq!(&tx.inputs[0].script_sig[1..33], &key_a().1[..], "signed by vector A's key");

    // One changed bit of the kit's signature, and it is no signature.
    let mut bent = tx.clone();
    bent.inputs[0].script_sig[4000] ^= 1;
    let err = validate_tx_for_mempool(&net.db, &bent).expect_err("a bent signature");
    assert!(format!("{err:#}").contains("signature"), "{err:#}");

    validate_tx_for_mempool(&net.db, &tx).context("the kit's transaction, waiting")?;
    assert!(Mempool::new().insert_checked(&net.db, tx.clone())?, "a node at its default takes what the kit pays");
    net.block(vec![tx], SHARED_FEE).context("the kit's transaction, in a block")?;
    Ok(())
}

// The other direction: the transaction in the file was signed by this node's signer, a record
// from an address bound to a new key. The kit's check takes it (kit/test/newform.test.mts); here
// the node takes its own bytes, and names the record's author from the coin.
#[test]
fn the_transaction_the_kit_checks_is_one_the_node_takes() -> Result<()> {
    let (mut net, b, k1, c) = node_scene()?;
    let file = shared("pq_node_tx.txt");
    assert_eq!(file["address"], hex::encode(b));
    assert_eq!(file["commitment"], hex::encode(key_commitment(&k1.1)));
    assert_eq!(file["coin"], coin_text(&c), "the coin the node's transaction spends");
    let tx = tx_from_hex(&file["tx"])?;
    assert_eq!(tx.inputs[0].prevout, c);
    validate_tx_for_mempool(&net.db, &tx).context("the node's transaction, waiting")?;
    let id = txid(&tx);
    net.block(vec![tx], SHARED_FEE)?;
    assert_eq!(get_proposal(&net.db, &id)?.context("the record")?.proposer, b, "the author is the coin's owner");
    Ok(())
}

// Writes what the two files are made from. The kit's file is made by the kit from the two coins
// printed here; the node's file is printed whole (its signature mixes in randomness, so every run
// prints another valid one).
//   cargo test --locked --features test-bypass --test pq_rules print_what_is_shared -- --ignored --nocapture
#[test]
#[ignore]
fn print_what_is_shared_with_the_kit() -> Result<()> {
    let (_net, c1, c2) = kit_scene()?;
    println!("KIT coin1 {}", coin_text(&c1));
    println!("KIT coin2 {}", coin_text(&c2));
    let (_net, b, k1, c) = node_scene()?;
    let tx = pay(c, SHARED_FEE, note("csd.talk", "signed by the node", FAR), |t| new_sig(t, &k1));
    println!("NODE address {}", hex::encode(b));
    println!("NODE commitment {}", hex::encode(key_commitment(&k1.1)));
    println!("NODE coin {}", coin_text(&c));
    println!("NODE tx {}", hex::encode(csd::codec::consensus_bincode().serialize(&tx)?));
    Ok(())
}

// The node's own wallet (`csd wallet`), through the code its commands run: a key record made with
// an old key before H, then from H a spend, a change of key and a spend again with the keys the
// address is bound to, and a new address spent by the key it is the hash of. The node takes each.
#[test]
fn what_the_nodes_wallet_signs_the_node_takes() -> Result<()> {
    use csd::cli::wallet::{key_record_tx, Signer};
    let b = old_addr(B_SK);
    let seed = |n: u8| [n; 48];
    let as_key = |n: u8, addr: Option<Hash20>| match addr {
        Some(a) => format!("{}@{}", hex::encode(seed(n)), hex::encode(a)),
        None => hex::encode(seed(n)),
    };
    let own = Signer::parse(&as_key(3, None))?;
    assert_eq!(own.addr(), hash160_new(&slh(3).1));
    let h = 6;
    let mut net = Net::new(h, &[b, b, b, b, own.addr()])?;

    // Before H: B's old key binds B to the first new key, at today's fee.
    let old = Signer::parse(&hex::encode(B_SK))?;
    assert_eq!(old.addr(), b);
    let c = net.coin(b);
    net.block(vec![key_record_tx(&old, &seed(1), &[(c, COIN)], MIN_FEE_PROPOSE, FAR)?], MIN_FEE_PROPOSE)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&slh(1).1)));
    net.mine_to(h)?;

    // From H: B's two coins in one transaction, signed once by the key B is bound to.
    let first = Signer::parse(&as_key(1, Some(b)))?;
    let (c1, c2) = (net.coin(b), net.coin(b));
    let mut two = tx_of(&[c1, c2], &[(b, 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    first.sign(&mut two)?;
    let change = OutPoint { txid: txid(&two), vout: 0 };
    validate_tx_for_mempool(&net.db, &two).context("the wallet's spend, waiting")?;
    net.block(vec![two], MIN_FEE_TX)?;

    // B changes its key with the key it has; the old key of the address can no longer.
    let c = net.coin(b);
    net.refused(vec![key_record_tx(&old, &seed(2), &[(c, COIN)], MIN_FEE_TX, FAR)?], MIN_FEE_TX, "B's old key from H", "its old key signs nothing");
    net.block(vec![key_record_tx(&first, &seed(2), &[(c, COIN)], MIN_FEE_TX, FAR)?], MIN_FEE_TX)?;
    assert_eq!(get_key(&net.db, &b)?, Some(key_commitment(&slh(2).1)));
    let second = Signer::parse(&as_key(2, Some(b)))?;
    let mut spend = tx_of(&[change], &[([0x77; 20], 2 * COIN - 2 * MIN_FEE_TX)], AppPayload::None);
    second.sign(&mut spend)?;
    net.block(vec![spend], MIN_FEE_TX)?;

    // A new address, spent by the key it is the hash of.
    let c = net.coin(own.addr());
    let mut from_new = tx_of(&[c], &[([0x77; 20], COIN - MIN_FEE_TX)], AppPayload::None);
    own.sign(&mut from_new)?;
    net.block(vec![from_new], MIN_FEE_TX)?;
    Ok(())
}

// Who wrote a record, as the node tells a reader in its list of a topic's records. Before H it
// is the address the signing key hashes to. From H it is the owner of the coin: for an address
// bound to a new key, and for two addresses bound to one key, no signature shows which.
#[test]
fn the_node_says_who_wrote_each_record() -> Result<()> {
    let (a, b, d) = (old_addr(A_SK), old_addr(B_SK), old_addr(D_SK));
    let (k1, n_key) = (slh(1), slh(3));
    let n = hash160_new(&n_key.1);
    let h = 7;
    let mut net = Net::new(h, &[a, a, b, b, d, d, n])?;

    // Before H: a record and a vote signed with old keys; B and D both bind to the same key.
    let (ca, cb, cd) = (net.coin(a), net.coin(b), net.coin(d));
    let said = pay(ca, MIN_FEE_PROPOSE, note("csd.talk", "before", FAR), |t| old_sig(t, A_SK));
    let bind_b = pay(cb, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK));
    let bind_d = pay(cd, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, D_SK));
    net.block(vec![said.clone(), bind_b.clone(), bind_d.clone()], 3 * MIN_FEE_PROPOSE)?;
    let ca = net.coin(a);
    let vote = pay(ca, MIN_FEE_ATTEST, AppPayload::Attest { proposal_id: txid(&said), score: 1, confidence: 1 }, |t| old_sig(t, A_SK));
    net.block(vec![vote.clone()], MIN_FEE_ATTEST)?;
    let who = |net: &Net, t: &Transaction| record_author(&net.db, t, &txid(t));
    assert_eq!((who(&net, &said), who(&net, &vote)), (Some(a), Some(a)));
    assert_eq!((who(&net, &bind_b), who(&net, &bind_d)), (Some(b), Some(d)));
    net.mine_to(h)?;

    // From H: B and D write with the one key they share, and a new address with its own.
    let (cb, cd, cn) = (net.coin(b), net.coin(d), net.coin(n));
    let by_b = pay(cb, MIN_FEE_TX, note("csd.talk", "from B", FAR), |t| new_sig(t, &k1));
    let by_d = pay(cd, MIN_FEE_TX, note("csd.talk", "from D", FAR), |t| new_sig(t, &k1));
    let by_n = pay(cn, MIN_FEE_TX, note("csd.talk", "from N", FAR), |t| new_sig(t, &n_key));
    net.block(vec![by_b.clone(), by_d.clone(), by_n.clone()], 3 * MIN_FEE_TX)?;
    assert_eq!(by_b.inputs[0].script_sig[1..33], by_d.inputs[0].script_sig[1..33], "the same key signed both");
    assert_eq!((who(&net, &by_b), who(&net, &by_d), who(&net, &by_n)), (Some(b), Some(d), Some(n)));

    // A payment carries no record, and a record this node has not applied has no author here.
    let plain = pay(OutPoint { txid: [9; 32], vout: 0 }, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK));
    let unseen = pay(OutPoint { txid: [9; 32], vout: 0 }, MIN_FEE_TX, note("csd.talk", "never mined", FAR), |t| old_sig(t, A_SK));
    assert_eq!((who(&net, &plain), who(&net, &unseen)), (None, None));
    Ok(())
}
