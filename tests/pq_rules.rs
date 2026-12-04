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
use csd::chain::mine::{build_template_for_tests, coinbase, coinbase_pq};
use csd::crypto::{
    hash160, hash160_new, key_commitment, sig_tree_root, sighash, sign_slh_digest,
    sign_tx_compact_secp256k1, slh_keypair_from_seed, txid,
};
use csd::net::mempool::Mempool;
use csd::params::{
    block_reward, pq_active, set_pq_activation_height_for_tests, set_sig_workers_for_tests, COIN,
    COINBASE_MATURITY, MAX_BLOCK_INPUTS_PQ,
    HEADER_VERSION_PQ, KEY_RECORD_DOMAIN, KEY_RECORD_URI, MAX_BLOCK_BYTES, MIN_FEE_PROPOSE,
    MIN_FEE_TX,
};
use csd::state::app_state::{epoch_of, get_proposal};
use csd::state::db::{get_utxo_meta, k_block, put_utxo, put_utxo_meta, set_tip, Stores, UtxoMeta};
use csd::state::fingerprint::{fingerprint, keys_root};
use csd::state::keys::get_key;
use csd::state::utxo::{undo_block, validate_and_apply_block, validate_tx_for_mempool};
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
    fn refused(&mut self, txs: Vec<Transaction>, fees: u64, why: &str) {
        let before = self.keys();
        let err = self.block(txs, fees).expect_err(why);
        assert_eq!(before, self.keys(), "a refused block leaves the key state alone ({why}): {err:#}");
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

#[test]
fn before_h_nothing_new_is_valid_and_key_records_are_gathered() -> Result<()> {
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let n_key = slh(3);
    let n = hash160_new(&n_key.1);
    let mut net = Net::new(FAR, &[a, a, a, b, b, b, n])?;
    let (k1, k2) = (slh(1), slh(2));

    // A new-form signature is not a signature before H, on any address.
    let c = net.coin(n);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key))], MIN_FEE_TX, "new form before H");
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
    assert!(validate_tx_for_mempool(&net.db, &first_new).is_err(), "new form two blocks before H");
    net.mine_to(h)?;
    validate_tx_for_mempool(&net.db, &first_new).context("new form waiting for block H")?;
    net.block(vec![first_new], MIN_FEE_TX).context("new form, new address")?;

    // An unbound old address goes on as before.
    let c = net.coin(a);
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX).context("old form, unbound")?;

    // A bound address: its old key signs nothing, another new key is refused, its own is accepted.
    let c = net.coin(b);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, B_SK))], MIN_FEE_TX, "old key on a bound address");
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &other))], MIN_FEE_TX, "another key on a bound address");
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1))], MIN_FEE_TX).context("the bound key")?;

    // A new key that does not hash to the address it spends from.
    let c = net.coin(n);
    net.refused(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &other))], MIN_FEE_TX, "new key of another address");
    net.coins.push((n, c, COIN));

    // One signature per address. Two coins of N: full form then the single byte 2.
    let (c1, c2) = (net.coin(n), net.coin(n));
    let two = |second: &dyn Fn(&Transaction) -> Vec<u8>, first_same: bool| {
        let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
        let full = new_sig(&t, &n_key);
        t.inputs[1].script_sig = second(&t);
        t.inputs[0].script_sig = if first_same { vec![2u8] } else { full };
        t
    };
    net.refused(vec![two(&|t| new_sig(t, &n_key), false)], MIN_FEE_TX, "a second full signature for one address");
    net.refused(vec![two(&|t| new_sig(t, &n_key), true)], MIN_FEE_TX, "the byte 2 before its address's full signature");
    net.refused(vec![two(&|_| vec![3u8], false)], MIN_FEE_TX, "a single byte that is not 2");
    net.block(vec![two(&|_| vec![2u8], false)], MIN_FEE_TX).context("full then the byte 2")?;

    // Old keys repeat their 99 bytes: the byte 2 after an old-form signature is refused.
    let (c1, c2) = (net.coin(a), net.coin(a));
    let mut t = tx_of(&[c1, c2], &[([0x77; 20], 2 * COIN - MIN_FEE_TX)], AppPayload::None);
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    t.inputs[1].script_sig = vec![2u8];
    net.refused(vec![t.clone()], MIN_FEE_TX, "the byte 2 after an old-form signature");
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
    net.refused(vec![t], MIN_FEE_TX, "the byte 2 on another address's input");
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
    net.refused(vec![pay(c, MIN_FEE_TX - 1, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX - 1, "one base unit under the flat minimum");
    net.block(vec![pay(c, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, A_SK))], MIN_FEE_TX)?;

    // The minimum per byte: two new-form signatures make a transaction over 10,000 bytes.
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
    let floor = bytes * 10;
    net.refused(vec![build(floor - 1)], floor - 1, "one base unit under ten a byte");
    net.block(vec![build(floor)], floor)?;

    // A new output under the floor, and a version other than 1.
    let c = net.coin(a);
    let mut t = tx_of(&[c], &[([0x77; 20], COIN - MIN_FEE_TX - 9_999), ([0x78; 20], 9_999)], AppPayload::None);
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    net.refused(vec![t], MIN_FEE_TX, "an output under the floor");
    let mut t = tx_of(&[c], &[([0x77; 20], COIN - MIN_FEE_TX)], AppPayload::None);
    t.version = 2;
    t.inputs[0].script_sig = old_sig(&t, A_SK);
    net.refused(vec![t], MIN_FEE_TX, "a transaction version other than 1");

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
    net.refused(vec![spend()], MIN_FEE_TX, "a reward spent one block early");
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
    net.refused(vec![with_k1.clone(), change.clone(), late_k1.clone()], 3 * MIN_FEE_TX, "the replaced key after the record, in the same block");
    net.refused(vec![with_k2.clone(), change.clone()], 2 * MIN_FEE_TX, "the next key before its record");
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
    net.refused(vec![pay(c2, MIN_FEE_TX, AppPayload::None, |t| old_sig(t, D_SK))], MIN_FEE_TX, "the old key after the address's first record");
    net.block(vec![pay(c2, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k2))], MIN_FEE_TX).context("two addresses, one key")?;

    // From H the key topic holds key records and nothing else.
    let c = net.coin(a);
    net.refused(vec![pay(c, MIN_FEE_TX, key_record(key_commitment(&k1.1), "slh-dsa-sha2-128s "), |t| old_sig(t, A_SK))], MIN_FEE_TX, "a key record with one trailing byte");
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
    let mut no = |app: AppPayload, why: &str| net.refused(vec![pay(c, MIN_FEE_TX, app, |t| old_sig(t, A_SK))], MIN_FEE_TX, why);
    no(note("csd talk", "x", 10), "a space in a topic");
    no(note("csd.t\u{e4}lk", "x", 10), "a letter outside the set in a topic");
    no(note("csd.talk", "line\r\nline", 1_000_000), "a carriage return in the text");
    no(note("csd.talk", "nul\0", 1_000_000), "a NUL in the text");
    no(note("csd.talk", "x", u32::MAX as u64 + 1), "an expiry that does not fit 32 bits");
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
        let no = |why: &str, tweak: &dyn Fn(&mut Vec<Transaction>, &mut u32)| {
            let blk = net.assemble(vec![good.clone()], MIN_FEE_TX, |t, v| tweak(t, v)).unwrap();
            assert!(validate_and_apply_block(&net.db, &blk, epoch_of(height), height).is_err(), "{why}");
        };
        no("a coinbase with the height alone", &|t, _| t[0].inputs[0].script_sig.truncate(8));
        no("a root that is not the block's", &|t, _| t[0].inputs[0].script_sig[20] ^= 1);
        no("another version byte", &|t, _| t[0].inputs[0].script_sig[8] = 2);
        no("another height", &|t, _| t[0].inputs[0].script_sig[0] ^= 1);
        no("a coinbase of 257 bytes", &|t, _| t[0].inputs[0].script_sig.resize(257, 7));
        no("a header of version 1", &|_, v| *v = 1);
        no("a signature the root does not cover", &|t, _| t[1].inputs[0].script_sig[10] ^= 1);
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
    index_header(&net.db, &honest.header, parent.as_ref())?;
    assert!(first_body_fault(&net.db, &copy)?.is_some(), "a copy whose signatures do not give the root");
    assert!(first_body_fault(&net.db, &honest)?.is_none());

    // A block whose own miner committed to a bad signature: the root covers it, so no other copy
    // can do better, and the block is at fault.
    let mut bad_tx = tx;
    bad_tx.inputs[0].script_sig[10] ^= 1;
    let bad = net.assemble(vec![bad_tx], MIN_FEE_TX, |_, _| {})?;
    index_header(&net.db, &bad.header, parent.as_ref())?;
    assert!(validate_and_apply_block(&net.db, &bad, epoch_of(net.next), net.next).is_err());
    assert!(first_body_fault(&net.db, &bad)?.is_none(), "the root covers the bad signature");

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
    let mut net = Net::new(h, &[b, b, b, b])?;
    let c = net.coin(b);
    net.block(vec![pay(c, MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1), KEY_RECORD_URI), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    net.mine_to(h - 1)?;

    // Two blocks before H the old rules still judge a waiting transaction: B's old key, a small fee.
    let pool = Mempool::new();
    let c = net.coin(b);
    assert!(pool.insert_checked(&net.db, pay(c, 1_000, AppPayload::None, |t| old_sig(t, B_SK)))?);
    assert_eq!(pool.prune(&net.db), 0);
    // With the newest block at H minus 1 the next block is H, and the pool drops what H refuses:
    // an old key on a bound address, and a fee under the floor.
    net.mine_to(h)?;
    assert_eq!(pool.prune(&net.db), 1, "the pool at the height");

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
        net.refused(vec![pay(c, MIN_FEE_TX, key_record(key_commitment(&key_a.1), &text), |t| old_sig(t, A_SK))], MIN_FEE_TX, "a wrong text from H");
    }

    // The rule everything rests on. The address is bound to the key of vector A.
    let coin = OutPoint { txid: txid(&binding), vout: 0 };
    let spend = |sign: &dyn Fn(&Transaction) -> Vec<u8>| {
        let mut t = tx_of(&[coin], &[([0x77; 20], 75_000_000 - MIN_FEE_TX)], AppPayload::None);
        t.inputs[0].script_sig = sign(&t);
        t
    };
    net.refused(vec![spend(&|t| old_sig(t, test_sk))], MIN_FEE_TX, "the old form with the test key, which hashes to the address");
    net.refused(vec![spend(&|t| new_sig(t, &key_b))], MIN_FEE_TX, "the new form with the key of vector B");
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
            assert!(validate_and_apply_block(&one.db, &bad, epoch_of(one.next), one.next).is_err(), "{workers} threads");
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
