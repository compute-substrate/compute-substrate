#![cfg(feature = "test-bypass")] // live p2p lane: toy chains and the fault seam need the bypass (cargo test --features test-bypass)
//
// A local network taken through the height the rules change (H), over real connections.
//
//   A  holds the whole chain, on both sides of H
//   B  starts before H and fetches the rest from A
//   C  starts before H and fetches the rest from B alone: every block it gets was received,
//      checked, stored and served again by a node that did not make it
//   D  has not updated: for it no height is set. It fetches from A
//
// The chain carries what the rule change is for: a key record made before H, the three signature
// forms from H, a first key record made at H with an old key, a change of key with a record under
// the replaced key earlier in the same block, a block over 1 MiB that has to cross as one message,
// and from H the new coinbase and header version on every block.
//
// A, B and C end at the same tip with the same state and the same key records. D follows to the
// block before H and stops there. A transaction in the new form then crosses A - B - C, and D,
// which hears it too, does not take it.
//
// H is set for this whole process by the environment (CSD_TEST_PQ_HEIGHT); D's own threads are
// told that no height is set (`params::set_pq_activation_height_for_tests`), which is what a
// node built before the rule change sees.

use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;

use libp2p::Multiaddr;

use csd::chain::index::{get_hidx, header_hash, index_header};
use csd::chain::mine::{coinbase, coinbase_pq};
use csd::crypto::{
    hash160, hash160_new, key_commitment, sig_tree_root, sighash, sign_slh_digest,
    sign_tx_compact_secp256k1, slh_keypair_from_seed, txid,
};
use csd::net::mempool::{Mempool, DEFAULT_MIN_FEE_TX};
use csd::net::node::{spawn_p2p, NetConfig, NetHandle, TestPeerMode};
use csd::net::{GossipTxEvent, MinedHeaderEvent};
use csd::params::{
    block_reward, pq_active, set_pq_activation_height_for_tests, COIN, HEADER_VERSION_PQ,
    KEY_RECORD_DOMAIN, KEY_RECORD_URI, MIN_FEE_PROPOSE, MIN_FEE_TX, MIN_OUTPUT_VALUE,
};
use csd::state::app_state::{epoch_of, get_proposal};
use csd::state::db::{get_tip, k_block, set_tip, Stores};
use csd::state::fingerprint::fingerprint;
use csd::state::keys::get_key;
use csd::state::utxo::validate_and_apply_block;
use csd::types::{AppPayload, Block, Hash20, Hash32, OutPoint, Transaction, TxIn, TxOut};

mod testutil_chain;
use testutil_chain::{build_base_chain_with_miner, make_test_header, open_db};

const H: u64 = 8;
const MINER_SK: [u8; 32] = [21u8; 32];
const A_SK: [u8; 32] = [22u8; 32];
const B_SK: [u8; 32] = [23u8; 32];
const D_SK: [u8; 32] = [24u8; 32];
const FAR: u64 = 10_000_000;
const BASE_BLOCKS: u64 = 4;
const BASE_TIME: u64 = 1_701_700_000;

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
fn old_sig(tx: &Transaction, sk: [u8; 32]) -> Vec<u8> {
    let (sig64, pub33) = sign_tx_compact_secp256k1(tx, sk);
    let mut s = vec![64u8];
    s.extend_from_slice(&sig64);
    s.push(33);
    s.extend_from_slice(&pub33);
    s
}
fn new_sig(tx: &Transaction, key: &Slh) -> Vec<u8> {
    let sig = sign_slh_digest(&sighash(tx), &key.0, true).unwrap();
    let mut s = vec![1u8];
    s.extend_from_slice(&key.1);
    s.extend_from_slice(&sig);
    s
}
/// One coin of 1 unit spent to 77..77 less `fee`, carrying `app`.
fn pay(coin: OutPoint, fee: u64, app: AppPayload, sign: impl Fn(&Transaction) -> Vec<u8>) -> Transaction {
    let mut t = tx_of(&[coin], &[([0x77; 20], COIN - fee)], app);
    t.inputs[0].script_sig = sign(&t);
    t
}
fn key_record(commitment: Hash32) -> AppPayload {
    AppPayload::Propose { domain: KEY_RECORD_DOMAIN.to_string(), payload_hash: commitment, uri: KEY_RECORD_URI.to_string(), expires_epoch: FAR }
}
fn note(text: &str) -> AppPayload {
    AppPayload::Propose { domain: "csd.talk".to_string(), payload_hash: [5u8; 32], uri: text.to_string(), expires_epoch: FAR }
}

/// The chain being built on one node's database, as an honest miner builds it: from H the
/// coinbase carries the signature root and the header the new version.
struct Chain<'a> {
    db: &'a Stores,
    tip: Hash32,
    next: u64,
    hashes: Vec<Hash32>,
}
impl Chain<'_> {
    fn block(&mut self, txs: Vec<Transaction>, fees: u64) -> Result<Hash32> {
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
        let mut header = make_test_header(self.db, self.tip, &all, height)?;
        header.version = version;
        let blk = Block { header, txs: all };
        validate_and_apply_block(self.db, &blk, epoch_of(height), height).with_context(|| format!("block at {height}"))?;
        let bh = header_hash(&blk.header);
        self.db.blocks.insert(k_block(&bh), csd::codec::consensus_bincode().serialize(&blk)?)?;
        let parent = get_hidx(self.db, &self.tip)?;
        index_header(self.db, &blk.header, parent.as_ref())?;
        set_tip(self.db, &bh)?;
        self.tip = bh;
        self.next += 1;
        self.hashes.push(bh);
        Ok(bh)
    }
}

/// What the test asks of the chain A holds.
struct Built {
    genesis: Hash32,
    /// The hash at each height, from 0.
    hashes: Vec<Hash32>,
    /// The block over 1 MiB.
    large: Hash32,
    /// B's record written under the key it replaced later in the same block.
    record_before_change: Hash32,
    /// A coin of the new address N, left unspent for the transaction that is gossiped.
    spare: OutPoint,
}

fn build_chain(db: &Stores) -> Result<Built> {
    let (a, b, d) = (old_addr(A_SK), old_addr(B_SK), old_addr(D_SK));
    let (k1, k2, k3, n_key) = (slh(1), slh(2), slh(3), slh(4));
    let n = hash160_new(&n_key.1);
    let miner = old_addr(MINER_SK);

    let base = build_base_chain_with_miner(db, BASE_BLOCKS, BASE_TIME, miner)?;
    let mut chain = Chain { db, tip: base[3], next: BASE_BLOCKS, hashes: base.clone() };

    // Height 4: coins for everyone, from the reward of block 1.
    let reward1: Block = csd::codec::consensus_bincode().deserialize(&db.blocks.get(k_block(&base[1]))?.context("block 1")?)?;
    let src = OutPoint { txid: txid(&reward1.txs[0]), vout: 0 };
    const WIDE: u64 = 7_000_000; // pays for 512 outputs at the floor, and the fee
    let mut outs: Vec<(Hash20, u64)> = vec![(a, COIN), (b, COIN), (b, COIN), (b, COIN), (b, COIN), (b, COIN), (n, COIN), (n, COIN), (n, COIN)];
    outs.extend((0..80).map(|_| (d, WIDE)));
    let paid: u64 = outs.iter().map(|o| o.1).sum();
    outs.push((miner, reward1.txs[0].outputs[0].value - paid));
    let mut fund = tx_of(&[src], &outs, AppPayload::None);
    fund.inputs[0].script_sig = old_sig(&fund, MINER_SK);
    let fid = txid(&fund);
    let coin = |i: u32| OutPoint { txid: fid, vout: i };
    chain.block(vec![fund], 0)?;

    // Height 5, before H: B binds to K1 with its old key, at today's fee.
    chain.block(vec![pay(coin(1), MIN_FEE_PROPOSE, key_record(key_commitment(&k1.1)), |t| old_sig(t, B_SK))], MIN_FEE_PROPOSE)?;
    chain.block(vec![], 0)?;
    chain.block(vec![], 0)?;
    assert_eq!(chain.next, H);

    // Height 8 = H: A's first key record, made with its old key; B spends with the key it is
    // bound to; the new address N spends with the key it is the hash of.
    chain.block(
        vec![
            pay(coin(0), MIN_FEE_TX, key_record(key_commitment(&k3.1)), |t| old_sig(t, A_SK)),
            pay(coin(2), MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k1)),
            pay(coin(6), MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key)),
        ],
        3 * MIN_FEE_TX,
    )?;

    // Height 9: 80 transactions of 512 outputs each, 1.16 MB. Before the wire change no node
    // could have passed this block to another.
    let wide: Vec<Transaction> = (0..80u32)
        .map(|i| {
            let outs: Vec<(Hash20, u64)> = (0..512).map(|_| ([0x55; 20], MIN_OUTPUT_VALUE)).collect();
            let mut t = tx_of(&[coin(9 + i)], &outs, AppPayload::None);
            t.inputs[0].script_sig = old_sig(&t, D_SK);
            t
        })
        .collect();
    let fees = 80 * (WIDE - 512 * MIN_OUTPUT_VALUE);
    let large = chain.block(wide, fees)?;

    // Height 10: B writes a record under K1, then changes its key to K2 with K1.
    let record = pay(coin(3), MIN_FEE_TX, note("under the key before the change"), |t| new_sig(t, &k1));
    let record_before_change = txid(&record);
    chain.block(
        vec![record, pay(coin(4), MIN_FEE_TX, key_record(key_commitment(&k2.1)), |t| new_sig(t, &k1))],
        2 * MIN_FEE_TX,
    )?;
    // Height 11: B spends with K2, and N writes a record.
    chain.block(
        vec![
            pay(coin(5), MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &k2)),
            pay(coin(7), MIN_FEE_TX, note("from a new address"), |t| new_sig(t, &n_key)),
        ],
        2 * MIN_FEE_TX,
    )?;
    chain.block(vec![], 0)?;

    Ok(Built { genesis: base[0], hashes: chain.hashes, large, record_before_change, spare: coin(8) })
}

struct LiveNode {
    db: Arc<Stores>,
    mp: Arc<Mempool>,
    handle: NetHandle,
    _mined: mpsc::UnboundedSender<MinedHeaderEvent>,
    gossip: mpsc::UnboundedSender<GossipTxEvent>,
    _dir: TempDir,
}

async fn spawn_node(dir: TempDir, db: Stores, genesis_hash: Hash32, bootnodes: Vec<Multiaddr>) -> Result<LiveNode> {
    let db = Arc::new(db);
    let mp = Arc::new(Mempool::new());
    let (mined, mined_rx) = mpsc::unbounded_channel();
    let (gossip, gossip_rx) = mpsc::unbounded_channel();
    let cfg = NetConfig {
        datadir: dir.path().to_string_lossy().to_string(),
        listen: "/ip4/127.0.0.1/tcp/0".parse()?,
        is_bootnode: bootnodes.is_empty(),
        bootnodes,
        genesis_hash,
        test_mode: TestPeerMode::Normal,
    };
    let handle = spawn_p2p(db.clone(), mp.clone(), cfg, mined_rx, gossip_rx, csd::chain::lock::new_chain_lock()).await?;
    Ok(LiveNode { db, mp, handle, _mined: mined, gossip, _dir: dir })
}

async fn dial_addr(node: &LiveNode) -> Result<Multiaddr> {
    for _ in 0..60 {
        if let Some(addr) = node.handle.listen_addr().await {
            return Ok(format!("{}/p2p/{}", addr, node.handle.peer_id).parse()?);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    anyhow::bail!("node did not expose its listen address in time")
}

async fn wait_for(secs: u64, mut done: impl FnMut() -> Result<bool>) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if done()? {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A database that holds the chain up to the block before the funding block: where B, C and D
/// start from.
fn start_db() -> Result<(TempDir, Stores)> {
    let dir = TempDir::new()?;
    let db = open_db(&dir)?;
    build_base_chain_with_miner(&db, BASE_BLOCKS, BASE_TIME, old_addr(MINER_SK))?;
    Ok((dir, db))
}

fn height_of(db: &Stores) -> Result<Option<u64>> {
    let Some(tip) = get_tip(db)? else { return Ok(None) };
    Ok(get_hidx(db, &tip)?.map(|hi| hi.height))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_network_goes_through_the_height() -> Result<()> {
    // Before anything asks for the height: this process is a network of updated nodes.
    std::env::set_var("CSD_TEST_PQ_HEIGHT", H.to_string());
    assert!(pq_active(H) && !pq_active(H - 1));

    let dir_a = TempDir::new()?;
    let db_a = open_db(&dir_a)?;
    let built = build_chain(&db_a)?;
    let tip = *built.hashes.last().unwrap();
    let before_h = built.hashes[(H - 1) as usize];

    let (dir_b, db_b) = start_db()?;
    let (dir_c, db_c) = start_db()?;
    let (dir_d, db_d) = start_db()?;

    let node_a = spawn_node(dir_a, db_a, built.genesis, vec![]).await?;
    let addr_a = dial_addr(&node_a).await?;
    let node_b = spawn_node(dir_b, db_b, built.genesis, vec![addr_a.clone()]).await?;
    let addr_b = dial_addr(&node_b).await?;
    let node_c = spawn_node(dir_c, db_c, built.genesis, vec![addr_b]).await?;

    // D has not updated: every thread that runs it is told that no height is set.
    let rt_d = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(|| set_pq_activation_height_for_tests(Some(u64::MAX)))
        .build()?;
    let genesis = built.genesis;
    let node_d = rt_d.spawn(async move { spawn_node(dir_d, db_d, genesis, vec![addr_a]).await }).await??;

    // B from A, and C from B alone, to the same tip.
    let synced = wait_for(180, || Ok(get_tip(&node_b.db)? == Some(tip) && get_tip(&node_c.db)? == Some(tip))).await?;
    assert!(
        synced,
        "B and C reach A's tip at height {} (B at {:?}, C at {:?})",
        built.hashes.len() - 1,
        height_of(&node_b.db)?,
        height_of(&node_c.db)?
    );

    // The same state and the same key records on all three.
    let (a, b) = (old_addr(A_SK), old_addr(B_SK));
    let state = fingerprint(&node_a.db)?;
    for (name, node) in [("B", &node_b), ("C", &node_c)] {
        assert_eq!(fingerprint(&node.db)?, state, "{name} holds A's state");
        assert_eq!(get_key(&node.db, &b)?, Some(key_commitment(&slh(2).1)), "{name}: B answers to its second key");
        assert_eq!(get_key(&node.db, &a)?, Some(key_commitment(&slh(3).1)), "{name}: A's record made at H with its old key");
        let author = get_proposal(&node.db, &built.record_before_change)?.context("the record")?.proposer;
        assert_eq!(author, b, "{name}: the record under the replaced key is B's");
    }
    // The block over 1 MiB crossed two hops whole.
    let large_a = node_a.db.blocks.get(k_block(&built.large))?.context("A's large block")?;
    let large_c = node_c.db.blocks.get(k_block(&built.large))?.context("C's large block")?;
    assert!(large_a.len() > 1024 * 1024, "the block is over 1 MiB ({} bytes)", large_a.len());
    assert_eq!(large_a, large_c, "and C holds the same bytes");

    // D followed to the block before H, and stays there.
    let followed = wait_for(60, || Ok(get_tip(&node_d.db)? == Some(before_h))).await?;
    assert!(followed, "D follows to height {} (it is at {:?})", H - 1, height_of(&node_d.db)?);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(get_tip(&node_d.db)?, Some(before_h), "a node that has not updated stops before the first block of the new rules");
    assert_eq!(get_key(&node_d.db, &b)?, Some(key_commitment(&slh(1).1)), "D gathered the key record made before H, as today's nodes do");

    // A transaction in the new form crosses A - B - C. D hears it from A and does not take it.
    // The chain above carries transactions that pay the floor of the rules, and every updated
    // node took its blocks. A waiting transaction is another matter: what a node passes on has
    // its own floor, ten times that, and the payment that crosses pays it.
    let n_key = slh(4);
    let cheap = pay(built.spare, MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key));
    let refused = node_a.mp.insert_checked(&node_a.db, cheap).expect_err("below A's own floor");
    assert!(format!("{refused:#}").contains("below what this node passes on"), "{refused:#}");
    let spend = pay(built.spare, DEFAULT_MIN_FEE_TX, AppPayload::None, |t| new_sig(t, &n_key));
    let id = txid(&spend);
    assert!(node_a.mp.insert_checked(&node_a.db, spend.clone())?, "A takes it");
    node_a.gossip.send(GossipTxEvent { tx: spend, insure: true })?;
    let crossed = wait_for(60, || Ok(node_c.mp.contains(&id))).await?;
    assert!(crossed, "the new-form transaction reaches C through B (B has it: {})", node_b.mp.contains(&id));
    assert!(node_b.mp.contains(&id));
    assert!(!node_d.mp.contains(&id), "a node that has not updated does not take the new form");

    rt_d.shutdown_background();
    Ok(())
}
