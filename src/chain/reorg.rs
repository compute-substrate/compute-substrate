// src/chain/reorg.rs
use anyhow::{bail, Context, Result};

use crate::chain::body_fault::{blame_rejection, Blame, BodyDropped};
use crate::chain::failpoints;
use crate::chain::index::{get_hidx, HeaderIndex};
use crate::chain::reorg_journal::{journal_clear, journal_read, journal_write, Phase, ReorgJournal};
use crate::chain::stored_chain::{best_complete, RejectedChains};
use crate::crypto::txid;
use crate::net::mempool::Mempool;
use crate::state::app_state::epoch_of;
use crate::state::db::{
    get_tip, k_bad, k_bad_prefix, k_block, k_meta_keys_gathered, k_undo, set_tip, Stores,
};
use crate::state::utxo::{undo_block, validate_and_apply_block};
use crate::types::{Block, Hash32};
use std::collections::HashSet;

fn hex32(h: &Hash32) -> String {
    format!("0x{}", hex::encode(h))
}

fn fmt_opt32(x: Option<Hash32>) -> String {
    match x {
        Some(h) => hex32(&h),
        None => "None".to_string(),
    }
}


fn hash_lt(a: &Hash32, b: &Hash32) -> bool {
    // Lexicographic byte compare
    a.as_slice() < b.as_slice()
}

fn better_candidate(
    cw_a: u128,
    _h_a: u64,
    hash_a: &Hash32,
    cw_b: u128,
    _h_b: u64,
    hash_b: &Hash32,
) -> bool {
    // true if A is strictly better than B
      // A replaces B ONLY on strictly greater cumulative work.
      // On equal work we KEEP the incumbent (B) -> de-facto first-seen.
      let _ = (hash_a, hash_b);
      cw_a > cw_b
}

fn load_block(db: &Stores, hash: &Hash32) -> Result<Block> {
    let Some(v) = db
        .blocks
        .get(k_block(hash))
        .with_context(|| format!("db.blocks.get({})", hex32(hash)))?
    else {
        bail!("missing block bytes for {}", hex32(hash));
    };

    crate::codec::consensus_bincode()
        .deserialize::<Block>(&v)
        .context("consensus_bincode::deserialize(Block)")
}

fn tip_on_journal_path(t: &Hash32, j: &ReorgJournal) -> bool {
    *t == j.old_tip
        || *t == j.ancestor
        || *t == j.new_tip
        || j.undo_path.iter().any(|h| h == t)
        || j.apply_path.iter().any(|h| h == t)
}

/// Cursor semantics: number of steps already completed (next index).
fn expected_tip_from_journal(db: &Stores, j: &ReorgJournal) -> Result<Hash32> {
    match j.phase {
        Phase::Undo => {
            if j.cursor == 0 {
                Ok(j.old_tip)
            } else {
                let idx = (j.cursor - 1) as usize;
                if idx >= j.undo_path.len() {
                    bail!(
                        "expected_tip_from_journal: undo cursor out of range cursor={} len={}",
                        j.cursor,
                        j.undo_path.len()
                    );
                }
                let bh = j.undo_path[idx];
                let p = parent_of(db, &bh)
                    .with_context(|| format!("expected_tip_from_journal parent_of(undo[{}])", idx))?;
                Ok(p) // when idx==last, this should be ancestor
            }
        }
        Phase::Apply => {
            if j.cursor == 0 {
                Ok(j.ancestor)
            } else {
                let idx = (j.cursor - 1) as usize;
                if idx >= j.apply_path.len() {
                    bail!(
                        "expected_tip_from_journal: apply cursor out of range cursor={} len={}",
                        j.cursor,
                        j.apply_path.len()
                    );
                }
                Ok(j.apply_path[idx])
            }
        }
    }
}

/// Given a durable tip, infer what (phase,cursor) that tip corresponds to within this journal.
/// Returns None if tip is not on the journal path.
fn infer_phase_cursor_from_tip(
    db: &Stores,
    j: &ReorgJournal,
    tip: &Hash32,
) -> Result<Option<(Phase, u64)>> {
    if *tip == j.old_tip {
        return Ok(Some((Phase::Undo, 0)));
    }
    if *tip == j.ancestor {
        return Ok(Some((Phase::Apply, 0)));
    }

    // Undo: after i+1 undos, tip == parent(undo_path[i])
    for (i, bh) in j.undo_path.iter().enumerate() {
        let p = parent_of(db, bh)
            .with_context(|| format!("infer_phase_cursor_from_tip parent_of(undo[{}])", i))?;
        if &p == tip {
            return Ok(Some((Phase::Undo, (i as u64) + 1)));
        }
    }

    // Apply: after i+1 applies, tip == apply_path[i]
    for (i, bh) in j.apply_path.iter().enumerate() {
        if bh == tip {
            return Ok(Some((Phase::Apply, (i as u64) + 1)));
        }
    }

    Ok(None)
}

/// Resume tip choice:
/// Always trust the journal's (phase,cursor) semantics.
/// meta_tip can be ahead/behind due to crash timing; journal is the intent log.
fn choose_resume_tip(db: &Stores, j: &ReorgJournal) -> Result<Hash32> {
    expected_tip_from_journal(db, j)
}

fn header_hash_matches_key(bh: &Hash32, blk: &Block) -> bool {
    let hh = crate::chain::index::header_hash(&blk.header);
    &hh == bh
}

fn header_min_valid(bh: &Hash32, blk: &Block) -> bool {
    if !header_hash_matches_key(bh, blk) {
        return false;
    }
    if !crate::chain::pow::bits_within_pow_limit(blk.header.bits) {
        return false;
    }
    if !crate::chain::pow::pow_ok(bh, blk.header.bits) {
        return false;
    }
    true
}

fn chain_to_tip_safe(db: &Stores, tip: &Hash32) -> Result<Vec<Hash32>> {
    // Try hdr chain first, but only accept it if ALL block bytes exist.
    if let Ok(chain) = chain_to_tip_from_hdr(db, tip) {
        let mut missing = false;
        for bh in &chain {
            if db.blocks.get(k_block(bh))?.is_none() {
                missing = true;
                break;
            }
        }
        if !missing {
            return Ok(chain);
        }
    }

    // Fallback: block-prev chain
    chain_to_tip_from_blocks(db, tip)
}

fn is_missing_undo_err(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}");
    s.contains("missing undo")
}

fn hash_from_block_key(k: &[u8]) -> Option<Hash32> {
    // k_block = b'B' + 32 bytes
    if k.len() == 33 && k[0] == b'B' {
        let mut h = [0u8; 32];
        h.copy_from_slice(&k[1..33]);
        Some(h)
    } else {
        None
    }
}

// ----------------------
// Best tip selection WITHOUT hdr (blocks-only)
// ----------------------

//Iterative. No recursive chain walk
fn best_tip_from_blocks_only(
    db: &Stores,
    rejected: &HashSet<Hash32>,
) -> Result<Option<(Hash32, u64, u128)>> {
    let mut best: Option<(Hash32, u64, u128)> = None;

    for kv in db.blocks.iter() {
        let (k, _v) = kv.context("blocks.iter()")?;
        let Some(start) = hash_from_block_key(&k) else { continue };

        let mut path: Vec<(Hash32, u128)> = Vec::new();
        let mut seen: std::collections::HashSet<Hash32> = std::collections::HashSet::new();

        let mut cur = start;
        let mut valid = true;

        loop {
            if !seen.insert(cur) || rejected.contains(&cur) {
                valid = false;
                break;
            }

            let blk = match load_block(db, &cur) {
                Ok(b) => b,
                Err(_) => {
                    valid = false;
                    break;
                }
            };

            if !header_min_valid(&cur, &blk) {
                valid = false;
                break;
            }

            let my_work = match crate::chain::pow::work_from_bits(blk.header.bits) {
                Ok(w) => w,
                Err(_) => {
                    valid = false;
                    break;
                }
            };

            path.push((cur, my_work));

            if blk.header.prev == [0u8; 32] {
                break;
            }

            cur = blk.header.prev;
        }

        if !valid {
            continue;
        }

        path.reverse();

        let mut height: u64 = 0;
        let mut cw: u128 = 0;

        for (i, (_h, work)) in path.iter().enumerate() {
            height = i as u64;
            cw = cw.saturating_add(*work);
        }

        best = match best {
            None => Some((start, height, cw)),
            Some((bh, bhgt, bcw)) => {
                if better_candidate(cw, height, &start, bcw, bhgt, &bh) {
                    Some((start, height, cw))
                } else {
                    Some((bh, bhgt, bcw))
                }
            }
        };
    }

    Ok(best)
}

/// The highest-work stored block whose header chain has every body stored and passes no excluded
/// block (`chain::stored_chain::best_complete`, down to genesis).
fn best_rebuildable_tip_with_block_bytes(
    db: &Stores,
    on_rejected: &mut RejectedChains,
) -> Result<Option<HeaderIndex>> {
    let mut candidates: Vec<HeaderIndex> = Vec::new();
    for kv in db.blocks.iter() {
        let (k, _v) = kv.context("blocks.iter()")?;
        let Some(h) = hash_from_block_key(&k) else { continue };
        if let Some(hi) = get_hidx(db, &h).ok().flatten() {
            candidates.push(hi);
        }
    }
    best_complete(db, candidates, on_rejected, |hi| Ok(hi.height == 0), |h| {
        can_rebuild_to_tip(db, h).unwrap_or(false)
    })
}

fn must_hidx(db: &Stores, hash: &Hash32) -> Result<HeaderIndex> {
    get_hidx(db, hash)?.ok_or_else(|| anyhow::anyhow!("missing header index for {}", hex32(hash)))
}

#[allow(dead_code)]
fn best_header_tip(db: &Stores) -> Result<Option<HeaderIndex>> {
    let mut best: Option<HeaderIndex> = None;

    for kv in db.hdr.iter() {
        let (_k, v) = kv.context("hdr.iter()")?;
        let hi: HeaderIndex = crate::codec::consensus_bincode()
            .deserialize::<HeaderIndex>(&v)
            .context("decode HeaderIndex in best_header_tip")?;

        best = match best {
            None => Some(hi),
            Some(cur) => {
                if better_candidate(hi.chainwork, hi.height, &hi.hash, cur.chainwork, cur.height, &cur.hash) {
                    Some(hi)
                } else {
                    Some(cur)
                }
            }
        };
    }

    Ok(best)
}
/// `pub(crate)` for `net::node`'s deferred-reorg bookkeeping, a visibility change only.
pub(crate) fn find_ancestor(db: &Stores, mut a: HeaderIndex, mut b: HeaderIndex) -> Result<HeaderIndex> {
    while a.height > b.height {
        a = must_hidx(db, &a.parent)?;
    }
    while b.height > a.height {
        b = must_hidx(db, &b.parent)?;
    }
    while a.hash != b.hash {
        a = must_hidx(db, &a.parent)?;
        b = must_hidx(db, &b.parent)?;
    }
    Ok(a)
}

// IMPORTANT: sled Tree::flush() is not a cross-tree durability fence.
// Use Db::flush() as the single all-trees barrier.
fn flush_state_step(db: &Stores) -> Result<()> {
    db.db.flush().context("db.flush (all trees)")?;
    failpoints::hit("flush_state_step:post");
    Ok(())
}

/// Pre-tip check (NOT a flush):
/// Ensures the block bytes for `bh` exist before allowing meta:tip to point to it.
///
/// NOTE: Durability is provided by the caller's subsequent single flush barrier
/// which now commits: (state + tip + journal) together.
fn pre_tip_fence(db: &Stores, bh: &Hash32) -> Result<()> {
    if db.blocks.get(k_block(bh))?.is_none() {
        bail!("pre_tip_fence: missing block bytes for {}", hex32(bh));
    }
    Ok(())
}

/// Set tip with a presence check, but do NOT flush.
/// Callers decide the correct commit point (often: after journal_write()).
fn set_tip_checked(db: &Stores, h: &Hash32, ctx: &'static str) -> Result<()> {
    pre_tip_fence(db, h).with_context(|| format!("{ctx}: pre_tip_fence"))?;
    set_tip(db, h).with_context(|| format!("{ctx}: set_tip {}", hex32(h)))?;
    Ok(())
}

// Tip helpers
fn tip_is(db: &Stores, h: &Hash32) -> Result<bool> {
    Ok(get_tip(db)?.map(|t| t == *h).unwrap_or(false))
}

fn current_tip(db: &Stores) -> Result<Option<Hash32>> {
    get_tip(db).context("get_tip")
}

// Journal helper (NO FLUSH here anymore)
fn jw(db: &Stores, j: &mut ReorgJournal, ctx: &'static str) -> Result<()> {
    journal_write(db, j).context(ctx)?;
    Ok(())
}

// Bad-block persistence
/// `pub(crate)` for `net::node`'s deferred-reorg bookkeeping, a visibility change only.
pub(crate) fn is_bad(db: &Stores, h: &Hash32) -> Result<bool> {
    Ok(db.meta.get(k_bad(h))?.is_some())
}

fn mark_bad(db: &Stores, h: &Hash32, why: &str) -> Result<()> {
    db.meta.insert(k_bad(h), b"1")?;
    println!("[reorg] marked bad {} ({})", hex32(h), why);
    Ok(())
}

/// Classifies an error returned by `validate_and_apply_block`. Its consensus rejections are
/// `bail!`/`anyhow!` messages and secp256k1 errors; a sled, bincode or io error in the chain was
/// raised by this node's own trees, so the block itself is not at fault
/// (tests/reorg_bad_mark_scope.rs).
fn is_block_fault(e: &anyhow::Error) -> bool {
    !e.chain().any(|c| {
        c.is::<sled::Error>() || c.is::<bincode::Error>() || c.is::<std::io::Error>()
    })
}

/// Context on a rebuild error when `validate_and_apply_block` rejected that block's content.
#[derive(Debug)]
struct RejectedBlock(Hash32);

impl std::fmt::Display for RejectedBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "block {} failed validation", hex32(&self.0))
    }
}

/// Removes every `bad:` mark. The marks are local liveness state derived from the trees a rebuild
/// clears, and the rebuild re-validates every block it replays.
fn clear_bad_marks(db: &Stores) -> Result<usize> {
    let keys = db
        .meta
        .scan_prefix(k_bad_prefix())
        .keys()
        .collect::<sled::Result<Vec<_>>>()?;
    for k in &keys {
        db.meta.remove(k)?;
    }
    Ok(keys.len())
}

// Mempool helpers

fn mempool_remove_mined(mempool: Option<&Mempool>, blk: &Block) {
    let Some(mp) = mempool else { return };

    let removed = mp.remove_mined_block(blk);

    if removed > 0 {
        println!(
            "[mempool] removed {} mined/conflicting txs after block apply (mempool_len={}, spent_outpoints={})",
            removed,
            mp.len(),
            mp.spent_len()
        );
    }
}

fn mempool_restore_disconnected(db: &Stores, mempool: Option<&Mempool>, disconnected: &[Hash32]) {
    let Some(mp) = mempool else { return };

    let mut restored = 0usize;

    // undo_path is [old_tip .. ancestor-child], so reverse it to restore oldest-first
    for bh in disconnected.iter().rev() {
        let Ok(blk) = load_block(db, bh) else {
            continue;
        };

        // skip coinbase (index 0); only normal txs may re-enter mempool
        for tx in blk.txs.iter().skip(1) {
            match mp.insert_checked(db, tx.clone()) {
                Ok(true) => restored += 1,
                Ok(false) => {
                    // already present or conflicts; fine
                }
                Err(_) => {
                    // no longer valid on the new canonical tip; fine
                }
            }
        }
    }

    if restored > 0 {
        println!(
            "[mempool] restored {} txs from disconnected branch (mempool_len={}, spent_outpoints={})",
            restored,
            mp.len(),
            mp.spent_len()
        );
    }
}

fn mempool_prune_if_present(db: &Stores, mempool: Option<&Mempool>) {
    if let Some(mp) = mempool {
        let removed = mp.prune(db);
        if removed > 0 {
            println!(
                "[mempool] pruned {} txs after tip update (mempool_len={}, spent_outpoints={})",
                removed,
                mp.len(),
                mp.spent_len()
            );
        }
    }
}

fn ensure_apply_blocks_present(
    db: &Stores,
    apply_hashes: &[Hash32],
    new_tip: &Hash32,
) -> Result<bool> {
    for bh in apply_hashes {
        if db.blocks.get(k_block(bh))?.is_none() {
            println!(
                "[reorg] deferring reorg to {}: missing block bytes for apply-path block {}",
                hex32(new_tip),
                hex32(bh)
            );
            return Ok(false);
        }
    }
    Ok(true)
}

fn vec_contains(v: &[Hash32], x: &Hash32) -> bool {
    v.iter().any(|h| h == x)
}

fn journal_structurally_plausible(j: &ReorgJournal) -> bool {
    // undo_path should start at old_tip (if any)
    if !j.undo_path.is_empty() && j.undo_path[0] != j.old_tip {
        return false;
    }
    // apply_path should end at new_tip (if any)
    if !j.apply_path.is_empty() {
        if let Some(last) = j.apply_path.last() {
            if *last != j.new_tip {
                return false;
            }
        }
    }
    // cursor must be in-range for its phase
    match j.phase {
        Phase::Undo => j.cursor <= j.undo_path.len() as u64,
        Phase::Apply => j.cursor <= j.apply_path.len() as u64,
    }
}

fn journal_matches_current_tip_state(cur_tip: &Option<Hash32>, j: &ReorgJournal) -> bool {
    let Some(t) = cur_tip else {
        // cold start / crash timing
        return true;
    };

    if *t == j.old_tip || *t == j.ancestor || *t == j.new_tip {
        return true;
    }
    if j.undo_path.iter().any(|h| h == t) {
        return true;
    }
    if j.apply_path.iter().any(|h| h == t) {
        return true;
    }

    false
}

// ----------------------
// Parent resolution (hdr-or-block)
// ----------------------

fn parent_of(db: &Stores, h: &Hash32) -> Result<Hash32> {
    if let Ok(Some(hi)) = get_hidx(db, h) {
        return Ok(hi.parent);
    }
    let blk = load_block(db, h).with_context(|| format!("parent_of load_block {}", hex32(h)))?;
    Ok(blk.header.prev)
}

// Undo idempotence wrapper
fn undo_block_idempotent(db: &Stores, block_hash: &Hash32) -> Result<()> {
    let Some(undo_bytes) = db.undo.get(k_undo(block_hash))? else {
        bail!("missing undo");
    };

    undo_block(db, block_hash).with_context(|| format!("undo_block {}", hex32(block_hash)))?;

    db.undo
        .insert(k_undo(block_hash), undo_bytes)
        .with_context(|| format!("reinsert undo {}", hex32(block_hash)))?;

    Ok(())
}

fn drive_tip_down_to(db: &Stores, target: &Hash32) -> Result<()> {
    loop {
        let tip = match current_tip(db).context("drive_tip_down_to get_tip")? {
            Some(t) => t,
            None => {
                set_tip(db, target).context("drive_tip_down_to set_tip(from None)")?;
                flush_state_step(db).context("drive_tip_down_to flush(set_tip from None)")?;
                return Ok(());
            }
        };

        if tip == *target {
            return Ok(());
        }

        undo_block_idempotent(db, &tip)
            .with_context(|| format!("drive_tip_down_to undo_block_idempotent {}", hex32(&tip)))?;

        let p = parent_of(db, &tip)
            .with_context(|| format!("drive_tip_down_to parent_of(cur_tip {})", hex32(&tip)))?;

        set_tip(db, &p)
            .with_context(|| format!("drive_tip_down_to set_tip(parent of {})", hex32(&tip)))?;
        flush_state_step(db)
            .with_context(|| format!("drive_tip_down_to flush_state_step(set parent of {})", hex32(&tip)))?;
    }
}

// -------- rebuild helpers --------

fn chain_to_tip_from_hdr(db: &Stores, tip: &Hash32) -> Result<Vec<Hash32>> {
    let mut chain: Vec<Hash32> = Vec::new();
    let mut cur = must_hidx(db, tip).context("chain_to_tip_from_hdr must_hidx(tip)")?;
    loop {
        chain.push(cur.hash);
        if cur.height == 0 {
            break;
        }
        cur = must_hidx(db, &cur.parent).with_context(|| {
            format!(
                "chain_to_tip_from_hdr must_hidx(parent of {})",
                hex32(&cur.hash)
            )
        })?;
    }
    chain.reverse();
    Ok(chain)
}

fn chain_to_tip_from_blocks(db: &Stores, tip: &Hash32) -> Result<Vec<Hash32>> {
    let mut chain: Vec<Hash32> = Vec::new();
    let mut cur = *tip;

    loop {
        chain.push(cur);

        let blk =
            load_block(db, &cur).with_context(|| format!("chain_to_tip_from_blocks load {}", hex32(&cur)))?;
        let p = blk.header.prev;

        if p == [0u8; 32] {
            break;
        }
        cur = p;
    }

    chain.reverse();
    Ok(chain)
}

fn can_rebuild_to_tip(db: &Stores, tip: &Hash32) -> Result<bool> {
    if let Ok(chain) = chain_to_tip_from_hdr(db, tip) {
        let mut missing = false;
        for bh in &chain {
            if db.blocks.get(k_block(bh))?.is_none() {
                missing = true;
                break;
            }
        }
        if !missing {
            return Ok(true);
        }
    }

    let chain = chain_to_tip_from_blocks(db, tip)?;
    for bh in &chain {
        if db.blocks.get(k_block(bh))?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn rebuild_state_to_tip(db: &Stores, target_tip: &Hash32, mempool: Option<&Mempool>) -> Result<()> {
    println!(
        "[reorg] recovery fallback: rebuilding state to tip {}",
        hex32(target_tip)
    );

    let chain = chain_to_tip_safe(db, target_tip)
        .with_context(|| format!("rebuild chain_to_tip_safe {}", hex32(target_tip)))?;
    // for anyone watching the log (the app shows it): how many blocks the rebuild will replay
    println!("[reorg] rebuild: replaying {} blocks", chain.len());

    db.utxo.clear().context("rebuild utxo.clear")?;
    db.utxo_meta.clear().context("rebuild utxo_meta.clear")?;
    db.undo.clear().context("rebuild undo.clear")?;
    db.app.clear().context("rebuild app.clear")?;
    // Key records are state like the rest: gathered again from the first block. Left as they
    // were, the replay would meet its own later records: before H an address's first record would
    // find the address bound and write no undo, and from H a block signed with the key an address
    // had at the time would be refused as signed with the wrong one.
    db.keys.clear().context("rebuild keys.clear")?;
    db.meta.remove(k_meta_keys_gathered()).context("rebuild keys marker remove")?;
    let cleared = clear_bad_marks(db).context("rebuild clear bad marks")?;
    println!("[reorg] rebuild: cleared {cleared} bad-block marks");
    flush_state_step(db).context("rebuild flush after clears")?;

    for (i, bh) in chain.iter().enumerate() {
        let blk = load_block(db, bh).with_context(|| format!("rebuild load_block {}", hex32(bh)))?;

        let height = i as u64;

        if let Err(e) = validate_and_apply_block(db, &blk, epoch_of(height), height) {
            let e = e.context(format!("rebuild validate_and_apply_block {}", hex32(bh)));
            return Err(if !is_block_fault(&e) {
                e
            } else if blame_rejection(db, bh, &blk, height)? == Blame::Body {
                e.context(BodyDropped(*bh))
            } else {
                e.context(RejectedBlock(*bh))
            });
        }

        mempool_remove_mined(mempool, &blk);

        // No journal during rebuild. A rebuild starts by clearing the state, so a crash part-way
        // through is undone by the next start's rebuild whatever was written: flushing every block
        // buys nothing, and costs a disk sync per block (minutes on a server, much longer on
        // macOS, where a sync is a full flush to the drive). Flush every REBUILD_FLUSH_EVERY blocks,
        // and once at the end, before the node goes on.
        set_tip_checked(db, bh, "rebuild")?;
        if (i + 1) % REBUILD_FLUSH_EVERY == 0 {
            flush_state_step(db).context("rebuild flush_state_step")?;
        }
    }
    db.meta.insert(k_meta_keys_gathered(), &[1u8]).context("rebuild keys marker")?;
    flush_state_step(db).context("rebuild final flush")?;

    Ok(())
}

const REBUILD_FLUSH_EVERY: usize = 1000;

/// Every block this node holds state for has had its key records gathered. A start that replays
/// the chain makes that true by itself. Two starts do not replay (a journal whose new tip is
/// already the tip, and no chain to rebuild to), and a database written before key records
/// existed would come out of them with state at its tip and no key records: at H this node would
/// then disagree with every other about who is bound. So such a database is replayed once here,
/// and one that cannot be replayed does not start.
fn ensure_keys_gathered(db: &Stores, mempool: Option<&Mempool>) -> Result<()> {
    let gathered = |db: &Stores| -> Result<bool> { Ok(db.meta.get(k_meta_keys_gathered())?.is_some()) };
    if gathered(db)? {
        return Ok(());
    }
    if let Some(t) = get_tip(db).context("keys gathered: get_tip")? {
        // The ordinary start: choose the chain and replay it, which gathers them.
        println!("[reorg] key records not gathered for this database: replaying once");
        recover_journal_less(db, mempool).context("keys gathered: replay")?;
        if !gathered(db)? {
            bail!(
                "this database holds state at tip {} without its key records, and no chain in it \
                 can be replayed: sync again into an empty datadir",
                hex32(&t)
            );
        }
        return Ok(());
    }
    // Nothing applied yet: key records are gathered from the first block on.
    db.meta.insert(k_meta_keys_gathered(), &[1u8]).context("keys marker (empty database)")?;
    flush_state_step(db).context("keys marker flush")
}

fn consider_best_tip(
    best: &mut Option<(Hash32, u64, u128, &'static str)>,
    h: Hash32,
    height: u64,
    cw: u128,
    tag: &'static str,
) {
    *best = match *best {
        None => Some((h, height, cw, tag)),
        Some((bh, bhgt, bcw, btag)) => {
            if better_candidate(cw, height, &h, bcw, bhgt, &bh) {
                Some((h, height, cw, tag))
            } else {
                Some((bh, bhgt, bcw, btag))
            }
        }
    };
}

fn pick_best_rebuildable_tip(
    db: &Stores,
    own_tips: &[(Hash32, &'static str)],
    rejected: &HashSet<Hash32>,
) -> Result<Option<(Hash32, u64, u128, &'static str)>> {
    let mut on_rejected = RejectedChains::new(db, rejected)?;

    let mut best: Option<(Hash32, u64, u128, &'static str)> = None;

    for &(t, tag) in own_tips {
        if !on_rejected.contains(&t)? && can_rebuild_to_tip(db, &t).unwrap_or(false) {
            if let Ok(Some(hi)) = get_hidx(db, &t) {
                consider_best_tip(&mut best, hi.hash, hi.height, hi.chainwork, tag);
            }
        }
    }

    if let Some(hi) = best_rebuildable_tip_with_block_bytes(db, &mut on_rejected)? {
        consider_best_tip(&mut best, hi.hash, hi.height, hi.chainwork, "hdr_best_with_block_bytes");
    }

    if best.is_some() {
        return Ok(best);
    }

    if let Some((h, height, cw)) =
        best_tip_from_blocks_only(db, rejected).context("pick_best best_tip_from_blocks_only")?
    {
        if can_rebuild_to_tip(db, &h).unwrap_or(false) {
            consider_best_tip(&mut best, h, height, cw, "blocks_only_best");
        }
    }

    Ok(best)
}

fn recover_journal_less(db: &Stores, mempool: Option<&Mempool>) -> Result<()> {
    recover_journal_less_from(db, mempool, &[], HashSet::new())
}

/// Journal-less recovery. `own_tips` are tips this node held before recovery moved meta:tip and
/// stay candidates beside it; `rejected` holds blocks a caller already found invalid.
fn recover_journal_less_from(
    db: &Stores,
    mempool: Option<&Mempool>,
    own_tips: &[(Hash32, &'static str)],
    mut rejected: HashSet<Hash32>,
) -> Result<()> {
    eprintln!("[reorg] ENTER journal-less recovery branch");
    println!("[reorg] recovery(journal-less): selecting canonical tip");

    let meta_tip = get_tip(db).ok().flatten();
    println!("[reorg] journal-less: meta_tip={}", fmt_opt32(meta_tip));
    let mut candidates = own_tips.to_vec();
    candidates.extend(meta_tip.map(|t| (t, "meta_tip")));

    // `rejected` collects blocks whose content failed validation; chains through them are skipped.
    loop {
        let picked = pick_best_rebuildable_tip(db, &candidates, &rejected)
            .context("journal-less pick_best_rebuildable_tip")?;
        let Some((h, height, cw, tag)) = picked else {
            println!("[reorg] journal-less: no rebuildable candidate tip found");
            break;
        };
        println!(
            "[reorg] journal-less: selected {} tip={} (h={}, w={})",
            tag,
            hex32(&h),
            height,
            cw
        );

        match rebuild_state_to_tip(db, &h, mempool) {
            Ok(()) => {
                flush_state_step(db).ok();
                break;
            }
            Err(e) => {
                if e.downcast_ref::<BodyDropped>().is_some() {
                    // The body is gone, so no chain through it is rebuildable now.
                    println!("[reorg] journal-less: {e:#}; selecting again");
                    continue;
                }
                let bad = e.downcast_ref::<RejectedBlock>().map(|r| r.0);
                // A block rejected twice means the selection did not exclude it: stop, do not loop.
                if !bad.is_some_and(|b| rejected.insert(b)) {
                    return Err(e.context(format!("journal-less rebuild_state_to_tip({tag})")));
                }
                println!("[reorg] journal-less: {e:#}; selecting again without that block");
            }
        }
    }

    mempool_prune_if_present(db, mempool);
    Ok(())
}

// ----------------------
// Crash recovery
// ----------------------

pub fn recover_if_needed(db: &Stores, mempool: Option<&Mempool>) -> Result<()> {
    recover_state(db, mempool)?;
    ensure_keys_gathered(db, mempool)
}

fn recover_state(db: &Stores, mempool: Option<&Mempool>) -> Result<()> {
    eprintln!("[reorg] ENTER recover_if_needed");

    let j_opt = journal_read(db).context("journal_read")?;

// ------------------------------
// JOURNAL-PRESENT RECOVERY
// ------------------------------
if let Some(mut j) = j_opt {
    eprintln!("[reorg] ENTER journal-present recovery branch");

// Before trusting the journal, ensure it doesn't force us onto a worse chain than current fork-choice.
// If fork-choice prefers a different tip, discard the journal and do journal-less recovery.
{
    // Best candidate from hdr index (chainwork-based)
    let best_hi = best_header_tip(db).ok().flatten();

    // Journal's new tip index (if present)
    let j_new_hi = get_hidx(db, &j.new_tip).ok().flatten();

    if let (Some(best), Some(jn)) = (best_hi, j_new_hi) {
        // If best tip is strictly better than journal's intended new_tip, don't honor journal.
        if better_candidate(best.chainwork, best.height, &best.hash, jn.chainwork, jn.height, &jn.hash)
            && best.hash != j.new_tip
        {
            println!(
                "[reorg] recovery: fork-choice prefers tip {} (h={}, w={}) over journal new_tip {} (h={}, w={}); discarding journal",
                hex32(&best.hash), best.height, best.chainwork,
                hex32(&j.new_tip), jn.height, jn.chainwork
            );

            // Journal is stale/wrong relative to fork-choice; clear it and rebuild canonically.
            journal_clear(db).ok();
            flush_state_step(db).ok();
            return recover_journal_less(db, mempool);
        }
    }
}

// 0) Structural sanity. If corrupt, clear journal and rebuild to durable meta_tip (do NOT fork-choice).
if !journal_structurally_plausible(&j) {
    println!("[reorg] recovery: journal corrupted; clearing and rebuilding to durable meta_tip");

    // Capture durable tip BEFORE clearing.
    let mt = get_tip(db).context("recover get_tip(meta_tip)")?;

    journal_clear(db).ok();
    flush_state_step(db).ok();

    if let Some(t) = mt {
        if can_rebuild_to_tip(db, &t).unwrap_or(false) {
            rebuild_state_to_tip(db, &t, mempool)
                .context("recover: rebuild to durable meta_tip after journal corruption")?;
            flush_state_step(db).ok();
        } else {
            println!(
                "[reorg] recovery: meta_tip {} not rebuildable after journal corruption; falling through to journal-less",
                hex32(&t)
            );
        }

mempool_prune_if_present(db, mempool);
return recover_journal_less(db, mempool);

    }

    // meta_tip=None (true cold start) -> fall through to journal-less recovery
} else {
        // 1) ALIGNMENT CHECK:
        // The durable meta_tip must correspond to the journal's (phase,cursor) semantics.
        // If not, the journal is unsafe to replay -> clear and fall through to journal-less.
        let meta_tip_opt = get_tip(db).context("recover get_tip(meta_tip)")?;

        let mut aligned = true;

        if let Some(mt) = meta_tip_opt {
            if let Some((ph, cur)) = infer_phase_cursor_from_tip(db, &j, &mt)? {
                if ph != j.phase || cur != j.cursor {
                    aligned = false;
                    println!(
                        "[reorg] recovery: journal disagrees with durable tip {}; clearing journal (journal phase={:?} cursor={}, inferred phase={:?} cursor={})",
                        hex32(&mt),
                        j.phase,
                        j.cursor,
                        ph,
                        cur
                    );
                }
            } else {
                aligned = false;
                println!(
                    "[reorg] recovery: durable tip {} not on journal path; clearing journal",
                    hex32(&mt)
                );
            }
        } else {
            aligned = false;
            println!("[reorg] recovery: meta_tip=None with journal present; clearing journal");
        }

if !aligned {
    println!("[reorg] recovery: journal unsafe; clearing and rebuilding to durable meta_tip");

    // Capture durable tip BEFORE clearing.
    let mt = meta_tip_opt;

    journal_clear(db).ok();
    flush_state_step(db).ok();

    if let Some(t) = mt {
        if can_rebuild_to_tip(db, &t).unwrap_or(false) {
            rebuild_state_to_tip(db, &t, mempool)
                .context("recover: rebuild to durable meta_tip after journal misalignment")?;
            flush_state_step(db).ok();
        } else {
            println!(
                "[reorg] recovery: meta_tip {} not rebuildable after journal misalignment; falling through to journal-less",
                hex32(&t)
            );
        }

mempool_prune_if_present(db, mempool);
return recover_journal_less(db, mempool);

    }

    // meta_tip=None (true cold start) -> fall through to journal-less recovery
} else {
    // ------------------------------
    // ALIGNED: continue with journal replay logic
    // ------------------------------

            // 2) If already at new_tip, clear stale journal
            if tip_is(db, &j.new_tip).context("recover tip_is(new_tip)")? {
                println!(
                    "[reorg] recovery: tip already at new_tip {}; clearing stale journal",
                    hex32(&j.new_tip)
                );
                journal_clear(db).context("recover journal_clear(stale)")?;
                flush_state_step(db).context("recover flush after journal_clear(stale)")?;
                mempool_prune_if_present(db, mempool);
                return Ok(());
            }

            // 3) Rebuild to expected tip implied by (phase,cursor)
            let resume_tip = expected_tip_from_journal(db, &j).context("expected_tip_from_journal")?;
            println!(
                "[reorg] recovery(journal): resume_tip={} (phase={:?} cursor={})",
                hex32(&resume_tip),
                j.phase,
                j.cursor
            );

            if can_rebuild_to_tip(db, &resume_tip).context("recover can_rebuild_to_tip(resume_tip)")? {
                rebuild_state_to_tip(db, &resume_tip, mempool)
                    .context("recover rebuild_state_to_tip(resume_tip)")?;
            } else if can_rebuild_to_tip(db, &j.ancestor).unwrap_or(false) {
                rebuild_state_to_tip(db, &j.ancestor, mempool)
                    .context("recover rebuild_state_to_tip(ancestor fallback)")?;
                j.phase = Phase::Apply;
                j.cursor = 0;
                jw(db, &mut j, "recover journal_write(force_apply_at_ancestor)")?;
                flush_state_step(db).context("recover flush(force_apply_at_ancestor)")?;
            } else if can_rebuild_to_tip(db, &j.old_tip).unwrap_or(false) {
                rebuild_state_to_tip(db, &j.old_tip, mempool)
                    .context("recover rebuild_state_to_tip(old_tip fallback)")?;
                j.phase = Phase::Undo;
                j.cursor = 0;
                jw(db, &mut j, "recover journal_write(force_undo_at_old_tip)")?;
                flush_state_step(db).context("recover flush(force_undo_at_old_tip)")?;
            } else {
                println!(
                    "[reorg] recovery(journal): cannot rebuild to resume/ancestor/old_tip; clearing journal and falling back"
                );
                journal_clear(db).ok();
                flush_state_step(db).ok();
                mempool_prune_if_present(db, mempool);
                // fall through to journal-less recovery
            }



            // --- UNDO remainder ---
            if matches!(j.phase, Phase::Undo) {
                for i in (j.cursor as usize)..j.undo_path.len() {
                    let bh = j.undo_path[i];

                    if !tip_is(db, &bh)? {
                        if can_rebuild_to_tip(db, &bh).unwrap_or(false) {
                            rebuild_state_to_tip(db, &bh, mempool)
                                .with_context(|| format!("recover rebuild to undo bh {}", hex32(&bh)))?;
                        } else {
                            bail!("recover undo: cannot rebuild to undo bh {}", hex32(&bh));
                        }
                    }

                    undo_block_idempotent(db, &bh)
                        .with_context(|| format!("recover undo_block_idempotent {}", hex32(&bh)))?;

                    let p = parent_of(db, &bh)
                        .with_context(|| format!("recover undo parent_of {}", hex32(&bh)))?;

                    set_tip(db, &p).with_context(|| format!("recover set_tip(parent of {})", hex32(&bh)))?;

                    j.cursor = (i as u64) + 1;
                    jw(db, &mut j, "recover journal_write(progress_undo)")?;

                    flush_state_step(db).context("recover flush_state_step(undo + journal)")?;
                }

                if !tip_is(db, &j.ancestor)? {
                    set_tip(db, &j.ancestor).context("recover set_tip(ancestor after undo)")?;
                    flush_state_step(db).context("recover flush_state_step(set ancestor)")?;
                }

                j.phase = Phase::Apply;
                j.cursor = 0;
                jw(db, &mut j, "recover journal_write(start_apply)")?;
                flush_state_step(db).context("recover flush(start_apply)")?;
            }

            // --- APPLY remainder ---
            if !ensure_apply_blocks_present(db, &j.apply_path, &j.new_tip)? {
                // An apply-path body is gone (dropped by chain::body_fault, or lost): the fork
                // cannot complete now. Recover the heaviest complete chain, the journal's old tip a
                // candidate, rather than staying at the ancestor; sync fetches the body later.
                println!(
                    "[reorg] recovery: missing block bytes for apply path; discarding the journal (tip={})",
                    fmt_opt32(get_tip(db).ok().flatten())
                );
                journal_clear(db).context("recover journal_clear(missing apply body)")?;
                flush_state_step(db).context("recover flush(journal_clear missing apply body)")?;
                return recover_journal_less_from(db, mempool, &[(j.old_tip, "journal_old_tip")], HashSet::new());
            }

            for i in (j.cursor as usize)..j.apply_path.len() {
                let bh = j.apply_path[i];

                if tip_is(db, &bh)? {
                    j.cursor = (i as u64) + 1;
                    jw(db, &mut j, "recover journal_write(skip_apply)")?;
                    flush_state_step(db).context("recover flush(skip_apply)")?;
                    continue;
                }

                let blk = load_block(db, &bh).with_context(|| format!("recover load_block {}", hex32(&bh)))?;
                let height = if let Ok(Some(hi)) = get_hidx(db, &bh) {
                    hi.height
                } else {
                    (chain_to_tip_from_blocks(db, &bh)?.len().saturating_sub(1)) as u64
                };

                if let Err(e) = validate_and_apply_block(db, &blk, epoch_of(height), height) {
                    let e = e.context(format!("recover validate_and_apply_block {}", hex32(&bh)));
                    if !is_block_fault(&e) {
                        return Err(e);
                    }
                    // The journal's target chain does not validate: recover as a boot without
                    // a journal would, skipping this block when the rejection holds for its hash.
                    let mut rejected = HashSet::new();
                    if blame_rejection(db, &bh, &blk, height)? == Blame::Block {
                        rejected.insert(bh);
                    }
                    println!("[reorg] recovery(journal): {e:#}; discarding the journal");
                    journal_clear(db).context("recover journal_clear(rejected apply)")?;
                    flush_state_step(db).context("recover flush(journal_clear rejected apply)")?;
                    return recover_journal_less_from(db, mempool, &[(j.old_tip, "journal_old_tip")], rejected);
                }

                mempool_remove_mined(mempool, &blk);

                set_tip_checked(db, &bh, "recover apply")?;

                j.cursor = (i as u64) + 1;
                jw(db, &mut j, "recover journal_write(progress_apply)")?;

                flush_state_step(db).context("recover flush_state_step(apply + journal)")?;
            }

            if !tip_is(db, &j.new_tip)? {
                set_tip_checked(db, &j.new_tip, "recover final new_tip")?;
                flush_state_step(db).context("recover flush(final new_tip)")?;
            }

            journal_clear(db).context("recover journal_clear")?;
            flush_state_step(db).context("recover flush after journal_clear")?;
            mempool_prune_if_present(db, mempool);

            println!("[reorg] recovery success: now tip={}", hex32(&j.new_tip));
            return Ok(());
        }
    }
}

// ------------------------------
// JOURNAL-LESS RECOVERY
// ------------------------------

return recover_journal_less(db, mempool);
}

// ----------------------
// Main reorg
// ----------------------

pub fn maybe_reorg_to(db: &Stores, new_tip: &Hash32, mempool: Option<&Mempool>) -> Result<()> {
    if is_bad(db, new_tip).context("is_bad(new_tip)")? {
        return Ok(());
    }

    // ---------------- Cold-start fix ----------------
    let old_tip = match get_tip(db).context("get_tip")? {
        Some(t) => t,
        None => {
            let new_hi = must_hidx(db, new_tip).context("missing new tip idx (cold-start)")?;

            if new_hi.height != 0 {
                println!(
                    "[reorg] cold-start deferring: new_tip {} is height {}, not 0",
                    hex32(new_tip),
                    new_hi.height
                );
                return Ok(());
            }

            if db.blocks.get(k_block(new_tip))?.is_none() {
                println!(
                    "[reorg] cold-start deferring: missing block bytes for {}",
                    hex32(new_tip)
                );
                return Ok(());
            }

            let blk = load_block(db, new_tip).context("cold-start load genesis block")?;

            validate_and_apply_block(db, &blk, epoch_of(new_hi.height), new_hi.height)
                .context("cold-start validate_and_apply_block")?;

            mempool_remove_mined(mempool, &blk);

            pre_tip_fence(db, new_tip).context("cold-start pre_tip_fence(genesis)")?;
            set_tip(db, new_tip).context("cold-start set_tip(genesis)")?;
            flush_state_step(db).context("cold-start flush_state_step")?;

            mempool_prune_if_present(db, mempool);
            println!("[reorg] cold-start success: tip={}", hex32(new_tip));
            return Ok(());
        }
    };

    if old_tip == *new_tip {
        return Ok(());
    }

    let old_hi = must_hidx(db, &old_tip).context("missing old tip idx")?;
    let new_hi = must_hidx(db, new_tip).context("missing new tip idx")?;

if !better_candidate(
    new_hi.chainwork,
    new_hi.height,
    &new_hi.hash,
    old_hi.chainwork,
    old_hi.height,
    &old_hi.hash,
) {
    return Ok(());
}

    let anc = find_ancestor(db, old_hi.clone(), new_hi.clone()).context("find_ancestor")?;

    let mut undo_path: Vec<Hash32> = vec![];
    let mut cur = old_hi.clone();
    while cur.hash != anc.hash {
        undo_path.push(cur.hash);
        cur = must_hidx(db, &cur.parent)?;
    }

    let mut apply_path: Vec<Hash32> = vec![];
    let mut cur2 = new_hi.clone();
    while cur2.hash != anc.hash {
        apply_path.push(cur2.hash);
        cur2 = must_hidx(db, &cur2.parent)?;
    }
    apply_path.reverse();

    for bh in &apply_path {
        if is_bad(db, bh).with_context(|| format!("is_bad(apply {})", hex32(bh)))? {
            return Ok(());
        }
    }

    if !ensure_apply_blocks_present(db, &apply_path, new_tip)? {
        return Ok(());
    }

    println!(
        "[reorg] candidate: old_tip={} (h={}, w={}) -> new_tip={} (h={}, w={}), anc={} (h={}, w={}), undo={}, apply={}",
        hex32(&old_tip),
        old_hi.height,
        old_hi.chainwork,
        hex32(new_tip),
        new_hi.height,
        new_hi.chainwork,
        hex32(&anc.hash),
        anc.height,
        anc.chainwork,
        undo_path.len(),
        apply_path.len(),
    );

    flush_state_step(db).context("pre-journal flush_state_step")?;

    let mut j = ReorgJournal {
        seq: 0,
        old_tip,
        new_tip: *new_tip,
        ancestor: anc.hash,
        phase: Phase::Undo,
        cursor: 0,
        undo_path: undo_path.clone(),
        apply_path: apply_path.clone(),
    };

    // Journal start is committed with a flush
    jw(db, &mut j, "journal_write(start)")?;
    flush_state_step(db).context("flush(journal start)")?;
    failpoints::hit("reorg:after_journal_start");

    // ----------------------
    // UNDO: state+tip, then journal, then ONE flush
    // ----------------------
    for (i, bh) in undo_path.iter().enumerate() {
        failpoints::hit(&format!("undo:{}:pre", i));

        let hi = must_hidx(db, bh).with_context(|| format!("must_hidx(undo {})", hex32(bh)))?;

        undo_block_idempotent(db, bh).with_context(|| format!("[reorg] undo_block {}", hex32(bh)))?;

        // set tip (no flush yet)
        set_tip(db, &hi.parent)
            .with_context(|| format!("[reorg] set_tip(parent of {})", hex32(bh)))?;

        // journal progress (no flush yet)
        j.cursor = (i as u64) + 1;
        jw(db, &mut j, "journal_write(progress_undo)")?;

        // single durability barrier commits both state+tip+journal
        flush_state_step(db).context("flush_state_step(undo + journal)")?;

        failpoints::hit(&format!("undo:{}:post_journal", i));
    }

// land at ancestor (commit) only if needed
if !tip_is(db, &anc.hash)? {
    set_tip(db, &anc.hash).context("[reorg] set_tip(ancestor)")?;
    flush_state_step(db).context("flush_state_step(set ancestor)")?;
}
failpoints::hit("reorg:at_ancestor_post_flush");
failpoints::hit("reorg:after_undo");

    // transition to apply (journal + flush)
    j.phase = Phase::Apply;
    j.cursor = 0;
    jw(db, &mut j, "journal_write(start_apply)")?;
    flush_state_step(db).context("flush(start_apply)")?;
    failpoints::hit("reorg:after_apply_start");

    let mut applied_new: Vec<Hash32> = Vec::with_capacity(apply_path.len());
    let mut last_applying: Option<Hash32> = None;
    // Only a rejection by validate_and_apply_block that holds for the hash (Blame::Block) marks a
    // block bad; the other steps of the loop read or write this node's own trees.
    let mut block_fault = false;

    // ----------------------
    // APPLY: state, tip, journal, ONE flush
    // ----------------------
    let apply_result: Result<()> = (|| {
for (i, bh) in apply_path.iter().enumerate() {
    failpoints::hit(&format!("apply:{}:pre", i));
    last_applying = Some(*bh);

    let blk =
        load_block(db, bh).with_context(|| format!("[reorg] load_block {}", hex32(bh)))?;
    let hi = must_hidx(db, bh).with_context(|| format!("[reorg] must_hidx {}", hex32(bh)))?;

    if let Err(e) = validate_and_apply_block(db, &blk, epoch_of(hi.height), hi.height) {
        let e = e.context(format!("[reorg] validate_and_apply_block {}", hex32(bh)));
        if !is_block_fault(&e) {
            return Err(e);
        }
        if blame_rejection(db, bh, &blk, hi.height)? == Blame::Body {
            return Err(e.context(BodyDropped(*bh)));
        }
        block_fault = true;
        return Err(e);
    }
    // Recorded before any later step can fail, so the rollback below undoes this block too.
    applied_new.push(*bh);

    mempool_remove_mined(mempool, &blk);

    if i == 0 {
        failpoints::hit("reorg:mid_apply");
    }

    // allow tip to point here (presence check)
    set_tip_checked(db, bh, "apply")?;

            // journal progress
            j.cursor = (i as u64) + 1;
            jw(db, &mut j, "journal_write(progress_apply)")?;

            // single durability barrier commits both
            flush_state_step(db).context("flush_state_step(apply + journal)")?;

            failpoints::hit(&format!("apply:{}:post_journal", i));
        }
        Ok(())
    })();

    if let Err(e) = apply_result {
        println!(
            "[reorg] apply failed at {:?}: {e:#}. Rolling back…",
            last_applying.map(|h| hex32(&h))
        );

        if block_fault {
            if let Some(bad_bh) = last_applying {
                let _ = mark_bad(db, &bad_bh, "apply failed");
                let _ = mark_bad(db, new_tip, "apply path contains invalid block");
            }
        } else {
            println!("[reorg] apply failed on a dropped body or a local storage, codec or tip error; not marking branch bad.");
        }

        // Roll back applied_new (each undo commits with a flush; journal is still "apply" in progress)
        for bh in applied_new.iter().rev() {
            let p = parent_of(db, bh)
                .with_context(|| format!("[reorg] rollback parent_of(applied_new {})", hex32(bh)))?;
            undo_block_idempotent(db, bh)
                .with_context(|| format!("[reorg] rollback undo_block(applied_new {})", hex32(bh)))?;
            set_tip(db, &p)
                .with_context(|| format!("[reorg] rollback set_tip(parent of {})", hex32(bh)))?;
            flush_state_step(db).context("rollback flush_state_step(undo applied_new)")?;
        }

        set_tip(db, &anc.hash).context("[reorg] rollback set_tip(ancestor)")?;
        flush_state_step(db).context("rollback flush_state_step(set ancestor)")?;

        let mut reapply_old = undo_path.clone();
        reapply_old.reverse();

        // Reapply old chain (commit each block)
        for (i, bh) in reapply_old.iter().enumerate() {
            let blk =
                load_block(db, bh).with_context(|| format!("[reorg] rollback load_block(old {})", hex32(bh)))?;
            let hi = must_hidx(db, bh).with_context(|| format!("[reorg] rollback must_hidx(old {})", hex32(bh)))?;

            validate_and_apply_block(db, &blk, epoch_of(hi.height), hi.height)
                .with_context(|| format!("[reorg] rollback validate_and_apply_block(old {})", hex32(bh)))?;

            mempool_remove_mined(mempool, &blk);

            set_tip_checked(db, bh, "rollback reapply_old")?;
            flush_state_step(db).with_context(|| format!("rollback flush_state_step(reapply_old {})", i))?;
        }

if !tip_is(db, &old_tip)? {
    set_tip(db, &old_tip).context("[reorg] rollback final set_tip(old_tip)")?;
    flush_state_step(db).context("rollback flush_state_step(final set old_tip)")?;
}

        mempool_prune_if_present(db, mempool);

        let _ = journal_clear(db);
        let _ = flush_state_step(db);

        return Err(e);
    }

// Finalize: only set final new_tip if not already there, then clear journal
if !tip_is(db, new_tip)? {
    set_tip_checked(db, new_tip, "final new_tip")?;
}
journal_clear(db).context("journal_clear(success)")?;
flush_state_step(db).context("flush(final tip + journal_clear)")?;
failpoints::hit("reorg:after_commit");

let final_tip = get_tip(db).context("get_tip(final)")?.unwrap_or([0u8; 32]);
    if final_tip != *new_tip {
        bail!(
            "[reorg] success but tip mismatch: expected {}, got {}",
            hex32(new_tip),
            hex32(&final_tip)
        );
    }

    println!(
        "[reorg] success: now tip={} (h={}, w={})",
        hex32(new_tip),
        new_hi.height,
        new_hi.chainwork
    );

    mempool_restore_disconnected(db, mempool, &undo_path);
    mempool_prune_if_present(db, mempool);
    Ok(())
}
