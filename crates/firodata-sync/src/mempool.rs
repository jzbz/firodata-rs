//! In-memory unconfirmed mempool tracker with UTXO fee resolution, InstantSend
//! lock tracking, and lock-free snapshots for the explorer web/API layer.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use firo_rs::primitives::encoding::serialized_size;
use firo_rs::spark::{Params as SparkParams, SpendTransaction, SpendTransactionVersion};
use firo_rs::{Amount, Transaction, TxType, Txid};
use firodata_db::{ChainStore, ScriptKind};
use serde::Serialize;

/// Maximum unconfirmed transactions retained in memory to prevent memory exhaustion.
const MAX_MEMPOOL_TXS: usize = 5_000;
/// Maximum aggregate consensus-serialized bytes retained across all mempool transactions (64 MiB).
const MAX_MEMPOOL_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum inputs accepted on an untrusted P2P mempool transaction before rejecting it.
const MAX_MEMPOOL_TX_INPUTS: usize = 4_096;
/// Maximum consensus-serialized byte size of a single mempool transaction (2 MiB).
const MAX_MEMPOOL_TX_BYTES: usize = 2 * 1024 * 1024;

/// Returns `txid`'s bytes in canonical display order (reversed) so `[u8; 32]` comparison
/// matches lexicographical `txid.to_string()` order without allocating a `String`.
#[inline]
fn rev_txid_bytes(txid: Txid) -> [u8; 32] {
    let mut b = txid.to_bytes();
    b.reverse();
    b
}

/// Lazily initialized default Spark cryptographic parameters (reused across mempool ingestions).
fn spark_params() -> &'static SparkParams {
    static PARAMS: OnceLock<SparkParams> = OnceLock::new();
    PARAMS.get_or_init(SparkParams::default_params)
}

/// Compact summary of one unconfirmed mempool transaction for API/UI/WebSocket views.
#[derive(Debug, Clone, Serialize)]
pub struct MempoolSummary {
    /// Transaction ID (canonical reversed hex string).
    pub txid: String,
    /// Raw serialized byte size.
    pub size: usize,
    /// Transaction type discriminant (`TxType::to_i16()`).
    pub tx_type: i16,
    /// Total transparent input value in satoshis.
    pub total_in_sat: u64,
    /// Total transparent output value in satoshis.
    pub total_out_sat: u64,
    /// Transaction fee in satoshis.
    pub fee_sat: u64,
    /// Number of Spark mint outputs.
    pub spark_mints: u32,
    /// Whether this is a Spark V1/V2 spend.
    pub is_spark_spend: bool,
    /// Whether an InstantSend lock (`ISLOCK`) was observed for this tx.
    pub is_locked: bool,
    /// Unix timestamp (seconds) when first seen.
    pub first_seen: u64,
}

/// Full in-memory unconfirmed transaction entry.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    /// Summary fields.
    pub summary: MempoolSummary,
    /// Full decoded consensus transaction.
    pub tx: Transaction,
}

/// Immutable point-in-time snapshot of the mempool served lock-free to HTTP/WS handlers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MempoolSnapshot {
    /// Number of unconfirmed transactions.
    pub tx_count: usize,
    /// Total byte size of all unconfirmed transactions.
    pub total_bytes: usize,
    /// Sum of fees across all unconfirmed transactions (satoshis).
    pub total_fees_sat: u64,
    /// Number of InstantSend-locked unconfirmed transactions.
    pub islock_count: usize,
    /// Transactions sorted newest-first (`first_seen DESC`).
    pub txs: Vec<MempoolSummary>,
}

struct CachedMempoolSnapshot {
    generation: u64,
    snapshot: Arc<MempoolSnapshot>,
}

struct MempoolInner {
    entries: HashMap<Txid, MempoolEntry>,
    /// Ordered `(Reverse(first_seen), rev_txid_bytes, txid)` index yielding exact
    /// `(first_seen DESC, txid ASC)` snapshot order and O(log N) oldest eviction via `pop_last`.
    order: BTreeSet<(Reverse<u64>, [u8; 32], Txid)>,
    /// Recently observed `ISLOCK` txids (`txid -> first_seen_unix`) kept briefly when `islock`
    /// arrives before `tx`, paired with an ordered `(first_seen, txid)` index for O(log N)
    /// FIFO cap eviction and TTL expiration.
    early_islocks: HashMap<Txid, u64>,
    early_islock_order: BTreeSet<(u64, Txid)>,
    /// Running aggregate serialized byte size across all entries in `entries`.
    total_bytes: usize,
    generation: u64,
}

/// Thread-safe live mempool tracker.
pub struct Mempool {
    inner: RwLock<MempoolInner>,
    generation: AtomicU64,
    snap: ArcSwap<CachedMempoolSnapshot>,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

impl Mempool {
    /// Creates an empty [`Mempool`].
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(MempoolInner {
                entries: HashMap::new(),
                order: BTreeSet::new(),
                early_islocks: HashMap::new(),
                early_islock_order: BTreeSet::new(),
                total_bytes: 0,
                generation: 0,
            }),
            generation: AtomicU64::new(0),
            snap: ArcSwap::from_pointee(CachedMempoolSnapshot {
                generation: 0,
                snapshot: Arc::new(MempoolSnapshot::default()),
            }),
        }
    }

    /// Returns the latest [`MempoolSnapshot`], rebuilding lazily only when mutations have
    /// occurred since the last snapshot build and serving lock-free from `ArcSwap` otherwise.
    pub fn snapshot(&self) -> Arc<MempoolSnapshot> {
        let target_gen = self.generation.load(Ordering::Acquire);
        let cached = self.snap.load();
        if cached.generation == target_gen {
            return Arc::clone(&cached.snapshot);
        }

        let Ok(guard) = self.inner.read() else {
            return Arc::clone(&cached.snapshot);
        };
        let built_gen = guard.generation;
        if cached.generation == built_gen {
            return Arc::clone(&cached.snapshot);
        }

        let mut txs = Vec::with_capacity(guard.order.len());
        let mut total_bytes = 0usize;
        let mut total_fees_sat = 0u64;
        let mut islock_count = 0usize;
        for &(_, _, txid) in &guard.order {
            if let Some(entry) = guard.entries.get(&txid) {
                let s = &entry.summary;
                total_bytes = total_bytes.saturating_add(s.size);
                total_fees_sat = total_fees_sat.saturating_add(s.fee_sat);
                if s.is_locked {
                    islock_count += 1;
                }
                txs.push(s.clone());
            }
        }
        drop(guard);

        let built = Arc::new(MempoolSnapshot {
            tx_count: txs.len(),
            total_bytes,
            total_fees_sat,
            islock_count,
            txs,
        });
        let next = Arc::new(CachedMempoolSnapshot {
            generation: built_gen,
            snapshot: Arc::clone(&built),
        });
        self.snap.rcu(|cur| {
            if cur.generation >= built_gen {
                Arc::clone(cur)
            } else {
                Arc::clone(&next)
            }
        });
        built
    }

    /// Returns `(tx_count, total_bytes)` in O(1) without rebuilding the full [`MempoolSnapshot`].
    pub fn stats(&self) -> (usize, usize) {
        let target_gen = self.generation.load(Ordering::Acquire);
        let cached = self.snap.load();
        if cached.generation == target_gen {
            return (cached.snapshot.tx_count, cached.snapshot.total_bytes);
        }
        self.inner.read().map_or(
            (cached.snapshot.tx_count, cached.snapshot.total_bytes),
            |g| (g.entries.len(), g.total_bytes),
        )
    }

    /// Returns `true` if `txid` is already tracked in the mempool.
    pub fn contains(&self, txid: &Txid) -> bool {
        self.inner
            .read()
            .is_ok_and(|g| g.entries.contains_key(txid))
    }

    /// Filters `txids` under a single read lock, returning only those not currently in mempool.
    pub fn filter_unknown(&self, txids: &[Txid]) -> Vec<Txid> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        txids
            .iter()
            .copied()
            .filter(|id| !guard.entries.contains_key(id))
            .collect()
    }

    /// Looks up a full unconfirmed [`MempoolEntry`] by `txid`.
    pub fn get(&self, txid: &Txid) -> Option<MempoolEntry> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.entries.get(txid).cloned())
    }

    /// Inserts an unconfirmed transaction, resolving transparent input values against
    /// `store` (and parent mempool txs for chained unconfirmed spends).
    ///
    /// Returns `Some(MempoolSummary)` if newly added, or `None` if already present,
    /// confirmed, oversized, or carrying out-of-range consensus amounts.
    pub fn insert_tx(&self, tx: Transaction, store: &ChainStore) -> Option<MempoolSummary> {
        if tx.inputs.is_empty()
            || tx.outputs.is_empty()
            || tx.is_coinbase()
            || tx.inputs.len() > MAX_MEMPOOL_TX_INPUTS
        {
            return None;
        }
        let max_money = Amount::MAX_MONEY.to_sat();
        let mut total_out_sat = 0u64;
        let mut spark_mints = 0u32;
        let mut spark_smints = 0usize;

        for out in &tx.outputs {
            if !out.value.in_money_range() {
                return None;
            }
            total_out_sat = total_out_sat.checked_add(out.value.to_sat())?;
            if total_out_sat > max_money {
                return None;
            }
            match ScriptKind::classify(&out.script_pubkey) {
                ScriptKind::SparkMint => spark_mints = spark_mints.saturating_add(1),
                ScriptKind::SparkSMint => spark_smints += 1,
                _ => {}
            }
        }

        let size = serialized_size(&tx);
        if size > MAX_MEMPOOL_TX_BYTES {
            return None;
        }

        let txid = tx.txid();
        if self.contains(&txid) {
            return None;
        }
        if store.get_tx_loc(&txid).ok().flatten().is_some() {
            return None;
        }

        // Resolve confirmed UTXO inputs in a single `redb` read transaction and decode Spark
        // spend payloads before acquiring the mempool write lock.
        let non_null_outpoints: Vec<(Txid, u32)> = tx
            .inputs
            .iter()
            .filter(|inp| !inp.previous_output.is_null())
            .map(|inp| (inp.previous_output.txid, inp.previous_output.vout))
            .collect();
        let utxo_results = store.get_utxos_batch(&non_null_outpoints).ok()?;

        let mut confirmed_in_sat = 0u64;
        let mut unconfirmed_inputs: Vec<(Txid, u32)> = Vec::new();
        for (outpoint, utxo_opt) in non_null_outpoints.into_iter().zip(utxo_results) {
            if let Some(utxo) = utxo_opt {
                confirmed_in_sat = confirmed_in_sat.saturating_add(utxo.value_sat);
            } else {
                unconfirmed_inputs.push(outpoint);
            }
        }
        if confirmed_in_sat > max_money {
            return None;
        }

        let is_spark_spend = matches!(tx.tx_type, TxType::Spark | TxType::SparkV2);
        let decoded_spark_fee = if is_spark_spend {
            let ver = if tx.tx_type == TxType::SparkV2 {
                SpendTransactionVersion::V2
            } else {
                SpendTransactionVersion::V1
            };
            let mut cursor = tx.extra_payload.as_slice();
            match SpendTransaction::decode_payload(&mut cursor, spark_params(), ver, spark_smints) {
                Ok(s) => {
                    if s.fee > max_money {
                        return None;
                    }
                    Some(s.fee)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        let mut guard = self.inner.write().ok()?;
        if guard.entries.contains_key(&txid) {
            return None;
        }
        // Re-check confirmation status under the write lock so a block commit +
        // `evict_confirmed` racing between the pre-lock check and here cannot leave
        // an already-confirmed transaction pinned in the mempool.
        if store.get_tx_loc(&txid).ok().flatten().is_some() {
            return None;
        }

        let mut total_in_sat = confirmed_in_sat;
        let mut missing_parents: Vec<(Txid, u32)> = Vec::new();
        for (prev_txid, prev_vout) in unconfirmed_inputs {
            if let Some(parent) = guard.entries.get(&prev_txid) {
                if let Some(prev_out) = parent.tx.outputs.get(prev_vout as usize) {
                    total_in_sat = total_in_sat
                        .saturating_add(prev_out.value.to_sat())
                        .min(max_money);
                }
            } else {
                missing_parents.push((prev_txid, prev_vout));
            }
        }
        // If an unconfirmed parent confirmed and was evicted between the pre-lock
        // UTXO lookup and acquiring the write lock, resolve its confirmed output value now.
        if !missing_parents.is_empty()
            && let Ok(rechecked) = store.get_utxos_batch(&missing_parents)
        {
            for utxo in rechecked.into_iter().flatten() {
                total_in_sat = total_in_sat.saturating_add(utxo.value_sat).min(max_money);
            }
        }

        let fee_sat =
            decoded_spark_fee.unwrap_or_else(|| total_in_sat.saturating_sub(total_out_sat));

        let is_locked = if let Some(ts) = guard.early_islocks.remove(&txid) {
            guard.early_islock_order.remove(&(ts, txid));
            true
        } else {
            false
        };
        let first_seen = unix_now();
        let summary = MempoolSummary {
            txid: txid.to_string(),
            size,
            tx_type: tx.tx_type.to_i16(),
            total_in_sat,
            total_out_sat,
            fee_sat,
            spark_mints,
            is_spark_spend,
            is_locked,
            first_seen,
        };

        // Enforce both entry-count and aggregate byte ceilings in O(log N) by evicting oldest
        // entries first.
        while guard.entries.len() >= MAX_MEMPOOL_TXS
            || guard.total_bytes.saturating_add(size) > MAX_MEMPOOL_TOTAL_BYTES
        {
            let Some((_, _, oldest_key)) = guard.order.pop_last() else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&oldest_key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.summary.size);
            }
        }

        guard
            .order
            .insert((Reverse(first_seen), rev_txid_bytes(txid), txid));
        guard.total_bytes = guard.total_bytes.saturating_add(size);
        guard.entries.insert(
            txid,
            MempoolEntry {
                summary: summary.clone(),
                tx,
            },
        );
        self.bump_generation(&mut guard);
        Some(summary)
    }

    /// Marks `txid` as InstantSend-locked (`ISLOCK`). Returns `true` if the tx is in mempool.
    pub fn mark_islock(&self, txid: Txid) -> bool {
        let Ok(mut guard) = self.inner.write() else {
            return false;
        };
        if let Some(entry) = guard.entries.get_mut(&txid) {
            if !entry.summary.is_locked {
                entry.summary.is_locked = true;
                self.bump_generation(&mut guard);
            }
            true
        } else {
            if !guard.early_islocks.contains_key(&txid) {
                while guard.early_islocks.len() >= MAX_MEMPOOL_TXS {
                    let Some((_, oldest_id)) = guard.early_islock_order.pop_first() else {
                        guard.early_islocks.clear();
                        break;
                    };
                    guard.early_islocks.remove(&oldest_id);
                }
                let now = unix_now();
                guard.early_islocks.insert(txid, now);
                guard.early_islock_order.insert((now, txid));
            }
            false
        }
    }

    /// Evicts confirmed transactions after a block is indexed.
    pub fn evict_confirmed(&self, txids: &[Txid]) -> usize {
        if txids.is_empty() {
            return 0;
        }
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let mut removed = 0usize;
        for &txid in txids {
            if let Some(entry) = guard.entries.remove(&txid) {
                guard.total_bytes = guard.total_bytes.saturating_sub(entry.summary.size);
                guard.order.remove(&(
                    Reverse(entry.summary.first_seen),
                    rev_txid_bytes(txid),
                    txid,
                ));
                removed += 1;
            }
            if let Some(ts) = guard.early_islocks.remove(&txid) {
                guard.early_islock_order.remove(&(ts, txid));
            }
        }
        if removed > 0 {
            self.bump_generation(&mut guard);
        }
        removed
    }

    /// Evicts entries (and stale `early_islocks`) older than `max_age_secs`.
    pub fn evict_expired(&self, max_age_secs: u64) -> usize {
        let cutoff = unix_now().saturating_sub(max_age_secs);
        let Ok(mut guard) = self.inner.write() else {
            return 0;
        };
        let mut removed = 0usize;
        while let Some(&(Reverse(ts), _, txid)) = guard.order.last() {
            if ts >= cutoff {
                break;
            }
            guard.order.pop_last();
            if let Some(entry) = guard.entries.remove(&txid) {
                guard.total_bytes = guard.total_bytes.saturating_sub(entry.summary.size);
            }
            removed += 1;
        }
        while let Some(&(ts, txid)) = guard.early_islock_order.first() {
            if ts >= cutoff {
                break;
            }
            guard.early_islock_order.pop_first();
            guard.early_islocks.remove(&txid);
        }
        if removed > 0 {
            self.bump_generation(&mut guard);
        }
        removed
    }

    #[inline]
    fn bump_generation(&self, guard: &mut MempoolInner) {
        guard.generation = guard.generation.wrapping_add(1);
        self.generation.store(guard.generation, Ordering::Release);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo_rs::{Amount, Block, Network, PubkeyHash, ScriptBuf, TransparentAddress};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn mempool_resolves_fees_tracks_islocks_and_evicts_confirmed() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);

        let genesis = Block::genesis(Network::Mainnet);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb_txid = cb.txid();
        let (mr, _) = firo_rs::primitives::block::compute_merkle_root(&[cb_txid]);
        let blk1 = Block {
            header: firo_rs::BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: 1_420_000_000,
                bits: 0x207f_ffff,
                pow: firo_rs::HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let mp = Mempool::new();
        let unconfirmed = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_9998_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let utxid = unconfirmed.txid();

        let sum = mp.insert_tx(unconfirmed, &store).unwrap();
        assert_eq!(sum.fee_sat, 20_000);
        assert!(!sum.is_locked);
        assert_eq!(mp.snapshot().tx_count, 1);

        assert!(mp.mark_islock(utxid));
        assert_eq!(mp.snapshot().islock_count, 1);

        assert_eq!(mp.evict_confirmed(&[utxid]), 1);
        assert_eq!(mp.snapshot().tx_count, 0);
    }

    #[test]
    fn mempool_rejects_excessive_amounts_and_saturates_snapshot_sums() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let mp = Mempool::new();

        // Output value u64::MAX must be rejected before entering mempool.
        let bad_parent = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(u64::MAX), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(mp.insert_tx(bad_parent, &store).is_none());

        // Excessive input count must be rejected before opening DB reads.
        let many_inputs = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: (0..=(MAX_MEMPOOL_TX_INPUTS as u32))
                .map(|i| {
                    TxIn::new(
                        OutPoint::new(Txid::from_bytes([1u8; 32]), i),
                        ScriptBuf::new(),
                    )
                })
                .collect(),
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(mp.insert_tx(many_inputs, &store).is_none());

        // Directly verify saturating snapshot aggregation when fees sum past u64::MAX.
        {
            let mut guard = mp.inner.write().unwrap();
            for seed in [1u8, 2u8] {
                let txid = Txid::from_bytes([seed; 32]);
                let summary = MempoolSummary {
                    txid: txid.to_string(),
                    size: 200,
                    tx_type: 0,
                    total_in_sat: u64::MAX,
                    total_out_sat: 0,
                    fee_sat: u64::MAX,
                    spark_mints: 0,
                    is_spark_spend: false,
                    is_locked: false,
                    first_seen: 1_750_000_000,
                };
                guard.total_bytes = guard.total_bytes.saturating_add(summary.size);
                guard
                    .order
                    .insert((Reverse(summary.first_seen), rev_txid_bytes(txid), txid));
                guard.entries.insert(
                    txid,
                    MempoolEntry {
                        summary,
                        tx: Transaction {
                            version: 2,
                            tx_type: TxType::Normal,
                            inputs: Vec::new(),
                            outputs: Vec::new(),
                            lock_time: u32::from(seed),
                            extra_payload: Vec::new(),
                        },
                    },
                );
            }
            mp.bump_generation(&mut guard);
        }
        let snap = mp.snapshot();
        assert_eq!(snap.tx_count, 2);
        assert_eq!(snap.total_fees_sat, u64::MAX);
        assert!(snap.txs[0].txid < snap.txs[1].txid);
        assert_eq!(mp.stats(), (2, 400));
    }

    #[test]
    fn mempool_stats_tracks_mutations_without_building_snapshot_and_rechecks_confirmed_tx() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x44; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb_txid = cb.txid();
        let (mr, _) = firo_rs::primitives::block::compute_merkle_root(&[cb_txid]);
        let blk1 = Block {
            header: firo_rs::BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: 1_420_000_000,
                bits: 0x207f_ffff,
                pow: firo_rs::HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let mp = Arc::new(Mempool::new());
        let tx_a = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_9998_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx_a_id = tx_a.txid();
        let tx_a_size = serialized_size(&tx_a);

        // `stats()` must reflect the new tx immediately without forcing a snapshot rebuild.
        assert!(mp.insert_tx(tx_a.clone(), &store).is_some());
        assert_eq!(mp.stats(), (1, tx_a_size));
        assert_eq!(
            mp.snap.load().generation,
            0,
            "stats() must not force a full MempoolSnapshot rebuild"
        );

        // Hold the mempool write lock while a concurrent `insert_tx` waits after passing its
        // pre-lock check, then confirm the tx in `store` before releasing the write lock.
        let tx_b = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_9997_0000),
                alice.script_pubkey(),
            )],
            lock_time: 1,
            extra_payload: Vec::new(),
        };
        let tx_b_id = tx_b.txid();
        let mp_worker = Arc::clone(&mp);
        let store_worker = Arc::clone(&store);

        let guard = mp.inner.write().unwrap();
        let handle = std::thread::spawn(move || mp_worker.insert_tx(tx_b, &store_worker));
        // Give the worker a moment to finish pre-lock checks and block on `self.inner.write()`.
        std::thread::sleep(std::time::Duration::from_millis(40));

        // Confirm `tx_b` in block 2 while the write lock is held.
        let mut sig2 = ScriptBuf::new();
        sig2.push_int(2);
        let cb2 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig2)],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx_b_confirm = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_9997_0000),
                alice.script_pubkey(),
            )],
            lock_time: 1,
            extra_payload: Vec::new(),
        };
        let (mr2, _) = firo_rs::primitives::block::compute_merkle_root(&[cb2.txid(), tx_b_id]);
        let blk2 = Block {
            header: firo_rs::BlockHeader {
                version: 2,
                prev_blockhash: blk1.block_hash(),
                merkle_root: mr2,
                time: 1_420_000_150,
                bits: 0x207f_ffff,
                pow: firo_rs::HeaderPow::Legacy { nonce: 2 },
            },
            transactions: vec![cb2, tx_b_confirm],
        };
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
        drop(guard);

        assert!(
            handle.join().unwrap().is_none(),
            "tx confirmed while awaiting mempool write lock must be rejected under the lock"
        );
        assert!(!mp.contains(&tx_b_id));

        assert_eq!(mp.evict_confirmed(&[tx_a_id]), 1);
        assert_eq!(mp.stats(), (0, 0));
    }

    #[test]
    fn mempool_rejects_coinbase_empty_enforces_byte_cap_and_expires_early_islocks() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let mp = Mempool::new();

        // Reject coinbase, empty-input, and empty-output transactions.
        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(mp.insert_tx(coinbase, &store).is_none());

        let no_inputs = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: Vec::new(),
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(mp.insert_tx(no_inputs, &store).is_none());

        let no_outputs = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([1u8; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(mp.insert_tx(no_outputs, &store).is_none());

        // Aggregate 64 MiB byte ceiling evicts oldest entries when exceeded.
        let mut inserted_ids = Vec::new();
        for i in 0u32..36 {
            let big_tx = Transaction {
                version: 2,
                tx_type: TxType::Normal,
                inputs: vec![TxIn::new(
                    OutPoint::new(Txid::from_bytes([2u8; 32]), i),
                    ScriptBuf::from_bytes(vec![0xaa; 1_900_000]),
                )],
                outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
                lock_time: i,
                extra_payload: Vec::new(),
            };
            let id = big_tx.txid();
            assert!(mp.insert_tx(big_tx, &store).is_some());
            inserted_ids.push(id);
        }
        let (count, bytes) = mp.stats();
        assert!(
            bytes <= MAX_MEMPOOL_TOTAL_BYTES,
            "mempool bytes {bytes} exceeded cap {MAX_MEMPOOL_TOTAL_BYTES}"
        );
        assert!(
            count < 36,
            "earlier entries should be evicted under byte cap"
        );
        assert_eq!(
            inserted_ids.iter().filter(|id| mp.contains(id)).count(),
            count
        );
        assert!(mp.contains(inserted_ids.last().unwrap()));

        // `early_islocks` enforces FIFO cap and prunes stale entries in `evict_expired`.
        let stale_id = Txid::from_bytes([0xde; 32]);
        let fresh_id = Txid::from_bytes([0xef; 32]);
        assert!(!mp.mark_islock(stale_id));
        assert!(!mp.mark_islock(fresh_id));
        {
            let mut guard = mp.inner.write().unwrap();
            let old_ts = unix_now().saturating_sub(3600);
            if let Some(prev_ts) = guard.early_islocks.insert(stale_id, old_ts) {
                guard.early_islock_order.remove(&(prev_ts, stale_id));
                guard.early_islock_order.insert((old_ts, stale_id));
            }
        }
        mp.evict_expired(600);
        {
            let guard = mp.inner.read().unwrap();
            assert!(!guard.early_islocks.contains_key(&stale_id));
            assert!(guard.early_islocks.contains_key(&fresh_id));
            assert_eq!(guard.early_islocks.len(), guard.early_islock_order.len());
        }
    }
}
