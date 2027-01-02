//! `chain.redb` blockchain store: headers, sequential block/tx/UTXO/address/Spark/Evo
//! indexing, rolling undo log for reorgs, and lock-free read queries.

use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use firo_rs::evo::{FinalCommitment, SimplifiedMnList};
use firo_rs::primitives::encoding::Decodable;
use firo_rs::spark::{
    Params as SparkParams, SparkNameOperation, SparkNameTxData, SpendTransaction,
    SpendTransactionVersion,
};
use firo_rs::{Block, BlockHash, HeaderPow, Network, Transaction, TxType, Txid};
use redb::{
    Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, ReadableTableMetadata, Table,
    TableDefinition,
};

use crate::blobs::{BlockBlobStore, PreparedBlob};
use crate::error::{DbError, Result};
use crate::types::{
    AddrKey, AddrTotals, BlockMeta, BlockUndo, ChainSummary, DailyStats, HeaderMeta, MnRecord,
    PowEra, QuorumRecord, ScriptKind, SparkEvent, SparkEventKind, SparkNameRecord, SupplyBreakdown,
    TxLoc, UtxoEntry, WealthBracket,
};

/// Rolling number of recent blocks retained in `undo_log` for instant reorg rollback.
pub const MAX_UNDO_DEPTH: u32 = 200;

/// Schema version stored in `meta["schema_version"]`.
const SCHEMA_VERSION: u32 = 3;
const META_KEY_SCHEMA: &str = "schema_version";
const META_KEY_NETWORK: &str = "network";
const META_KEY_SUMMARY: &str = "chain_summary";
const META_KEY_MN_LIST_HASH: &str = "mn_list_hash";

/// Mainnet block height at which Zerocoin mints and spends were permanently disabled
/// (`nDisableZerocoinStartBlock` in Firo Core `src/chainparams.cpp`).
pub const MAINNET_ZEROCOIN_CLOSE_HEIGHT: u32 = 157_000;

/// Zerocoin forge imbalance applied by Firo Core `gettotalsupply` (`-getzerocoinpoolbalance()`):
/// the closed Zerocoin pool holds `-498,397.00000000 FIRO` (`561,324` minted minus `1,059,721`
/// spent), so subtracting the negative pool balance adds `+498,397.00000000 FIRO`.
pub const MAINNET_ZEROCOIN_FORGE_ADJUSTMENT_SAT: i64 = 49_839_700_000_000;

/// Mainnet block height of the CVE-2018-17144 duplicate-input exploit (`getCVE17144amount()`).
pub const MAINNET_CVE_17144_HEIGHT: u32 = 293_526;

/// Coins forged via CVE-2018-17144 at mainnet block 293,526 (`+320,841.99803185 FIRO`).
pub const MAINNET_CVE_17144_ADJUSTMENT_SAT: i64 = 32_084_199_803_185;

/// Mainnet block height of the provably unrecoverable burn transaction
/// `0b53178c1b22bae4c04ef943ee6d6d30f2483327fe9beb54952951592e8ce368`.
pub const MAINNET_BURN_HEIGHT: u32 = 343_318;

/// Provably unrecoverable coins burned at mainnet block 343,318 (`-168,101.68037465 FIRO`).
pub const MAINNET_BURN_ADJUSTMENT_SAT: i64 = -16_810_168_037_465;

/// Computes a single block's net newly minted subsidy in satoshis, excluding transaction fees
/// (`coinbase_value - fees`, matching Firo Core's `AddTotalSupply`).
#[inline]
pub const fn block_minted_sat(coinbase_value_sat: u64, total_fees_sat: u64) -> u64 {
    coinbase_value_sat.saturating_sub(total_fees_sat)
}

/// Computes the full [`SupplyBreakdown`] for `network` at `indexed_height` given cumulative
/// fee-free mined coinbase subsidy `mined_issued_sat`.
#[inline]
pub const fn supply_breakdown(
    network: Network,
    indexed_height: Option<u32>,
    mined_issued_sat: u64,
) -> SupplyBreakdown {
    let (zerocoin_forge_sat, cve_2018_17144_sat, unrecoverable_burn_sat) =
        match (network, indexed_height) {
            (Network::Mainnet, Some(h)) => (
                if h >= MAINNET_ZEROCOIN_CLOSE_HEIGHT {
                    MAINNET_ZEROCOIN_FORGE_ADJUSTMENT_SAT
                } else {
                    0
                },
                if h >= MAINNET_CVE_17144_HEIGHT {
                    MAINNET_CVE_17144_ADJUSTMENT_SAT
                } else {
                    0
                },
                if h >= MAINNET_BURN_HEIGHT {
                    MAINNET_BURN_ADJUSTMENT_SAT
                } else {
                    0
                },
            ),
            _ => (0, 0, 0),
        };
    let net_adjustment_sat = zerocoin_forge_sat + cve_2018_17144_sat + unrecoverable_burn_sat;
    let circulating_supply_sat = if net_adjustment_sat >= 0 {
        mined_issued_sat.saturating_add(net_adjustment_sat as u64)
    } else {
        mined_issued_sat.saturating_sub(net_adjustment_sat.unsigned_abs())
    };
    SupplyBreakdown {
        indexed_height,
        mined_issued_sat,
        zerocoin_forge_sat,
        cve_2018_17144_sat,
        unrecoverable_burn_sat,
        net_adjustment_sat,
        circulating_supply_sat,
    }
}

/// Block height at which Spark Names activated on `network` (matches Firo Core `chainparams.cpp`).
#[inline]
pub const fn spark_names_start_block(network: Network) -> u32 {
    match network {
        Network::Mainnet => 1_104_500,
        Network::Testnet => 174_000,
        Network::Devnet => 3_500,
        Network::Regtest => 2_000,
    }
}

// ── redb table definitions ───────────────────────────────────────────────────

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const HEADERS_BY_HEIGHT: TableDefinition<u32, &[u8]> = TableDefinition::new("headers_by_height");
const HEADER_HEIGHT_BY_HASH: TableDefinition<&[u8], u32> =
    TableDefinition::new("header_height_by_hash");
const BLOCKS_BY_HEIGHT: TableDefinition<u32, &[u8]> = TableDefinition::new("blocks_by_height");
const BLOCK_TXIDS: TableDefinition<u32, &[u8]> = TableDefinition::new("block_txids");
const HEIGHT_BY_HASH: TableDefinition<&[u8], u32> = TableDefinition::new("height_by_hash");
const TX_LOC: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_loc");
type OutPointKey<'a> = (&'a [u8], u32);
const UTXOS: TableDefinition<OutPointKey<'_>, &[u8]> = TableDefinition::new("utxos");
const SPENT_BY: TableDefinition<OutPointKey<'_>, OutPointKey<'_>> =
    TableDefinition::new("spent_by");
const ADDR_SUMMARY: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addr_summary");
const ADDR_BY_BALANCE: TableDefinition<(u64, &[u8]), ()> = TableDefinition::new("addr_by_balance");
const ADDR_TXS: TableDefinition<(&[u8], u32, u32), i64> = TableDefinition::new("addr_txs");
const ADDR_UTXOS: TableDefinition<(&[u8], &[u8], u32), u64> = TableDefinition::new("addr_utxos");
const SPARK_EVENTS: TableDefinition<(u32, u32), &[u8]> = TableDefinition::new("spark_events");
const SPARK_NAMES: TableDefinition<&str, &[u8]> = TableDefinition::new("spark_names");
const MASTERNODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("masternodes");
const LLMQ_QUORUMS: TableDefinition<(u8, &[u8]), &[u8]> = TableDefinition::new("llmq_quorums");
const CHART_DAILY: TableDefinition<u32, &[u8]> = TableDefinition::new("chart_daily");
const UNDO_LOG: TableDefinition<u32, &[u8]> = TableDefinition::new("undo_log");

fn spark_params() -> &'static SparkParams {
    static PARAMS: OnceLock<SparkParams> = OnceLock::new();
    PARAMS.get_or_init(SparkParams::default_params)
}

fn pack_block_txids(txids: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(txids.len().saturating_mul(32));
    for txid in txids {
        out.extend_from_slice(txid);
    }
    out
}

fn unpack_block_txids(bytes: &[u8]) -> Result<Vec<Txid>> {
    let (chunks, remainder) = bytes.as_chunks::<32>();
    if !remainder.is_empty() {
        return Err(DbError::Invariant(format!(
            "corrupt block_txids payload length {} (not a multiple of 32)",
            bytes.len()
        )));
    }
    Ok(chunks.iter().copied().map(Txid::from_bytes).collect())
}

fn txid_at_index(bytes: &[u8], height: u32, tx_index: u32) -> Result<Txid> {
    let start = (tx_index as usize).saturating_mul(32);
    let end = start.saturating_add(32);
    let Some(slice) = bytes.get(start..end) else {
        return Err(DbError::Invariant(format!(
            "tx_index {tx_index} out of bounds for block_txids at height {height} ({} bytes)",
            bytes.len()
        )));
    };
    let arr: [u8; 32] = slice.try_into().expect("32 bytes");
    Ok(Txid::from_bytes(arr))
}

fn encode<T: serde::Serialize>(val: &T) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(val)?)
}

fn encode_into<'a, T: serde::Serialize>(val: &T, buf: &'a mut Vec<u8>) -> Result<&'a [u8]> {
    buf.clear();
    let scratch = std::mem::take(buf);
    *buf = postcard::to_extend(val, scratch)?;
    Ok(buf.as_slice())
}

fn decode<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Pre-validated block with precomputed hashes and compressed blob ready for sequential indexing.
#[derive(Debug, Clone)]
pub struct PreparedBlock {
    /// Canonical chain height of this block.
    pub height: u32,
    /// Decoded consensus block.
    pub block: Block,
    /// Precomputed block header hash (`block.block_hash()`).
    pub block_hash: [u8; 32],
    /// Precomputed transaction IDs in block order (`tx.txid()` for each transaction).
    pub txids: Vec<[u8; 32]>,
    /// Pre-serialized and LZ4-compressed blob ready for [`BlockBlobStore`].
    pub blob: PreparedBlob,
}

impl PreparedBlock {
    /// Computes block/transaction hashes and compresses `block` into a [`PreparedBlock`].
    pub fn from_block(height: u32, block: Block) -> Result<Self> {
        let block_hash = *block.block_hash().as_bytes();
        let txids = block
            .transactions
            .iter()
            .map(|tx| *tx.txid().as_bytes())
            .collect();
        let blob = PreparedBlob::from_block(&block)?;
        Ok(Self {
            height,
            block,
            block_hash,
            txids,
            blob,
        })
    }

    /// Constructs a [`PreparedBlock`] from already-computed hashes and blob without re-hashing.
    pub fn from_parts(
        height: u32,
        block: Block,
        block_hash: [u8; 32],
        txids: Vec<[u8; 32]>,
        blob: PreparedBlob,
    ) -> Self {
        Self {
            height,
            block,
            block_hash,
            txids,
            blob,
        }
    }
}

struct BlockInput<'a> {
    height: u32,
    block: &'a Block,
    block_hash: [u8; 32],
    txids: Cow<'a, [[u8; 32]]>,
    blob: Cow<'a, PreparedBlob>,
}

/// Per-block address balance, UTXO count, and transaction index accumulator.
#[derive(Default)]
struct BlockAddrDelta {
    rec_sat: u64,
    sp_sat: u64,
    created_utxos: u64,
    spent_utxos: u64,
    tx_indices: Vec<u32>,
}

type WealthCache = RwLock<Option<(Option<u32>, [u8; 32], Arc<[WealthBracket; 7]>)>>;

/// Embedded `redb` + LZ4-segment blockchain store.
pub struct ChainStore {
    db: Database,
    blobs: BlockBlobStore,
    network: Network,
    write_gen: AtomicU64,
    quorum_gen: AtomicU64,
    quorum_cache: RwLock<Option<(u64, Arc<[QuorumRecord]>)>>,
    wealth_cache: WealthCache,
    /// Set whenever blocks are appended to `blocks/blkNNNNN.dat` without syncing, so any
    /// subsequent durable `redb` commit syncs blobs before persisting pointers.
    blobs_dirty: AtomicBool,
}

impl ChainStore {
    /// Opens or creates `chain.redb` and `blocks/` inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>, network: Network, cache_bytes: usize) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;

        let db_path = dir.join("chain.redb");
        let (db, _) = crate::open_redb_with_repair_log(&db_path, "chain.redb", cache_bytes, false)?;
        let blobs = BlockBlobStore::open(dir.join("blocks"))?;

        let store = Self {
            db,
            blobs,
            network,
            write_gen: AtomicU64::new(1),
            quorum_gen: AtomicU64::new(1),
            quorum_cache: RwLock::new(None),
            wealth_cache: RwLock::new(None),
            blobs_dirty: AtomicBool::new(false),
        };
        store.init_tables()?;
        store.reconcile_blob_tail()?;
        Ok(store)
    }

    /// Reads [`ChainSummary`] from `data_dir/chain.redb` in strictly read-only mode
    /// without creating files, taking write locks, or reconciling `blocks/` segments.
    pub fn read_status_read_only(
        data_dir: impl AsRef<Path>,
        network: Network,
    ) -> Result<ChainSummary> {
        let db_path = data_dir.as_ref().join("chain.redb");
        let db = ReadOnlyDatabase::open(&db_path)?;
        let txn = db.begin_read()?;
        let meta = txn.open_table(META)?;

        let expected_net = network.network_id();
        if let Some(ver) = meta
            .get(META_KEY_SCHEMA)?
            .map(|v| decode::<u32>(v.value()))
            .transpose()?
        {
            if ver != SCHEMA_VERSION {
                return Err(DbError::Invariant(format!(
                    "unsupported chain.redb schema version {ver} (expected {SCHEMA_VERSION}); remove old data and re-sync"
                )));
            }
            if let Some(stored_net) = meta
                .get(META_KEY_NETWORK)?
                .map(|v| decode::<String>(v.value()))
                .transpose()?
            {
                if stored_net != expected_net {
                    return Err(DbError::Invariant(format!(
                        "chain.redb was initialized for network '{stored_net}', cannot open as '{expected_net}'"
                    )));
                }
            } else {
                let expected_genesis = *network.params().genesis_hash.as_bytes();
                let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT).ok();
                let headers_tbl = txn.open_table(HEADERS_BY_HEIGHT).ok();
                let stored_genesis = if let Some(b0) =
                    blocks_tbl.as_ref().and_then(|t| t.get(0).ok().flatten())
                {
                    Some(decode::<BlockMeta>(b0.value())?.hash)
                } else if let Some(h0) = headers_tbl.as_ref().and_then(|t| t.get(0).ok().flatten())
                {
                    Some(decode::<HeaderMeta>(h0.value())?.hash)
                } else {
                    None
                };
                if let Some(actual) = stored_genesis
                    && actual != expected_genesis
                {
                    return Err(DbError::Invariant(format!(
                        "chain.redb genesis hash does not match network '{expected_net}'"
                    )));
                }
            }
        }

        let summary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode::<ChainSummary>(v.value()))
            .transpose()?
            .unwrap_or_default();
        Ok(summary)
    }

    /// Rewinds `blocks/blkNNNNN.dat` to the exact end offset of the highest committed block
    /// in `blocks_by_height`, reclaiming any unreferenced tail bytes or segments left behind
    /// by an aborted batch commit, crash, or rollback.
    fn reconcile_blob_tail(&self) -> Result<u64> {
        let target = {
            let txn = self.db.begin_read()?;
            let meta_tbl = txn.open_table(META)?;
            let summary: ChainSummary = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            if let Some(tip_h) = summary.indexed_height {
                let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
                let Some(tip_raw) = blocks_tbl.get(tip_h)? else {
                    return Ok(0);
                };
                let tip_meta: BlockMeta = decode(tip_raw.value())?;
                (
                    tip_meta.blob.file_id,
                    crate::blobs::record_end_offset(tip_meta.blob),
                )
            } else {
                (0u32, 0u64)
            }
        };
        let reclaimed = self.blobs.truncate_to(target.0, target.1)?;
        if reclaimed > 0 {
            tracing::info!("reclaimed {reclaimed} orphaned bytes from block segment store");
        }
        Ok(reclaimed)
    }

    /// Syncs the block blob segment file if any prior non-durable block batch wrote unsynced
    /// bytes. Must be called while holding `redb`'s write transaction before a durable `commit()`
    /// so no interleaved `Durability::None` commit can slip in before the flush.
    fn sync_blobs_if_dirty(&self) -> Result<()> {
        if self.blobs_dirty.swap(false, Ordering::AcqRel)
            && let Err(e) = self.blobs.sync()
        {
            self.blobs_dirty.store(true, Ordering::Release);
            return Err(e);
        }
        Ok(())
    }

    /// Returns the number of `BlockBlobStore::sync()` calls performed so far (test helper).
    #[cfg(test)]
    pub(crate) fn blob_sync_count(&self) -> u64 {
        self.blobs.sync_count()
    }

    /// Returns the Firo network this store is configured for.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns a monotonically increasing generation counter bumped after every mutating commit.
    #[inline]
    pub fn write_generation(&self) -> u64 {
        self.write_gen.load(Ordering::Acquire)
    }

    /// Returns a monotonically increasing generation counter bumped after every quorum update.
    #[inline]
    pub fn quorum_generation(&self) -> u64 {
        self.quorum_gen.load(Ordering::Acquire)
    }

    #[inline]
    fn bump_write_gen(&self) {
        self.write_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Ensures every table exists and validates schema/network metadata.
    fn init_tables(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            let headers_tbl = txn.open_table(HEADERS_BY_HEIGHT)?;
            let _ = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let _ = txn.open_table(BLOCK_TXIDS)?;
            let _ = txn.open_table(HEIGHT_BY_HASH)?;
            let _ = txn.open_table(TX_LOC)?;
            let _ = txn.open_table(UTXOS)?;
            let _ = txn.open_table(SPENT_BY)?;
            let _ = txn.open_table(ADDR_SUMMARY)?;
            let _ = txn.open_table(ADDR_BY_BALANCE)?;
            let _ = txn.open_table(ADDR_TXS)?;
            let _ = txn.open_table(ADDR_UTXOS)?;
            let _ = txn.open_table(SPARK_EVENTS)?;
            let _ = txn.open_table(SPARK_NAMES)?;
            let _ = txn.open_table(MASTERNODES)?;
            let _ = txn.open_table(LLMQ_QUORUMS)?;
            let _ = txn.open_table(CHART_DAILY)?;
            let _ = txn.open_table(UNDO_LOG)?;

            let expected_net = self.network.network_id();
            let existing_ver = meta
                .get(META_KEY_SCHEMA)?
                .map(|v| decode::<u32>(v.value()))
                .transpose()?;
            if let Some(ver) = existing_ver {
                if ver != SCHEMA_VERSION {
                    return Err(DbError::Invariant(format!(
                        "unsupported chain.redb schema version {ver} (expected {SCHEMA_VERSION}); remove old data and re-sync"
                    )));
                }
                let existing_net = meta
                    .get(META_KEY_NETWORK)?
                    .map(|v| decode::<String>(v.value()))
                    .transpose()?;
                if let Some(stored_net) = existing_net {
                    if stored_net != expected_net {
                        return Err(DbError::Invariant(format!(
                            "chain.redb was initialized for network '{stored_net}', cannot open as '{expected_net}'"
                        )));
                    }
                } else {
                    let expected_genesis = *self.network.params().genesis_hash.as_bytes();
                    let stored_genesis = if let Some(b0) = blocks_tbl.get(0)? {
                        Some(decode::<BlockMeta>(b0.value())?.hash)
                    } else if let Some(h0) = headers_tbl.get(0)? {
                        Some(decode::<HeaderMeta>(h0.value())?.hash)
                    } else {
                        None
                    };
                    if let Some(actual) = stored_genesis
                        && actual != expected_genesis
                    {
                        return Err(DbError::Invariant(format!(
                            "chain.redb genesis hash does not match network '{expected_net}'"
                        )));
                    }
                    meta.insert(META_KEY_NETWORK, encode(&expected_net)?.as_slice())?;
                }
            } else {
                meta.insert(META_KEY_SCHEMA, encode(&SCHEMA_VERSION)?.as_slice())?;
                meta.insert(META_KEY_NETWORK, encode(&expected_net)?.as_slice())?;
                meta.insert(
                    META_KEY_SUMMARY,
                    encode(&ChainSummary::default())?.as_slice(),
                )?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn debug_set_schema_version(&self, ver: u32) -> Result<()> {
        let wtxn = self.db.begin_write()?;
        {
            let mut meta = wtxn.open_table(META)?;
            meta.insert(META_KEY_SCHEMA, encode(&ver)?.as_slice())?;
        }
        wtxn.commit()?;
        Ok(())
    }

    /// Returns the current [`ChainSummary`].
    pub fn chain_summary(&self) -> Result<ChainSummary> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        match meta.get(META_KEY_SUMMARY)? {
            Some(v) => decode(v.value()),
            None => Ok(ChainSummary::default()),
        }
    }

    // ── Header operations ────────────────────────────────────────────────────

    /// Persists a batch of contiguous headers in a single durable `redb` write transaction.
    pub fn put_headers_batch(&self, headers: &[(u32, HeaderMeta)]) -> Result<()> {
        self.put_headers_batch_with_durability(headers, true)
    }

    /// Persists a batch of contiguous headers in a single `redb` write transaction with
    /// configurable durability.
    ///
    /// When `durable` is `false`, `redb` commits with [`redb::Durability::None`], keeping
    /// the new root in memory until a subsequent durable commit or [`Self::flush_durable`].
    pub fn put_headers_batch_with_durability(
        &self,
        headers: &[(u32, HeaderMeta)],
        durable: bool,
    ) -> Result<()> {
        if headers.is_empty() {
            return Ok(());
        }
        let mut txn = self.db.begin_write()?;
        if !durable {
            txn.set_durability(redb::Durability::None)?;
        }
        {
            let mut by_height = txn.open_table(HEADERS_BY_HEIGHT)?;
            let mut by_hash = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let mut meta = txn.open_table(META)?;

            let mut summary: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();

            let mut scratch = Vec::with_capacity(256);
            let mut by_hash_entries: Vec<(&[u8], u32)> = Vec::with_capacity(headers.len());

            for (height, hdr) in headers {
                by_height.insert(*height, encode_into(hdr, &mut scratch)?)?;
                by_hash_entries.push((hdr.hash.as_slice(), *height));
                if summary.header_height.is_none_or(|cur| *height >= cur) {
                    summary.header_height = Some(*height);
                    summary.header_hash = hdr.hash;
                }
            }

            // Sort secondary hash-index inserts so `redb` walks B-tree leaves sequentially.
            by_hash_entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            for (hash, height) in by_hash_entries {
                by_hash.insert(hash, height)?;
            }

            meta.insert(META_KEY_SUMMARY, encode_into(&summary, &mut scratch)?)?;
        }
        if durable {
            self.sync_blobs_if_dirty()?;
        }
        txn.commit()?;
        self.bump_write_gen();
        Ok(())
    }

    /// Persists all prior [`redb::Durability::None`] transactions to disk via an empty durable
    /// `redb` commit (syncing any pending block blobs first).
    pub fn flush_durable(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        Ok(())
    }

    /// Syncs the block blob segment file and persists all prior [`redb::Durability::None`]
    /// transactions to disk, guaranteeing `chain.redb` never references unflushed blob bytes.
    pub fn flush_durable_with_blobs(&self) -> Result<()> {
        let txn = self.db.begin_write()?;
        self.blobs.sync()?;
        self.blobs_dirty.store(false, Ordering::Release);
        txn.commit()?;
        Ok(())
    }

    /// Removes stored headers strictly above `keep_height` (used when switching to a better fork).
    pub fn truncate_headers_above(&self, keep_height: u32) -> Result<u32> {
        let txn = self.db.begin_write()?;
        let mut removed = 0u32;
        {
            let mut by_height = txn.open_table(HEADERS_BY_HEIGHT)?;
            let mut by_hash = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
            let mut meta = txn.open_table(META)?;

            let mut summary: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();

            if let Some(tip) = summary.header_height {
                for h in (keep_height.saturating_add(1))..=tip {
                    if let Some(val) = by_height.remove(h)? {
                        let hdr: HeaderMeta = decode(val.value())?;
                        by_hash.remove(hdr.hash.as_slice())?;
                        removed += 1;
                    }
                }
                if let Some(new_tip) = by_height.get(keep_height)? {
                    let hdr: HeaderMeta = decode(new_tip.value())?;
                    summary.header_height = Some(keep_height);
                    summary.header_hash = hdr.hash;
                } else {
                    summary.header_height = None;
                    summary.header_hash = [0u8; 32];
                }
                meta.insert(META_KEY_SUMMARY, encode(&summary)?.as_slice())?;
            }
        }
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        if removed > 0 {
            self.bump_write_gen();
        }
        Ok(removed)
    }

    /// Reads header metadata at `height`.
    pub fn get_header(&self, height: u32) -> Result<Option<HeaderMeta>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        table.get(height)?.map(|v| decode(v.value())).transpose()
    }

    /// Returns `(height, hash)` pairs for all stored headers in `start_height..=end_height`
    /// using a single `redb` read transaction.
    pub fn list_header_hashes(
        &self,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<(u32, BlockHash)>> {
        if start_height > end_height {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        let mut out = Vec::with_capacity((end_height - start_height + 1) as usize);
        for item in table.range(start_height..=end_height)? {
            let (k, v) = item?;
            let hdr: HeaderMeta = decode(v.value())?;
            out.push((k.value(), BlockHash::from_bytes(hdr.hash)));
        }
        Ok(out)
    }

    /// Looks up a header height by block hash.
    pub fn get_header_height_by_hash(&self, hash: &BlockHash) -> Result<Option<u32>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(HEADER_HEIGHT_BY_HASH)?;
        Ok(table.get(hash.as_bytes().as_slice())?.map(|v| v.value()))
    }

    /// Builds a Bitcoin/Firo exponential block locator starting from the current header tip
    /// (dense for the last 10 blocks, then exponentially sparser down to genesis).
    pub fn build_header_locator(&self) -> Result<Vec<BlockHash>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let summary: ChainSummary = meta
            .get(META_KEY_SUMMARY)?
            .map(|v| decode(v.value()))
            .transpose()?
            .unwrap_or_default();

        let Some(mut height) = summary.header_height else {
            return Ok(vec![self.network.params().genesis_hash]);
        };

        let table = txn.open_table(HEADERS_BY_HEIGHT)?;
        let mut locator = Vec::with_capacity(32);
        let mut step: u32 = 1;

        loop {
            if let Some(v) = table.get(height)? {
                let hdr: HeaderMeta = decode(v.value())?;
                locator.push(BlockHash::from_bytes(hdr.hash));
            }
            if height == 0 {
                break;
            }
            if locator.len() >= 10 {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }

        let genesis = self.network.params().genesis_hash;
        if locator.last() != Some(&genesis) {
            locator.push(genesis);
        }
        Ok(locator)
    }

    // ── Sequential block indexing ────────────────────────────────────────────

    /// Connects and indexes a contiguous batch of validated blocks starting at
    /// `summary.indexed_height.map_or(0, |h| h + 1)` inside a single durable `redb` transaction.
    pub fn connect_blocks_batch(&self, blocks: &[(u32, &Block)]) -> Result<ChainSummary> {
        if blocks.is_empty() {
            return self.chain_summary();
        }
        let mut inputs = Vec::with_capacity(blocks.len());
        for &(height, block) in blocks {
            let block_hash = *block.block_hash().as_bytes();
            let txids: Vec<[u8; 32]> = block
                .transactions
                .iter()
                .map(|tx| *tx.txid().as_bytes())
                .collect();
            let blob = PreparedBlob::from_block(block)?;
            inputs.push(BlockInput {
                height,
                block,
                block_hash,
                txids: Cow::Owned(txids),
                blob: Cow::Owned(blob),
            });
        }
        let (summary, _) = self.connect_blocks_inner(&inputs, false, true)?;
        Ok(summary)
    }

    /// Connects and indexes a contiguous batch of pre-hashed, pre-compressed [`PreparedBlock`]s
    /// with configurable durability, optionally returning every confirmed [`Txid`] without
    /// re-hashing transactions.
    ///
    /// When `durable` is `false`, neither `blocks/blkNNNNN.dat` nor `chain.redb` is `fsync`ed
    /// for this batch; callers MUST follow up with a durable batch or
    /// [`Self::flush_durable_with_blobs`] before closing the store.
    pub fn connect_prepared_blocks_batch(
        &self,
        blocks: &[PreparedBlock],
        collect_txids: bool,
        durable: bool,
    ) -> Result<(ChainSummary, Vec<Txid>)> {
        if blocks.is_empty() {
            return Ok((self.chain_summary()?, Vec::new()));
        }
        let mut inputs = Vec::with_capacity(blocks.len());
        for pb in blocks {
            if pb.txids.len() != pb.block.transactions.len() {
                return Err(DbError::Invariant(format!(
                    "prepared block {} txid count {} does not match transaction count {}",
                    pb.height,
                    pb.txids.len(),
                    pb.block.transactions.len()
                )));
            }
            inputs.push(BlockInput {
                height: pb.height,
                block: &pb.block,
                block_hash: pb.block_hash,
                txids: Cow::Borrowed(&pb.txids),
                blob: Cow::Borrowed(&pb.blob),
            });
        }
        self.connect_blocks_inner(&inputs, collect_txids, durable)
    }

    fn connect_blocks_inner(
        &self,
        blocks: &[BlockInput<'_>],
        collect_txids: bool,
        durable: bool,
    ) -> Result<(ChainSummary, Vec<Txid>)> {
        // Validate output amounts against consensus MAX_MONEY before touching the blob store.
        let mut total_txs = 0usize;
        for input in blocks {
            total_txs = total_txs.saturating_add(input.block.transactions.len());
            for (tx_idx, tx) in input.block.transactions.iter().enumerate() {
                for (vout, out) in tx.outputs.iter().enumerate() {
                    if !out.value.in_money_range() {
                        return Err(DbError::Invariant(format!(
                            "block {} tx {tx_idx} output {vout} value {} sat exceeds MAX_MONEY",
                            input.height,
                            out.value.to_sat()
                        )));
                    }
                }
            }
        }

        // First append pre-compressed block blobs to disk (and fsync on durable checkpoints)
        // before committing `redb` pointers, so `chain.redb` never references unflushed bytes.
        // If anything fails before `txn.commit()`, rewind `BlockBlobStore` back to its pre-batch
        // cursor so failed retries never leave orphaned bytes in `blocks/blkNNNNN.dat`.
        let (prev_blob_file, prev_blob_offset) = self.blobs.cursor()?;
        let commit_res = (|| -> Result<(ChainSummary, Vec<Txid>)> {
            let blob_refs: Vec<&PreparedBlob> = blocks.iter().map(|b| b.blob.as_ref()).collect();
            let blob_ptrs = self.blobs.append_prepared_refs(&blob_refs)?;
            if durable {
                self.blobs.sync()?;
                self.blobs_dirty.store(false, Ordering::Release);
            } else {
                self.blobs_dirty.store(true, Ordering::Release);
            }

            let mut batch_txids: HashSet<[u8; 32]> = HashSet::with_capacity(total_txs);
            let mut external_utxo_keys: Vec<([u8; 32], u32)> = Vec::with_capacity(total_txs);
            let mut confirmed_txids = if collect_txids {
                Vec::with_capacity(total_txs)
            } else {
                Vec::new()
            };

            for input in blocks {
                for ((tx_idx, tx), &txid_bytes) in input
                    .block
                    .transactions
                    .iter()
                    .enumerate()
                    .zip(input.txids.iter())
                {
                    let is_coinbase = tx_idx == 0 && tx.is_coinbase();
                    if !is_coinbase {
                        for inp in &tx.inputs {
                            if inp.previous_output.is_null() {
                                continue;
                            }
                            let prev_txid = *inp.previous_output.txid.as_bytes();
                            if !batch_txids.contains(&prev_txid) {
                                external_utxo_keys.push((prev_txid, inp.previous_output.vout));
                            }
                        }
                    }
                    batch_txids.insert(txid_bytes);
                    if collect_txids {
                        confirmed_txids.push(Txid::from_bytes(txid_bytes));
                    }
                }
            }
            drop(batch_txids);
            external_utxo_keys.sort_unstable();
            external_utxo_keys.dedup();

            let mut txn = self.db.begin_write()?;
            if !durable {
                txn.set_durability(redb::Durability::None)?;
            }
            let final_summary = {
                let mut meta_tbl = txn.open_table(META)?;
                let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
                let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS)?;
                let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
                let mut tx_loc_tbl = txn.open_table(TX_LOC)?;
                let mut utxos_tbl = txn.open_table(UTXOS)?;
                let mut spent_by_tbl = txn.open_table(SPENT_BY)?;
                let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY)?;
                let mut addr_by_balance_tbl = txn.open_table(ADDR_BY_BALANCE)?;
                let mut addr_txs_tbl = txn.open_table(ADDR_TXS)?;
                let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS)?;
                let mut spark_events_tbl = txn.open_table(SPARK_EVENTS)?;
                let mut spark_names_tbl = txn.open_table(SPARK_NAMES)?;
                let mut chart_daily_tbl = txn.open_table(CHART_DAILY)?;
                let mut undo_tbl = txn.open_table(UNDO_LOG)?;

                let mut summary: ChainSummary = meta_tbl
                    .get(META_KEY_SUMMARY)?
                    .map(|v| decode(v.value()))
                    .transpose()?
                    .unwrap_or_default();

                let mut overlay = BatchOverlay::default();
                overlay.prefetch_utxos(&utxos_tbl, &external_utxo_keys)?;

                for (input, blob_ptr) in blocks.iter().zip(blob_ptrs) {
                    let height = &input.height;
                    let block = input.block;
                    let txids = input.txids.as_ref();

                    let expected = summary.indexed_height.map_or(0, |h| h + 1);
                    if *height != expected {
                        return Err(DbError::Invariant(format!(
                            "non-contiguous block height {height} (expected {expected})"
                        )));
                    }

                    let block_hash_bytes = input.block_hash;
                    let prev_hash_bytes = *block.header.prev_blockhash.as_bytes();
                    if *height > 0 && prev_hash_bytes != summary.indexed_hash {
                        return Err(DbError::Invariant(format!(
                            "block {height} prev_hash does not match indexed tip"
                        )));
                    }

                    let mut block_total_out = 0u64;
                    let mut block_total_fees = 0u64;
                    let mut coinbase_value = 0u64;
                    let mut block_spark_mints = 0u32;
                    let mut block_spark_spends = 0u32;
                    let mut block_spark_minted_sat = 0u64;
                    let mut block_spark_unshielded_sat = 0u64;
                    let mut block_spark_fees_sat = 0u64;
                    let mut block_spark_coins = 0u32;
                    let mut block_spark_tags = 0u32;

                    let mut created_txids = Vec::with_capacity(block.transactions.len());
                    let mut created_utxos = Vec::new();
                    let mut spent_utxos = Vec::new();
                    let mut block_addr_deltas: BTreeMap<AddrKey, BlockAddrDelta> = BTreeMap::new();
                    let mut prev_spark_names: Vec<(String, Option<SparkNameRecord>)> = Vec::new();
                    let mut spark_event_indices: Vec<u32> = Vec::new();

                    for ((tx_idx_usize, tx), &txid_bytes) in
                        block.transactions.iter().enumerate().zip(txids)
                    {
                        let tx_index = tx_idx_usize as u32;
                        created_txids.push(txid_bytes);

                        let is_coinbase = tx_index == 0 && tx.is_coinbase();
                        let mut tx_in_sat = 0u64;
                        let mut tx_out_sat = 0u64;
                        let mut tx_addr_net: BTreeMap<AddrKey, i128> = BTreeMap::new();

                        // 1. Spend transparent inputs against active UTXOs.
                        if !is_coinbase {
                            let tx_spent_start = spent_utxos.len();
                            for (vin_usize, inp) in tx.inputs.iter().enumerate() {
                                if inp.previous_output.is_null() {
                                    continue;
                                }
                                let prev_txid = *inp.previous_output.txid.as_bytes();
                                let prev_vout = inp.previous_output.vout;
                                if let Some(utxo) = overlay.utxos.remove_returning(
                                    (prev_txid, prev_vout),
                                    |&(tx_k, vout_k)| {
                                        utxos_tbl
                                            .get((tx_k.as_slice(), vout_k))?
                                            .map(|v| decode(v.value()))
                                            .transpose()
                                    },
                                )? {
                                    tx_in_sat = tx_in_sat.saturating_add(utxo.value_sat);

                                    overlay.spent_by.insert_fresh(
                                        (prev_txid, prev_vout),
                                        (txid_bytes, vin_usize as u32),
                                    );

                                    if let Some(addr_key) = utxo.addr_key {
                                        overlay
                                            .addr_utxos
                                            .remove_blind((addr_key, prev_txid, prev_vout));
                                        let entry = block_addr_deltas.entry(addr_key).or_default();
                                        entry.sp_sat = entry.sp_sat.saturating_add(utxo.value_sat);
                                        entry.spent_utxos = entry.spent_utxos.saturating_add(1);
                                        let net = tx_addr_net.entry(addr_key).or_insert(0);
                                        *net = net.saturating_sub(i128::from(utxo.value_sat));
                                    }

                                    spent_utxos.push((prev_txid, prev_vout, utxo));
                                } else if prev_txid != [0u8; 32]
                                    && let Some((_, _, dup_utxo)) = spent_utxos[tx_spent_start..]
                                        .iter()
                                        .find(|(t, v, _)| *t == prev_txid && *v == prev_vout)
                                {
                                    // Historical CVE-2018-17144 duplicate inputs within the same
                                    // transaction (mainnet block 293,526): match Firo Core's
                                    // `CCoinsViewCache::GetValueIn(tx)` for fee calculation
                                    // without mutating UTXO/address accounting twice.
                                    tx_in_sat = tx_in_sat.saturating_add(dup_utxo.value_sat);
                                }
                            }
                        }

                        // 2. Create outputs & classify scripts / Spark mints.
                        let mut tx_spark_mint_count = 0u16;
                        let mut tx_spark_minted_sat = 0u64;
                        let mut tx_spark_smint_count = 0u16;
                        let mut tx_non_spark_out_sat = 0u64;

                        for (vout_usize, out) in tx.outputs.iter().enumerate() {
                            let vout = vout_usize as u32;
                            let val_sat = out.value.to_sat();
                            tx_out_sat = tx_out_sat.saturating_add(val_sat);

                            let script_kind = ScriptKind::classify(&out.script_pubkey);
                            match script_kind {
                                ScriptKind::SparkMint => {
                                    tx_spark_mint_count = tx_spark_mint_count.saturating_add(1);
                                    tx_spark_minted_sat =
                                        tx_spark_minted_sat.saturating_add(val_sat);
                                }
                                ScriptKind::SparkSMint => {
                                    tx_spark_smint_count = tx_spark_smint_count.saturating_add(1);
                                }
                                _ => {
                                    tx_non_spark_out_sat =
                                        tx_non_spark_out_sat.saturating_add(val_sat);
                                }
                            }

                            // Skip provably unspendable outputs from the active UTXO table.
                            let is_spendable = !matches!(
                                script_kind,
                                ScriptKind::OpReturn
                                    | ScriptKind::SparkMint
                                    | ScriptKind::SparkSMint
                                    | ScriptKind::ZerocoinMint
                                    | ScriptKind::SigmaMint
                                    | ScriptKind::LelantusMint
                            );

                            let addr_key = AddrKey::from_script(&out.script_pubkey, self.network);
                            if is_spendable {
                                let utxo = UtxoEntry {
                                    value_sat: val_sat,
                                    height: *height,
                                    is_coinbase,
                                    script_kind,
                                    addr_key,
                                };
                                overlay.utxos.insert_fresh((txid_bytes, vout), utxo);
                                created_utxos.push((txid_bytes, vout, addr_key));

                                if let Some(ak) = addr_key {
                                    overlay
                                        .addr_utxos
                                        .insert_fresh((ak, txid_bytes, vout), val_sat);
                                }
                            }

                            if let Some(ak) = addr_key {
                                let entry = block_addr_deltas.entry(ak).or_default();
                                entry.rec_sat = entry.rec_sat.saturating_add(val_sat);
                                if is_spendable {
                                    entry.created_utxos = entry.created_utxos.saturating_add(1);
                                }
                                let net = tx_addr_net.entry(ak).or_insert(0);
                                *net = net.saturating_add(i128::from(val_sat));
                            }
                        }

                        // Record per-tx address activity rows.
                        for (ak, delta) in tx_addr_net {
                            let clamped = i64::try_from(delta).unwrap_or(if delta < 0 {
                                i64::MIN
                            } else {
                                i64::MAX
                            });
                            overlay
                                .addr_txs
                                .insert_fresh((ak, *height, tx_index), clamped);
                            block_addr_deltas
                                .entry(ak)
                                .or_default()
                                .tx_indices
                                .push(tx_index);
                        }

                        // 3. Spark spend / mint / alias indexing.
                        let mut fee_sat = if is_coinbase {
                            coinbase_value = tx_out_sat;
                            0
                        } else {
                            tx_in_sat.saturating_sub(tx_out_sat)
                        };

                        match tx.tx_type {
                            TxType::Spark | TxType::SparkV2 => {
                                let ver = if tx.tx_type == TxType::SparkV2 {
                                    SpendTransactionVersion::V2
                                } else {
                                    SpendTransactionVersion::V1
                                };
                                let mut payload_cursor = tx.extra_payload.as_slice();
                                let (tag_count, spend_fee, attached_name) =
                                    match SpendTransaction::decode_payload(
                                        &mut payload_cursor,
                                        spark_params(),
                                        ver,
                                        usize::from(tx_spark_smint_count),
                                    ) {
                                        Ok(spend) => {
                                            let name = if payload_cursor.is_empty() {
                                                None
                                            } else {
                                                decode_spark_name_tail(
                                                    payload_cursor,
                                                    tx.tx_type == TxType::SparkV2,
                                                )
                                            };
                                            (spend.tags.len() as u16, spend.fee, name)
                                        }
                                        Err(_) => (0, fee_sat, None),
                                    };
                                fee_sat = spend_fee;
                                let ev = SparkEvent {
                                    txid: txid_bytes,
                                    kind: if tx.tx_type == TxType::SparkV2 {
                                        SparkEventKind::SpendV2
                                    } else {
                                        SparkEventKind::SpendV1
                                    },
                                    coin_count: tx_spark_smint_count,
                                    tag_count,
                                    minted_sat: tx_spark_minted_sat,
                                    transparent_out_sat: tx_non_spark_out_sat,
                                    fee_sat,
                                };
                                overlay.spark_events.insert_fresh((*height, tx_index), ev);
                                spark_event_indices.push(tx_index);
                                block_spark_spends = block_spark_spends.saturating_add(1);
                                block_spark_unshielded_sat =
                                    block_spark_unshielded_sat.saturating_add(tx_non_spark_out_sat);
                                block_spark_fees_sat = block_spark_fees_sat.saturating_add(fee_sat);
                                block_spark_coins = block_spark_coins
                                    .saturating_add(u32::from(tx_spark_smint_count));
                                block_spark_tags =
                                    block_spark_tags.saturating_add(u32::from(tag_count));
                                if tx_spark_mint_count > 0 {
                                    block_spark_mints = block_spark_mints
                                        .saturating_add(u32::from(tx_spark_mint_count));
                                    block_spark_minted_sat =
                                        block_spark_minted_sat.saturating_add(tx_spark_minted_sat);
                                    block_spark_coins = block_spark_coins
                                        .saturating_add(u32::from(tx_spark_mint_count));
                                }

                                if let Some(name_data) = attached_name {
                                    apply_spark_name_update_staged(
                                        &mut overlay.spark_names,
                                        &spark_names_tbl,
                                        &mut prev_spark_names,
                                        name_data,
                                        txid_bytes,
                                        *height,
                                    )?;
                                }
                            }
                            TxType::Alias => {
                                if let Some(name_data) =
                                    decode_spark_name_tail(&tx.extra_payload, false)
                                {
                                    apply_spark_name_update_staged(
                                        &mut overlay.spark_names,
                                        &spark_names_tbl,
                                        &mut prev_spark_names,
                                        name_data,
                                        txid_bytes,
                                        *height,
                                    )?;
                                }
                            }
                            _ => {
                                if tx_spark_mint_count > 0 {
                                    let ev = SparkEvent {
                                        txid: txid_bytes,
                                        kind: SparkEventKind::Mint,
                                        coin_count: tx_spark_mint_count,
                                        tag_count: 0,
                                        minted_sat: tx_spark_minted_sat,
                                        transparent_out_sat: 0,
                                        fee_sat,
                                    };
                                    overlay.spark_events.insert_fresh((*height, tx_index), ev);
                                    spark_event_indices.push(tx_index);
                                    block_spark_mints = block_spark_mints
                                        .saturating_add(u32::from(tx_spark_mint_count));
                                    block_spark_minted_sat =
                                        block_spark_minted_sat.saturating_add(tx_spark_minted_sat);
                                    block_spark_coins = block_spark_coins
                                        .saturating_add(u32::from(tx_spark_mint_count));
                                }
                            }
                        }

                        if !is_coinbase {
                            block_total_out = block_total_out.saturating_add(tx_out_sat);
                            block_total_fees = block_total_fees.saturating_add(fee_sat);
                        }

                        let tx_loc = TxLoc {
                            height: *height,
                            tx_index,
                            tx_type: tx.tx_type.to_i16(),
                            total_in_sat: tx_in_sat,
                            total_out_sat: tx_out_sat,
                            fee_sat,
                            is_locked: false,
                        };
                        overlay.tx_loc.insert_fresh(txid_bytes, tx_loc);
                    }

                    // 4. Stage per-block address totals for `addr_summary`.
                    let mut undo_addr_deltas = Vec::with_capacity(block_addr_deltas.len());
                    for (ak, delta) in block_addr_deltas {
                        overlay.push_addr_step(
                            ak,
                            AddrStep::Connect {
                                rec_sat: delta.rec_sat,
                                sp_sat: delta.sp_sat,
                                tx_count: delta.tx_indices.len() as u64,
                                created_utxos: delta.created_utxos,
                                spent_utxos: delta.spent_utxos,
                            },
                        );
                        undo_addr_deltas.push((ak, delta.rec_sat, delta.sp_sat, delta.tx_indices));
                    }

                    // 5. Stage `BlockMeta` and `height_by_hash`.
                    let (nonce, mix_hash) = match block.header.pow {
                        HeaderPow::Legacy { nonce } | HeaderPow::Mtp { nonce, .. } => {
                            (u64::from(nonce), None)
                        }
                        HeaderPow::ProgPow {
                            nonce64, mix_hash, ..
                        } => (nonce64, Some(*mix_hash.as_bytes())),
                    };
                    let block_meta = BlockMeta {
                        height: *height,
                        hash: block_hash_bytes,
                        prev_hash: prev_hash_bytes,
                        merkle_root: *block.header.merkle_root.as_bytes(),
                        version: block.header.version,
                        time: block.header.time,
                        bits: block.header.bits,
                        pow_era: PowEra::from_header(&block.header),
                        nonce,
                        mix_hash,
                        size: blob_ptr.raw_len,
                        tx_count: block.transactions.len() as u32,
                        total_out_sat: block_total_out,
                        total_fees_sat: block_total_fees,
                        coinbase_value_sat: coinbase_value,
                        spark_mints: block_spark_mints,
                        spark_spends: block_spark_spends,
                        chainlocked: false,
                        blob: blob_ptr,
                    };
                    let block_size = block_meta.size;
                    let block_tx_count = block_meta.tx_count;
                    overlay.blocks.insert_fresh(*height, block_meta);
                    overlay
                        .block_txids
                        .insert_fresh(*height, pack_block_txids(txids));
                    overlay
                        .height_by_hash
                        .insert_fresh(block_hash_bytes, *height);

                    // 6. Advance summary & update UTC daily chart aggregates.
                    let block_issued_sat = block_minted_sat(coinbase_value, block_total_fees);
                    summary.indexed_height = Some(*height);
                    summary.indexed_hash = block_hash_bytes;
                    summary.total_issued_sat =
                        summary.total_issued_sat.saturating_add(block_issued_sat);
                    summary.total_txs = summary.total_txs.saturating_add(u64::from(block_tx_count));
                    summary.total_spark_mints = summary
                        .total_spark_mints
                        .saturating_add(u64::from(block_spark_mints));
                    summary.total_spark_spends = summary
                        .total_spark_spends
                        .saturating_add(u64::from(block_spark_spends));
                    summary.total_spark_minted_sat = summary
                        .total_spark_minted_sat
                        .saturating_add(block_spark_minted_sat);
                    summary.total_spark_unshielded_sat = summary
                        .total_spark_unshielded_sat
                        .saturating_add(block_spark_unshielded_sat);
                    summary.total_spark_fees_sat = summary
                        .total_spark_fees_sat
                        .saturating_add(block_spark_fees_sat);
                    summary.spark_pool_sat = summary
                        .total_spark_minted_sat
                        .saturating_sub(summary.total_spark_unshielded_sat)
                        .saturating_sub(summary.total_spark_fees_sat);
                    summary.total_spark_coins = summary
                        .total_spark_coins
                        .saturating_add(u64::from(block_spark_coins));
                    summary.total_spark_tags = summary
                        .total_spark_tags
                        .saturating_add(u64::from(block_spark_tags));

                    let day = block.header.time / 86_400;
                    let mut daily: DailyStats = overlay
                        .chart_daily
                        .get(&day, |&d| {
                            chart_daily_tbl
                                .get(d)?
                                .map(|v| decode(v.value()))
                                .transpose()
                        })?
                        .copied()
                        .unwrap_or_default();
                    let prev_day_end_spark_pool_sat = daily.end_spark_pool_sat;
                    daily.block_count = daily.block_count.saturating_add(1);
                    daily.tx_count = daily.tx_count.saturating_add(u64::from(block_tx_count));
                    daily.total_size_bytes =
                        daily.total_size_bytes.saturating_add(u64::from(block_size));
                    daily.total_fees_sat = daily.total_fees_sat.saturating_add(block_total_fees);
                    daily.issued_sat = daily.issued_sat.saturating_add(block_issued_sat);
                    daily.spark_mints = daily
                        .spark_mints
                        .saturating_add(u64::from(block_spark_mints));
                    daily.spark_spends = daily
                        .spark_spends
                        .saturating_add(u64::from(block_spark_spends));
                    daily.spark_minted_sat = daily
                        .spark_minted_sat
                        .saturating_add(block_spark_minted_sat);
                    daily.spark_unshielded_sat = daily
                        .spark_unshielded_sat
                        .saturating_add(block_spark_unshielded_sat);
                    daily.spark_fees_sat =
                        daily.spark_fees_sat.saturating_add(block_spark_fees_sat);
                    daily.end_spark_pool_sat = summary.spark_pool_sat;
                    daily.last_bits = block.header.bits;
                    overlay.chart_daily.insert_any(day, daily);

                    // 7. Stage rolling undo record and prune entries beyond MAX_UNDO_DEPTH.
                    let undo = BlockUndo {
                        block_hash: block_hash_bytes,
                        day,
                        size: block_size,
                        tx_count: block_tx_count,
                        total_fees_sat: block_total_fees,
                        coinbase_value_sat: coinbase_value,
                        spark_mints: block_spark_mints,
                        spark_spends: block_spark_spends,
                        spark_minted_sat: block_spark_minted_sat,
                        spark_unshielded_sat: block_spark_unshielded_sat,
                        spark_fees_sat: block_spark_fees_sat,
                        spark_coins: block_spark_coins,
                        spark_tags: block_spark_tags,
                        prev_day_end_spark_pool_sat,
                        created_txids,
                        created_utxos,
                        spent_utxos,
                        addr_deltas: undo_addr_deltas,
                        prev_spark_names,
                        spark_event_indices,
                    };
                    overlay.undo_log.insert_fresh(*height, undo);
                    if let Some(prune_h) = height.checked_sub(MAX_UNDO_DEPTH) {
                        overlay.undo_log.remove_blind(prune_h);
                    }
                }

                overlay.flush(
                    &mut blocks_tbl,
                    &mut block_txids_tbl,
                    &mut hash_tbl,
                    &mut tx_loc_tbl,
                    &mut utxos_tbl,
                    &mut spent_by_tbl,
                    &mut addr_summary_tbl,
                    &mut addr_by_balance_tbl,
                    &mut addr_txs_tbl,
                    &mut addr_utxos_tbl,
                    &mut spark_events_tbl,
                    &mut spark_names_tbl,
                    &mut chart_daily_tbl,
                    &mut undo_tbl,
                )?;
                summary.live_utxo_count = utxos_tbl.len()?;
                summary.funded_address_count = addr_by_balance_tbl.len()?;
                let mut meta_scratch = Vec::with_capacity(256);
                meta_tbl.insert(META_KEY_SUMMARY, encode_into(&summary, &mut meta_scratch)?)?;
                summary
            };
            txn.commit()?;
            Ok((final_summary, confirmed_txids))
        })();

        let (final_summary, confirmed_txids) = match commit_res {
            Ok(out) => out,
            Err(e) => {
                let _ = self.blobs.truncate_to(prev_blob_file, prev_blob_offset);
                return Err(e);
            }
        };
        self.bump_write_gen();
        Ok((final_summary, confirmed_txids))
    }

    /// Atomically rolls back indexed blocks above `target_height` using `undo_log`.
    pub fn rollback_to_height(&self, target_height: u32) -> Result<ChainSummary> {
        let txn = self.db.begin_write()?;
        let mut mn_cleared = false;
        let final_summary = {
            let mut meta_tbl = txn.open_table(META)?;
            let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut block_txids_tbl = txn.open_table(BLOCK_TXIDS)?;
            let mut hash_tbl = txn.open_table(HEIGHT_BY_HASH)?;
            let mut tx_loc_tbl = txn.open_table(TX_LOC)?;
            let mut utxos_tbl = txn.open_table(UTXOS)?;
            let mut spent_by_tbl = txn.open_table(SPENT_BY)?;
            let mut addr_summary_tbl = txn.open_table(ADDR_SUMMARY)?;
            let mut addr_by_balance_tbl = txn.open_table(ADDR_BY_BALANCE)?;
            let mut addr_txs_tbl = txn.open_table(ADDR_TXS)?;
            let mut addr_utxos_tbl = txn.open_table(ADDR_UTXOS)?;
            let mut spark_events_tbl = txn.open_table(SPARK_EVENTS)?;
            let mut spark_names_tbl = txn.open_table(SPARK_NAMES)?;
            let mut chart_daily_tbl = txn.open_table(CHART_DAILY)?;
            let mut undo_tbl = txn.open_table(UNDO_LOG)?;
            let mut mn_tbl = txn.open_table(MASTERNODES)?;
            let mut q_tbl = txn.open_table(LLMQ_QUORUMS)?;

            let mut summary: ChainSummary = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();

            let Some(current_tip) = summary.indexed_height else {
                return Ok(summary);
            };
            if target_height >= current_tip {
                return Ok(summary);
            }

            let mut overlay = BatchOverlay::default();
            let mut surviving_touched_days: HashSet<u32> = HashSet::new();

            for h in ((target_height + 1)..=current_tip).rev() {
                let Some(undo) = overlay.undo_log.remove_returning(h, |&k| {
                    undo_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                })?
                else {
                    return Err(DbError::Invariant(format!(
                        "missing undo_log entry at height {h} (rollback exceeds MAX_UNDO_DEPTH={MAX_UNDO_DEPTH})"
                    )));
                };

                // Remove block metadata, packed txids, and hash index.
                overlay.blocks.remove_blind(h);
                overlay.block_txids.remove_blind(h);
                overlay.height_by_hash.remove_blind(undo.block_hash);

                // Remove transactions created by this block.
                for &txid in &undo.created_txids {
                    overlay.tx_loc.remove_blind(txid);
                }

                // Restore UTXOs spent by this block (skipping outputs created within this same
                // rolled-back block `h`) and remove their `spent_by` pointers.
                for (txid, vout, utxo) in &undo.spent_utxos {
                    overlay.spent_by.remove_blind((*txid, *vout));
                    if utxo.height == h {
                        continue;
                    }
                    overlay.utxos.insert_any((*txid, *vout), utxo.clone());
                    if let Some(ak) = utxo.addr_key {
                        overlay
                            .addr_utxos
                            .insert_any((ak, *txid, *vout), utxo.value_sat);
                    }
                }

                // Remove UTXOs created by this block.
                for (txid, vout, addr_key) in &undo.created_utxos {
                    overlay.utxos.remove_blind((*txid, *vout));
                    if let Some(ak) = addr_key {
                        overlay.addr_utxos.remove_blind((*ak, *txid, *vout));
                    }
                }

                // Reverse address summaries and `addr_txs` rows.
                let mut utxo_counts: HashMap<AddrKey, (u64, u64)> =
                    HashMap::with_capacity(undo.addr_deltas.len());
                for (_, _, addr_key) in &undo.created_utxos {
                    if let Some(ak) = addr_key {
                        let entry = utxo_counts.entry(*ak).or_default();
                        entry.0 = entry.0.saturating_add(1);
                    }
                }
                for (_, _, utxo) in &undo.spent_utxos {
                    if let Some(ak) = utxo.addr_key {
                        let entry = utxo_counts.entry(ak).or_default();
                        entry.1 = entry.1.saturating_add(1);
                    }
                }

                for (ak, rec_sat, sp_sat, tx_indices) in &undo.addr_deltas {
                    for &tx_idx in tx_indices {
                        overlay.addr_txs.remove_blind((*ak, h, tx_idx));
                    }
                    let (created_for_ak, spent_for_ak) =
                        utxo_counts.get(ak).copied().unwrap_or((0, 0));
                    overlay.push_addr_step(
                        *ak,
                        AddrStep::Undo {
                            rec_sat: *rec_sat,
                            sp_sat: *sp_sat,
                            tx_count: tx_indices.len() as u64,
                            created_utxos: created_for_ak,
                            spent_utxos: spent_for_ak,
                        },
                    );
                }

                // Reverse Spark events & Spark Names (in reverse order of application).
                for &tx_idx in &undo.spark_event_indices {
                    overlay.spark_events.remove_blind((h, tx_idx));
                }
                for (name, prev_rec) in undo.prev_spark_names.iter().rev() {
                    if let Some(rec) = prev_rec {
                        overlay.spark_names.insert_any(name.clone(), rec.clone());
                    } else {
                        overlay.spark_names.remove_blind(name.clone());
                    }
                }

                // Reverse daily chart aggregates.
                let undo_issued_sat =
                    block_minted_sat(undo.coinbase_value_sat, undo.total_fees_sat);
                let existing_day = overlay
                    .chart_daily
                    .get(&undo.day, |&d| {
                        chart_daily_tbl
                            .get(d)?
                            .map(|v| decode::<DailyStats>(v.value()))
                            .transpose()
                    })?
                    .copied();
                if let Some(mut daily) = existing_day {
                    daily.block_count = daily.block_count.saturating_sub(1);
                    daily.tx_count = daily.tx_count.saturating_sub(u64::from(undo.tx_count));
                    daily.total_size_bytes =
                        daily.total_size_bytes.saturating_sub(u64::from(undo.size));
                    daily.total_fees_sat = daily.total_fees_sat.saturating_sub(undo.total_fees_sat);
                    daily.issued_sat = daily.issued_sat.saturating_sub(undo_issued_sat);
                    daily.spark_mints = daily
                        .spark_mints
                        .saturating_sub(u64::from(undo.spark_mints));
                    daily.spark_spends = daily
                        .spark_spends
                        .saturating_sub(u64::from(undo.spark_spends));
                    daily.spark_minted_sat =
                        daily.spark_minted_sat.saturating_sub(undo.spark_minted_sat);
                    daily.spark_unshielded_sat = daily
                        .spark_unshielded_sat
                        .saturating_sub(undo.spark_unshielded_sat);
                    daily.spark_fees_sat = daily.spark_fees_sat.saturating_sub(undo.spark_fees_sat);
                    daily.end_spark_pool_sat = undo.prev_day_end_spark_pool_sat;
                    if daily.block_count == 0 {
                        surviving_touched_days.remove(&undo.day);
                        overlay.chart_daily.remove_blind(undo.day);
                    } else {
                        surviving_touched_days.insert(undo.day);
                        overlay.chart_daily.insert_any(undo.day, daily);
                    }
                }

                summary.total_issued_sat = summary.total_issued_sat.saturating_sub(undo_issued_sat);
                summary.total_txs = summary.total_txs.saturating_sub(u64::from(undo.tx_count));
                summary.total_spark_mints = summary
                    .total_spark_mints
                    .saturating_sub(u64::from(undo.spark_mints));
                summary.total_spark_spends = summary
                    .total_spark_spends
                    .saturating_sub(u64::from(undo.spark_spends));
                summary.total_spark_minted_sat = summary
                    .total_spark_minted_sat
                    .saturating_sub(undo.spark_minted_sat);
                summary.total_spark_unshielded_sat = summary
                    .total_spark_unshielded_sat
                    .saturating_sub(undo.spark_unshielded_sat);
                summary.total_spark_fees_sat = summary
                    .total_spark_fees_sat
                    .saturating_sub(undo.spark_fees_sat);
                summary.spark_pool_sat = summary
                    .total_spark_minted_sat
                    .saturating_sub(summary.total_spark_unshielded_sat)
                    .saturating_sub(summary.total_spark_fees_sat);
                summary.total_spark_coins = summary
                    .total_spark_coins
                    .saturating_sub(u64::from(undo.spark_coins));
                summary.total_spark_tags = summary
                    .total_spark_tags
                    .saturating_sub(u64::from(undo.spark_tags));
            }

            let new_tip_meta: BlockMeta = overlay
                .blocks
                .get(&target_height, |&k| {
                    blocks_tbl.get(k)?.map(|v| decode(v.value())).transpose()
                })?
                .cloned()
                .ok_or_else(|| {
                    DbError::Invariant(format!(
                        "missing block at rollback target height {target_height}"
                    ))
                })?;
            overlay.flush(
                &mut blocks_tbl,
                &mut block_txids_tbl,
                &mut hash_tbl,
                &mut tx_loc_tbl,
                &mut utxos_tbl,
                &mut spent_by_tbl,
                &mut addr_summary_tbl,
                &mut addr_by_balance_tbl,
                &mut addr_txs_tbl,
                &mut addr_utxos_tbl,
                &mut spark_events_tbl,
                &mut spark_names_tbl,
                &mut chart_daily_tbl,
                &mut undo_tbl,
            )?;
            summary.live_utxo_count = utxos_tbl.len()?;
            summary.funded_address_count = addr_by_balance_tbl.len()?;

            let tip_day = new_tip_meta.time / 86_400;
            if surviving_touched_days.remove(&tip_day) {
                let tip_daily_opt = chart_daily_tbl
                    .get(tip_day)?
                    .map(|v| decode::<DailyStats>(v.value()))
                    .transpose()?;
                if let Some(mut tip_daily) = tip_daily_opt {
                    tip_daily.last_bits = new_tip_meta.bits;
                    chart_daily_tbl.insert(tip_day, encode(&tip_daily)?.as_slice())?;
                }
            }
            if !surviving_touched_days.is_empty() && target_height > 0 {
                for scan_h in (0..target_height).rev() {
                    let Some(raw_meta) = blocks_tbl.get(scan_h)? else {
                        continue;
                    };
                    let meta: BlockMeta = decode(raw_meta.value())?;
                    drop(raw_meta);
                    let d = meta.time / 86_400;
                    if surviving_touched_days.remove(&d) {
                        let daily_opt = chart_daily_tbl
                            .get(d)?
                            .map(|v| decode::<DailyStats>(v.value()))
                            .transpose()?;
                        if let Some(mut daily) = daily_opt {
                            daily.last_bits = meta.bits;
                            chart_daily_tbl.insert(d, encode(&daily)?.as_slice())?;
                        }
                        if surviving_touched_days.is_empty() {
                            break;
                        }
                    }
                }
            }

            summary.indexed_height = Some(target_height);
            summary.indexed_hash = new_tip_meta.hash;
            if summary
                .mn_list_height
                .is_some_and(|mn_h| mn_h > target_height)
            {
                summary.mn_list_height = None;
                summary.mn_total = 0;
                summary.mn_valid = 0;
                let _ = meta_tbl.remove(META_KEY_MN_LIST_HASH)?;
                let old_mn_keys: Vec<Vec<u8>> = mn_tbl
                    .iter()?
                    .map(|r| r.map(|(k, _)| k.value().to_vec()))
                    .collect::<std::result::Result<_, _>>()?;
                for k in old_mn_keys {
                    mn_tbl.remove(k.as_slice())?;
                }
                let old_q_keys: Vec<(u8, Vec<u8>)> = q_tbl
                    .iter()?
                    .map(|r| r.map(|(k, _)| (k.value().0, k.value().1.to_vec())))
                    .collect::<std::result::Result<_, _>>()?;
                for (qt, qh) in old_q_keys {
                    q_tbl.remove((qt, qh.as_slice()))?;
                }
                mn_cleared = true;
            }
            meta_tbl.insert(META_KEY_SUMMARY, encode(&summary)?.as_slice())?;
            summary
        };
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        if mn_cleared {
            let new_qgen = self.quorum_gen.fetch_add(1, Ordering::AcqRel) + 1;
            if let Ok(mut guard) = self.quorum_cache.write() {
                *guard = Some((new_qgen, Arc::from([])));
            }
        }
        self.bump_write_gen();
        let _ = self.reconcile_blob_tail();
        Ok(final_summary)
    }

    // ── Evolution / Masternodes / ChainLocks ─────────────────────────────────

    /// Replaces the stored Deterministic Masternode List and upserts active LLMQ quorums.
    pub fn update_masternodes(
        &self,
        height: u32,
        mn_list: &SimplifiedMnList,
        quorums: &[FinalCommitment],
    ) -> Result<()> {
        let mut cached_quorums = Vec::with_capacity(quorums.len());
        let txn = self.db.begin_write()?;
        {
            let mut mn_tbl = txn.open_table(MASTERNODES)?;
            let mut q_tbl = txn.open_table(LLMQ_QUORUMS)?;
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut meta_tbl = txn.open_table(META)?;

            // Clear stale MN entries and write the verified snapshot.
            let mut old_keys_32: Vec<[u8; 32]> = Vec::new();
            let mut old_keys_other: Vec<Vec<u8>> = Vec::new();
            for item in mn_tbl.iter()? {
                let (k, _) = item?;
                let bytes = k.value();
                if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                    old_keys_32.push(arr);
                } else {
                    old_keys_other.push(bytes.to_vec());
                }
            }
            for k in &old_keys_32 {
                mn_tbl.remove(k.as_slice())?;
            }
            for k in &old_keys_other {
                mn_tbl.remove(k.as_slice())?;
            }

            let mut scratch = Vec::with_capacity(256);
            let mut valid_count = 0u32;
            for e in mn_list.iter() {
                if e.is_valid {
                    valid_count = valid_count.saturating_add(1);
                }
                let rec = MnRecord {
                    pro_reg_tx_hash: *e.pro_reg_tx_hash.as_bytes(),
                    confirmed_hash: *e.confirmed_hash.as_bytes(),
                    service_ip: e.service.ip,
                    service_port: e.service.port,
                    operator_pubkey: e.pub_key_operator.to_vec(),
                    voting_key_hash: *e.key_id_voting.as_bytes(),
                    is_valid: e.is_valid,
                };
                mn_tbl.insert(
                    e.pro_reg_tx_hash.as_bytes().as_slice(),
                    encode_into(&rec, &mut scratch)?,
                )?;
            }

            let mut old_q_keys_32: Vec<(u8, [u8; 32])> = Vec::new();
            let mut old_q_keys_other: Vec<(u8, Vec<u8>)> = Vec::new();
            for item in q_tbl.iter()? {
                let (k, _) = item?;
                let (qt, qh) = k.value();
                if let Ok(arr) = <[u8; 32]>::try_from(qh) {
                    old_q_keys_32.push((qt, arr));
                } else {
                    old_q_keys_other.push((qt, qh.to_vec()));
                }
            }
            for (qt, qh) in &old_q_keys_32 {
                q_tbl.remove((*qt, qh.as_slice()))?;
            }
            for (qt, qh) in &old_q_keys_other {
                q_tbl.remove((*qt, qh.as_slice()))?;
            }

            for q in quorums {
                let rec = QuorumRecord {
                    llmq_type: q.llmq_type.to_u8(),
                    quorum_hash: *q.quorum_hash.as_bytes(),
                    valid_members: q.valid_members.count_ones() as u32,
                    signers: q.signers.count_ones() as u32,
                    quorum_pubkey: q.quorum_public_key.to_vec(),
                };
                q_tbl.insert(
                    (q.llmq_type.to_u8(), q.quorum_hash.as_bytes().as_slice()),
                    encode_into(&rec, &mut scratch)?,
                )?;
                cached_quorums.push(rec);
            }

            let mut summary: ChainSummary = meta_tbl
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            summary.mn_list_height = Some(height);
            summary.mn_total = mn_list.len() as u32;
            summary.mn_valid = valid_count;
            meta_tbl.insert(META_KEY_SUMMARY, encode_into(&summary, &mut scratch)?)?;

            if let Some(blk_raw) = blocks_tbl.get(height)? {
                let blk_meta: BlockMeta = decode(blk_raw.value())?;
                meta_tbl.insert(META_KEY_MN_LIST_HASH, blk_meta.hash.as_slice())?;
            } else {
                let _ = meta_tbl.remove(META_KEY_MN_LIST_HASH)?;
            }
        }
        self.sync_blobs_if_dirty()?;
        txn.commit()?;
        let new_qgen = self.quorum_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let arc_quorums: Arc<[QuorumRecord]> = cached_quorums.into();
        if let Ok(mut guard) = self.quorum_cache.write() {
            *guard = Some((new_qgen, arc_quorums));
        }
        self.bump_write_gen();
        Ok(())
    }

    /// Returns the indexed block hash at which the stored masternode/quorum list was verified.
    pub fn mn_list_block_hash(&self) -> Result<Option<[u8; 32]>> {
        let txn = self.db.begin_read()?;
        let meta = txn.open_table(META)?;
        let Some(raw) = meta.get(META_KEY_MN_LIST_HASH)? else {
            return Ok(None);
        };
        let bytes = raw.value();
        if bytes.len() != 32 {
            return Ok(None);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Some(arr))
    }

    /// Marks the indexed block at `height` as ChainLocked (`clsig` verified) only when its
    /// stored block hash matches `expected_hash`.
    pub fn mark_chainlocked(&self, height: u32, expected_hash: &BlockHash) -> Result<bool> {
        // Fast read pre-check avoids acquiring `redb`'s global write lock and fsyncing on misses
        // or duplicate ChainLock announcements.
        match self.get_block_meta(height)? {
            Some(meta) if meta.hash == *expected_hash.as_bytes() => {
                if meta.chainlocked {
                    return Ok(true);
                }
            }
            _ => return Ok(false),
        }

        let txn = self.db.begin_write()?;
        let mut changed = false;
        let updated = {
            let mut blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let existing = blocks_tbl
                .get(height)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?;
            if let Some(mut meta) = existing
                && meta.hash == *expected_hash.as_bytes()
            {
                if !meta.chainlocked {
                    meta.chainlocked = true;
                    blocks_tbl.insert(height, encode(&meta)?.as_slice())?;
                    changed = true;
                }
                true
            } else {
                false
            }
        };
        if changed {
            self.sync_blobs_if_dirty()?;
            txn.commit()?;
            self.bump_write_gen();
        }
        Ok(updated)
    }

    /// Marks an already-indexed transaction as InstantSend-locked (`ISLOCK`).
    pub fn mark_tx_islocked(&self, txid: &Txid) -> Result<bool> {
        // Fast read pre-check avoids acquiring `redb`'s global write lock and fsyncing on
        // unconfirmed mempool `islock`s (the common case) or duplicate lock announcements.
        match self.get_tx_loc(txid)? {
            Some(loc) if loc.is_locked => return Ok(true),
            None => return Ok(false),
            Some(_) => {}
        }

        let txn = self.db.begin_write()?;
        let mut changed = false;
        let updated = {
            let mut tbl = txn.open_table(TX_LOC)?;
            let existing = tbl
                .get(txid.as_bytes().as_slice())?
                .map(|v| decode::<TxLoc>(v.value()))
                .transpose()?;
            if let Some(mut loc) = existing {
                if !loc.is_locked {
                    loc.is_locked = true;
                    tbl.insert(txid.as_bytes().as_slice(), encode(&loc)?.as_slice())?;
                    changed = true;
                }
                true
            } else {
                false
            }
        };
        if changed {
            self.sync_blobs_if_dirty()?;
            txn.commit()?;
            self.bump_write_gen();
        }
        Ok(updated)
    }

    /// Returns all persisted LLMQ [`QuorumRecord`] entries.
    pub fn list_quorums(&self) -> Result<Vec<QuorumRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(LLMQ_QUORUMS)?;
        let mut out = Vec::new();
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(decode(v.value())?);
        }
        Ok(out)
    }

    /// Returns a cached snapshot of all persisted LLMQ [`QuorumRecord`] entries,
    /// refreshed automatically whenever [`Self::update_masternodes`] commits.
    pub fn cached_quorums(&self) -> Result<Arc<[QuorumRecord]>> {
        let qgen = self.quorum_generation();
        if let Ok(guard) = self.quorum_cache.read()
            && let Some((cached_gen, ref arc)) = *guard
            && cached_gen == qgen
        {
            return Ok(Arc::clone(arc));
        }
        let list: Arc<[QuorumRecord]> = self.list_quorums()?.into();
        if let Ok(mut guard) = self.quorum_cache.write()
            && self.quorum_generation() == qgen
        {
            *guard = Some((qgen, Arc::clone(&list)));
        }
        Ok(list)
    }

    // ── Read / Query APIs ────────────────────────────────────────────────────

    /// Returns indexed [`BlockMeta`] at `height`.
    pub fn get_block_meta(&self, height: u32) -> Result<Option<BlockMeta>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
        tbl.get(height)?.map(|v| decode(v.value())).transpose()
    }

    /// Returns indexed [`BlockMeta`] entries in descending height order over
    /// `end_height..=start_height` using a single `redb` read transaction.
    pub fn list_block_metas_desc(
        &self,
        end_height: u32,
        start_height: u32,
    ) -> Result<Vec<BlockMeta>> {
        if end_height > start_height {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
        let mut out = Vec::with_capacity((start_height - end_height + 1) as usize);
        for item in tbl.range(end_height..=start_height)?.rev() {
            let (_, v) = item?;
            out.push(decode(v.value())?);
        }
        Ok(out)
    }

    /// Returns indexed [`BlockMeta`] for `hash`.
    pub fn get_block_by_hash(&self, hash: &BlockHash) -> Result<Option<BlockMeta>> {
        let txn = self.db.begin_read()?;
        let h_tbl = txn.open_table(HEIGHT_BY_HASH)?;
        let Some(height) = h_tbl.get(hash.as_bytes().as_slice())?.map(|v| v.value()) else {
            return Ok(None);
        };
        let b_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
        b_tbl.get(height)?.map(|v| decode(v.value())).transpose()
    }

    /// Reads and decodes the full consensus [`Block`] at `height` from the LZ4 segment store.
    pub fn read_block(&self, height: u32) -> Result<Option<Block>> {
        let Some(meta) = self.get_block_meta(height)? else {
            return Ok(None);
        };
        Ok(Some(self.blobs.read_block(meta.blob, self.network)?))
    }

    /// Returns the ordered transaction IDs of block `height` directly from `block_txids`
    /// without reading or decompressing the block blob.
    pub fn get_block_txids(&self, height: u32) -> Result<Option<Vec<Txid>>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(BLOCK_TXIDS)?;
        tbl.get(height)?
            .map(|v| unpack_block_txids(v.value()))
            .transpose()
    }

    /// Looks up transaction location and fee summary by `txid`.
    pub fn get_tx_loc(&self, txid: &Txid) -> Result<Option<TxLoc>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TX_LOC)?;
        tbl.get(txid.as_bytes().as_slice())?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Looks up [`TxLoc`] records for `txids` within a single `redb` read transaction,
    /// returning options aligned to `txids`.
    pub fn get_tx_locs_batch(&self, txids: &[Txid]) -> Result<Vec<Option<TxLoc>>> {
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TX_LOC)?;
        let mut out = Vec::with_capacity(txids.len());
        for txid in txids {
            out.push(
                tbl.get(txid.as_bytes().as_slice())?
                    .map(|v| decode(v.value()))
                    .transpose()?,
            );
        }
        Ok(out)
    }

    /// Checks which `txids` exist in `tx_loc` within a single `redb` read transaction,
    /// returning booleans aligned to `txids`.
    pub fn has_txs(&self, txids: &[Txid]) -> Result<Vec<bool>> {
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(TX_LOC)?;
        let mut out = Vec::with_capacity(txids.len());
        for txid in txids {
            out.push(tbl.get(txid.as_bytes().as_slice())?.is_some());
        }
        Ok(out)
    }

    /// Reads and decodes a confirmed [`Transaction`] along with its [`TxLoc`] from a
    /// single `redb` MVCC read snapshot.
    pub fn read_tx(&self, txid: &Txid) -> Result<Option<(TxLoc, Transaction)>> {
        let (loc, blob_ptr) = {
            let txn = self.db.begin_read()?;
            let tx_tbl = txn.open_table(TX_LOC)?;
            let Some(loc) = tx_tbl
                .get(txid.as_bytes().as_slice())?
                .map(|v| decode::<TxLoc>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            let blocks_tbl = txn.open_table(BLOCKS_BY_HEIGHT)?;
            let Some(meta) = blocks_tbl
                .get(loc.height)?
                .map(|v| decode::<BlockMeta>(v.value()))
                .transpose()?
            else {
                return Ok(None);
            };
            (loc, meta.blob)
        };
        let block = self.blobs.read_block(blob_ptr, self.network)?;
        let tx = block
            .transactions
            .into_iter()
            .nth(loc.tx_index as usize)
            .ok_or_else(|| {
                DbError::Invariant(format!(
                    "tx index {} out of bounds in block {}",
                    loc.tx_index, loc.height
                ))
            })?;
        Ok(Some((loc, tx)))
    }

    /// Looks up an active UTXO by outpoint `(txid, vout)`.
    pub fn get_utxo(&self, txid: &Txid, vout: u32) -> Result<Option<UtxoEntry>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(UTXOS)?;
        tbl.get((txid.as_bytes().as_slice(), vout))?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Looks up multiple active UTXOs within a single `redb` read transaction, returning
    /// results aligned to `outpoints`.
    pub fn get_utxos_batch(&self, outpoints: &[(Txid, u32)]) -> Result<Vec<Option<UtxoEntry>>> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(UTXOS)?;
        let mut out = Vec::with_capacity(outpoints.len());
        for &(txid, vout) in outpoints {
            let entry = tbl
                .get((txid.as_bytes().as_slice(), vout))?
                .map(|v| decode(v.value()))
                .transpose()?;
            out.push(entry);
        }
        Ok(out)
    }

    /// Looks up which transaction spent `(txid, vout)`, if spent.
    pub fn get_spent_by(&self, txid: &Txid, vout: u32) -> Result<Option<(Txid, u32)>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(SPENT_BY)?;
        match tbl.get((txid.as_bytes().as_slice(), vout))? {
            Some(v) => {
                let (bytes, vin) = v.value();
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| DbError::Invariant("corrupt spent_by txid length".into()))?;
                Ok(Some((Txid::from_bytes(arr), vin)))
            }
            None => Ok(None),
        }
    }

    /// Looks up spending transactions for outputs `0..vout_count` of `txid` within a single
    /// `redb` read transaction and `SPENT_BY` range scan.
    pub fn get_spent_by_tx(
        &self,
        txid: &Txid,
        vout_count: usize,
    ) -> Result<Vec<Option<(Txid, u32)>>> {
        if vout_count == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![None; vout_count];
        let max_vout = u32::try_from(vout_count - 1).unwrap_or(u32::MAX);
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(SPENT_BY)?;
        let tx_bytes = txid.as_bytes().as_slice();
        for item in tbl.range((tx_bytes, 0u32)..=(tx_bytes, max_vout))? {
            let (k, v) = item?;
            let (_, vout) = k.value();
            if let Some(slot) = out.get_mut(vout as usize) {
                let (bytes, vin) = v.value();
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| DbError::Invariant("corrupt spent_by txid length".into()))?;
                *slot = Some((Txid::from_bytes(arr), vin));
            }
        }
        Ok(out)
    }

    /// Returns O(1) balance and activity totals for an [`AddrKey`].
    pub fn get_addr_summary(&self, addr_key: &AddrKey) -> Result<Option<AddrTotals>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(ADDR_SUMMARY)?;
        tbl.get(addr_key.as_bytes().as_slice())?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Lists `(height, tx_index, net_delta_sat, txid)` for `addr_key` in reverse chronological
    /// order using keyset cursor pagination (`before = Some((height, tx_index))`).
    pub fn list_addr_txs(
        &self,
        addr_key: &AddrKey,
        before: Option<(u32, u32)>,
        limit: usize,
    ) -> Result<Vec<(u32, u32, i64, Txid)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(ADDR_TXS)?;
        let txids_tbl = txn.open_table(BLOCK_TXIDS)?;
        let ak = addr_key.as_bytes().as_slice();
        let (max_h, max_i) = before.unwrap_or((u32::MAX, u32::MAX));

        let mut out = Vec::with_capacity(limit.min(256));
        let mut block_txid_cache: HashMap<u32, Vec<u8>> = HashMap::new();
        let range = tbl.range((ak, 0u32, 0u32)..=(ak, max_h, max_i))?;
        for item in range.rev() {
            let (k, v) = item?;
            let (_, h, idx) = k.value();
            if before == Some((h, idx)) {
                continue;
            }
            let raw_txids = match block_txid_cache.entry(h) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(vac) => {
                    let guard = txids_tbl.get(h)?.ok_or_else(|| {
                        DbError::Invariant(format!(
                            "missing block_txids entry for height {h} referenced by addr_txs"
                        ))
                    })?;
                    vac.insert(guard.value().to_vec())
                }
            };
            let txid = txid_at_index(raw_txids, h, idx)?;
            out.push((h, idx, v.value(), txid));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Lists top funded addresses `(addr_key, AddrTotals)` ordered by descending unspent balance
    /// from `addr_by_balance` (up to `limit`, strictly `balance_sat > 0`).
    pub fn list_rich_addresses(&self, limit: usize) -> Result<Vec<(AddrKey, AddrTotals)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let bal_tbl = txn.open_table(ADDR_BY_BALANCE)?;
        let sum_tbl = txn.open_table(ADDR_SUMMARY)?;
        let mut out = Vec::with_capacity(limit.min(500));
        for item in bal_tbl.iter()?.rev() {
            let (k, _) = item?;
            let (bal, ak_bytes) = k.value();
            let ak_arr: [u8; 21] = ak_bytes
                .try_into()
                .map_err(|_| DbError::Invariant("corrupt addr_by_balance key length".into()))?;
            let ak = AddrKey(ak_arr);
            let totals = sum_tbl
                .get(ak_bytes)?
                .map(|v| decode::<AddrTotals>(v.value()))
                .transpose()?
                .unwrap_or(AddrTotals {
                    balance_sat: bal,
                    ..AddrTotals::default()
                });
            out.push((ak, totals));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Computes the 7-tier transparent wealth distribution across all funded addresses,
    /// cached per `(indexed_height, indexed_hash)`.
    pub fn wealth_distribution_arc(&self) -> Result<Arc<[WealthBracket; 7]>> {
        const TIERS: [(&str, u64, Option<u64>); 7] = [
            ("< 1 FIRO", 0, Some(100_000_000)),
            ("1 – 10 FIRO", 100_000_000, Some(1_000_000_000)),
            ("10 – 100 FIRO", 1_000_000_000, Some(10_000_000_000)),
            ("100 – 1,000 FIRO", 10_000_000_000, Some(100_000_000_000)),
            (
                "1,000 – 10,000 FIRO",
                100_000_000_000,
                Some(1_000_000_000_000),
            ),
            (
                "10,000 – 100,000 FIRO",
                1_000_000_000_000,
                Some(10_000_000_000_000),
            ),
            ("≥ 100,000 FIRO", 10_000_000_000_000, None),
        ];

        let summary = self.chain_summary()?;
        if let Ok(guard) = self.wealth_cache.read()
            && let Some((ch, chash, ref cached)) = *guard
            && ch == summary.indexed_height
            && chash == summary.indexed_hash
        {
            return Ok(Arc::clone(cached));
        }

        let mut brackets: [WealthBracket; 7] = std::array::from_fn(|i| WealthBracket {
            label: TIERS[i].0,
            min_sat: TIERS[i].1,
            max_sat_excl: TIERS[i].2,
            address_count: 0,
            balance_sat: 0,
        });

        let (snap_h, snap_hash) = {
            let txn = self.db.begin_read()?;
            let meta = txn.open_table(META)?;
            let snap_sum: ChainSummary = meta
                .get(META_KEY_SUMMARY)?
                .map(|v| decode(v.value()))
                .transpose()?
                .unwrap_or_default();
            let bal_tbl = txn.open_table(ADDR_BY_BALANCE)?;
            for item in bal_tbl.iter()? {
                let (k, _) = item?;
                let (bal, _) = k.value();
                let idx = if bal < 100_000_000 {
                    0
                } else if bal < 1_000_000_000 {
                    1
                } else if bal < 10_000_000_000 {
                    2
                } else if bal < 100_000_000_000 {
                    3
                } else if bal < 1_000_000_000_000 {
                    4
                } else if bal < 10_000_000_000_000 {
                    5
                } else {
                    6
                };
                brackets[idx].address_count = brackets[idx].address_count.saturating_add(1);
                brackets[idx].balance_sat = brackets[idx].balance_sat.saturating_add(bal);
            }
            (snap_sum.indexed_height, snap_sum.indexed_hash)
        };

        let arc = Arc::new(brackets);
        if let Ok(mut guard) = self.wealth_cache.write() {
            *guard = Some((snap_h, snap_hash, Arc::clone(&arc)));
        }
        Ok(arc)
    }

    /// Returns the 7-tier transparent wealth distribution across all funded addresses.
    pub fn wealth_distribution(&self) -> Result<[WealthBracket; 7]> {
        Ok(*self.wealth_distribution_arc()?)
    }

    /// Lists indexed [`SparkEvent`] rows `(height, tx_index, SparkEvent)` in reverse
    /// chronological order with keyset cursor pagination (`before = Some((height, tx_index))`).
    pub fn list_spark_events(
        &self,
        before: Option<(u32, u32)>,
        limit: usize,
    ) -> Result<Vec<(u32, u32, SparkEvent)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(SPARK_EVENTS)?;
        let (max_h, max_i) = before.unwrap_or((u32::MAX, u32::MAX));
        let mut out = Vec::with_capacity(limit.min(256));
        for item in tbl.range((0u32, 0u32)..=(max_h, max_i))?.rev() {
            let (k, v) = item?;
            let (h, idx) = k.value();
            if before == Some((h, idx)) {
                continue;
            }
            out.push((h, idx, decode(v.value())?));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Lists active UTXOs `(txid, vout, value_sat)` belonging to `addr_key`.
    pub fn list_addr_utxos(
        &self,
        addr_key: &AddrKey,
        limit: usize,
    ) -> Result<Vec<(Txid, u32, u64)>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(ADDR_UTXOS)?;
        let ak = addr_key.as_bytes().as_slice();
        let min_hash = [0u8; 32];
        let max_hash = [0xffu8; 32];

        let mut out = Vec::with_capacity(limit.min(256));
        for item in
            tbl.range((ak, min_hash.as_slice(), 0u32)..=(ak, max_hash.as_slice(), u32::MAX))?
        {
            let (k, v) = item?;
            let (_, tx_bytes, vout) = k.value();
            let arr: [u8; 32] = tx_bytes
                .try_into()
                .map_err(|_| DbError::Invariant("corrupt addr_utxos txid length".into()))?;
            out.push((Txid::from_bytes(arr), vout, v.value()));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Looks up a single [`SparkNameRecord`] by alias name (case-insensitive) via point read.
    pub fn get_spark_name(&self, name: &str) -> Result<Option<SparkNameRecord>> {
        let key: Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(SPARK_NAMES)?;
        tbl.get(key.as_ref())?
            .map(|v| decode(v.value()))
            .transpose()
    }

    /// Returns stored [`SparkNameRecord`] entries (up to `limit`).
    pub fn list_spark_names(&self, limit: usize) -> Result<Vec<SparkNameRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(SPARK_NAMES)?;
        let mut out = Vec::with_capacity(limit.min(256));
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(decode(v.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Returns stored [`MnRecord`] entries (up to `limit`).
    pub fn list_masternodes(&self, limit: usize) -> Result<Vec<MnRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(MASTERNODES)?;
        let mut out = Vec::with_capacity(limit.min(1024));
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(decode(v.value())?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Returns daily chart rows `(utc_day, DailyStats)` in ascending chronological order.
    pub fn list_daily_stats(&self) -> Result<Vec<(u32, DailyStats)>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(CHART_DAILY)?;
        let mut out = Vec::new();
        for item in tbl.iter()? {
            let (k, v) = item?;
            out.push((k.value(), decode(v.value())?));
        }
        Ok(out)
    }

    /// Returns the current [`SupplyBreakdown`] (mined subsidy plus Firo Core `gettotalsupply`
    /// mainnet historical adjustments).
    pub fn supply_breakdown(&self) -> Result<SupplyBreakdown> {
        let summary = self.chain_summary()?;
        Ok(supply_breakdown(
            self.network,
            summary.indexed_height,
            summary.total_issued_sat,
        ))
    }

    #[cfg(test)]
    pub(crate) fn debug_dump_all_tables(&self) -> Result<TableDump> {
        let txn = self.db.begin_read()?;
        let mut out: TableDump = BTreeMap::new();

        {
            let tbl = txn.open_table(META)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().as_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("meta", rows);
        }
        for (name, def) in [
            ("headers_by_height", HEADERS_BY_HEIGHT),
            ("blocks_by_height", BLOCKS_BY_HEIGHT),
            ("block_txids", BLOCK_TXIDS),
            ("chart_daily", CHART_DAILY),
            ("undo_log", UNDO_LOG),
        ] {
            let tbl = txn.open_table(def)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_be_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert(name, rows);
        }
        for (name, def) in [
            ("header_height_by_hash", HEADER_HEIGHT_BY_HASH),
            ("height_by_hash", HEIGHT_BY_HASH),
        ] {
            let tbl = txn.open_table(def)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_be_bytes().to_vec()));
            }
            out.insert(name, rows);
        }
        for (name, def) in [
            ("tx_loc", TX_LOC),
            ("addr_summary", ADDR_SUMMARY),
            ("masternodes", MASTERNODES),
        ] {
            let tbl = txn.open_table(def)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().to_vec(), v.value().to_vec()));
            }
            out.insert(name, rows);
        }
        {
            let tbl = txn.open_table(ADDR_BY_BALANCE)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, _) = item?;
                let (bal, ak) = k.value();
                let mut key_bytes = Vec::with_capacity(29);
                key_bytes.extend_from_slice(&bal.to_be_bytes());
                key_bytes.extend_from_slice(ak);
                rows.push((key_bytes, Vec::new()));
            }
            out.insert("addr_by_balance", rows);
        }
        {
            let tbl = txn.open_table(UTXOS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (txid, vout) = k.value();
                let mut key_bytes = Vec::with_capacity(36);
                key_bytes.extend_from_slice(txid);
                key_bytes.extend_from_slice(&vout.to_be_bytes());
                rows.push((key_bytes, v.value().to_vec()));
            }
            out.insert("utxos", rows);
        }
        {
            let tbl = txn.open_table(SPENT_BY)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (prev_txid, prev_vout) = k.value();
                let (sp_txid, sp_vin) = v.value();
                let mut key_bytes = Vec::with_capacity(36);
                key_bytes.extend_from_slice(prev_txid);
                key_bytes.extend_from_slice(&prev_vout.to_be_bytes());
                let mut val_bytes = Vec::with_capacity(36);
                val_bytes.extend_from_slice(sp_txid);
                val_bytes.extend_from_slice(&sp_vin.to_be_bytes());
                rows.push((key_bytes, val_bytes));
            }
            out.insert("spent_by", rows);
        }
        {
            let tbl = txn.open_table(ADDR_TXS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (ak, h, idx) = k.value();
                let mut key_bytes = Vec::with_capacity(29);
                key_bytes.extend_from_slice(ak);
                key_bytes.extend_from_slice(&h.to_be_bytes());
                key_bytes.extend_from_slice(&idx.to_be_bytes());
                rows.push((key_bytes, v.value().to_le_bytes().to_vec()));
            }
            out.insert("addr_txs", rows);
        }
        {
            let tbl = txn.open_table(ADDR_UTXOS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (ak, txid, vout) = k.value();
                let mut key_bytes = Vec::with_capacity(57);
                key_bytes.extend_from_slice(ak);
                key_bytes.extend_from_slice(txid);
                key_bytes.extend_from_slice(&vout.to_be_bytes());
                rows.push((key_bytes, v.value().to_le_bytes().to_vec()));
            }
            out.insert("addr_utxos", rows);
        }
        {
            let tbl = txn.open_table(SPARK_EVENTS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (h, idx) = k.value();
                let mut key_bytes = Vec::with_capacity(8);
                key_bytes.extend_from_slice(&h.to_be_bytes());
                key_bytes.extend_from_slice(&idx.to_be_bytes());
                rows.push((key_bytes, v.value().to_vec()));
            }
            out.insert("spark_events", rows);
        }
        {
            let tbl = txn.open_table(SPARK_NAMES)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                rows.push((k.value().as_bytes().to_vec(), v.value().to_vec()));
            }
            out.insert("spark_names", rows);
        }
        {
            let tbl = txn.open_table(LLMQ_QUORUMS)?;
            let mut rows = Vec::new();
            for item in tbl.iter()? {
                let (k, v) = item?;
                let (qt, qh) = k.value();
                let mut key_bytes = Vec::with_capacity(33);
                key_bytes.push(qt);
                key_bytes.extend_from_slice(qh);
                rows.push((key_bytes, v.value().to_vec()));
            }
            out.insert("llmq_quorums", rows);
        }
        Ok(out)
    }
}

// ── In-memory batch write-coalescing overlay ─────────────────────────────────

#[cfg(test)]
type TableDump = BTreeMap<&'static str, Vec<(Vec<u8>, Vec<u8>)>>;

enum EntryState<V> {
    Absent,
    Clean(V),
    FreshInsert(V),
    DirtyUpdate(V),
    DirtyDelete,
}

struct StagedTable<K, V> {
    entries: BTreeMap<K, EntryState<V>>,
}

impl<K, V> Default for StagedTable<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone, V> StagedTable<K, V> {
    fn get<F>(&mut self, key: &K, load: F) -> Result<Option<&V>>
    where
        F: FnOnce(&K) -> Result<Option<V>>,
    {
        if !self.entries.contains_key(key) {
            let state = match load(key)? {
                Some(v) => EntryState::Clean(v),
                None => EntryState::Absent,
            };
            self.entries.insert(key.clone(), state);
        }
        Ok(match self.entries.get(key) {
            Some(
                EntryState::Clean(v) | EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v),
            ) => Some(v),
            Some(EntryState::Absent | EntryState::DirtyDelete) | None => None,
        })
    }

    fn insert_fresh(&mut self, key: K, val: V) {
        match self.entries.entry(key) {
            Entry::Vacant(v) => {
                v.insert(EntryState::FreshInsert(val));
            }
            Entry::Occupied(mut o) => {
                let next = match o.get() {
                    EntryState::Absent | EntryState::FreshInsert(_) => EntryState::FreshInsert(val),
                    EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete => {
                        EntryState::DirtyUpdate(val)
                    }
                };
                *o.get_mut() = next;
            }
        }
    }

    fn insert_any(&mut self, key: K, val: V) {
        match self.entries.entry(key) {
            Entry::Vacant(v) => {
                v.insert(EntryState::DirtyUpdate(val));
            }
            Entry::Occupied(mut o) => {
                let next = match o.get() {
                    EntryState::Absent | EntryState::FreshInsert(_) => EntryState::FreshInsert(val),
                    EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete => {
                        EntryState::DirtyUpdate(val)
                    }
                };
                *o.get_mut() = next;
            }
        }
    }

    fn remove_returning<F>(&mut self, key: K, load: F) -> Result<Option<V>>
    where
        F: FnOnce(&K) -> Result<Option<V>>,
    {
        match self.entries.entry(key) {
            Entry::Occupied(mut o) => match o.get_mut() {
                EntryState::Absent | EntryState::DirtyDelete => Ok(None),
                state @ EntryState::FreshInsert(_) => {
                    let prev = std::mem::replace(state, EntryState::Absent);
                    match prev {
                        EntryState::FreshInsert(v) => Ok(Some(v)),
                        _ => unreachable!(),
                    }
                }
                state @ (EntryState::Clean(_) | EntryState::DirtyUpdate(_)) => {
                    let prev = std::mem::replace(state, EntryState::DirtyDelete);
                    match prev {
                        EntryState::Clean(v) | EntryState::DirtyUpdate(v) => Ok(Some(v)),
                        _ => unreachable!(),
                    }
                }
            },
            Entry::Vacant(v) => {
                if let Some(val) = load(v.key())? {
                    v.insert(EntryState::DirtyDelete);
                    Ok(Some(val))
                } else {
                    v.insert(EntryState::Absent);
                    Ok(None)
                }
            }
        }
    }

    fn remove_blind(&mut self, key: K) {
        match self.entries.entry(key) {
            Entry::Vacant(v) => {
                v.insert(EntryState::DirtyDelete);
            }
            Entry::Occupied(mut o) => {
                let next = match o.get() {
                    EntryState::Absent | EntryState::FreshInsert(_) => EntryState::Absent,
                    EntryState::Clean(_) | EntryState::DirtyUpdate(_) | EntryState::DirtyDelete => {
                        EntryState::DirtyDelete
                    }
                };
                *o.get_mut() = next;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum AddrStep {
    Connect {
        rec_sat: u64,
        sp_sat: u64,
        tx_count: u64,
        created_utxos: u64,
        spent_utxos: u64,
    },
    Undo {
        rec_sat: u64,
        sp_sat: u64,
        tx_count: u64,
        created_utxos: u64,
        spent_utxos: u64,
    },
}

struct AddrMutations {
    first: AddrStep,
    rest: Vec<AddrStep>,
}

impl AddrMutations {
    const fn new(first: AddrStep) -> Self {
        Self {
            first,
            rest: Vec::new(),
        }
    }

    fn push(&mut self, step: AddrStep) {
        self.rest.push(step);
    }

    fn apply(&self, initial: Option<AddrTotals>) -> Option<AddrTotals> {
        let mut current = initial;
        for step in std::iter::once(&self.first).chain(self.rest.iter()) {
            match *step {
                AddrStep::Connect {
                    rec_sat,
                    sp_sat,
                    tx_count,
                    created_utxos,
                    spent_utxos,
                } => {
                    let mut totals = current.unwrap_or_default();
                    totals.received_sat = totals.received_sat.saturating_add(rec_sat);
                    totals.spent_sat = totals.spent_sat.saturating_add(sp_sat);
                    totals.balance_sat = totals
                        .balance_sat
                        .saturating_add(rec_sat)
                        .saturating_sub(sp_sat);
                    totals.tx_count = totals.tx_count.saturating_add(tx_count);
                    totals.utxo_count = totals
                        .utxo_count
                        .saturating_add(created_utxos)
                        .saturating_sub(spent_utxos);
                    current = Some(totals);
                }
                AddrStep::Undo {
                    rec_sat,
                    sp_sat,
                    tx_count,
                    created_utxos,
                    spent_utxos,
                } => {
                    if let Some(mut totals) = current {
                        totals.received_sat = totals.received_sat.saturating_sub(rec_sat);
                        totals.spent_sat = totals.spent_sat.saturating_sub(sp_sat);
                        totals.balance_sat = totals
                            .balance_sat
                            .saturating_add(sp_sat)
                            .saturating_sub(rec_sat);
                        totals.tx_count = totals.tx_count.saturating_sub(tx_count);
                        totals.utxo_count = totals
                            .utxo_count
                            .saturating_add(spent_utxos)
                            .saturating_sub(created_utxos);
                        if totals.tx_count == 0 && totals.utxo_count == 0 {
                            current = None;
                        } else {
                            current = Some(totals);
                        }
                    }
                }
            }
        }
        current
    }
}

#[derive(Default)]
struct BatchOverlay {
    blocks: StagedTable<u32, BlockMeta>,
    block_txids: StagedTable<u32, Vec<u8>>,
    height_by_hash: StagedTable<[u8; 32], u32>,
    tx_loc: StagedTable<[u8; 32], TxLoc>,
    utxos: StagedTable<([u8; 32], u32), UtxoEntry>,
    spent_by: StagedTable<([u8; 32], u32), ([u8; 32], u32)>,
    addr_mutations: BTreeMap<AddrKey, AddrMutations>,
    addr_txs: StagedTable<(AddrKey, u32, u32), i64>,
    addr_utxos: StagedTable<(AddrKey, [u8; 32], u32), u64>,
    spark_events: StagedTable<(u32, u32), SparkEvent>,
    spark_names: StagedTable<String, SparkNameRecord>,
    chart_daily: StagedTable<u32, DailyStats>,
    undo_log: StagedTable<u32, BlockUndo>,
}

impl BatchOverlay {
    fn prefetch_utxos(
        &mut self,
        utxos_tbl: &Table<OutPointKey<'_>, &[u8]>,
        sorted_keys: &[([u8; 32], u32)],
    ) -> Result<()> {
        for &key in sorted_keys {
            let state = match utxos_tbl.get((key.0.as_slice(), key.1))? {
                Some(raw) => EntryState::Clean(decode(raw.value())?),
                None => EntryState::Absent,
            };
            self.utxos.entries.insert(key, state);
        }
        Ok(())
    }

    fn push_addr_step(&mut self, ak: AddrKey, step: AddrStep) {
        self.addr_mutations
            .entry(ak)
            .and_modify(|m| m.push(step))
            .or_insert_with(|| AddrMutations::new(step));
    }

    #[allow(clippy::too_many_arguments)]
    fn flush(
        self,
        blocks_tbl: &mut Table<u32, &[u8]>,
        block_txids_tbl: &mut Table<u32, &[u8]>,
        hash_tbl: &mut Table<&[u8], u32>,
        tx_loc_tbl: &mut Table<&[u8], &[u8]>,
        utxos_tbl: &mut Table<OutPointKey<'_>, &[u8]>,
        spent_by_tbl: &mut Table<OutPointKey<'_>, OutPointKey<'_>>,
        addr_summary_tbl: &mut Table<&[u8], &[u8]>,
        addr_by_balance_tbl: &mut Table<(u64, &[u8]), ()>,
        addr_txs_tbl: &mut Table<(&[u8], u32, u32), i64>,
        addr_utxos_tbl: &mut Table<(&[u8], &[u8], u32), u64>,
        spark_events_tbl: &mut Table<(u32, u32), &[u8]>,
        spark_names_tbl: &mut Table<&str, &[u8]>,
        chart_daily_tbl: &mut Table<u32, &[u8]>,
        undo_tbl: &mut Table<u32, &[u8]>,
    ) -> Result<()> {
        let mut scratch = Vec::with_capacity(512);
        for (h, state) in self.blocks.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    blocks_tbl.insert(h, encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    blocks_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.block_txids.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    block_txids_tbl.insert(h, v.as_slice())?;
                }
                EntryState::DirtyDelete => {
                    block_txids_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (hash, state) in self.height_by_hash.entries {
            match state {
                EntryState::FreshInsert(h) | EntryState::DirtyUpdate(h) => {
                    hash_tbl.insert(hash.as_slice(), h)?;
                }
                EntryState::DirtyDelete => {
                    hash_tbl.remove(hash.as_slice())?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (txid, state) in self.tx_loc.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    tx_loc_tbl.insert(txid.as_slice(), encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    tx_loc_tbl.remove(txid.as_slice())?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((txid, vout), state) in self.utxos.entries {
            match state {
                EntryState::FreshInsert(v) | EntryState::DirtyUpdate(v) => {
                    utxos_tbl.insert((txid.as_slice(), vout), encode_into(&v, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    utxos_tbl.remove((txid.as_slice(), vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((prev_txid, prev_vout), state) in self.spent_by.entries {
            match state {
                EntryState::FreshInsert((sp_txid, sp_vin))
                | EntryState::DirtyUpdate((sp_txid, sp_vin)) => {
                    spent_by_tbl.insert(
                        (prev_txid.as_slice(), prev_vout),
                        (sp_txid.as_slice(), sp_vin),
                    )?;
                }
                EntryState::DirtyDelete => {
                    spent_by_tbl.remove((prev_txid.as_slice(), prev_vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        let mut bal_removals: Vec<(u64, AddrKey)> = Vec::new();
        let mut bal_inserts: Vec<(u64, AddrKey)> = Vec::new();
        for (ak, muts) in self.addr_mutations {
            let initial = addr_summary_tbl
                .get(ak.as_bytes().as_slice())?
                .map(|v| decode::<AddrTotals>(v.value()))
                .transpose()?;
            let old_bal = initial.map_or(0, |t| t.balance_sat);
            let had_initial = initial.is_some();
            let new_bal = if let Some(totals) = muts.apply(initial) {
                addr_summary_tbl.insert(
                    ak.as_bytes().as_slice(),
                    encode_into(&totals, &mut scratch)?,
                )?;
                totals.balance_sat
            } else {
                if had_initial {
                    addr_summary_tbl.remove(ak.as_bytes().as_slice())?;
                }
                0
            };
            if old_bal != new_bal {
                if old_bal > 0 {
                    bal_removals.push((old_bal, ak));
                }
                if new_bal > 0 {
                    bal_inserts.push((new_bal, ak));
                }
            }
        }
        bal_removals.sort_unstable();
        for (bal, ak) in bal_removals {
            addr_by_balance_tbl.remove((bal, ak.as_bytes().as_slice()))?;
        }
        bal_inserts.sort_unstable();
        for (bal, ak) in bal_inserts {
            addr_by_balance_tbl.insert((bal, ak.as_bytes().as_slice()), ())?;
        }
        for ((ak, h, idx), state) in self.addr_txs.entries {
            match state {
                EntryState::FreshInsert(delta) | EntryState::DirtyUpdate(delta) => {
                    addr_txs_tbl.insert((ak.as_bytes().as_slice(), h, idx), delta)?;
                }
                EntryState::DirtyDelete => {
                    addr_txs_tbl.remove((ak.as_bytes().as_slice(), h, idx))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for ((ak, txid, vout), state) in self.addr_utxos.entries {
            match state {
                EntryState::FreshInsert(val) | EntryState::DirtyUpdate(val) => {
                    addr_utxos_tbl
                        .insert((ak.as_bytes().as_slice(), txid.as_slice(), vout), val)?;
                }
                EntryState::DirtyDelete => {
                    addr_utxos_tbl.remove((ak.as_bytes().as_slice(), txid.as_slice(), vout))?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (key, state) in self.spark_events.entries {
            match state {
                EntryState::FreshInsert(ev) | EntryState::DirtyUpdate(ev) => {
                    spark_events_tbl.insert(key, encode_into(&ev, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    spark_events_tbl.remove(key)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (name, state) in self.spark_names.entries {
            match state {
                EntryState::FreshInsert(rec) | EntryState::DirtyUpdate(rec) => {
                    spark_names_tbl.insert(name.as_str(), encode_into(&rec, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    spark_names_tbl.remove(name.as_str())?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (day, state) in self.chart_daily.entries {
            match state {
                EntryState::FreshInsert(daily) | EntryState::DirtyUpdate(daily) => {
                    chart_daily_tbl.insert(day, encode_into(&daily, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    chart_daily_tbl.remove(day)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        for (h, state) in self.undo_log.entries {
            match state {
                EntryState::FreshInsert(undo) | EntryState::DirtyUpdate(undo) => {
                    undo_tbl.insert(h, encode_into(&undo, &mut scratch)?)?;
                }
                EntryState::DirtyDelete => {
                    undo_tbl.remove(h)?;
                }
                EntryState::Absent | EntryState::Clean(_) => {}
            }
        }
        Ok(())
    }
}

/// Returns `true` if `rec` is active and unexpired at `height`, matching Firo Core's
/// `CSparkNameManager::RemoveSparkNamesLosingValidity` (`nHeight >= sparkNameValidityHeight`
/// removes expired names).
#[inline]
pub const fn is_spark_name_active(rec: &SparkNameRecord, height: u32) -> bool {
    rec.active && rec.expires_height > height
}

fn next_spark_name_record(
    key: String,
    prev: Option<&SparkNameRecord>,
    name_data: SparkNameTxData,
    txid_bytes: [u8; 32],
    height: u32,
) -> SparkNameRecord {
    let active = name_data.operation != SparkNameOperation::Unregister;
    let expires_height = if active {
        let base_height = prev
            .filter(|p| is_spark_name_active(p, height))
            .map_or(height, |p| p.expires_height);
        base_height.saturating_add(name_data.validity_blocks)
    } else {
        height
    };
    let additional_info = name_data.additional_info_lossy().into_owned();
    SparkNameRecord {
        name: key,
        spark_address: name_data.spark_address,
        txid: txid_bytes,
        updated_height: height,
        expires_height,
        additional_info,
        active,
    }
}

fn apply_spark_name_update_staged(
    staged: &mut StagedTable<String, SparkNameRecord>,
    spark_names_tbl: &Table<&str, &[u8]>,
    undo_log: &mut Vec<(String, Option<SparkNameRecord>)>,
    name_data: SparkNameTxData,
    txid_bytes: [u8; 32],
    height: u32,
) -> Result<()> {
    let key = name_data.name.to_ascii_lowercase();
    let prev = staged
        .get(&key, |k| {
            spark_names_tbl
                .get(k.as_str())?
                .map(|v| decode::<SparkNameRecord>(v.value()))
                .transpose()
        })?
        .cloned();
    undo_log.push((key.clone(), prev.clone()));

    let rec = next_spark_name_record(key.clone(), prev.as_ref(), name_data, txid_bytes, height);
    staged.insert_any(key, rec);
    Ok(())
}

/// Decodes a `TxType::Spark` or `TxType::SparkV2` transaction's `extra_payload` into its
/// [`SpendTransaction`] plus any trailing [`SparkNameTxData`] extension (matching Firo Core's
/// `CSparkNameManager::ParseSparkNameTxData`).
pub fn decode_spark_spend_payload(
    tx: &Transaction,
) -> Option<(SpendTransaction, Option<SparkNameTxData>)> {
    if !matches!(tx.tx_type, TxType::Spark | TxType::SparkV2) || tx.extra_payload.is_empty() {
        return None;
    }
    let ver = if tx.tx_type == TxType::SparkV2 {
        SpendTransactionVersion::V2
    } else {
        SpendTransactionVersion::V1
    };
    let smint_count = tx
        .outputs
        .iter()
        .filter(|o| ScriptKind::classify(&o.script_pubkey) == ScriptKind::SparkSMint)
        .count();
    let mut cursor = tx.extra_payload.as_slice();
    let spend =
        SpendTransaction::decode_payload(&mut cursor, spark_params(), ver, smint_count).ok()?;
    let name = if cursor.is_empty() {
        None
    } else {
        decode_spark_name_tail(cursor, tx.tx_type == TxType::SparkV2)
    };
    Some((spend, name))
}

/// Extracts an attached [`SparkNameTxData`] from a `TxType::Spark`, `TxType::SparkV2`,
/// or `TxType::Alias` transaction.
pub fn extract_spark_name_data(tx: &Transaction) -> Option<SparkNameTxData> {
    match tx.tx_type {
        TxType::Spark | TxType::SparkV2 => decode_spark_spend_payload(tx)?.1,
        TxType::Alias => decode_spark_name_tail(&tx.extra_payload, false),
        _ => None,
    }
}

fn decode_spark_name_tail(bytes: &[u8], require_canonical_end: bool) -> Option<SparkNameTxData> {
    if bytes.is_empty() {
        return None;
    }
    let mut cursor = bytes;
    let name_data = SparkNameTxData::consensus_decode(&mut cursor).ok()?;
    if require_canonical_end && !cursor.is_empty() {
        return None;
    }
    if name_data.validate_syntax().is_ok() {
        Some(name_data)
    } else {
        None
    }
}
