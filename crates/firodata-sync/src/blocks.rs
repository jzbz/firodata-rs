//! Parallel multi-peer P2P block downloader, merkle verifier, sequential
//! indexer bridge, and reorg reconciler.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use firo_rs::p2p::{Inventory, NetworkMessage};
use firo_rs::{Block, BlockHash, Network, Txid};
use firodata_db::{ChainStore, ChainSummary, PreparedBlob, PreparedBlock};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::SyncStatus;
use crate::error::{Result, SyncError};
use crate::live::LiveEvent;
use crate::mempool::Mempool;
use crate::peer_pool::{bulk_sync_peer_config, connect_peer_with_config};

/// Number of verified header hashes prefetched at a time by [`LazyChunkQueue`].
const HEADER_PREFETCH_WINDOW: u32 = 2_048;
/// Cooldown duration before retrying a block-download candidate that failed or timed out.
const CANDIDATE_COOLDOWN: Duration = Duration::from_secs(30);
/// Cap on per-candidate TCP connect + P2P handshake timeout during block downloads.
const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

type FailedPeers = Arc<StdMutex<HashMap<SocketAddr, Instant>>>;
/// Number of indexed blocks between durable (`fsync`ed) blob + `redb` checkpoints during IBD.
const IBD_DURABLE_INTERVAL_BLOCKS: u32 = 4_096;
/// Maximum consecutive non-durable write transactions before forcing a durable checkpoint,
/// bounding `redb` copy-on-write page retention when `--batch-size` is small.
const IBD_DURABLE_MAX_BATCHES: u32 = 8;

/// Tuning parameters for parallel block downloading and batch indexing.
#[derive(Debug, Clone)]
pub struct BlockSyncConfig {
    /// Number of concurrent P2P block-download worker tasks.
    pub workers: usize,
    /// Number of blocks requested per `getdata` message.
    pub chunk_size: usize,
    /// Number of contiguous blocks committed per `redb` transaction during IBD.
    pub ibd_batch_size: usize,
    /// Maximum out-of-order verified blocks buffered in memory ahead of the indexer.
    pub max_buffered_blocks: usize,
    /// Per-operation peer I/O timeout.
    pub peer_timeout: Duration,
}

impl Default for BlockSyncConfig {
    fn default() -> Self {
        Self {
            workers: 6,
            // Matches Firo Core's MAX_BLOCKS_IN_TRANSIT_PER_PEER (16); larger getdata
            // block batches cause mainnet peers to drop the connection.
            chunk_size: 16,
            ibd_batch_size: 512,
            max_buffered_blocks: 1024,
            peer_timeout: Duration::from_secs(20),
        }
    }
}

/// Ensures genesis block (height `0`) is indexed if `chain.redb` has no blocks yet.
pub fn ensure_genesis_block(store: &ChainStore) -> Result<()> {
    let summary = store.chain_summary()?;
    if summary.indexed_height.is_some() {
        return Ok(());
    }
    let genesis = Block::genesis(store.network());
    store.connect_blocks_batch(&[(0, &genesis)])?;
    info!("indexed genesis block 0 ({})", genesis.block_hash());
    Ok(())
}

/// Reconciles the indexed chain against the verified header chain, rolling back
/// via `undo_log` if a reorg moved the canonical header tip onto a different branch.
pub fn reconcile_reorg(store: &ChainStore) -> Result<Option<u32>> {
    let summary = store.chain_summary()?;
    let (Some(indexed_h), Some(header_h)) = (summary.indexed_height, summary.header_height) else {
        return Ok(None);
    };

    let check_h = indexed_h.min(header_h);
    let indexed_matches = match (store.get_block_meta(check_h)?, store.get_header(check_h)?) {
        (Some(b), Some(h)) => b.hash == h.hash,
        _ => false,
    };
    if indexed_h <= header_h && indexed_matches {
        return Ok(None);
    }

    // Walk backwards to locate the highest common ancestor between indexed blocks and headers.
    let mut ancestor = check_h;
    loop {
        if let (Some(b), Some(h)) = (store.get_block_meta(ancestor)?, store.get_header(ancestor)?)
            && b.hash == h.hash
        {
            break;
        }
        if ancestor == 0 {
            return Err(SyncError::Protocol(
                "genesis block hash mismatch between indexed blocks and headers".into(),
            ));
        }
        ancestor -= 1;
    }

    warn!(
        "reorg detected: rolling back indexed chain from height {indexed_h} to common ancestor {ancestor}"
    );
    store.rollback_to_height(ancestor)?;
    Ok(Some(ancestor))
}

struct BatchCommitOutcome {
    summary: ChainSummary,
    confirmed_txids: Vec<Txid>,
    live_events: Vec<LiveEvent>,
}

enum IndexerCmd {
    PrepareSync {
        reply: oneshot::Sender<Result<()>>,
    },
    ConnectBatch {
        blocks: Vec<PreparedBlock>,
        collect_txids: bool,
        collect_events: bool,
        durable: bool,
        reply: oneshot::Sender<Result<BatchCommitOutcome>>,
    },
    FlushDurable {
        reply: oneshot::Sender<Result<()>>,
    },
}

struct IndexerHandle {
    tx: Option<std::sync::mpsc::SyncSender<IndexerCmd>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for IndexerHandle {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Persistent dedicated OS thread executing synchronous [`ChainStore`] block commits.
///
/// Pinning all `redb` batch writes and page-cache evictions to one long-lived OS thread
/// prevents Tokio work-stealing migrations from multiplying `4 KiB` `Arc<[u8]>` page
/// allocations across per-thread allocator heaps and keeps async worker threads unblocked.
pub(crate) struct BlockIndexer {
    store: Arc<ChainStore>,
    worker: std::sync::Mutex<Option<IndexerHandle>>,
}

impl BlockIndexer {
    pub(crate) fn new(store: Arc<ChainStore>) -> Self {
        Self {
            store,
            worker: std::sync::Mutex::new(None),
        }
    }

    fn send(&self, cmd: IndexerCmd) -> Result<()> {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let needs_spawn = match guard.as_ref() {
            None => true,
            Some(h) => h
                .join
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished),
        };
        if needs_spawn {
            let (tx, rx) = std::sync::mpsc::sync_channel::<IndexerCmd>(2);
            let store = Arc::clone(&self.store);
            let join = std::thread::Builder::new()
                .name("firodata-indexer".into())
                .spawn(move || run_indexer_thread(&store, rx))
                .map_err(SyncError::Io)?;
            *guard = Some(IndexerHandle {
                tx: Some(tx),
                join: Some(join),
            });
        }
        let sender = guard
            .as_ref()
            .and_then(|h| h.tx.as_ref())
            .cloned()
            .ok_or_else(|| SyncError::Protocol("block indexer channel unavailable".into()))?;
        drop(guard);
        sender
            .send(cmd)
            .map_err(|_| SyncError::Protocol("block indexer worker thread exited".into()))
    }

    async fn prepare_sync(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::PrepareSync { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| SyncError::Protocol("block indexer worker dropped prepare reply".into()))?
    }

    fn start_connect_batch(
        &self,
        blocks: Vec<PreparedBlock>,
        collect_txids: bool,
        collect_events: bool,
        durable: bool,
    ) -> Result<oneshot::Receiver<Result<BatchCommitOutcome>>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::ConnectBatch {
            blocks,
            collect_txids,
            collect_events,
            durable,
            reply: reply_tx,
        })?;
        Ok(reply_rx)
    }

    async fn flush_durable(&self) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send(IndexerCmd::FlushDurable { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| SyncError::Protocol("block indexer worker dropped flush reply".into()))?
    }
}

fn run_indexer_thread(store: &ChainStore, rx: std::sync::mpsc::Receiver<IndexerCmd>) {
    for cmd in rx {
        match cmd {
            IndexerCmd::PrepareSync { reply } => {
                let res = ensure_genesis_block(store).and_then(|()| {
                    let _ = reconcile_reorg(store)?;
                    Ok(())
                });
                let _ = reply.send(res);
            }
            IndexerCmd::ConnectBatch {
                blocks,
                collect_txids,
                collect_events,
                durable,
                reply,
            } => {
                let live_events = if collect_events {
                    build_live_events(&blocks)
                } else {
                    Vec::new()
                };
                let res = store
                    .connect_prepared_blocks_batch(&blocks, collect_txids, durable)
                    .map_err(SyncError::from)
                    .map(|(summary, confirmed_txids)| BatchCommitOutcome {
                        summary,
                        confirmed_txids,
                        live_events,
                    });
                drop(blocks);
                let _ = reply.send(res);
            }
            IndexerCmd::FlushDurable { reply } => {
                let res = store.flush_durable_with_blobs().map_err(SyncError::from);
                let _ = reply.send(res);
            }
        }
    }
}

/// Downloads and sequentially indexes blocks up to `target_height` using parallel
/// P2P workers, updating `status` on every committed batch.
pub async fn sync_blocks_to_height(
    store: Arc<ChainStore>,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
) -> Result<u32> {
    let indexer = BlockIndexer::new(Arc::clone(&store));
    sync_blocks_to_height_with_hooks(
        store,
        &indexer,
        candidates,
        target_height,
        cfg,
        status,
        shutdown,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sync_blocks_to_height_with_hooks(
    store: Arc<ChainStore>,
    indexer: &BlockIndexer,
    candidates: Vec<SocketAddr>,
    target_height: u32,
    cfg: &BlockSyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    shutdown: watch::Receiver<bool>,
    mempool: Option<Arc<Mempool>>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
) -> Result<u32> {
    indexer.prepare_sync().await?;

    let summary = store.chain_summary()?;
    let start_height = summary.indexed_height.map_or(0, |h| h + 1);
    if start_height > target_height {
        return Ok(0);
    }
    if candidates.is_empty() {
        return Err(SyncError::NoPeers);
    }

    // Build a bounded lazy header chunk queue so large IBD syncs never materialize
    // all 1.4M+ header hashes in memory upfront.
    let chunk_size = cfg.chunk_size.max(1);
    let lazy_queue =
        LazyChunkQueue::new(Arc::clone(&store), start_height, target_height, chunk_size)?;

    let total_needed = target_height - start_height + 1;
    let total_chunks = (total_needed as usize).div_ceil(chunk_size);
    let worker_count = cfg.workers.min(candidates.len()).max(1);
    info!(
        "downloading {total_needed} blocks ({start_height}..={target_height}) across {worker_count} workers ({total_chunks} chunks)"
    );

    let queue: ChunkQueue = Arc::new(Mutex::new(lazy_queue));
    let failed_peers: FailedPeers = Arc::new(StdMutex::new(HashMap::new()));
    let buffered_count = Arc::new(AtomicUsize::new(0));
    let batch_window = u32::try_from(cfg.ibd_batch_size.max(1)).unwrap_or(512);
    let commit_horizon = Arc::new(AtomicU32::new(start_height.saturating_add(batch_window)));
    let chan_cap = cfg
        .max_buffered_blocks
        .saturating_add(cfg.ibd_batch_size)
        .saturating_add(worker_count.saturating_mul(chunk_size))
        .max(128);
    let (tx, mut rx) = mpsc::channel::<PreparedBlock>(chan_cap);

    let network = store.network();
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let queue = Arc::clone(&queue);
        let failed_peers = Arc::clone(&failed_peers);
        let candidates = candidates.clone();
        let tx = tx.clone();
        let buffered_count = Arc::clone(&buffered_count);
        let commit_horizon = Arc::clone(&commit_horizon);
        let shutdown = shutdown.clone();
        let peer_timeout = cfg.peer_timeout;
        let max_buffered = cfg.max_buffered_blocks;

        handles.push(tokio::spawn(async move {
            download_worker(
                worker_id,
                network,
                candidates,
                failed_peers,
                queue,
                tx,
                buffered_count,
                commit_horizon,
                max_buffered,
                peer_timeout,
                shutdown,
            )
            .await
        }));
    }
    drop(tx);

    // Sequential double-buffered indexer loop: overlap receiving newly downloaded blocks
    // with the active `redb` commit on `BlockIndexer`.
    let mut next_height = start_height;
    let mut pending: BTreeMap<u32, PreparedBlock> = BTreeMap::new();
    let mut inflight_commit: Option<(usize, bool, oneshot::Receiver<Result<BatchCommitOutcome>>)> =
        None;
    let mut undurable_blocks = 0u32;
    let mut undurable_batches = 0u32;
    let mut indexed_count = 0u32;
    let mut rx_closed = false;
    let started = Instant::now();
    let mut stop_rx = shutdown.clone();

    let apply_outcome = |outcome: BatchCommitOutcome,
                         batch_len: usize,
                         was_durable: bool,
                         undurable: &mut u32,
                         undurable_txns: &mut u32,
                         indexed: &mut u32| {
        let new_summary = outcome.summary;
        if let Some(mp) = &mempool {
            mp.evict_confirmed(&outcome.confirmed_txids);
        }
        if let Some(ev_tx) = &events_tx {
            for ev in outcome.live_events {
                let _ = ev_tx.send(ev);
            }
        }
        *indexed = indexed.saturating_add(batch_len as u32);
        if was_durable {
            *undurable = 0;
            *undurable_txns = 0;
        } else {
            *undurable = undurable.saturating_add(batch_len as u32);
            *undurable_txns = undurable_txns.saturating_add(1);
        }

        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let bps = f64::from(*indexed) / elapsed;
        info!(
            "indexed block {}/{} ({:.1} blk/s, total_txs={})",
            new_summary.indexed_height.unwrap_or(0),
            target_height,
            bps,
            new_summary.total_txs
        );

        let mut snap = (**status.load()).clone();
        snap.indexed_height = new_summary.indexed_height.unwrap_or(0);
        snap.header_height = new_summary.header_height.unwrap_or(0);
        snap.syncing = snap.indexed_height < snap.header_height;
        status.store(Arc::new(snap));
    };

    let insert_pending =
        |pb: PreparedBlock, next_h: u32, pending_map: &mut BTreeMap<u32, PreparedBlock>| {
            if pb.height < next_h || pending_map.insert(pb.height, pb).is_some() {
                buffered_count.fetch_sub(1, Ordering::Relaxed);
            }
        };

    let loop_res: Result<()> = async {
        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }

            if inflight_commit.is_none() {
                let mut contiguous_end = next_height;
                for (&h, _) in pending.range(next_height..) {
                    if h != contiguous_end {
                        break;
                    }
                    contiguous_end += 1;
                    if (contiguous_end - next_height) as usize >= cfg.ibd_batch_size {
                        break;
                    }
                }
                let ready_len = (contiguous_end - next_height) as usize;
                let is_final_batch = contiguous_end > target_height;
                let should_commit = ready_len > 0
                    && (ready_len >= cfg.ibd_batch_size
                        || is_final_batch
                        || rx_closed
                        || (total_needed <= 16 && ready_len as u32 >= total_needed));

                if should_commit {
                    let mut ready = Vec::with_capacity(ready_len);
                    while next_height < contiguous_end {
                        if let Some(pb) = pending.remove(&next_height) {
                            ready.push(pb);
                        }
                        next_height += 1;
                    }
                    let batch_len = ready.len();
                    let durable = is_final_batch
                        || rx_closed
                        || total_needed <= 16
                        || undurable_blocks.saturating_add(batch_len as u32)
                            >= IBD_DURABLE_INTERVAL_BLOCKS
                        || undurable_batches.saturating_add(1) >= IBD_DURABLE_MAX_BATCHES;
                    buffered_count.fetch_sub(batch_len, Ordering::Relaxed);
                    commit_horizon
                        .store(next_height.saturating_add(batch_window), Ordering::Release);
                    let reply_rx = indexer.start_connect_batch(
                        ready,
                        mempool.is_some(),
                        events_tx.is_some(),
                        durable,
                    )?;
                    inflight_commit = Some((batch_len, durable, reply_rx));
                    continue;
                }
            }

            if (next_height > target_height || rx_closed) && inflight_commit.is_none() {
                break;
            }

            if let Some((batch_len, was_durable, ref mut commit_rx)) = inflight_commit {
                if rx_closed || next_height > target_height {
                    let res = commit_rx.await.map_err(|_| {
                        SyncError::Protocol("block indexer worker dropped batch reply".into())
                    })?;
                    inflight_commit = None;
                    let outcome = res?;
                    apply_outcome(
                        outcome,
                        batch_len,
                        was_durable,
                        &mut undurable_blocks,
                        &mut undurable_batches,
                        &mut indexed_count,
                    );
                } else {
                    tokio::select! {
                        biased;
                        () = crate::wait_for_shutdown(&mut stop_rx) => break,
                        res = commit_rx => {
                            inflight_commit = None;
                            let outcome = res.map_err(|_| {
                                SyncError::Protocol("block indexer worker dropped batch reply".into())
                            })??;
                            apply_outcome(
                                outcome,
                                batch_len,
                                was_durable,
                                &mut undurable_blocks,
                                &mut undurable_batches,
                                &mut indexed_count,
                            );
                        }
                        item = rx.recv() => {
                            match item {
                                Some(pb) => {
                                    insert_pending(pb, next_height, &mut pending);
                                    while let Ok(more) = rx.try_recv() {
                                        insert_pending(more, next_height, &mut pending);
                                    }
                                }
                                None => {
                                    rx_closed = true;
                                }
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => break,
                    item = rx.recv() => {
                        match item {
                            Some(pb) => {
                                insert_pending(pb, next_height, &mut pending);
                                while let Ok(more) = rx.try_recv() {
                                    insert_pending(more, next_height, &mut pending);
                                }
                            }
                            None => {
                                rx_closed = true;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    // Await any in-flight commit before exiting so durability state stays exact.
    let mut post_err: Option<SyncError> = None;
    if let Some((batch_len, was_durable, commit_rx)) = inflight_commit.take() {
        match commit_rx.await {
            Ok(Ok(outcome)) => {
                apply_outcome(
                    outcome,
                    batch_len,
                    was_durable,
                    &mut undurable_blocks,
                    &mut undurable_batches,
                    &mut indexed_count,
                );
            }
            Ok(Err(e)) => {
                if post_err.is_none() {
                    post_err = Some(e);
                }
            }
            Err(_) => {
                if post_err.is_none() {
                    post_err = Some(SyncError::Protocol(
                        "block indexer worker dropped batch reply".into(),
                    ));
                }
            }
        }
    }

    // Guarantee all prior non-durable IBD commits and blob segments are fsynced to disk
    // on completion, shutdown, or error.
    if undurable_blocks > 0
        && let Err(e) = indexer.flush_durable().await
        && post_err.is_none()
    {
        post_err = Some(e);
    }

    drop(rx);
    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if post_err.is_none() {
                    post_err = Some(e);
                }
            }
            Err(e) => {
                if post_err.is_none() {
                    post_err = Some(SyncError::Protocol(format!(
                        "block download worker panicked: {e}"
                    )));
                }
            }
        }
    }

    loop_res?;
    if let Some(e) = post_err {
        return Err(e);
    }

    if !*shutdown.borrow() && next_height <= target_height {
        return Err(SyncError::Protocol(format!(
            "block download workers exited before reaching target height {target_height} (stopped at {})",
            next_height.saturating_sub(1)
        )));
    }

    Ok(indexed_count)
}

fn build_live_events(batch: &[PreparedBlock]) -> Vec<LiveEvent> {
    if batch.len() <= 16 {
        batch
            .iter()
            .map(|pb| LiveEvent::NewBlock {
                height: pb.height,
                hash: BlockHash::from_bytes(pb.block_hash).to_string(),
                tx_count: pb.block.transactions.len() as u32,
            })
            .collect()
    } else if let Some(pb) = batch.last() {
        vec![LiveEvent::NewBlock {
            height: pb.height,
            hash: BlockHash::from_bytes(pb.block_hash).to_string(),
            tx_count: pb.block.transactions.len() as u32,
        }]
    } else {
        Vec::new()
    }
}

type BlockChunk = Vec<(u32, BlockHash)>;
type ChunkQueue = Arc<Mutex<LazyChunkQueue>>;

#[derive(Debug)]
enum PopOutcome {
    Chunk(BlockChunk),
    Backpressured,
    Exhausted,
}

struct LazyChunkQueue {
    store: Arc<ChainStore>,
    next_height: u32,
    target_height: u32,
    chunk_size: usize,
    ready: VecDeque<BlockChunk>,
}

impl LazyChunkQueue {
    fn new(
        store: Arc<ChainStore>,
        start_height: u32,
        target_height: u32,
        chunk_size: usize,
    ) -> Result<Self> {
        let mut q = Self {
            store,
            next_height: start_height,
            target_height,
            chunk_size: chunk_size.max(1),
            ready: VecDeque::new(),
        };
        q.refill()?;
        Ok(q)
    }

    fn refill(&mut self) -> Result<()> {
        if self.next_height > self.target_height {
            return Ok(());
        }
        let window_end = self
            .next_height
            .saturating_add(HEADER_PREFETCH_WINDOW.saturating_sub(1))
            .min(self.target_height);
        let header_hashes = self
            .store
            .list_header_hashes(self.next_height, window_end)?;
        let mut header_iter = header_hashes.into_iter();
        let mut cur_chunk = Vec::with_capacity(self.chunk_size);
        for expected in self.next_height..=window_end {
            let Some((h, hash)) = header_iter.next() else {
                return Err(SyncError::Protocol(format!(
                    "missing header at height {expected} during block sync"
                )));
            };
            if h != expected {
                return Err(SyncError::Protocol(format!(
                    "missing header at height {expected} during block sync"
                )));
            }
            cur_chunk.push((h, hash));
            if cur_chunk.len() >= self.chunk_size {
                self.ready.push_back(std::mem::take(&mut cur_chunk));
                cur_chunk = Vec::with_capacity(self.chunk_size);
            }
        }
        if !cur_chunk.is_empty() {
            self.ready.push_back(cur_chunk);
        }
        self.next_height = window_end.saturating_add(1);
        Ok(())
    }

    fn has_work(&mut self) -> Result<bool> {
        if self.ready.is_empty() && self.next_height <= self.target_height {
            self.refill()?;
        }
        Ok(!self.ready.is_empty())
    }

    fn pop_if_allowed(
        &mut self,
        horizon: u32,
        buffered: usize,
        max_buffered: usize,
    ) -> Result<PopOutcome> {
        if self.ready.is_empty() && self.next_height <= self.target_height {
            self.refill()?;
        }
        let Some(front) = self.ready.front() else {
            return Ok(PopOutcome::Exhausted);
        };
        let front_needed_for_commit = front.first().is_some_and(|&(h, _)| h < horizon);
        if !front_needed_for_commit && buffered >= max_buffered {
            return Ok(PopOutcome::Backpressured);
        }
        Ok(PopOutcome::Chunk(
            self.ready.pop_front().expect("checked non-empty"),
        ))
    }

    fn requeue_sorted(&mut self, chunk: BlockChunk) {
        let Some(&(start_h, _)) = chunk.first() else {
            return;
        };
        let pos = self
            .ready
            .iter()
            .position(|existing| existing.first().is_some_and(|&(h, _)| h > start_h))
            .unwrap_or(self.ready.len());
        self.ready.insert(pos, chunk);
    }
}

fn prepare_downloaded_block(
    height: u32,
    block_hash: BlockHash,
    blk: Block,
) -> Result<PreparedBlock> {
    let txid_objs: Vec<Txid> = blk
        .transactions
        .iter()
        .map(firo_rs::Transaction::txid)
        .collect();
    let (merkle, mutated) = firo_rs::primitives::block::compute_merkle_root(&txid_objs);
    if mutated || merkle != blk.header.merkle_root {
        return Err(SyncError::InvalidMerkleRoot { height });
    }
    let txids: Vec<[u8; 32]> = txid_objs.into_iter().map(|t| *t.as_bytes()).collect();
    let blob = PreparedBlob::from_block(&blk)?;
    Ok(PreparedBlock::from_parts(
        height,
        blk,
        *block_hash.as_bytes(),
        txids,
        blob,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn download_worker(
    worker_id: usize,
    network: Network,
    candidates: Vec<SocketAddr>,
    failed_peers: FailedPeers,
    queue: ChunkQueue,
    tx: mpsc::Sender<PreparedBlock>,
    buffered_count: Arc<AtomicUsize>,
    commit_horizon: Arc<AtomicU32>,
    max_buffered: usize,
    peer_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut peer_idx = worker_id % candidates.len();
    let mut conn = None;
    let mut consecutive_failures = 0usize;
    let mut stop_rx = shutdown.clone();
    let dial_timeout = peer_timeout.min(MAX_DIAL_TIMEOUT);

    loop {
        if *stop_rx.borrow_and_update() {
            return Ok(());
        }

        // Connect to a healthy full peer *before* popping a chunk so an unreachable candidate
        // never holds a head-of-line `commit_horizon` chunk hostage while rotating peers.
        if conn.is_none() {
            let has_work = {
                let mut q = queue.lock().await;
                q.has_work()?
            };
            if !has_work {
                return Ok(());
            }

            let mut connected = false;
            let now = Instant::now();
            let all_cooled_down = failed_peers.lock().is_ok_and(|map| {
                candidates.iter().all(|addr| {
                    map.get(addr)
                        .is_some_and(|ts| now.saturating_duration_since(*ts) < CANDIDATE_COOLDOWN)
                })
            });

            for _ in 0..candidates.len() {
                if *stop_rx.borrow_and_update() {
                    return Ok(());
                }
                let addr = candidates[peer_idx % candidates.len()];
                peer_idx = peer_idx.wrapping_add(1);
                if !all_cooled_down
                    && failed_peers.lock().is_ok_and(|map| {
                        map.get(&addr).is_some_and(|ts| {
                            Instant::now().saturating_duration_since(*ts) < CANDIDATE_COOLDOWN
                        })
                    })
                {
                    continue;
                }
                let worker_cfg = bulk_sync_peer_config(network, 0, dial_timeout);
                let conn_res = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    res = connect_peer_with_config(addr, &worker_cfg) => res,
                };
                match conn_res {
                    Ok((c, info)) if info.is_full_node() => {
                        debug!("worker {worker_id} connected to {addr}");
                        if let Ok(mut map) = failed_peers.lock() {
                            map.remove(&addr);
                        }
                        conn = Some((addr, c));
                        connected = true;
                        break;
                    }
                    Ok(_) => {
                        if let Ok(mut map) = failed_peers.lock() {
                            map.insert(addr, Instant::now());
                        }
                    }
                    Err(e) => {
                        debug!("worker {worker_id} failed dialing {addr}: {e}");
                        if let Ok(mut map) = failed_peers.lock() {
                            map.insert(addr, Instant::now());
                        }
                    }
                }
            }
            if !connected {
                consecutive_failures += 1;
                if consecutive_failures >= 3 {
                    warn!("worker {worker_id} could not connect to any full peer, exiting");
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    () = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                continue;
            }
        }

        // Backpressure ahead-of-window chunks while always allowing chunks inside the active
        // batch `commit_horizon` so out-of-order blocks filling `max_buffered` never deadlock.
        let pop = {
            let mut q = queue.lock().await;
            let horizon = commit_horizon.load(Ordering::Acquire);
            q.pop_if_allowed(
                horizon,
                buffered_count.load(Ordering::Relaxed),
                max_buffered,
            )
        }?;
        let chunk = match pop {
            PopOutcome::Chunk(c) => c,
            PopOutcome::Backpressured => {
                tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => return Ok(()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                continue;
            }
            PopOutcome::Exhausted => return Ok(()),
        };

        let Some((peer_addr, ref mut peer)) = conn else {
            let mut q = queue.lock().await;
            q.requeue_sorted(chunk);
            continue;
        };

        let mut remaining: HashMap<BlockHash, u32> =
            chunk.iter().map(|&(h, hash)| (hash, h)).collect();
        let inv: Vec<Inventory> = chunk.iter().map(|&(_, h)| Inventory::block(h)).collect();

        let fetch_ok = async {
            const MAX_NON_MATCHING_FRAMES: usize = 256;
            peer.request_data(inv).await?;
            let chunk_deadline = Instant::now() + peer_timeout * 3;
            let mut non_matching_frames = 0usize;
            let mut prep_handles: Vec<(
                u32,
                BlockHash,
                tokio::task::JoinHandle<Result<PreparedBlock>>,
            )> = Vec::with_capacity(chunk.len());

            let mut recv_err: Option<SyncError> = None;
            while !remaining.is_empty() {
                if *stop_rx.borrow_and_update() {
                    recv_err = Some(SyncError::Shutdown);
                    break;
                }
                let Some(rem_dur) = chunk_deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let msg = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => {
                        recv_err = Some(SyncError::Shutdown);
                        break;
                    }
                    res = tokio::time::timeout(rem_dur.min(peer_timeout), peer.recv()) => {
                        match res {
                            Ok(Ok(m)) => m,
                            Ok(Err(e)) => {
                                recv_err = Some(SyncError::from(e));
                                break;
                            }
                            Err(_) => {
                                recv_err = Some(SyncError::Protocol(format!(
                                    "peer {peer_addr} timed out waiting for block"
                                )));
                                break;
                            }
                        }
                    }
                };
                match msg {
                    NetworkMessage::Block(blk) => {
                        let got_hash = blk.block_hash();
                        if let Some(height) = remaining.remove(&got_hash) {
                            let handle = tokio::task::spawn_blocking(move || {
                                prepare_downloaded_block(height, got_hash, blk)
                            });
                            prep_handles.push((height, got_hash, handle));
                        } else {
                            non_matching_frames += 1;
                            if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                                recv_err = Some(SyncError::Protocol(format!(
                                    "peer {peer_addr} sent too many non-matching frames while fetching blocks"
                                )));
                                break;
                            }
                        }
                    }
                    NetworkMessage::Ping(n) => {
                        non_matching_frames += 1;
                        if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                            recv_err = Some(SyncError::Protocol(format!(
                                "peer {peer_addr} sent too many non-matching frames while fetching blocks"
                            )));
                            break;
                        }
                        if let Err(e) = peer.send(&NetworkMessage::Pong(n)).await {
                            recv_err = Some(SyncError::from(e));
                            break;
                        }
                    }
                    NetworkMessage::NotFound(items) if !items.is_empty() => {
                        recv_err = Some(SyncError::Protocol(format!(
                            "peer {peer_addr} returned notfound for {} blocks",
                            items.len()
                        )));
                        break;
                    }
                    _ => {
                        non_matching_frames += 1;
                        if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                            recv_err = Some(SyncError::Protocol(format!(
                                "peer {peer_addr} sent too many non-matching frames while fetching blocks"
                            )));
                            break;
                        }
                    }
                }
            }

            // On shutdown, requeue any in-flight prepared blocks and abort without blocking.
            if matches!(recv_err, Some(SyncError::Shutdown)) {
                for (height, hash, handle) in prep_handles {
                    handle.abort();
                    remaining.insert(hash, height);
                }
                return Err(SyncError::Shutdown);
            }

            // Drain already-spawned block verifications/compressions and forward valid blocks.
            let mut prep_err: Option<SyncError> = None;
            let mut channel_closed = false;
            for (height, hash, handle) in prep_handles {
                match handle.await {
                    Ok(Ok(prepared)) => {
                        if !channel_closed {
                            buffered_count.fetch_add(1, Ordering::Relaxed);
                            if tx.send(prepared).await.is_err() {
                                buffered_count.fetch_sub(1, Ordering::Relaxed);
                                channel_closed = true;
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        remaining.insert(hash, height);
                        if prep_err.is_none() {
                            prep_err = Some(e);
                        }
                    }
                    Err(e) => {
                        remaining.insert(hash, height);
                        if prep_err.is_none() {
                            prep_err = Some(SyncError::Protocol(format!(
                                "block preparation task failed at height {height}: {e}"
                            )));
                        }
                    }
                }
            }

            if channel_closed {
                return Ok(());
            }
            if let Some(e) = prep_err {
                return Err(e);
            }
            if let Some(e) = recv_err {
                return Err(e);
            }
            if !remaining.is_empty() {
                return Err(SyncError::Protocol(format!(
                    "peer {peer_addr} timed out with {} blocks remaining in chunk",
                    remaining.len()
                )));
            }
            Ok(())
        }
        .await;

        match fetch_ok {
            Ok(()) => {
                consecutive_failures = 0;
            }
            Err(SyncError::Shutdown) => {
                if !remaining.is_empty() {
                    let mut requeue: Vec<(u32, BlockHash)> =
                        remaining.into_iter().map(|(hash, h)| (h, hash)).collect();
                    requeue.sort_unstable_by_key(|&(h, _)| h);
                    let mut q = queue.lock().await;
                    q.requeue_sorted(requeue);
                }
                return Ok(());
            }
            Err(e) => {
                warn!("worker {worker_id} ({peer_addr}) chunk error: {e}; rotating peer");
                if let Ok(mut map) = failed_peers.lock() {
                    map.insert(peer_addr, Instant::now());
                }
                conn = None;
                consecutive_failures += 1;
                if !remaining.is_empty() {
                    let mut requeue: Vec<(u32, BlockHash)> =
                        remaining.into_iter().map(|(hash, h)| (h, hash)).collect();
                    requeue.sort_unstable_by_key(|&(h, _)| h);
                    let mut q = queue.lock().await;
                    q.requeue_sorted(requeue);
                }
                if consecutive_failures >= candidates.len().saturating_mul(2).max(6) {
                    warn!("worker {worker_id} hit retry limit, exiting");
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use firo_rs::p2p::{PeerConnection, ServiceFlags};
    use firo_rs::primitives::block::compute_merkle_root;
    use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo_rs::{Amount, BlockHeader, HeaderPow, ScriptBuf, Transaction, TxType};
    use firodata_db::{HeaderMeta, PowEra};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    fn make_chain(count: u32) -> Vec<(u32, Block)> {
        let genesis = Block::genesis(Network::Regtest);
        let mut out = vec![(0u32, genesis)];
        for h in 1..=count {
            let prev = &out.last().unwrap().1;
            let mut sig = ScriptBuf::new();
            sig.push_int(i64::from(h));
            let cb = Transaction {
                version: 1,
                tx_type: TxType::Normal,
                inputs: vec![TxIn::new(OutPoint::NULL, sig)],
                outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
                lock_time: 0,
                extra_payload: Vec::new(),
            };
            let (mr, _) = compute_merkle_root(&[cb.txid()]);
            let blk = Block {
                header: BlockHeader {
                    version: 2,
                    prev_blockhash: prev.block_hash(),
                    merkle_root: mr,
                    time: prev.header.time + 150,
                    bits: 0x207f_ffff,
                    pow: HeaderPow::Legacy { nonce: h },
                },
                transactions: vec![cb],
            };
            out.push((h, blk));
        }
        out
    }

    async fn spawn_mock_block_peer(
        blocks: Arc<HashMap<BlockHash, Block>>,
        fail_hash_once: Option<(BlockHash, Arc<AtomicBool>)>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let blocks = Arc::clone(&blocks);
                let fail_hash_once = fail_hash_once.clone();
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    // Perform inbound handshake (wait Version, reply Version + Verack).
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    v.start_height = 10;
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::GetData(items) => {
                                if let Some((fh, ref failed_once)) = fail_hash_once
                                    && items.iter().any(|i| i.hash.to_bytes() == *fh.as_bytes())
                                    && !failed_once.swap(true, Ordering::SeqCst)
                                {
                                    // Delay so sibling worker fills max_buffered_blocks before retry.
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    let _ = peer.send(&NetworkMessage::NotFound(items)).await;
                                    return;
                                }
                                for item in items {
                                    let bh = BlockHash::from_bytes(item.hash.to_bytes());
                                    if let Some(blk) = blocks.get(&bh)
                                        && peer
                                            .send(&NetworkMessage::Block(blk.clone()))
                                            .await
                                            .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            NetworkMessage::Ping(n)
                                if peer.send(&NetworkMessage::Pong(n)).await.is_err() =>
                            {
                                return;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn sync_blocks_does_not_deadlock_when_early_chunk_retries_at_buffer_cap() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(4);
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, b)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        let block_map: Arc<HashMap<BlockHash, Block>> = Arc::new(
            chain
                .iter()
                .map(|(_, b)| (b.block_hash(), b.clone()))
                .collect(),
        );
        let h1_hash = chain[1].1.block_hash();
        let fail_once = Arc::new(AtomicBool::new(false));
        let peer0 = spawn_mock_block_peer(
            Arc::clone(&block_map),
            Some((h1_hash, Arc::clone(&fail_once))),
        )
        .await;
        let peer1 = spawn_mock_block_peer(Arc::clone(&block_map), Some((h1_hash, fail_once))).await;

        let cfg = BlockSyncConfig {
            workers: 2,
            chunk_size: 1,
            ibd_batch_size: 4,
            max_buffered_blocks: 2,
            peer_timeout: Duration::from_secs(2),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (stop_tx, stop_rx) = watch::channel(false);

        let res = tokio::time::timeout(
            Duration::from_secs(3),
            sync_blocks_to_height(
                Arc::clone(&store),
                vec![peer0, peer1],
                4,
                &cfg,
                status,
                stop_rx,
            ),
        )
        .await;
        let _ = stop_tx.send(true);

        let indexed = res
            .expect(
                "sync_blocks_to_height deadlocked when buffer cap filled ahead of retried chunk",
            )
            .expect("sync_blocks_to_height should succeed");
        assert_eq!(indexed, 4);
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(4));
    }

    #[tokio::test]
    async fn sync_blocks_does_not_livelock_when_mid_batch_chunk_retries_at_buffer_cap() {
        // Regression test: when `target_height` is >16 blocks ahead (so the `<16` tail shortcut
        // does not fire), chunk 1 (`h=1`) lands in `pending`, chunk 2 (`h=2`) fails once while
        // chunks 3..=5 fill `max_buffered_blocks=2`. With `ibd_batch_size=3`, height 2 lies
        // inside `commit_horizon` (`1 + 3 = 4`) even though `h=2 > start_height=1`, so workers
        // must still pop and download `h=2` instead of deadlocking on `max_buffered_blocks`.
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(25);
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, b)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        let block_map: Arc<HashMap<BlockHash, Block>> = Arc::new(
            chain
                .iter()
                .map(|(_, b)| (b.block_hash(), b.clone()))
                .collect(),
        );
        let h2_hash = chain[2].1.block_hash();
        let fail_once = Arc::new(AtomicBool::new(false));
        let peer0 = spawn_mock_block_peer(
            Arc::clone(&block_map),
            Some((h2_hash, Arc::clone(&fail_once))),
        )
        .await;
        let peer1 = spawn_mock_block_peer(Arc::clone(&block_map), Some((h2_hash, fail_once))).await;

        let cfg = BlockSyncConfig {
            workers: 2,
            chunk_size: 1,
            ibd_batch_size: 3,
            max_buffered_blocks: 2,
            peer_timeout: Duration::from_secs(2),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (_stop_tx, stop_rx) = watch::channel(false);

        let indexed = tokio::time::timeout(
            Duration::from_secs(5),
            sync_blocks_to_height(
                Arc::clone(&store),
                vec![peer0, peer1],
                25,
                &cfg,
                status,
                stop_rx,
            ),
        )
        .await
        .expect("mid-batch chunk retry livelocked at max_buffered_blocks")
        .expect("sync_blocks_to_height should complete all 25 blocks");
        assert_eq!(indexed, 25);
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(25));
    }

    #[tokio::test]
    async fn sync_blocks_returns_error_when_workers_exit_before_target_height() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(3);
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, b)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        // Peer only knows genesis (returns empty/no blocks -> notfound/timeout), so workers give up.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = listener.local_addr().unwrap();
        drop(listener);

        let cfg = BlockSyncConfig {
            workers: 1,
            chunk_size: 2,
            ibd_batch_size: 2,
            max_buffered_blocks: 4,
            peer_timeout: Duration::from_millis(200),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (_stop_tx, stop_rx) = watch::channel(false);

        let res = sync_blocks_to_height(store, vec![dead_addr], 3, &cfg, status, stop_rx).await;
        assert!(
            res.is_err(),
            "sync_blocks_to_height must return Err when workers exit before reaching target_height"
        );
    }

    #[tokio::test]
    async fn sync_blocks_cancels_promptly_on_shutdown_while_peer_stalls() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(2);
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, b)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        // Peer accepts TCP and completes handshake, then stalls forever on GetData.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = listener.local_addr().unwrap();
        let _stall_task = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let mut peer =
                    PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(30));
                if let Ok(NetworkMessage::Version(mut v)) = peer.recv().await {
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    let _ = peer.send(&NetworkMessage::Version(v)).await;
                    let _ = peer.send(&NetworkMessage::Verack).await;
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let cfg = BlockSyncConfig {
            workers: 1,
            chunk_size: 2,
            ibd_batch_size: 2,
            max_buffered_blocks: 4,
            peer_timeout: Duration::from_secs(20),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = stop_tx.send(true);
        });

        let res = tokio::time::timeout(
            Duration::from_secs(1),
            sync_blocks_to_height(store, vec![stall_addr], 2, &cfg, status, stop_rx),
        )
        .await
        .expect("sync_blocks_to_height must cancel promptly on shutdown instead of waiting for peer_timeout");
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn block_download_aborts_promptly_on_non_matching_frame_flood() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let chain = make_chain(1);
        store.connect_blocks_batch(&[(0, &chain[0].1)]).unwrap();
        let headers: Vec<(u32, HeaderMeta)> = chain
            .iter()
            .map(|(h, blk)| {
                (
                    *h,
                    HeaderMeta {
                        hash: *blk.block_hash().as_bytes(),
                        prev_hash: *blk.header.prev_blockhash.as_bytes(),
                        merkle_root: *blk.header.merkle_root.as_bytes(),
                        version: blk.header.version,
                        time: blk.header.time,
                        bits: blk.header.bits,
                        pow_era: PowEra::Legacy,
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        // Peer accepts connections and floods >256 Ping frames instead of requested blocks.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flood_addr = listener.local_addr().unwrap();
        let _flood_task = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    if let Ok(NetworkMessage::Version(mut v)) = peer.recv().await {
                        v.services = ServiceFlags::NETWORK;
                        v.nonce = v.nonce.wrapping_add(1);
                        let _ = peer.send(&NetworkMessage::Version(v)).await;
                        let _ = peer.send(&NetworkMessage::Verack).await;
                    }
                    while let Ok(msg) = peer.recv().await {
                        if matches!(msg, NetworkMessage::GetData(_)) {
                            for n in 0u64..400 {
                                if peer.send(&NetworkMessage::Ping(n)).await.is_err() {
                                    break;
                                }
                            }
                            break;
                        }
                    }
                });
            }
        });

        let cfg = BlockSyncConfig {
            workers: 1,
            chunk_size: 1,
            ibd_batch_size: 1,
            max_buffered_blocks: 2,
            peer_timeout: Duration::from_secs(15),
        };
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            sync_blocks_to_height(store, vec![flood_addr], 1, &cfg, status, stop_rx),
        )
        .await
        .expect("block worker must abort on non-matching frame flood well before peer_timeout");
        assert!(res.is_err(), "flooding peer must cause block sync failure");
    }

    #[tokio::test]
    async fn sync_blocks_double_buffered_lazy_queue_persists_durably_across_reopen() {
        let dir = tempdir().unwrap();
        let chain = make_chain(60);
        let tip_hash = chain[60].1.block_hash();

        {
            let store =
                Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
            let headers: Vec<(u32, HeaderMeta)> = chain
                .iter()
                .map(|(h, b)| {
                    (
                        *h,
                        HeaderMeta {
                            hash: *b.block_hash().as_bytes(),
                            prev_hash: *b.header.prev_blockhash.as_bytes(),
                            merkle_root: *b.header.merkle_root.as_bytes(),
                            version: b.header.version,
                            time: b.header.time,
                            bits: b.header.bits,
                            pow_era: PowEra::Legacy,
                            chain_work: [0u8; 32],
                            pow_verified: true,
                        },
                    )
                })
                .collect();
            store.put_headers_batch(&headers).unwrap();

            let block_map: Arc<HashMap<BlockHash, Block>> = Arc::new(
                chain
                    .iter()
                    .map(|(_, b)| (b.block_hash(), b.clone()))
                    .collect(),
            );
            let peer0 = spawn_mock_block_peer(Arc::clone(&block_map), None).await;
            let peer1 = spawn_mock_block_peer(block_map, None).await;

            let cfg = BlockSyncConfig {
                workers: 2,
                chunk_size: 4,
                ibd_batch_size: 8,
                max_buffered_blocks: 16,
                peer_timeout: Duration::from_secs(5),
            };
            let status = Arc::new(ArcSwap::from_pointee(SyncStatus::default()));
            let (_stop_tx, stop_rx) = watch::channel(false);

            let indexed = sync_blocks_to_height(
                Arc::clone(&store),
                vec![peer0, peer1],
                60,
                &cfg,
                status,
                stop_rx,
            )
            .await
            .unwrap();
            assert_eq!(indexed, 60);
        }

        let reopened = ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap();
        let summary = reopened.chain_summary().unwrap();
        assert_eq!(summary.indexed_height, Some(60));
        assert_eq!(summary.indexed_hash, *tip_hash.as_bytes());
        assert_eq!(
            reopened.read_block(60).unwrap().unwrap().block_hash(),
            tip_hash
        );
    }

    #[test]
    fn lazy_chunk_queue_propagates_refill_errors_instead_of_exhausted() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);
        store
            .put_headers_batch(&[(
                0,
                HeaderMeta {
                    hash: *genesis.block_hash().as_bytes(),
                    prev_hash: [0u8; 32],
                    merkle_root: *genesis.header.merkle_root.as_bytes(),
                    version: genesis.header.version,
                    time: genesis.header.time,
                    bits: genesis.header.bits,
                    pow_verified: true,
                    pow_era: firodata_db::PowEra::FiroPow,
                    chain_work: [0u8; 32],
                },
            )])
            .unwrap();

        let mut q = LazyChunkQueue::new(Arc::clone(&store), 0, 0, 1).unwrap();
        // Force a second refill window pointing at a missing height.
        assert!(matches!(
            q.pop_if_allowed(u32::MAX, 0, 16).unwrap(),
            PopOutcome::Chunk(_)
        ));
        q.target_height = 5;
        let err = q.pop_if_allowed(u32::MAX, 0, 16);
        assert!(
            matches!(err, Err(SyncError::Protocol(ref msg)) if msg.contains("missing header at height 1")),
            "expected missing header error on refill, got {err:?}"
        );
    }
}
