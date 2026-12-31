//! Pure-Rust Firo P2P sync engine (headers, FiroPoW, parallel blocks, reorgs, and Evo MN list).

pub mod blocks;
pub mod checkpoints;
pub mod error;
pub mod headers;
pub mod live;
pub mod mempool;
pub mod peer_pool;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use firo_rs::evo::{CbTx, SimplifiedMnList};
use firo_rs::hashes::Sha256dEngine;
use firo_rs::p2p::{NetworkMessage, PeerConnection};
use firo_rs::primitives::block::compute_merkle_root;
use firo_rs::primitives::encoding::{Encodable, deserialize};
use firo_rs::{BlockHash, Network, TxType, Txid};
use firodata_db::ChainStore;
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use tracing::{info, warn};

pub use blocks::{BlockSyncConfig, ensure_genesis_block, reconcile_reorg, sync_blocks_to_height};
pub use checkpoints::{
    Checkpoint, MAINNET_CHECKPOINTS, add_u256_be, block_work_from_bits, checkpoints_for,
    last_checkpoint_height, verify_checkpoint,
};
pub use error::{Result, SyncError};
pub use headers::{HeaderSyncReport, PowVerifier, ensure_genesis_header, sync_headers_from_peer};
pub use live::{
    LiveEvent, LivePeerPoolConfig, TxBroadcaster, run_live_peer, run_live_peer_pool,
    verify_clsig_against_store, verify_islock_against_store,
};
pub use mempool::{Mempool, MempoolEntry, MempoolSnapshot, MempoolSummary};
pub use peer_pool::{
    ConnectedPeerInfo, bulk_sync_peer_config, connect_best_full_node,
    connect_best_full_node_with_config_and_shutdown, connect_best_full_node_with_shutdown,
    connect_peer, connect_peer_with_config, discover_candidates, discover_candidates_with_shutdown,
    sync_peer_config,
};

pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Live status snapshot exposed lock-free to the web/API layer and CLI.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncStatus {
    /// Target network name (`main`, `test`, `dev`, `regtest`).
    pub network: String,
    /// Highest synced header height.
    pub header_height: u32,
    /// Highest fully indexed block height.
    pub indexed_height: u32,
    /// Whether IBD / catch-up syncing is still in progress.
    pub syncing: bool,
    /// Number of candidate peers discovered.
    pub candidate_peers: usize,
    /// Active primary sync peer address (if connected).
    pub primary_peer: Option<String>,
    /// Verified masternode count (valid / total).
    pub mn_valid: u32,
    /// Total masternodes in the verified deterministic list.
    pub mn_total: u32,
}

/// Top-level configuration for [`SyncEngine`].
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Target Firo network.
    pub network: Network,
    /// Optional explicit peer addresses to connect to ahead of DNS seeds.
    pub connect_peers: Vec<SocketAddr>,
    /// Block download / batching configuration.
    pub blocks: BlockSyncConfig,
    /// Optional ceiling on blocks to index (`None` = sync all the way to tip).
    pub max_height: Option<u32>,
    /// If `true`, sync headers only (useful for fast smoke checks).
    pub headers_only: bool,
    /// Interval between tip-follow polls once caught up.
    pub poll_interval: Duration,
}

impl SyncConfig {
    /// Creates a sensible default configuration for `network`.
    pub fn for_network(network: Network) -> Self {
        Self {
            network,
            connect_peers: Vec::new(),
            blocks: BlockSyncConfig::default(),
            max_height: None,
            headers_only: false,
            poll_interval: Duration::from_secs(15),
        }
    }
}

/// Orchestrates header sync, parallel block indexing, Evo masternode sync, and tip following.
pub struct SyncEngine {
    store: Arc<ChainStore>,
    block_indexer: blocks::BlockIndexer,
    cfg: SyncConfig,
    status: Arc<ArcSwap<SyncStatus>>,
    pow_verifier: Arc<PowVerifier>,
    mempool: Option<Arc<Mempool>>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
    tip_notify: Option<watch::Receiver<u64>>,
}

impl SyncEngine {
    /// Creates a new [`SyncEngine`] sharing `store` and returning a lock-free [`SyncStatus`] handle.
    pub fn new(store: Arc<ChainStore>, cfg: SyncConfig) -> (Self, Arc<ArcSwap<SyncStatus>>) {
        let initial = store.chain_summary().unwrap_or_default();
        let status = Arc::new(ArcSwap::from_pointee(SyncStatus {
            network: cfg.network.network_id().to_string(),
            header_height: initial.header_height.unwrap_or(0),
            indexed_height: initial.indexed_height.unwrap_or(0),
            syncing: true,
            candidate_peers: 0,
            primary_peer: None,
            mn_valid: initial.mn_valid,
            mn_total: initial.mn_total,
        }));
        let block_indexer = blocks::BlockIndexer::new(Arc::clone(&store));
        let engine = Self {
            store,
            block_indexer,
            cfg,
            status: Arc::clone(&status),
            pow_verifier: Arc::new(PowVerifier::new()),
            mempool: None,
            events_tx: None,
            tip_notify: None,
        };
        (engine, status)
    }

    /// Attaches a live [`Mempool`] so confirmed transactions are evicted as blocks are indexed
    /// and stale entries are pruned on each sync cycle.
    pub fn with_mempool(mut self, mempool: Arc<Mempool>) -> Self {
        self.mempool = Some(mempool);
        self
    }

    /// Attaches a [`LiveEvent`] broadcast channel so newly indexed blocks emit [`LiveEvent::NewBlock`].
    pub fn with_events(mut self, events_tx: broadcast::Sender<LiveEvent>) -> Self {
        self.events_tx = Some(events_tx);
        self
    }

    /// Attaches a tip-notification watcher so `run_forever` wakes immediately when live peers
    /// observe a new block or header announcement.
    pub fn with_tip_notify(mut self, tip_notify: watch::Receiver<u64>) -> Self {
        self.tip_notify = Some(tip_notify);
        self
    }

    /// Executes a single sync cycle (discover peers -> sync headers -> sync blocks -> sync MN list).
    pub async fn sync_once(&self, shutdown: &watch::Receiver<bool>) -> Result<SyncStatus> {
        if *shutdown.borrow() {
            return Err(SyncError::Shutdown);
        }
        let mut candidates = discover_candidates_with_shutdown(
            self.cfg.network,
            &self.cfg.connect_peers,
            64,
            shutdown,
        )
        .await;
        if *shutdown.borrow() {
            return Err(SyncError::Shutdown);
        }
        if candidates.is_empty() {
            return Err(SyncError::NoPeers);
        }

        let start_h = self.store.chain_summary()?.header_height.unwrap_or(0);
        let peer_cfg =
            bulk_sync_peer_config(self.cfg.network, start_h, self.cfg.blocks.peer_timeout);
        let (mut primary, peer_info) =
            connect_best_full_node_with_config_and_shutdown(&candidates, &peer_cfg, shutdown)
                .await?;

        self.update_status(|s| {
            s.candidate_peers = candidates.len();
            s.primary_peer = Some(peer_info.addr.to_string());
        });

        let verify_pow_from = self.cfg.network.params().progpow_start_block;
        let max_new_headers = self.cfg.max_height.map(|cap| cap.saturating_sub(start_h));
        let hdr_report = sync_headers_from_peer(
            &self.store,
            &mut primary,
            &self.pow_verifier,
            verify_pow_from,
            max_new_headers,
            shutdown,
        )
        .await?;

        // Fold newly harvested clearnet peers into the download candidate list.
        for addr in hdr_report.discovered_peers {
            if !candidates.contains(&addr) && candidates.len() < 128 {
                candidates.push(addr);
            }
        }

        self.update_status(|s| {
            s.header_height = hdr_report.tip_height;
            s.candidate_peers = candidates.len();
        });

        if !self.cfg.headers_only && !*shutdown.borrow() {
            let target = self
                .cfg
                .max_height
                .map_or(hdr_report.tip_height, |cap| cap.min(hdr_report.tip_height));

            blocks::sync_blocks_to_height_with_hooks(
                Arc::clone(&self.store),
                &self.block_indexer,
                candidates,
                target,
                &self.cfg.blocks,
                Arc::clone(&self.status),
                shutdown.clone(),
                self.mempool.clone(),
                self.events_tx.clone(),
            )
            .await?;

            // Once caught up to a modern Evo height, refresh the Deterministic Masternode List
            // only when the indexed tip `(height, hash)` has changed since the last verified sync.
            if !*shutdown.borrow() {
                let post_block_summary = self.store.chain_summary()?;
                if let Some(tip_h) = post_block_summary.indexed_height
                    && tip_h >= self.cfg.network.params().progpow_start_block
                {
                    let already_verified = post_block_summary.mn_list_height == Some(tip_h)
                        && self.store.mn_list_block_hash()?
                            == Some(post_block_summary.indexed_hash);
                    if already_verified {
                        self.update_status(|s| {
                            s.mn_total = post_block_summary.mn_total;
                            s.mn_valid = post_block_summary.mn_valid;
                        });
                    } else {
                        match sync_masternode_list_with_shutdown(
                            &self.store,
                            &mut primary,
                            tip_h,
                            shutdown,
                        )
                        .await
                        {
                            Ok(()) => {
                                if let Ok(sum) = self.store.chain_summary() {
                                    self.update_status(|s| {
                                        s.mn_total = sum.mn_total;
                                        s.mn_valid = sum.mn_valid;
                                    });
                                }
                            }
                            Err(SyncError::Shutdown) => return Err(SyncError::Shutdown),
                            Err(e) => {
                                warn!("masternode list refresh at height {tip_h} skipped: {e}");
                            }
                        }
                    }
                }
            }
        }

        if let Some(mp) = &self.mempool {
            mp.evict_expired(6 * 3600);
        }

        let summary = self.store.chain_summary()?;
        self.update_status(|s| {
            s.header_height = summary.header_height.unwrap_or(0);
            s.indexed_height = summary.indexed_height.unwrap_or(0);
            s.syncing = s.indexed_height < s.header_height && !self.cfg.headers_only;
        });

        Ok((**self.status.load()).clone())
    }

    /// Runs continuously until `shutdown` transitions to `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) {
        const MIN_TIP_WAKE_INTERVAL: Duration = Duration::from_millis(500);
        let mut tip_notify = self.tip_notify.clone();
        loop {
            if *shutdown.borrow_and_update() {
                break;
            }
            // Drain any tip notifications that arrived before this cycle begins.
            if let Some(rx) = tip_notify.as_mut() {
                let _ = rx.borrow_and_update();
            }
            match self.sync_once(&shutdown).await {
                Ok(snap) => {
                    info!(
                        "sync cycle complete: headers={} indexed={} mns={}/{}",
                        snap.header_height, snap.indexed_height, snap.mn_valid, snap.mn_total
                    );
                }
                Err(SyncError::Shutdown) => break,
                Err(e) => {
                    if *shutdown.borrow() {
                        break;
                    }
                    warn!("sync cycle error: {e}; retrying after backoff");
                }
            }

            let cycle_finished = Instant::now();
            let woke_from_tip = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(self.cfg.poll_interval) => false,
                () = async {
                    if let Some(rx) = tip_notify.as_mut() {
                        let _ = rx.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => true,
            };
            if woke_from_tip
                && let Some(rem) = MIN_TIP_WAKE_INTERVAL.checked_sub(cycle_finished.elapsed())
            {
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut shutdown) => break,
                    () = tokio::time::sleep(rem) => {}
                }
            }
        }
    }

    fn update_status(&self, f: impl FnOnce(&mut SyncStatus)) {
        let mut next = (**self.status.load()).clone();
        f(&mut next);
        self.status.store(Arc::new(next));
    }
}

/// Fetches and cryptographically verifies the full Deterministic Masternode List
/// and active LLMQ quorums at `target_height` via DIP4 `getmnlistd` -> `mnlistdiff`.
pub async fn sync_masternode_list(
    store: &Arc<ChainStore>,
    peer: &mut PeerConnection,
    target_height: u32,
) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    sync_masternode_list_with_shutdown(store, peer, target_height, &rx).await
}

async fn sync_masternode_list_with_shutdown(
    store: &Arc<ChainStore>,
    peer: &mut PeerConnection,
    target_height: u32,
    shutdown: &watch::Receiver<bool>,
) -> Result<()> {
    const MNLIST_REPLY_DEADLINE: Duration = Duration::from_secs(60);
    const MAX_NON_MATCHING_FRAMES: usize = 256;

    let block_meta = store.get_block_meta(target_height)?.ok_or_else(|| {
        SyncError::Protocol(format!("missing indexed block at height {target_height}"))
    })?;
    let genesis_hash = store.network().params().genesis_hash;
    let target_hash = BlockHash::from_bytes(block_meta.hash);

    peer.request_mnlist_diff(genesis_hash, target_hash).await?;
    let deadline = Instant::now() + MNLIST_REPLY_DEADLINE;
    let mut non_matching_frames = 0usize;
    let mut stop_rx = shutdown.clone();
    let diff = loop {
        if *stop_rx.borrow_and_update() {
            return Err(SyncError::Shutdown);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SyncError::Protocol(
                "timed out waiting for mnlistdiff reply".into(),
            ));
        };
        let msg = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut stop_rx) => return Err(SyncError::Shutdown),
            res = tokio::time::timeout(remaining, peer.recv()) => {
                res.map_err(|_| SyncError::Protocol("timed out waiting for mnlistdiff reply".into()))??
            }
        };
        match msg {
            NetworkMessage::MnListDiff(d) => break d,
            other => {
                non_matching_frames += 1;
                if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                    return Err(SyncError::Protocol(
                        "peer sent too many non-mnlistdiff frames while waiting for mnlistdiff"
                            .into(),
                    ));
                }
                if let NetworkMessage::Ping(n) = other {
                    peer.send(&NetworkMessage::Pong(n)).await?;
                }
            }
        }
    };

    let expected_merkle_root = block_meta.merkle_root;
    let store_bg = Arc::clone(store);
    let (mn_count, quorum_count) =
        tokio::task::spawn_blocking(move || -> Result<(usize, usize)> {
            if diff.block_hash != target_hash {
                return Err(SyncError::Protocol(format!(
                    "mnlistdiff block_hash mismatch: expected {target_hash}, got {}",
                    diff.block_hash
                )));
            }

            if !diff.cb_tx.is_coinbase() || diff.cb_tx.tx_type != TxType::Coinbase {
                return Err(SyncError::Protocol(
                    "mnlistdiff cb_tx must be a coinbase CbTx transaction".into(),
                ));
            }

            let (pmt_root, pmt_matches) = diff.cb_tx_merkle_tree.extract_matches_with_indices()?;
            if *pmt_root.as_bytes() != expected_merkle_root
                || pmt_matches.len() != 1
                || pmt_matches[0].0 != 0
                || pmt_matches[0].1.as_bytes() != diff.cb_tx.txid().as_bytes()
            {
                return Err(SyncError::Protocol(
                    "mnlistdiff partial merkle tree proof did not verify coinbase at index 0"
                        .into(),
                ));
            }

            let cbtx: CbTx = deserialize(&diff.cb_tx.extra_payload)
                .map_err(|e| SyncError::Protocol(format!("failed decoding CbTx: {e}")))?;
            if u32::try_from(cbtx.height) != Ok(target_height) {
                return Err(SyncError::Protocol(format!(
                    "mnlistdiff CbTx height {} does not match target height {target_height}",
                    cbtx.height
                )));
            }

            let mn_list = SimplifiedMnList::new(BlockHash::ZERO).apply_diff(&diff)?;
            let (mn_root, mutated) = mn_list.calc_merkle_root();
            if mutated || mn_root != cbtx.merkle_root_mn_list {
                return Err(SyncError::Protocol(
                    "computed MN list merkle root did not match CbTx.merkle_root_mn_list".into(),
                ));
            }

            match cbtx.merkle_root_quorums {
                Some(expected_q_root) => {
                    let mut q_leaves: Vec<Txid> = diff
                        .new_quorums
                        .iter()
                        .map(|qc| {
                            let mut engine = Sha256dEngine::new();
                            let _ = qc.consensus_encode(&mut engine);
                            Txid::from_bytes(engine.finalize().to_bytes())
                        })
                        .collect();
                    q_leaves.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                    let (q_root, q_mutated) = compute_merkle_root(&q_leaves);
                    if q_mutated || q_root != expected_q_root {
                        return Err(SyncError::Protocol(
                        "computed LLMQ quorum merkle root did not match CbTx.merkle_root_quorums"
                            .into(),
                    ));
                    }
                }
                None if !diff.new_quorums.is_empty() => {
                    return Err(SyncError::Protocol(
                        "mnlistdiff contained quorums but CbTx has no merkle_root_quorums".into(),
                    ));
                }
                None => {}
            }

            store_bg.update_masternodes(target_height, &mn_list, &diff.new_quorums)?;
            Ok((mn_list.len(), diff.new_quorums.len()))
        })
        .await
        .map_err(|e| SyncError::Protocol(format!("mnlistdiff verification task failed: {e}")))??;

    info!(
        "verified and persisted {mn_count} masternodes and {quorum_count} LLMQ quorums at height {target_height}",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use firo_rs::evo::{CbTx, DynBitSet, FinalCommitment, LlmqType, MnListDiff, PartialMerkleTree};
    use firo_rs::hashes::Sha256dEngine;
    use firo_rs::primitives::block::compute_merkle_root;
    use firo_rs::primitives::encoding::Encodable;
    use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo_rs::{
        Amount, Block, BlockHeader, HeaderPow, MerkleRoot, ScriptBuf, Transaction, TxType, Txid,
        Uint256,
    };
    use tempfile::tempdir;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn test_commitment(seed: u8, llmq_type: LlmqType) -> FinalCommitment {
        FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type,
            quorum_hash: BlockHash::from_bytes([seed; 32]),
            signers: DynBitSet::new(vec![true; 5]),
            valid_members: DynBitSet::new(vec![true; 5]),
            quorum_public_key: [seed; 48],
            quorum_vvec_hash: Uint256::from_bytes([seed; 32]),
            quorum_sig: [seed; 96],
            members_sig: [seed; 96],
        }
    }

    fn commitment_leaf(qc: &FinalCommitment) -> Txid {
        let mut engine = Sha256dEngine::new();
        let _ = qc.consensus_encode(&mut engine);
        Txid::from_bytes(engine.finalize().to_bytes())
    }

    async fn mock_mnlist_peer(diff: MnListDiff) -> PeerConnection {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetMnListDiff(_)) {
                    let _ = server.send(&NetworkMessage::MnListDiff(diff.clone())).await;
                    break;
                }
            }
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5))
    }

    #[tokio::test]
    async fn sync_masternode_list_verifies_quorum_merkle_root_and_clears_stale_quorums() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);

        let good_quorum = test_commitment(0x22, LlmqType::Llmq5_60);
        let stale_quorum = test_commitment(0x11, LlmqType::Llmq5_60);
        let rogue_quorum = test_commitment(0x99, LlmqType::Llmq5_60);

        let (expected_q_root, _) = compute_merkle_root(&[commitment_leaf(&good_quorum)]);
        let cbtx = CbTx {
            version: 2,
            height: 1,
            merkle_root_mn_list: MerkleRoot::ZERO,
            merkle_root_quorums: Some(expected_q_root),
        };
        let mut extra = Vec::new();
        cbtx.consensus_encode(&mut extra).unwrap();

        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 3,
            tx_type: TxType::Coinbase,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: extra,
        };
        let cb_txid = cb.txid();
        let (mr, _) = compute_merkle_root(&[cb_txid]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb.clone()],
        };
        let target_hash = blk1.block_hash();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        store
            .update_masternodes(
                0,
                &SimplifiedMnList::new(genesis.block_hash()),
                &[stale_quorum],
            )
            .unwrap();

        let pmt = PartialMerkleTree {
            total_transactions: 1,
            hashes: vec![Uint256::from_bytes(*cb_txid.as_bytes())],
            flags: vec![0x01],
        };

        // Forged diff injects an unauthenticated rogue quorum not covered by merkle_root_quorums.
        let forged_diff = MnListDiff {
            base_block_hash: genesis.block_hash(),
            block_hash: target_hash,
            cb_tx_merkle_tree: pmt.clone(),
            cb_tx: cb.clone(),
            deleted_mns: Vec::new(),
            mn_list: Vec::new(),
            deleted_quorums: Vec::new(),
            new_quorums: vec![good_quorum.clone(), rogue_quorum],
        };
        let mut bad_peer = mock_mnlist_peer(forged_diff).await;
        let bad_res = sync_masternode_list(&store, &mut bad_peer, 1).await;
        assert!(
            bad_res.is_err(),
            "mnlistdiff with forged new_quorums must be rejected"
        );

        // Genuine diff matches merkle_root_quorums and replaces stale quorums cleanly.
        let valid_diff = MnListDiff {
            base_block_hash: genesis.block_hash(),
            block_hash: target_hash,
            cb_tx_merkle_tree: pmt,
            cb_tx: cb,
            deleted_mns: Vec::new(),
            mn_list: Vec::new(),
            deleted_quorums: Vec::new(),
            new_quorums: vec![good_quorum.clone()],
        };
        let mut good_peer = mock_mnlist_peer(valid_diff).await;
        sync_masternode_list(&store, &mut good_peer, 1)
            .await
            .expect("valid mnlistdiff should succeed");
        let stored = store.list_quorums().unwrap();
        assert_eq!(stored.len(), 1, "stale quorums must be cleared on refresh");
        assert_eq!(stored[0].quorum_hash, *good_quorum.quorum_hash.as_bytes());
    }

    #[tokio::test]
    async fn sync_masternode_list_rejects_non_coinbase_leaf_and_mismatched_cbtx_height() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);

        let real_quorum = test_commitment(0x22, LlmqType::Llmq5_60);
        let rogue_quorum = test_commitment(0x99, LlmqType::Llmq5_60);

        let (real_q_root, _) = compute_merkle_root(&[commitment_leaf(&real_quorum)]);
        let real_cbtx = CbTx {
            version: 2,
            height: 1,
            merkle_root_mn_list: MerkleRoot::ZERO,
            merkle_root_quorums: Some(real_q_root),
        };
        let mut real_extra = Vec::new();
        real_cbtx.consensus_encode(&mut real_extra).unwrap();

        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let real_cb = Transaction {
            version: 3,
            tx_type: TxType::Coinbase,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: real_extra,
        };

        // Second tx in the same block is NOT a coinbase, but carries a fake CbTx payload
        // committing to a rogue quorum.
        let (rogue_q_root, _) = compute_merkle_root(&[commitment_leaf(&rogue_quorum)]);
        let rogue_cbtx = CbTx {
            version: 2,
            height: 1,
            merkle_root_mn_list: MerkleRoot::ZERO,
            merkle_root_quorums: Some(rogue_q_root),
        };
        let mut rogue_extra = Vec::new();
        rogue_cbtx.consensus_encode(&mut rogue_extra).unwrap();
        let non_cb_tx = Transaction {
            version: 3,
            tx_type: TxType::Coinbase,
            inputs: vec![TxIn::new(
                OutPoint::new(firo_rs::Txid::from_bytes([0xaa; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: rogue_extra,
        };

        let real_cb_id = real_cb.txid();
        let non_cb_id = non_cb_tx.txid();
        let (mr, _) = compute_merkle_root(&[real_cb_id, non_cb_id]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![real_cb.clone(), non_cb_tx.clone()],
        };
        let target_hash = blk1.block_hash();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        // PMT matching leaf index 1 (`non_cb_tx`) under the real block merkle root:
        // bits (LSB first): root=1, left(leaf0)=0, right(leaf1)=1 -> 0b0000_0101 = 0x05.
        let pmt_leaf1 = PartialMerkleTree {
            total_transactions: 2,
            hashes: vec![
                Uint256::from_bytes(*real_cb_id.as_bytes()),
                Uint256::from_bytes(*non_cb_id.as_bytes()),
            ],
            flags: vec![0x05],
        };
        let leaf1_diff = MnListDiff {
            base_block_hash: genesis.block_hash(),
            block_hash: target_hash,
            cb_tx_merkle_tree: pmt_leaf1,
            cb_tx: non_cb_tx,
            deleted_mns: Vec::new(),
            mn_list: Vec::new(),
            deleted_quorums: Vec::new(),
            new_quorums: vec![rogue_quorum],
        };
        let mut leaf1_peer = mock_mnlist_peer(leaf1_diff).await;
        assert!(
            sync_masternode_list(&store, &mut leaf1_peer, 1)
                .await
                .is_err(),
            "mnlistdiff proving a non-coinbase transaction at leaf index 1 must be rejected"
        );

        // Also reject a coinbase at leaf index 0 whose CbTx height disagrees with target_height.
        let wrong_h_cbtx = CbTx {
            version: 2,
            height: 999,
            merkle_root_mn_list: MerkleRoot::ZERO,
            merkle_root_quorums: Some(real_q_root),
        };
        let mut wrong_h_extra = Vec::new();
        wrong_h_cbtx.consensus_encode(&mut wrong_h_extra).unwrap();
        let mut wrong_h_cb = real_cb;
        wrong_h_cb.extra_payload = wrong_h_extra;
        let wrong_h_id = wrong_h_cb.txid();
        let (mr2, _) = compute_merkle_root(&[wrong_h_id]);
        let blk2 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: target_hash,
                merkle_root: mr2,
                time: blk1.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 2 },
            },
            transactions: vec![wrong_h_cb.clone()],
        };
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
        let pmt_wrong_h = PartialMerkleTree {
            total_transactions: 1,
            hashes: vec![Uint256::from_bytes(*wrong_h_id.as_bytes())],
            flags: vec![0x01],
        };
        let wrong_h_diff = MnListDiff {
            base_block_hash: genesis.block_hash(),
            block_hash: blk2.block_hash(),
            cb_tx_merkle_tree: pmt_wrong_h,
            cb_tx: wrong_h_cb,
            deleted_mns: Vec::new(),
            mn_list: Vec::new(),
            deleted_quorums: Vec::new(),
            new_quorums: vec![real_quorum],
        };
        let mut wrong_h_peer = mock_mnlist_peer(wrong_h_diff).await;
        assert!(
            sync_masternode_list(&store, &mut wrong_h_peer, 2)
                .await
                .is_err(),
            "mnlistdiff with cbtx.height != target_height must be rejected"
        );
    }

    #[tokio::test]
    async fn sync_engine_evicts_confirmed_transactions_from_mempool() {
        use firo_rs::p2p::{HeadersMessage, ServiceFlags};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);

        let mut sig1 = ScriptBuf::new();
        sig1.push_int(1);
        let cb1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig1)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb1_txid = cb1.txid();
        let (mr1, _) = compute_merkle_root(&[cb1_txid]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr1,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb1],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        headers::ensure_genesis_header(&store).unwrap();
        store
            .put_headers_batch(&[(
                1,
                firodata_db::HeaderMeta {
                    hash: *blk1.block_hash().as_bytes(),
                    prev_hash: *genesis.block_hash().as_bytes(),
                    merkle_root: *blk1.header.merkle_root.as_bytes(),
                    version: blk1.header.version,
                    time: blk1.header.time,
                    bits: blk1.header.bits,
                    pow_era: firodata_db::PowEra::Legacy,
                    chain_work: [0u8; 32],
                    pow_verified: true,
                },
            )])
            .unwrap();

        let spend_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(49_9990_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend_txid = spend_tx.txid();
        let mempool = Arc::new(Mempool::new());
        mempool.insert_tx(spend_tx.clone(), &store).unwrap();
        assert!(mempool.contains(&spend_txid));

        let mut sig2 = ScriptBuf::new();
        sig2.push_int(2);
        let cb2 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig2)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let (mr2, _) = compute_merkle_root(&[cb2.txid(), spend_txid]);
        let blk2 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: blk1.block_hash(),
                merkle_root: mr2,
                time: blk1.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 2 },
            },
            transactions: vec![cb2, spend_tx],
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let blk2_clone = blk2.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let b2 = blk2_clone.clone();
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    let mut sent_headers = false;
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::GetHeaders(_) => {
                                let hdrs = if sent_headers {
                                    Vec::new()
                                } else {
                                    sent_headers = true;
                                    vec![b2.header.clone()]
                                };
                                let _ = peer
                                    .send(&NetworkMessage::Headers(HeadersMessage {
                                        headers: hdrs,
                                    }))
                                    .await;
                            }
                            NetworkMessage::GetData(items) => {
                                for item in items {
                                    if item.hash.to_bytes() == *b2.block_hash().as_bytes() {
                                        let _ = peer.send(&NetworkMessage::Block(b2.clone())).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(Network::Regtest);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(2);
        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let engine = engine.with_mempool(Arc::clone(&mempool));
        let (_tx, shutdown) = watch::channel(false);
        engine.sync_once(&shutdown).await.unwrap();

        assert!(
            !mempool.contains(&spend_txid),
            "confirmed tx must be evicted from mempool after block 2 is indexed"
        );
    }

    #[tokio::test]
    async fn sync_engine_emits_new_block_events_and_wakes_on_tip_notify() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use firo_rs::p2p::{HeadersMessage, ServiceFlags};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
        headers::ensure_genesis_header(&store).unwrap();

        let mut sig1 = ScriptBuf::new();
        sig1.push_int(1);
        let cb1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig1)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let (mr1, _) = compute_merkle_root(&[cb1.txid()]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr1,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb1],
        };

        let block_ready = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let blk1_clone = blk1.clone();
        let block_ready_srv = Arc::clone(&block_ready);
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let b1 = blk1_clone.clone();
                let ready = Arc::clone(&block_ready_srv);
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    let mut sent = false;
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::GetHeaders(_) => {
                                let hdrs = if ready.load(Ordering::SeqCst) && !sent {
                                    sent = true;
                                    vec![b1.header.clone()]
                                } else {
                                    Vec::new()
                                };
                                let _ = peer
                                    .send(&NetworkMessage::Headers(HeadersMessage {
                                        headers: hdrs,
                                    }))
                                    .await;
                            }
                            NetworkMessage::GetData(items) => {
                                for item in items {
                                    if item.hash.to_bytes() == *b1.block_hash().as_bytes() {
                                        let _ = peer.send(&NetworkMessage::Block(b1.clone())).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(Network::Regtest);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(2);
        cfg.poll_interval = Duration::from_secs(60);

        let (events_tx, mut events_rx) = tokio::sync::broadcast::channel::<LiveEvent>(16);
        let (tip_tx, tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let engine = engine.with_events(events_tx).with_tip_notify(tip_rx);
        let task = tokio::spawn(async move {
            engine.run_forever(stop_rx).await;
        });

        // Wait for the initial empty sync cycle to finish and enter sleep.
        tokio::time::sleep(Duration::from_millis(200)).await;
        block_ready.store(true, Ordering::SeqCst);
        tip_tx.send_modify(|v| *v = v.wrapping_add(1));

        // Must wake promptly on tip_notify (well before 60s poll_interval) and emit NewBlock.
        let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await;
        let _ = stop_tx.send(true);
        let _ = task.await;

        let ev = ev
            .expect("SyncEngine must wake on tip_notify and emit LiveEvent::NewBlock")
            .expect("events channel should stay open");
        assert!(matches!(
            ev,
            LiveEvent::NewBlock {
                height: 1,
                tx_count: 1,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn mnlist_sync_aborts_on_non_matching_flood() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetMnListDiff { .. }) {
                    for nonce in 0u64..1000 {
                        if server.send(&NetworkMessage::Ping(nonce)).await.is_err() {
                            break;
                        }
                    }
                    break;
                }
            }
        });

        let mut peer = PeerConnection::from_stream(
            TcpStream::connect(addr).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            sync_masternode_list(&store, &mut peer, 0),
        )
        .await
        .expect("sync_masternode_list must abort promptly on non-matching frame flood");
        assert!(
            res.is_err(),
            "peer flooding non-MnListDiff frames must return an error"
        );
    }

    #[tokio::test]
    async fn sync_once_skips_mnlist_when_tip_hash_is_unchanged() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use firo_rs::p2p::{HeadersMessage, ServiceFlags};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Devnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Devnet);

        let cbtx = CbTx {
            version: 2,
            height: 1,
            merkle_root_mn_list: MerkleRoot::ZERO,
            merkle_root_quorums: None,
        };
        let mut extra = Vec::new();
        cbtx.consensus_encode(&mut extra).unwrap();

        let mut sig1 = ScriptBuf::new();
        sig1.push_int(1);
        let cb1 = Transaction {
            version: 3,
            tx_type: TxType::Coinbase,
            inputs: vec![TxIn::new(OutPoint::NULL, sig1)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: extra,
        };
        let (mr1, _) = compute_merkle_root(&[cb1.txid()]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr1,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb1.clone()],
        };
        let blk1_hash = blk1.block_hash();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        headers::ensure_genesis_header(&store).unwrap();
        store
            .put_headers_batch(&[(
                1,
                firodata_db::HeaderMeta {
                    hash: *blk1_hash.as_bytes(),
                    prev_hash: *genesis.block_hash().as_bytes(),
                    merkle_root: *blk1.header.merkle_root.as_bytes(),
                    version: blk1.header.version,
                    time: blk1.header.time,
                    bits: blk1.header.bits,
                    pow_era: firodata_db::PowEra::Legacy,
                    chain_work: [0u8; 32],
                    pow_verified: true,
                },
            )])
            .unwrap();
        // Mark height 1 as already MN-list verified at blk1_hash.
        store
            .update_masternodes(1, &SimplifiedMnList::new(blk1_hash), &[])
            .unwrap();

        let mnlist_reqs = Arc::new(AtomicUsize::new(0));
        let mnlist_reqs_srv = Arc::clone(&mnlist_reqs);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let reqs = Arc::clone(&mnlist_reqs_srv);
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Devnet, Duration::from_secs(5));
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::GetHeaders(_) => {
                                let _ = peer
                                    .send(&NetworkMessage::Headers(HeadersMessage {
                                        headers: Vec::new(),
                                    }))
                                    .await;
                            }
                            NetworkMessage::GetMnListDiff(_) => {
                                reqs.fetch_add(1, Ordering::SeqCst);
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(Network::Devnet);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(2);
        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let (_tx, shutdown) = watch::channel(false);
        engine.sync_once(&shutdown).await.unwrap();

        assert_eq!(
            mnlist_reqs.load(Ordering::SeqCst),
            0,
            "idle sync_once must skip getmnlistd when mn_list_height and hash match tip"
        );
    }

    #[tokio::test]
    async fn sync_headers_ignores_unsolicited_disconnected_announcements_and_rejects_large_or_excessive()
     {
        use firo_rs::p2p::{HeadersMessage, NetworkMessage, PeerConnection, ServiceFlags};
        use firo_rs::{Block, BlockHash, BlockHeader, HeaderPow, MerkleRoot, Network};
        use tokio::net::TcpListener;

        let network = Network::Regtest;
        let genesis = Block::genesis(network);
        let h1 = BlockHeader {
            version: 2,
            prev_blockhash: genesis.block_hash(),
            merkle_root: MerkleRoot::ZERO,
            time: genesis.header.time + 150,
            bits: 0x207f_ffff,
            pow: HeaderPow::Legacy { nonce: 1 },
        };
        let h2 = BlockHeader {
            version: 2,
            prev_blockhash: h1.block_hash(),
            merkle_root: MerkleRoot::ZERO,
            time: h1.time + 150,
            bits: 0x207f_ffff,
            pow: HeaderPow::Legacy { nonce: 2 },
        };
        let make_disconnected = |seed: u32, prev: BlockHash| BlockHeader {
            version: 2,
            prev_blockhash: prev,
            merkle_root: MerkleRoot::ZERO,
            time: genesis.header.time + 1_000 + seed,
            bits: 0x207f_ffff,
            pow: HeaderPow::Legacy { nonce: seed },
        };

        let verifier = PowVerifier::new();
        let (_stop_tx, stop_rx) = watch::channel(false);

        // 1. Short unsolicited disconnected `Headers` pushes (e.g. BIP130 `sendheaders`
        //    announcing new tip blocks during IBD) must be skipped so the actual `getheaders`
        //    reply completes cleanly.
        let dir_ok = tempdir().unwrap();
        let store_ok = Arc::new(ChainStore::open(dir_ok.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let tip_push_1 = make_disconnected(1, BlockHash::from_bytes([0xaa; 32]));
        let tip_push_2a = make_disconnected(2, BlockHash::from_bytes([0xbb; 32]));
        let tip_push_2b = make_disconnected(3, tip_push_2a.block_hash());
        tokio::spawn(async move {
            let Ok((sock, _)) = listener_ok.accept().await else {
                return;
            };
            let mut peer = PeerConnection::from_stream(sock, network, Duration::from_secs(5));
            let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                return;
            };
            v.services = ServiceFlags::NETWORK;
            v.nonce = v.nonce.wrapping_add(1);
            if peer.send(&NetworkMessage::Version(v)).await.is_err()
                || peer.send(&NetworkMessage::Verack).await.is_err()
            {
                return;
            }
            let mut reqs = 0usize;
            while let Ok(msg) = peer.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    reqs += 1;
                    if reqs == 1 {
                        let _ = peer
                            .send(&NetworkMessage::Headers(HeadersMessage {
                                headers: vec![tip_push_1.clone()],
                            }))
                            .await;
                        let _ = peer
                            .send(&NetworkMessage::Headers(HeadersMessage {
                                headers: vec![h1.clone(), h2.clone()],
                            }))
                            .await;
                    } else {
                        let _ = peer
                            .send(&NetworkMessage::Headers(HeadersMessage {
                                headers: vec![tip_push_2a.clone(), tip_push_2b.clone()],
                            }))
                            .await;
                        let _ = peer
                            .send(&NetworkMessage::Headers(HeadersMessage {
                                headers: Vec::new(),
                            }))
                            .await;
                        break;
                    }
                }
            }
        });

        let (mut peer_ok, _) = connect_peer(addr_ok, network, 0, Duration::from_secs(3))
            .await
            .unwrap();
        let report =
            sync_headers_from_peer(&store_ok, &mut peer_ok, &verifier, u32::MAX, None, &stop_rx)
                .await
                .expect("short unsolicited tip announcements must be ignored");
        assert_eq!(report.tip_height, 2);
        assert_eq!(report.headers_added, 2);

        // 2. A large (>8 headers) disconnected `Headers` batch must fail immediately rather than
        //    waiting for the 60s reply deadline.
        let dir_large = tempdir().unwrap();
        let store_large =
            Arc::new(ChainStore::open(dir_large.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_large = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_large = listener_large.local_addr().unwrap();
        let mut large_batch = Vec::with_capacity(9);
        let mut prev = BlockHash::from_bytes([0xcc; 32]);
        for i in 0..9u32 {
            let hdr = make_disconnected(10 + i, prev);
            prev = hdr.block_hash();
            large_batch.push(hdr);
        }
        tokio::spawn(async move {
            let Ok((sock, _)) = listener_large.accept().await else {
                return;
            };
            let mut peer = PeerConnection::from_stream(sock, network, Duration::from_secs(5));
            let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                return;
            };
            v.services = ServiceFlags::NETWORK;
            v.nonce = v.nonce.wrapping_add(1);
            if peer.send(&NetworkMessage::Version(v)).await.is_err()
                || peer.send(&NetworkMessage::Verack).await.is_err()
            {
                return;
            }
            while let Ok(msg) = peer.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let _ = peer
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: large_batch.clone(),
                        }))
                        .await;
                    break;
                }
            }
        });

        let (mut peer_large, _) = connect_peer(addr_large, network, 0, Duration::from_secs(3))
            .await
            .unwrap();
        let err_large = tokio::time::timeout(
            Duration::from_secs(2),
            sync_headers_from_peer(
                &store_large,
                &mut peer_large,
                &verifier,
                u32::MAX,
                None,
                &stop_rx,
            ),
        )
        .await
        .expect("large disconnected batch must fail promptly")
        .unwrap_err();
        assert!(
            err_large.to_string().contains("disconnected headers"),
            "unexpected error: {err_large}"
        );

        // 3. Spamming >8 consecutive 1-header disconnected announcements must fail promptly.
        let dir_spam = tempdir().unwrap();
        let store_spam =
            Arc::new(ChainStore::open(dir_spam.path(), network, 8 * 1024 * 1024).unwrap());
        let listener_spam = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_spam = listener_spam.local_addr().unwrap();
        let spam_hdr = make_disconnected(99, BlockHash::from_bytes([0xdd; 32]));
        tokio::spawn(async move {
            let Ok((sock, _)) = listener_spam.accept().await else {
                return;
            };
            let mut peer = PeerConnection::from_stream(sock, network, Duration::from_secs(5));
            let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                return;
            };
            v.services = ServiceFlags::NETWORK;
            v.nonce = v.nonce.wrapping_add(1);
            if peer.send(&NetworkMessage::Version(v)).await.is_err()
                || peer.send(&NetworkMessage::Verack).await.is_err()
            {
                return;
            }
            while let Ok(msg) = peer.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    for _ in 0..9 {
                        let _ = peer
                            .send(&NetworkMessage::Headers(HeadersMessage {
                                headers: vec![spam_hdr.clone()],
                            }))
                            .await;
                    }
                    break;
                }
            }
        });

        let (mut peer_spam, _) = connect_peer(addr_spam, network, 0, Duration::from_secs(3))
            .await
            .unwrap();
        let err_spam = tokio::time::timeout(
            Duration::from_secs(2),
            sync_headers_from_peer(
                &store_spam,
                &mut peer_spam,
                &verifier,
                u32::MAX,
                None,
                &stop_rx,
            ),
        )
        .await
        .expect("excessive unsolicited header announcements must fail promptly")
        .unwrap_err();
        assert!(
            err_spam.to_string().contains("disconnected headers"),
            "unexpected error: {err_spam}"
        );
    }

    #[tokio::test]
    async fn sync_once_bulk_peers_disable_tx_relay_and_do_not_send_sendheaders() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use firo_rs::p2p::{HeadersMessage, NetworkMessage, PeerConnection, ServiceFlags};
        use firo_rs::primitives::block::compute_merkle_root;
        use firo_rs::{
            Amount, Block, BlockHeader, HeaderPow, Network, OutPoint, ScriptBuf, Transaction, TxIn,
            TxOut, TxType,
        };
        use tokio::net::TcpListener;

        let dir = tempdir().unwrap();
        let network = Network::Regtest;
        let store = Arc::new(ChainStore::open(dir.path(), network, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(network);
        let mut sig1 = ScriptBuf::new();
        sig1.push_int(1);
        let cb1 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig1)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let (mr1, _) = compute_merkle_root(&[cb1.txid()]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr1,
                time: genesis.header.time + 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb1],
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let saw_sendheaders = Arc::new(AtomicBool::new(false));
        let saw_relay_enabled = Arc::new(AtomicBool::new(false));
        let conn_count = Arc::new(AtomicUsize::new(0));

        let saw_sh_bg = Arc::clone(&saw_sendheaders);
        let saw_relay_bg = Arc::clone(&saw_relay_enabled);
        let conn_count_bg = Arc::clone(&conn_count);
        let blk1_clone = blk1.clone();
        let server = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let saw_sh = Arc::clone(&saw_sh_bg);
                let saw_relay = Arc::clone(&saw_relay_bg);
                let count = Arc::clone(&conn_count_bg);
                let b1 = blk1_clone.clone();
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, network, Duration::from_secs(5));
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    if v.relay {
                        saw_relay.store(true, Ordering::SeqCst);
                    }
                    v.services = ServiceFlags::NETWORK;
                    v.nonce = v.nonce.wrapping_add(1);
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    let mut sent_headers = false;
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::SendHeaders => {
                                saw_sh.store(true, Ordering::SeqCst);
                            }
                            NetworkMessage::GetHeaders(_) => {
                                let headers = if sent_headers {
                                    Vec::new()
                                } else {
                                    sent_headers = true;
                                    vec![b1.header.clone()]
                                };
                                let _ = peer
                                    .send(&NetworkMessage::Headers(HeadersMessage { headers }))
                                    .await;
                            }
                            NetworkMessage::GetData(items) => {
                                for item in items {
                                    if item.hash.as_bytes() == b1.block_hash().as_bytes() {
                                        let _ = peer.send(&NetworkMessage::Block(b1.clone())).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let mut cfg = SyncConfig::for_network(network);
        cfg.connect_peers = vec![peer_addr];
        cfg.blocks.workers = 1;
        cfg.blocks.peer_timeout = Duration::from_secs(3);

        let (engine, _status) = SyncEngine::new(Arc::clone(&store), cfg);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let snap = engine.sync_once(&stop_rx).await.unwrap();
        server.abort();

        assert_eq!(snap.header_height, 1);
        assert_eq!(snap.indexed_height, 1);
        assert!(
            conn_count.load(Ordering::SeqCst) >= 2,
            "expected both primary header-sync and block-worker connections"
        );
        assert!(
            !saw_sendheaders.load(Ordering::SeqCst),
            "bulk header/block sync connections must not request sendheaders"
        );
        assert!(
            !saw_relay_enabled.load(Ordering::SeqCst),
            "bulk header/block sync connections must set relay=false"
        );
    }
}
