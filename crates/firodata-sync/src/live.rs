//! Live P2P event stream: mempool announcements, ChainLock (`clsig`) &
//! InstantSend (`islock`) verification, and raw transaction broadcasting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use firo_rs::crypto::bls::{BlsPublicKey, BlsScheme};
use firo_rs::evo::{ChainLockSig, InstantSendLock, LlmqType};
use firo_rs::p2p::{InvType, Inventory, NetworkMessage, PeerConnection};
use firo_rs::primitives::encoding::serialized_size;
use firo_rs::{Amount, BlockHash, Network, Transaction, Txid};
use firodata_db::{ChainStore, QuorumRecord};
use serde::Serialize;
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

use crate::mempool::{Mempool, MempoolSummary};
use crate::peer_pool::{ConnectedPeerInfo, connect_peer, discover_candidates_with_shutdown};

/// Real-time events pushed to WebSocket subscribers (`/ws`) and internal coordinators.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    /// A new block was indexed onto the main chain.
    NewBlock {
        /// Block height.
        height: u32,
        /// Block hash hex.
        hash: String,
        /// Number of transactions.
        tx_count: u32,
    },
    /// A new unconfirmed transaction entered the mempool.
    MempoolTx(MempoolSummary),
    /// A ChainLock signature (`clsig`) arrived for a block.
    ChainLock {
        /// Locked block height.
        height: u32,
        /// Locked block hash hex.
        hash: String,
        /// Whether the BLS12-381 signature verified against a synced `LLMQ_400_60` quorum.
        verified: bool,
    },
    /// An InstantSend lock (`islock`) arrived for a transaction.
    InstantSendLock {
        /// Locked transaction ID hex.
        txid: String,
    },
    /// Exchange rates were refreshed by the background price oracle.
    Price {
        /// Aggregated `FIRO/USD` exchange rate.
        firo_usd: Option<f64>,
        /// Aggregated `FIRO/BTC` exchange rate.
        firo_btc: Option<f64>,
        /// Reference `BTC/USD` exchange rate.
        btc_usd: Option<f64>,
        /// Unix timestamp (seconds) of the last successful update.
        updated_at: u64,
        /// `true` if any active pair is serving a cached stale quote.
        stale: bool,
    },
}

/// Maximum number of user-submitted transactions retained for P2P `getdata` relay.
const MAX_PENDING_BROADCASTS: usize = 256;
/// Maximum serialized byte size of a single user-submitted broadcast transaction (1 MiB).
pub const MAX_BROADCAST_TX_BYTES: usize = 1024 * 1024;
/// Maximum aggregate serialized bytes retained across all queued user broadcasts (16 MiB).
const MAX_PENDING_BROADCAST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `Inv` items processed per single P2P `inv` frame.
const MAX_INV_ITEMS_PER_MSG: usize = 1_024;
/// Maximum lock inventory items (`clsig`/`islock`) requested per single P2P `inv` frame.
const MAX_INV_LOCKS_PER_MSG: usize = 64;
/// Maximum unique queued transactions served per single `getdata` frame.
const MAX_GETDATA_TX_PER_MSG: usize = 64;
/// Maximum aggregate transaction bytes served per single `getdata` frame (4 MiB).
const MAX_GETDATA_BYTES_PER_MSG: usize = 4 * 1024 * 1024;
/// Minimum interval between `tip_notify` wakeups emitted by one live peer worker.
const TIP_NOTIFY_MIN_INTERVAL: Duration = Duration::from_secs(2);
/// Sliding window for per-peer BLS (`clsig`/`islock`) verification budgets.
const BLS_BUDGET_WINDOW: Duration = Duration::from_secs(10);
/// Maximum total BLS verification attempts per peer per window.
const MAX_BLS_CHECKS_PER_WINDOW: u32 = 64;
/// Maximum failed BLS verification attempts per peer per window before rotating away.
const MAX_INVALID_BLS_PER_WINDOW: u32 = 8;
/// Maximum unsolicited (non-`getdata`-requested) `Tx`/`DandelionTx` frames accepted per peer per window.
const MAX_UNSOLICITED_TX_PER_WINDOW: u32 = 64;
/// Maximum outstanding `getdata`-requested txids tracked per live peer connection.
const MAX_REQUESTED_TX_TRACKED: usize = 8_192;

struct PendingBroadcasts {
    map: HashMap<Txid, (Arc<Transaction>, usize)>,
    order: VecDeque<Txid>,
    total_bytes: usize,
}

/// Coordinates user-submitted raw transaction broadcasts across connected live P2P peers.
pub struct TxBroadcaster {
    pending: RwLock<PendingBroadcasts>,
    announce_tx: broadcast::Sender<Txid>,
}

impl Default for TxBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

/// Performs basic stateless consensus sanity checks on a user-submitted broadcast transaction.
pub fn validate_broadcast_tx(tx: &Transaction) -> std::result::Result<(), &'static str> {
    if tx.is_coinbase() {
        return Err("coinbase transactions cannot be broadcast");
    }
    if tx.inputs.is_empty() {
        return Err("transaction must have at least one input");
    }
    if tx.outputs.is_empty() {
        return Err("transaction must have at least one output");
    }
    let max_money = Amount::MAX_MONEY.to_sat();
    let mut total_out = 0u64;
    for out in &tx.outputs {
        if !out.value.in_money_range() {
            return Err("transaction output amount is out of money range");
        }
        total_out = total_out
            .checked_add(out.value.to_sat())
            .ok_or("transaction output total overflow")?;
        if total_out > max_money {
            return Err("transaction output total exceeds MAX_MONEY");
        }
    }
    Ok(())
}

impl TxBroadcaster {
    /// Creates a new [`TxBroadcaster`].
    pub fn new() -> Self {
        let (announce_tx, _) = broadcast::channel(128);
        Self {
            pending: RwLock::new(PendingBroadcasts {
                map: HashMap::new(),
                order: VecDeque::new(),
                total_bytes: 0,
            }),
            announce_tx,
        }
    }

    /// Validates `tx` against stateless sanity checks and [`MAX_BROADCAST_TX_BYTES`] and queues it
    /// for P2P announcement (`inv`) to all connected live peers while enforcing count and byte budgets.
    pub fn try_queue_broadcast(&self, tx: Transaction) -> std::result::Result<Txid, String> {
        validate_broadcast_tx(&tx).map_err(str::to_string)?;
        let tx_size = serialized_size(&tx);
        if tx_size > MAX_BROADCAST_TX_BYTES {
            return Err(format!(
                "transaction size {tx_size} exceeds {MAX_BROADCAST_TX_BYTES} byte broadcast limit"
            ));
        }
        Ok(self.queue_broadcast_sized(tx, tx_size))
    }

    /// Queues `tx` for P2P announcement (`inv`) to all connected live peers and returns its [`Txid`].
    pub fn queue_broadcast(&self, tx: Transaction) -> Txid {
        let tx_size = serialized_size(&tx);
        self.queue_broadcast_sized(tx, tx_size)
    }

    fn queue_broadcast_sized(&self, tx: Transaction, tx_size: usize) -> Txid {
        let txid = tx.txid();
        let mut newly_inserted = false;
        if tx_size <= MAX_PENDING_BROADCAST_BYTES
            && let Ok(mut guard) = self.pending.write()
            && !guard.map.contains_key(&txid)
        {
            while guard.map.len() >= MAX_PENDING_BROADCASTS
                || guard.total_bytes.saturating_add(tx_size) > MAX_PENDING_BROADCAST_BYTES
            {
                if let Some(oldest) = guard.order.pop_front() {
                    if let Some((_, sz)) = guard.map.remove(&oldest) {
                        guard.total_bytes = guard.total_bytes.saturating_sub(sz);
                    }
                } else {
                    guard.map.clear();
                    guard.total_bytes = 0;
                    break;
                }
            }
            guard.map.insert(txid, (Arc::new(tx), tx_size));
            guard.order.push_back(txid);
            guard.total_bytes = guard.total_bytes.saturating_add(tx_size);
            newly_inserted = true;
        }
        if newly_inserted {
            let _ = self.announce_tx.send(txid);
        }
        txid
    }

    /// Looks up a queued broadcast transaction when a peer responds with `getdata`.
    pub fn get_queued(&self, txid: &Txid) -> Option<Arc<Transaction>> {
        self.pending
            .read()
            .ok()
            .and_then(|g| g.map.get(txid).map(|(tx, _)| Arc::clone(tx)))
    }

    /// Looks up a queued broadcast transaction together with its cached serialized byte length.
    fn get_queued_with_size(&self, txid: &Txid) -> Option<(Arc<Transaction>, usize)> {
        self.pending
            .read()
            .ok()
            .and_then(|g| g.map.get(txid).map(|(tx, sz)| (Arc::clone(tx), *sz)))
    }

    /// Subscribes a live peer task to broadcast announcements.
    pub fn subscribe(&self) -> broadcast::Receiver<Txid> {
        self.announce_tx.subscribe()
    }
}

struct ParsedQuorumKey {
    llmq_type: u8,
    quorum_hash: BlockHash,
    legacy_pk: Option<BlsPublicKey>,
    basic_pk: Option<BlsPublicKey>,
}

const fn clsig_llmq_type(network: Network) -> LlmqType {
    match network {
        Network::Mainnet => LlmqType::Llmq400_60,
        Network::Testnet => LlmqType::Llmq10_70,
        Network::Devnet | Network::Regtest => LlmqType::Llmq5_60,
    }
}

const fn islock_llmq_type(network: Network) -> LlmqType {
    match network {
        Network::Mainnet => LlmqType::Llmq50_60,
        Network::Testnet => LlmqType::Llmq10_70,
        Network::Devnet | Network::Regtest => LlmqType::Llmq5_60,
    }
}

fn parse_quorum_key(q: &QuorumRecord) -> Option<ParsedQuorumKey> {
    if q.quorum_pubkey.len() != 48 {
        return None;
    }
    let pk_bytes: [u8; 48] = q.quorum_pubkey.as_slice().try_into().ok()?;
    Some(ParsedQuorumKey {
        llmq_type: q.llmq_type,
        quorum_hash: BlockHash::from_bytes(q.quorum_hash),
        legacy_pk: BlsPublicKey::from_bytes(&pk_bytes, BlsScheme::Legacy).ok(),
        basic_pk: BlsPublicKey::from_bytes(&pk_bytes, BlsScheme::Basic).ok(),
    })
}

fn verify_clsig_with_keys(
    clsig: &ChainLockSig,
    network: Network,
    keys: &[ParsedQuorumKey],
) -> bool {
    let llmq_type = clsig_llmq_type(network);
    let want_type = llmq_type.to_u8();
    for q in keys {
        if q.llmq_type != want_type {
            continue;
        }
        if let Some(ref pk) = q.legacy_pk
            && clsig
                .verify(llmq_type, &q.quorum_hash, pk, BlsScheme::Legacy)
                .unwrap_or(false)
        {
            return true;
        }
        if let Some(ref pk) = q.basic_pk
            && clsig
                .verify(llmq_type, &q.quorum_hash, pk, BlsScheme::Basic)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn verify_islock_with_keys(
    islock: &InstantSendLock,
    network: Network,
    keys: &[ParsedQuorumKey],
) -> bool {
    if islock.inputs.is_empty() {
        return false;
    }
    let llmq_type = islock_llmq_type(network);
    let want_type = llmq_type.to_u8();
    for q in keys {
        if q.llmq_type != want_type {
            continue;
        }
        if let Some(ref pk) = q.legacy_pk
            && islock
                .verify(llmq_type, &q.quorum_hash, pk, BlsScheme::Legacy)
                .unwrap_or(false)
        {
            return true;
        }
        if let Some(ref pk) = q.basic_pk
            && islock
                .verify(llmq_type, &q.quorum_hash, pk, BlsScheme::Basic)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

struct SharedQuorumKeyCache {
    inner: RwLock<(Option<u64>, Arc<[ParsedQuorumKey]>)>,
}

impl SharedQuorumKeyCache {
    fn new() -> Self {
        Self {
            inner: RwLock::new((None, Arc::from([]))),
        }
    }

    fn keys(&self, store: &ChainStore) -> Arc<[ParsedQuorumKey]> {
        let cur_gen = store.quorum_generation();
        if let Ok(guard) = self.inner.read()
            && guard.0 == Some(cur_gen)
        {
            return Arc::clone(&guard.1);
        }
        let Ok(quorums) = store.cached_quorums() else {
            return Arc::from([]);
        };
        let parsed: Arc<[ParsedQuorumKey]> = quorums.iter().filter_map(parse_quorum_key).collect();
        if let Ok(mut guard) = self.inner.write()
            && store.quorum_generation() == cur_gen
        {
            *guard = (Some(cur_gen), Arc::clone(&parsed));
        }
        parsed
    }

    fn verify_clsig(&self, clsig: &ChainLockSig, store: &ChainStore) -> bool {
        let keys = self.keys(store);
        verify_clsig_with_keys(clsig, store.network(), &keys)
    }

    fn verify_islock(&self, islock: &InstantSendLock, store: &ChainStore) -> bool {
        if islock.inputs.is_empty() {
            return false;
        }
        let keys = self.keys(store);
        verify_islock_with_keys(islock, store.network(), &keys)
    }
}

/// Verifies a [`ChainLockSig`] against the synced `LLMQ_400_60` quorums stored in `store`.
pub fn verify_clsig_against_store(clsig: &ChainLockSig, store: &ChainStore) -> bool {
    let Ok(quorums) = store.cached_quorums() else {
        return false;
    };
    let parsed: Vec<ParsedQuorumKey> = quorums.iter().filter_map(parse_quorum_key).collect();
    verify_clsig_with_keys(clsig, store.network(), &parsed)
}

/// Verifies an [`InstantSendLock`] against the synced InstantSend LLMQ quorums stored in `store`.
pub fn verify_islock_against_store(islock: &InstantSendLock, store: &ChainStore) -> bool {
    if islock.inputs.is_empty() {
        return false;
    }
    let Ok(quorums) = store.cached_quorums() else {
        return false;
    };
    let parsed: Vec<ParsedQuorumKey> = quorums.iter().filter_map(parse_quorum_key).collect();
    verify_islock_with_keys(islock, store.network(), &parsed)
}

/// Configuration for the resilient rotating live P2P listener pool.
#[derive(Debug, Clone)]
pub struct LivePeerPoolConfig {
    /// Number of concurrent live P2P listeners to maintain.
    pub peer_count: usize,
    /// Optional explicit peer addresses to prioritize ahead of DNS seeds.
    pub explicit_peers: Vec<SocketAddr>,
    /// Whether to query network DNS seeds to discover and refresh candidate peers.
    pub discover_dns: bool,
    /// Handshake/connect timeout per candidate attempt.
    pub connect_timeout: Duration,
    /// Maximum reachable peers probed per connection pass when searching for a `NODE_BLOOM` peer.
    pub max_bloom_probes: usize,
}

impl Default for LivePeerPoolConfig {
    fn default() -> Self {
        Self {
            peer_count: 3,
            explicit_peers: Vec::new(),
            discover_dns: true,
            connect_timeout: Duration::from_secs(10),
            max_bloom_probes: 6,
        }
    }
}

struct ActivePeerGuard {
    addr: SocketAddr,
    active: Arc<StdMutex<HashSet<SocketAddr>>>,
}

impl ActivePeerGuard {
    fn try_acquire(addr: SocketAddr, active: &Arc<StdMutex<HashSet<SocketAddr>>>) -> Option<Self> {
        let mut guard = active.lock().ok()?;
        if guard.insert(addr) {
            Some(Self {
                addr,
                active: Arc::clone(active),
            })
        } else {
            None
        }
    }
}

impl Drop for ActivePeerGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.addr);
        }
    }
}

async fn resolve_live_candidates(
    network: Network,
    cfg: &LivePeerPoolConfig,
    shutdown: &watch::Receiver<bool>,
) -> Vec<SocketAddr> {
    if cfg.discover_dns {
        discover_candidates_with_shutdown(network, &cfg.explicit_peers, 32, shutdown).await
    } else {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(cfg.explicit_peers.len());
        for &addr in &cfg.explicit_peers {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
async fn select_and_connect_peer(
    candidates: &[SocketAddr],
    cursor: &mut usize,
    prefer_bloom: bool,
    max_bloom_probes: usize,
    connect_timeout: Duration,
    network: Network,
    tip_h: u32,
    active_peers: &Arc<StdMutex<HashSet<SocketAddr>>>,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<(ActivePeerGuard, PeerConnection, ConnectedPeerInfo)> {
    if candidates.is_empty() {
        return None;
    }

    let len = candidates.len();
    let start = *cursor % len;
    let probe_limit = max_bloom_probes.max(1);
    let mut reachable_probes = 0usize;
    let mut fallback: Option<(ActivePeerGuard, PeerConnection, ConnectedPeerInfo)> = None;
    let mut fallback_next_cursor = start;

    for offset in 0..len {
        if *shutdown.borrow() {
            return None;
        }
        let idx = (start + offset) % len;
        let addr = candidates[idx];
        let Some(guard) = ActivePeerGuard::try_acquire(addr, active_peers) else {
            continue;
        };

        let conn_res = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(shutdown) => return None,
            res = connect_peer(addr, network, tip_h, connect_timeout) => res,
        };
        match conn_res {
            Ok((peer, info)) => {
                if !prefer_bloom || info.supports_bloom() {
                    *cursor = (idx + 1) % len;
                    return Some((guard, peer, info));
                }
                reachable_probes += 1;
                if fallback.is_none() {
                    fallback_next_cursor = (idx + 1) % len;
                    fallback = Some((guard, peer, info));
                }
                if reachable_probes >= probe_limit {
                    break;
                }
            }
            Err(e) => {
                debug!("live peer {addr} connect failed: {e}");
            }
        }
    }

    if let Some(fb) = fallback {
        *cursor = fallback_next_cursor;
        Some(fb)
    } else {
        None
    }
}

/// Default interval between outbound `Ping` frames on live P2P listener sockets.
const DEFAULT_LIVE_PING_INTERVAL: Duration = Duration::from_secs(60);

/// Runs a pool of long-lived P2P listeners that rotate across candidate peers on failure,
/// avoid duplicate peer connections, and prioritize a `NODE_BLOOM` peer for initial mempool
/// hydration via the P2P `mempool` command.
#[allow(clippy::too_many_arguments)]
pub async fn run_live_peer_pool(
    cfg: LivePeerPoolConfig,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    shutdown: watch::Receiver<bool>,
) {
    run_live_peer_pool_with_ping_interval(
        cfg,
        DEFAULT_LIVE_PING_INTERVAL,
        store,
        mempool,
        broadcaster,
        events_tx,
        tip_notify,
        shutdown,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_live_peer_pool_with_ping_interval(
    cfg: LivePeerPoolConfig,
    ping_period: Duration,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    shutdown: watch::Receiver<bool>,
) {
    let initial_candidates = resolve_live_candidates(store.network(), &cfg, &shutdown).await;
    if *shutdown.borrow() {
        return;
    }
    let active_peers = Arc::new(StdMutex::new(HashSet::new()));
    let quorum_cache = Arc::new(SharedQuorumKeyCache::new());
    let worker_count = cfg.peer_count.max(1);
    let mut handles = Vec::with_capacity(worker_count);

    for worker_id in 0..worker_count {
        let mut worker_candidates = initial_candidates.clone();
        if !worker_candidates.is_empty() {
            let shift = worker_id % worker_candidates.len();
            worker_candidates.rotate_left(shift);
        }
        handles.push(tokio::spawn(run_live_peer_worker(
            worker_id,
            worker_candidates,
            cfg.clone(),
            ping_period,
            worker_id == 0,
            Arc::clone(&active_peers),
            Arc::clone(&quorum_cache),
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx.clone(),
            tip_notify.clone(),
            shutdown.clone(),
        )));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Runs a long-lived P2P listener on `addr` that ingests mempool `inv`/`tx`, `clsig`,
/// `islock`, and serves queued user broadcasts until `shutdown` triggers.
pub async fn run_live_peer(
    addr: SocketAddr,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    shutdown: watch::Receiver<bool>,
) {
    let cfg = LivePeerPoolConfig {
        peer_count: 1,
        explicit_peers: vec![addr],
        discover_dns: false,
        connect_timeout: Duration::from_secs(15),
        max_bloom_probes: 1,
    };
    let active_peers = Arc::new(StdMutex::new(HashSet::new()));
    let quorum_cache = Arc::new(SharedQuorumKeyCache::new());
    run_live_peer_worker(
        0,
        vec![addr],
        cfg,
        DEFAULT_LIVE_PING_INTERVAL,
        false,
        active_peers,
        quorum_cache,
        store,
        mempool,
        broadcaster,
        events_tx,
        tip_notify,
        shutdown,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_live_peer_worker(
    worker_id: usize,
    mut candidates: Vec<SocketAddr>,
    cfg: LivePeerPoolConfig,
    ping_period: Duration,
    prefer_bloom: bool,
    active_peers: Arc<StdMutex<HashSet<SocketAddr>>>,
    quorum_cache: Arc<SharedQuorumKeyCache>,
    store: Arc<ChainStore>,
    mempool: Arc<Mempool>,
    broadcaster: Arc<TxBroadcaster>,
    events_tx: broadcast::Sender<LiveEvent>,
    tip_notify: watch::Sender<u64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let network = store.network();
    let mut bcast_rx = broadcaster.subscribe();
    let mut backoff = Duration::from_secs(2);
    let mut cursor = 0usize;

    while !*shutdown.borrow() {
        if candidates.is_empty() && cfg.discover_dns {
            candidates = resolve_live_candidates(network, &cfg, &shutdown).await;
            if *shutdown.borrow() {
                break;
            }
            if !candidates.is_empty() {
                let shift = worker_id % candidates.len();
                candidates.rotate_left(shift);
                cursor = 0;
            }
        }

        let tip_h = store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
            .unwrap_or(0);

        let Some((_peer_guard, mut peer, info)) = select_and_connect_peer(
            &candidates,
            &mut cursor,
            prefer_bloom,
            cfg.max_bloom_probes,
            cfg.connect_timeout,
            network,
            tip_h,
            &active_peers,
            &mut shutdown,
        )
        .await
        else {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
            if cfg.discover_dns {
                let refreshed = resolve_live_candidates(network, &cfg, &shutdown).await;
                if *shutdown.borrow() {
                    break;
                }
                if !refreshed.is_empty() {
                    candidates = refreshed;
                    let shift = worker_id % candidates.len();
                    candidates.rotate_left(shift);
                    cursor = 0;
                }
            }
            continue;
        };

        let addr = info.addr;
        let connected_at = Instant::now();
        info!(
            "live stream [{worker_id}] connected to {addr} ({}, bloom={})",
            info.user_agent,
            info.supports_bloom()
        );

        // Only send `mempool` if the peer advertises NODE_BLOOM (`firod` disconnects otherwise).
        let mut session_ok = true;
        if info.supports_bloom()
            && let Err(e) = peer.request_mempool().await
        {
            warn!("live peer {addr} mempool request failed: {e}");
            session_ok = false;
        }

        // Use a short read timeout so we can multiplex broadcast announcements, Ping liveness
        // checks, and shutdown cleanly.
        let ping_period = ping_period.max(Duration::from_millis(10));
        let liveness_deadline = ping_period.saturating_mul(2);
        peer.set_timeout(ping_period.min(Duration::from_secs(3)));
        let mut ping_nonce: u64 = 1;
        let mut last_rx = Instant::now();
        let mut last_ping_sent = Instant::now();
        let mut last_tip_notify: Option<Instant> = None;
        let mut bls_window_start = Instant::now();
        let mut bls_checks_in_window = 0u32;
        let mut invalid_bls_in_window = 0u32;
        let mut tx_window_start = Instant::now();
        let mut unsolicited_tx_in_window = 0u32;
        let mut requested_txs: HashSet<Txid> = HashSet::new();

        while session_ok && !*shutdown.borrow() {
            // Drain any pending user tx broadcast announcements first.
            let mut bcast_failed = false;
            while let Ok(txid) = bcast_rx.try_recv() {
                if let Err(e) = peer
                    .send(&NetworkMessage::Inv(vec![Inventory::tx(txid)]))
                    .await
                {
                    warn!("live peer {addr} failed announcing broadcast tx {txid}: {e}");
                    bcast_failed = true;
                    break;
                }
            }
            if bcast_failed {
                break;
            }

            let recv_res = tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                res = peer.recv() => res,
            };
            match recv_res {
                Ok(msg) => {
                    last_rx = Instant::now();
                    last_ping_sent = last_rx;
                    match msg {
                        NetworkMessage::Ping(n) => {
                            if peer.send(&NetworkMessage::Pong(n)).await.is_err() {
                                break;
                            }
                        }
                        NetworkMessage::Inv(items) => {
                            let mut to_fetch = Vec::new();
                            let mut seen_txs: HashSet<Txid> = HashSet::new();
                            let mut seen_locks: HashSet<(u32, [u8; 32])> = HashSet::new();
                            let mut tx_candidates: Vec<(Inventory, Txid)> = Vec::new();
                            let mut saw_block = false;
                            for item in items.into_iter().take(MAX_INV_ITEMS_PER_MSG) {
                                match item.inv_type {
                                    InvType::Tx | InvType::WitnessTx | InvType::DandelionTx => {
                                        let txid = Txid::from_bytes(item.hash.to_bytes());
                                        if seen_txs.insert(txid) {
                                            tx_candidates.push((item, txid));
                                        }
                                    }
                                    InvType::ChainLockSig | InvType::InstantSendLock => {
                                        if seen_locks.len() < MAX_INV_LOCKS_PER_MSG
                                            && seen_locks.insert((
                                                item.inv_type.to_u32(),
                                                item.hash.to_bytes(),
                                            ))
                                        {
                                            to_fetch.push(item);
                                        }
                                    }
                                    InvType::Block | InvType::WitnessBlock => {
                                        saw_block = true;
                                    }
                                    _ => {}
                                }
                            }
                            if !tx_candidates.is_empty() {
                                let all_txids: Vec<Txid> =
                                    tx_candidates.iter().map(|(_, id)| *id).collect();
                                let unknown_set: HashSet<Txid> =
                                    mempool.filter_unknown(&all_txids).into_iter().collect();
                                let unknown_items: Vec<(Inventory, Txid)> = tx_candidates
                                    .into_iter()
                                    .filter(|(_, id)| unknown_set.contains(id))
                                    .collect();
                                if !unknown_items.is_empty() {
                                    let unknown_ids: Vec<Txid> =
                                        unknown_items.iter().map(|(_, id)| *id).collect();
                                    if let Ok(exists) = store.has_txs(&unknown_ids) {
                                        for ((item, txid), already_confirmed) in
                                            unknown_items.into_iter().zip(exists)
                                        {
                                            if !already_confirmed {
                                                if requested_txs.len() < MAX_REQUESTED_TX_TRACKED {
                                                    requested_txs.insert(txid);
                                                }
                                                to_fetch.push(item);
                                            }
                                        }
                                    }
                                }
                            }
                            if saw_block
                                && last_tip_notify
                                    .is_none_or(|t| t.elapsed() >= TIP_NOTIFY_MIN_INTERVAL)
                            {
                                last_tip_notify = Some(Instant::now());
                                tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                            }
                            if !to_fetch.is_empty() && peer.request_data(to_fetch).await.is_err() {
                                break;
                            }
                        }
                        NetworkMessage::Headers(h) if !h.headers.is_empty() => {
                            if last_tip_notify
                                .is_none_or(|t| t.elapsed() >= TIP_NOTIFY_MIN_INTERVAL)
                            {
                                last_tip_notify = Some(Instant::now());
                                tip_notify.send_modify(|v| *v = v.wrapping_add(1));
                            }
                        }
                        NetworkMessage::Tx(tx) | NetworkMessage::DandelionTx(tx) => {
                            let txid = tx.txid();
                            if !requested_txs.remove(&txid) {
                                if tx_window_start.elapsed() >= BLS_BUDGET_WINDOW {
                                    tx_window_start = Instant::now();
                                    unsolicited_tx_in_window = 0;
                                }
                                if unsolicited_tx_in_window >= MAX_UNSOLICITED_TX_PER_WINDOW {
                                    debug!(
                                        "live peer {addr} exceeded unsolicited tx budget; ignoring {txid}"
                                    );
                                    continue;
                                }
                                unsolicited_tx_in_window += 1;
                            }
                            let mempool_bg = Arc::clone(&mempool);
                            let store_bg = Arc::clone(&store);
                            if let Ok(Some(summary)) = tokio::task::spawn_blocking(move || {
                                mempool_bg.insert_tx(tx, &store_bg)
                            })
                            .await
                            {
                                let _ = events_tx.send(LiveEvent::MempoolTx(summary));
                            }
                        }
                        NetworkMessage::ChainLockSig(clsig) => {
                            if bls_window_start.elapsed() >= BLS_BUDGET_WINDOW {
                                bls_window_start = Instant::now();
                                bls_checks_in_window = 0;
                                invalid_bls_in_window = 0;
                            }
                            if bls_checks_in_window >= MAX_BLS_CHECKS_PER_WINDOW {
                                debug!(
                                    "live peer {addr} exceeded BLS check budget; ignoring clsig"
                                );
                                continue;
                            }
                            bls_checks_in_window += 1;
                            if let Ok(height) = u32::try_from(clsig.height) {
                                let block_hash = clsig.block_hash;
                                let qc_bg = Arc::clone(&quorum_cache);
                                let store_bg = Arc::clone(&store);
                                let verified = tokio::task::spawn_blocking(move || {
                                    let ok = qc_bg.verify_clsig(&clsig, &store_bg);
                                    if ok {
                                        let _ = store_bg.mark_chainlocked(height, &block_hash);
                                    }
                                    ok
                                })
                                .await
                                .unwrap_or(false);
                                debug!(
                                    "received clsig height={height} hash={block_hash} verified={verified}",
                                );
                                if verified {
                                    let _ = events_tx.send(LiveEvent::ChainLock {
                                        height,
                                        hash: block_hash.to_string(),
                                        verified: true,
                                    });
                                } else {
                                    invalid_bls_in_window += 1;
                                    if invalid_bls_in_window > MAX_INVALID_BLS_PER_WINDOW {
                                        warn!(
                                            "live peer {addr} sent too many invalid BLS lock signatures; disconnecting"
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                        NetworkMessage::InstantSendLock(islock) => {
                            if bls_window_start.elapsed() >= BLS_BUDGET_WINDOW {
                                bls_window_start = Instant::now();
                                bls_checks_in_window = 0;
                                invalid_bls_in_window = 0;
                            }
                            if bls_checks_in_window >= MAX_BLS_CHECKS_PER_WINDOW {
                                debug!(
                                    "live peer {addr} exceeded BLS check budget; ignoring islock"
                                );
                                continue;
                            }
                            bls_checks_in_window += 1;
                            let txid = islock.txid;
                            let qc_bg = Arc::clone(&quorum_cache);
                            let store_bg = Arc::clone(&store);
                            let mempool_bg = Arc::clone(&mempool);
                            let verified = tokio::task::spawn_blocking(move || {
                                let ok = qc_bg.verify_islock(&islock, &store_bg);
                                if ok {
                                    let confirmed =
                                        store_bg.mark_tx_islocked(&txid).unwrap_or(false);
                                    if !confirmed {
                                        let _ = mempool_bg.mark_islock(txid);
                                    }
                                }
                                ok
                            })
                            .await
                            .unwrap_or(false);
                            debug!("received islock txid={txid} verified={verified}");
                            if verified {
                                let _ = events_tx.send(LiveEvent::InstantSendLock {
                                    txid: txid.to_string(),
                                });
                            } else {
                                invalid_bls_in_window += 1;
                                if invalid_bls_in_window > MAX_INVALID_BLS_PER_WINDOW {
                                    warn!(
                                        "live peer {addr} sent too many invalid BLS lock signatures; disconnecting"
                                    );
                                    break;
                                }
                            }
                        }
                        NetworkMessage::GetData(items) => {
                            let mut seen_txids: HashSet<Txid> = HashSet::new();
                            let mut served_count = 0usize;
                            let mut served_bytes = 0usize;
                            for item in items {
                                if served_count >= MAX_GETDATA_TX_PER_MSG {
                                    break;
                                }
                                if matches!(item.inv_type, InvType::Tx | InvType::WitnessTx) {
                                    let txid = Txid::from_bytes(item.hash.to_bytes());
                                    if !seen_txids.insert(txid) {
                                        continue;
                                    }
                                    if let Some((tx, tx_bytes)) =
                                        broadcaster.get_queued_with_size(&txid)
                                    {
                                        if served_bytes.saturating_add(tx_bytes)
                                            > MAX_GETDATA_BYTES_PER_MSG
                                        {
                                            break;
                                        }
                                        served_count += 1;
                                        served_bytes = served_bytes.saturating_add(tx_bytes);
                                        if peer
                                            .send(&NetworkMessage::Tx((*tx).clone()))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        NetworkMessage::Reject(r) => {
                            warn!(
                                "live peer {addr} sent reject for {} ({}): {}",
                                firodata_db::sanitize_peer_str(&r.message, 32),
                                r.code,
                                firodata_db::sanitize_peer_str(&r.reason, 128)
                            );
                        }
                        _ => {}
                    }
                }
                Err(firo_rs::p2p::P2pError::Timeout) => {
                    if last_rx.elapsed() >= liveness_deadline {
                        debug!("live peer {addr} ping timed out without inbound frames; rotating");
                        break;
                    }
                    if last_ping_sent.elapsed() >= ping_period {
                        last_ping_sent = Instant::now();
                        ping_nonce = ping_nonce.wrapping_add(1);
                        if peer.send(&NetworkMessage::Ping(ping_nonce)).await.is_err() {
                            break;
                        }
                    }
                }
                Err(e) => {
                    debug!("live peer {addr} disconnected: {e}");
                    break;
                }
            }
        }

        if *shutdown.borrow() {
            break;
        }
        if connected_at.elapsed() >= Duration::from_secs(10) {
            backoff = Duration::from_secs(2);
        } else if candidates.len() <= 1 {
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        } else if connected_at.elapsed() < Duration::from_secs(2) {
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use firo_rs::crypto::bls::{BlsScheme, BlsSecretKey};
    use firo_rs::evo::{DynBitSet, FinalCommitment, InstantSendLock, LlmqType, SimplifiedMnList};
    use firo_rs::p2p::{PeerConnection, ServiceFlags};
    use firo_rs::primitives::block::compute_merkle_root;
    use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo_rs::{Amount, Block, BlockHeader, HeaderPow, ScriptBuf, TxType, Uint256};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_islock_peer(islock: InstantSendLock) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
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
            let _ = peer.recv().await; // Verack
            let _ = peer.send(&NetworkMessage::InstantSendLock(islock)).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        addr
    }

    #[tokio::test]
    async fn live_peer_rejects_forged_islock_and_accepts_verified_islock() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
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
            transactions: vec![cb],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let quorum_sk = BlsSecretKey::from_bytes([0x42; 32]).unwrap();
        let quorum_pk = quorum_sk.public_key();
        let quorum_hash = blk1.block_hash();
        let commitment = FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type: LlmqType::Llmq5_60,
            quorum_hash,
            signers: DynBitSet::new(vec![true; 5]),
            valid_members: DynBitSet::new(vec![true; 5]),
            quorum_public_key: quorum_pk.to_bytes(BlsScheme::Basic),
            quorum_vvec_hash: Uint256::from_bytes([0x11; 32]),
            quorum_sig: [0u8; 96],
            members_sig: [0u8; 96],
        };
        store
            .update_masternodes(1, &SimplifiedMnList::new(quorum_hash), &[commitment])
            .unwrap();

        let mempool = Arc::new(Mempool::new());
        let unconfirmed = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(49_9990_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let utxid = unconfirmed.txid();
        mempool.insert_tx(unconfirmed, &store).unwrap();

        let forged = InstantSendLock {
            inputs: vec![OutPoint::new(cb_txid, 0)],
            txid: utxid,
            sig: [0u8; 96],
        };
        let peer_addr = spawn_islock_peer(forged).await;
        let broadcaster = Arc::new(TxBroadcaster::new());
        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let handle = tokio::spawn(run_live_peer(
            peer_addr,
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx.clone(),
            tip_tx.clone(),
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = stop_tx.send(true);
        let _ = handle.await;

        assert!(
            !mempool.get(&utxid).unwrap().summary.is_locked,
            "forged InstantSendLock must not mark mempool tx as locked"
        );
        assert!(
            events_rx.try_recv().is_err(),
            "forged InstantSendLock must not emit LiveEvent::InstantSendLock"
        );

        // Now send a legitimately signed InstantSendLock from the synced quorum.
        let mut valid_islock = InstantSendLock {
            inputs: vec![OutPoint::new(cb_txid, 0)],
            txid: utxid,
            sig: [0u8; 96],
        };
        let sign_hash = valid_islock.sign_hash(LlmqType::Llmq5_60, &quorum_hash);
        valid_islock.sig = quorum_sk
            .sign(sign_hash.as_bytes(), BlsScheme::Basic)
            .unwrap()
            .to_bytes(BlsScheme::Basic);

        let peer_addr2 = spawn_islock_peer(valid_islock).await;
        let (stop_tx2, stop_rx2) = watch::channel(false);
        let handle2 = tokio::spawn(run_live_peer(
            peer_addr2,
            Arc::clone(&store),
            Arc::clone(&mempool),
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx2,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = stop_tx2.send(true);
        let _ = handle2.await;

        assert!(
            mempool.get(&utxid).unwrap().summary.is_locked,
            "valid quorum-signed InstantSendLock must mark mempool tx as locked"
        );
        assert!(matches!(
            events_rx.try_recv(),
            Ok(LiveEvent::InstantSendLock { .. })
        ));
    }

    async fn spawn_clsig_peer(clsig: ChainLockSig) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut sent = false;
            while let Ok(msg) = server.recv().await {
                if let NetworkMessage::Version(mut v) = msg {
                    v.nonce = v.nonce.wrapping_add(1);
                    let _ = server.send(&NetworkMessage::Version(v)).await;
                    let _ = server.send(&NetworkMessage::Verack).await;
                } else if matches!(msg, NetworkMessage::Verack) && !sent {
                    sent = true;
                    let _ = server
                        .send(&NetworkMessage::ChainLockSig(clsig.clone()))
                        .await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn live_peer_does_not_mark_chainlocked_when_block_hash_differs() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);
        let cb = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: firo_rs::primitives::block::compute_merkle_root(&[cb.txid()]).0,
                time: genesis.header.time + 150,
                bits: genesis.header.bits,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb],
        };
        let blk1_hash = blk1.block_hash();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let quorum_sk = BlsSecretKey::from_bytes([7u8; 32]).unwrap();
        let quorum_pk = quorum_sk.public_key();
        let quorum_hash = BlockHash::from_bytes([0x55; 32]);
        let commitment = FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type: LlmqType::Llmq5_60,
            quorum_hash,
            signers: DynBitSet::new(vec![true; 5]),
            valid_members: DynBitSet::new(vec![true; 5]),
            quorum_public_key: quorum_pk.to_bytes(BlsScheme::Basic),
            quorum_vvec_hash: Uint256::from_bytes([0x11; 32]),
            quorum_sig: [0u8; 96],
            members_sig: [0u8; 96],
        };
        store
            .update_masternodes(1, &SimplifiedMnList::new(quorum_hash), &[commitment])
            .unwrap();

        // Validly sign a ChainLockSig at height 1 for a competing fork block hash.
        let competing_hash = BlockHash::from_bytes([0x99; 32]);
        assert_ne!(competing_hash, blk1_hash);
        let mut fork_clsig = ChainLockSig {
            height: 1,
            block_hash: competing_hash,
            sig: [0u8; 96],
        };
        let sign_hash = fork_clsig.sign_hash(LlmqType::Llmq5_60, &quorum_hash);
        fork_clsig.sig = quorum_sk
            .sign(sign_hash.as_bytes(), BlsScheme::Basic)
            .unwrap()
            .to_bytes(BlsScheme::Basic);

        let mempool = Arc::new(Mempool::new());
        let broadcaster = Arc::new(TxBroadcaster::new());
        let (events_tx, _events_rx) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let peer_addr = spawn_clsig_peer(fork_clsig).await;
        let handle = tokio::spawn(run_live_peer(
            peer_addr,
            Arc::clone(&store),
            Arc::clone(&mempool),
            Arc::clone(&broadcaster),
            events_tx.clone(),
            tip_tx.clone(),
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = stop_tx.send(true);
        let _ = handle.await;

        assert!(
            !store.get_block_meta(1).unwrap().unwrap().chainlocked,
            "ChainLockSig for competing fork hash must not mark stored block 1 as chainlocked"
        );

        // Now send a valid ChainLockSig matching the stored block 1 hash.
        let mut matching_clsig = ChainLockSig {
            height: 1,
            block_hash: blk1_hash,
            sig: [0u8; 96],
        };
        let sign_hash2 = matching_clsig.sign_hash(LlmqType::Llmq5_60, &quorum_hash);
        matching_clsig.sig = quorum_sk
            .sign(sign_hash2.as_bytes(), BlsScheme::Basic)
            .unwrap()
            .to_bytes(BlsScheme::Basic);

        let (stop_tx2, stop_rx2) = watch::channel(false);
        let peer_addr2 = spawn_clsig_peer(matching_clsig).await;
        let handle2 = tokio::spawn(run_live_peer(
            peer_addr2,
            Arc::clone(&store),
            mempool,
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx2,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = stop_tx2.send(true);
        let _ = handle2.await;

        assert!(
            store.get_block_meta(1).unwrap().unwrap().chainlocked,
            "valid ChainLockSig matching stored block hash must mark block 1 as chainlocked"
        );
    }

    async fn spawn_mempool_peer(
        services: ServiceFlags,
        mempool_tx: Option<Transaction>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let tx_opt = mempool_tx.clone();
                tokio::spawn(async move {
                    let mut peer =
                        PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
                    let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                        return;
                    };
                    v.services = services;
                    v.nonce = v.nonce.wrapping_add(1);
                    if peer.send(&NetworkMessage::Version(v)).await.is_err()
                        || peer.send(&NetworkMessage::Verack).await.is_err()
                    {
                        return;
                    }
                    while let Ok(msg) = peer.recv().await {
                        match msg {
                            NetworkMessage::MemPool => {
                                if let Some(ref tx) = tx_opt {
                                    let _ = peer
                                        .send(&NetworkMessage::Inv(vec![Inventory::tx(tx.txid())]))
                                        .await;
                                }
                            }
                            NetworkMessage::GetData(items) => {
                                if let Some(ref tx) = tx_opt {
                                    let expected = tx.txid();
                                    if items
                                        .iter()
                                        .any(|i| i.hash.to_bytes() == *expected.as_bytes())
                                    {
                                        let _ = peer.send(&NetworkMessage::Tx(tx.clone())).await;
                                    }
                                }
                            }
                            NetworkMessage::Ping(n) => {
                                let _ = peer.send(&NetworkMessage::Pong(n)).await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        addr
    }

    fn make_regtest_store_with_spend() -> (tempfile::TempDir, Arc<ChainStore>, Transaction) {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Regtest);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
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
            transactions: vec![cb],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let spend = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(49_9990_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        (dir, store, spend)
    }

    #[tokio::test]
    async fn live_peer_pool_prefers_bloom_peer_and_hydrates_mempool() {
        let (_dir, store, spend) = make_regtest_store_with_spend();
        let spend_txid = spend.txid();

        let non_bloom_peer = spawn_mempool_peer(ServiceFlags::NETWORK, None).await;
        let bloom_peer =
            spawn_mempool_peer(ServiceFlags::NETWORK | ServiceFlags::BLOOM, Some(spend)).await;

        let mempool = Arc::new(Mempool::new());
        let broadcaster = Arc::new(TxBroadcaster::new());
        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let cfg = LivePeerPoolConfig {
            peer_count: 1,
            explicit_peers: vec![non_bloom_peer, bloom_peer],
            discover_dns: false,
            connect_timeout: Duration::from_secs(2),
            max_bloom_probes: 4,
        };
        let handle = tokio::spawn(run_live_peer_pool(
            cfg,
            Arc::clone(&store),
            Arc::clone(&mempool),
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx,
        ));

        let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("bloom peer should hydrate mempool tx promptly")
            .expect("events channel should stay open");
        let _ = stop_tx.send(true);
        let _ = handle.await;

        assert!(
            matches!(ev, LiveEvent::MempoolTx(ref s) if s.txid == spend_txid.to_string()),
            "expected MempoolTx event for hydrated tx"
        );
        assert!(
            mempool.contains(&spend_txid),
            "hydrated tx must be present in mempool snapshot"
        );
    }

    #[tokio::test]
    async fn live_peer_pool_fails_over_from_unreachable_peer_to_healthy_peer() {
        let (_dir, store, spend) = make_regtest_store_with_spend();
        let spend_txid = spend.txid();

        // Reserve and immediately release a loopback port to simulate an unreachable peer.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let healthy_peer =
            spawn_mempool_peer(ServiceFlags::NETWORK | ServiceFlags::BLOOM, Some(spend)).await;

        let mempool = Arc::new(Mempool::new());
        let broadcaster = Arc::new(TxBroadcaster::new());
        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let cfg = LivePeerPoolConfig {
            peer_count: 1,
            explicit_peers: vec![dead_addr, healthy_peer],
            discover_dns: false,
            connect_timeout: Duration::from_secs(2),
            max_bloom_probes: 4,
        };
        let handle = tokio::spawn(run_live_peer_pool(
            cfg,
            Arc::clone(&store),
            Arc::clone(&mempool),
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx,
        ));

        let ev = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("worker should fail over past dead peer to healthy peer")
            .expect("events channel should stay open");
        let _ = stop_tx.send(true);
        let _ = handle.await;

        assert!(
            matches!(ev, LiveEvent::MempoolTx(ref s) if s.txid == spend_txid.to_string()),
            "expected MempoolTx after failover"
        );
        assert!(mempool.contains(&spend_txid));
    }

    #[tokio::test]
    async fn getdata_deduplicates_queued_tx_and_forged_clsig_is_not_broadcast() {
        let (_dir, store, spend) = make_regtest_store_with_spend();
        let broadcaster = Arc::new(TxBroadcaster::new());
        let queued_txid = broadcaster.try_queue_broadcast(spend.clone()).unwrap();

        // Mock peer requests the same queued txid 20 times in a single GetData and sends a forged clsig.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let received_txs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let received_txs_srv = Arc::clone(&received_txs);
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut peer =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(2));
            if let Ok(NetworkMessage::Version(mut v)) = peer.recv().await {
                v.services = ServiceFlags::NETWORK;
                v.nonce = v.nonce.wrapping_add(1);
                let _ = peer.send(&NetworkMessage::Version(v)).await;
                let _ = peer.send(&NetworkMessage::Verack).await;
            }
            let _ = peer.recv().await; // Verack
            let dup_items = vec![Inventory::tx(queued_txid); 20];
            let _ = peer.send(&NetworkMessage::GetData(dup_items)).await;
            let _ = peer
                .send(&NetworkMessage::ChainLockSig(ChainLockSig {
                    height: 1,
                    block_hash: BlockHash::from_bytes([0xaa; 32]),
                    sig: [0u8; 96],
                }))
                .await;
            let deadline = Instant::now() + Duration::from_millis(250);
            while Instant::now() < deadline {
                if let Ok(Ok(NetworkMessage::Tx(_))) =
                    tokio::time::timeout(Duration::from_millis(50), peer.recv()).await
                {
                    received_txs_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });

        let mempool = Arc::new(Mempool::new());
        let (events_tx, mut events_rx) = broadcast::channel(16);
        let (tip_tx, _tip_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let handle = tokio::spawn(run_live_peer(
            peer_addr,
            Arc::clone(&store),
            mempool,
            broadcaster,
            events_tx,
            tip_tx,
            stop_rx,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = stop_tx.send(true);
        let _ = handle.await;

        assert_eq!(
            received_txs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "duplicate GetData entries for the same txid must send only one Tx frame"
        );
        assert!(
            events_rx.try_recv().is_err(),
            "forged ChainLockSig must not emit LiveEvent::ChainLock"
        );
    }

    #[test]
    fn tx_broadcaster_enforces_per_tx_and_aggregate_byte_budgets() {
        let broadcaster = TxBroadcaster::new();

        // Single transaction exceeding MAX_BROADCAST_TX_BYTES must be rejected.
        let oversized = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([2u8; 32]), 0),
                ScriptBuf::from_bytes(vec![0x55; MAX_BROADCAST_TX_BYTES + 1]),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(broadcaster.try_queue_broadcast(oversized).is_err());

        // Queueing 20 transactions of ~900 KiB each (~18 MiB total) must evict oldest entries
        // so aggregate bytes stay <= MAX_PENDING_BROADCAST_BYTES (16 MiB).
        let mut txids = Vec::new();
        for i in 0u32..20 {
            let tx = Transaction {
                version: 2,
                tx_type: TxType::Normal,
                inputs: vec![TxIn::new(
                    OutPoint::new(Txid::from_bytes([1u8; 32]), i),
                    ScriptBuf::from_bytes(vec![0x55; 900 * 1024]),
                )],
                outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
                lock_time: i,
                extra_payload: Vec::new(),
            };
            txids.push(broadcaster.try_queue_broadcast(tx).unwrap());
        }
        let guard = broadcaster.pending.read().unwrap();
        assert!(guard.total_bytes <= MAX_PENDING_BROADCAST_BYTES);
        assert!(
            !guard.map.contains_key(&txids[0]),
            "oldest tx should be evicted"
        );
        assert!(guard.map.contains_key(txids.last().unwrap()));
        drop(guard);

        // Stateless validation rejects coinbase, empty-input, empty-output, and out-of-range outputs.
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(broadcaster.try_queue_broadcast(cb).is_err());

        let bad_val = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([3u8; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: vec![TxOut::new(Amount::from_sat(u64::MAX), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(broadcaster.try_queue_broadcast(bad_val).is_err());

        // Duplicate queueing of the same valid tx emits only one announcement.
        let mut rx = broadcaster.announce_tx.subscribe();
        let valid_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([4u8; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: vec![TxOut::new(Amount::from_sat(5_000), ScriptBuf::new())],
            lock_time: 42,
            extra_payload: Vec::new(),
        };
        let id1 = broadcaster.try_queue_broadcast(valid_tx.clone()).unwrap();
        let id2 = broadcaster.try_queue_broadcast(valid_tx).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(rx.try_recv().unwrap(), id1);
        assert!(
            rx.try_recv().is_err(),
            "duplicate broadcast of already-queued tx must not emit duplicate Inv announcements"
        );
    }

    #[tokio::test]
    async fn live_peer_rotates_away_from_silent_peer_on_ping_timeout() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Peer 1 completes handshake then ignores every Ping indefinitely.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        let silent_connected = Arc::new(AtomicBool::new(false));
        let silent_flag = Arc::clone(&silent_connected);
        tokio::spawn(async move {
            let Ok((sock, _)) = silent_listener.accept().await else {
                return;
            };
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
            let _ = peer.recv().await; // Verack
            silent_flag.store(true, Ordering::SeqCst);
            // Hold socket open silently without replying to Pings.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        // Peer 2 is healthy and should receive the rotated connection promptly.
        let healthy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_listener.local_addr().unwrap();
        let (healthy_tx, healthy_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((sock, _)) = healthy_listener.accept().await else {
                return;
            };
            let mut peer =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let Ok(NetworkMessage::Version(mut v)) = peer.recv().await else {
                return;
            };
            v.services = ServiceFlags::NETWORK;
            v.nonce = v.nonce.wrapping_add(2);
            if peer.send(&NetworkMessage::Version(v)).await.is_err()
                || peer.send(&NetworkMessage::Verack).await.is_err()
            {
                return;
            }
            let _ = peer.recv().await; // Verack
            let _ = healthy_tx.send(());
            while let Ok(msg) = peer.recv().await {
                if let NetworkMessage::Ping(n) = msg
                    && peer.send(&NetworkMessage::Pong(n)).await.is_err()
                {
                    break;
                }
            }
        });

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
        let cfg = LivePeerPoolConfig {
            peer_count: 1,
            explicit_peers: vec![silent_addr, healthy_addr],
            discover_dns: false,
            connect_timeout: Duration::from_secs(5),
            max_bloom_probes: 1,
        };
        let (events_tx, _) = broadcast::channel(8);
        let (tip_tx, _) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);

        let pool = tokio::spawn(run_live_peer_pool_with_ping_interval(
            cfg,
            Duration::from_millis(80),
            store,
            Arc::new(Mempool::new()),
            Arc::new(TxBroadcaster::new()),
            events_tx,
            tip_tx,
            stop_rx,
        ));

        tokio::time::timeout(Duration::from_secs(3), healthy_rx)
            .await
            .expect("live worker must rotate from silent peer to healthy peer after ping timeout")
            .expect("healthy peer channel closed");
        assert!(
            silent_connected.load(Ordering::SeqCst),
            "worker should have connected to silent peer first"
        );

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), pool).await;
    }
}
