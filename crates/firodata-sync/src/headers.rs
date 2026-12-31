//! Header-first P2P sync, checkpoint validation, chainwork comparison, and
//! cached FiroPoW header verification.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use firo_rs::p2p::{AddrV2, MAX_HEADERS_RESULTS, NetworkMessage, PeerConnection};
use firo_rs::pow::{EpochContext, clamped_epoch_number, verify_header};
use firo_rs::{Block, BlockHash, BlockHeader, HeaderPow, Network};
use firodata_db::{ChainStore, HeaderMeta, PowEra};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::checkpoints::{
    add_u256_be, block_work_from_bits, highest_checkpoint_at_or_below, is_checkpoint_height,
    next_checkpoint_above, verify_checkpoint,
};
use crate::error::{Result, SyncError};

/// Maximum number of clearnet peers harvested into [`HeaderSyncReport::discovered_peers`].
const MAX_DISCOVERED_PEERS: usize = 256;
/// Overall wall-clock deadline while waiting for a single `Headers` reply.
const HEADER_REPLY_DEADLINE: Duration = Duration::from_secs(60);
/// Maximum non-`Headers` frames tolerated while waiting for a single `Headers` reply.
const MAX_NON_MATCHING_FRAMES: usize = 256;
/// Maximum headers in an unsolicited BIP130 `sendheaders` tip announcement that may be ignored
/// if its parent is unknown while waiting for a `getheaders` reply (`firod` caps unsolicited
/// header announcements at 8 headers).
const MAX_UNSOLICITED_HEADER_ANNOUNCEMENT: usize = 8;
/// Maximum unsolicited disconnected `Headers` announcements ignored per `getheaders` reply.
const MAX_UNSOLICITED_HEADER_FRAMES: usize = 8;
/// Maximum unverified pre-checkpoint headers buffered in memory awaiting the next checkpoint
/// (largest Mainnet pre-ProgPoW gap is `121_378..=341_100` = 219,722 headers).
const MAX_UNANCHORED_BUFFER_HEADERS: usize = 250_000;
/// Maximum FiroPoW [`EpochContext`] entries retained across batches in [`PowVerifier`]
/// (each context is 16–132 MiB; retaining the two most recent epochs covers epoch
/// boundaries and minor tip reorgs without pinning stale caches in RAM).
const POW_EPOCH_CACHE_MAX: usize = 2;
/// Number of verified extension headers coalesced into one `redb` write transaction.
const HEADER_DB_COALESCE_SIZE: usize = 20_000;
/// Number of persisted headers between durable (`fsync`ed) `redb` commits during header sync.
const HEADER_DURABLE_INTERVAL: u32 = 100_000;

/// Caches recent FiroPoW [`EpochContext`]s so repeated header verification
/// in the clamped mainnet epoch (`650`) runs in ~1 ms per header and multi-header
/// batches verify in parallel across CPU cores.
#[derive(Default)]
pub struct PowVerifier {
    cache: Arc<Mutex<HashMap<u32, Arc<EpochContext>>>>,
}

impl PowVerifier {
    /// Creates an empty verifier cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn cache_handle(&self) -> Arc<Mutex<HashMap<u32, Arc<EpochContext>>>> {
        Arc::clone(&self.cache)
    }

    /// Verifies a FiroPoW header if it uses [`HeaderPow::ProgPow`]; returns `Ok(true)` if
    /// FiroPoW was verified or `Ok(false)` for pre-FiroPoW eras.
    pub fn verify_header(&self, header: &BlockHeader, network: Network) -> Result<bool> {
        let HeaderPow::ProgPow { height, .. } = header.pow else {
            return Ok(false);
        };
        let epoch = clamped_epoch_number(height, network);
        let ctx = get_or_build_epoch_context(&self.cache, epoch, height)?;
        verify_header(header, network, &ctx)?;
        Ok(true)
    }

    /// Verifies a header expected at `expected_height`, rejecting non-`ProgPow` headers
    /// or mismatched embedded heights once FiroPoW is active on `network`.
    pub fn verify_header_at_height(
        &self,
        header: &BlockHeader,
        expected_height: u32,
        network: Network,
    ) -> Result<bool> {
        validate_progpow_height_requirement(header, expected_height, network)?;
        self.verify_header(header, network)
    }
}

fn validate_progpow_height_requirement(
    header: &BlockHeader,
    expected_height: u32,
    network: Network,
) -> Result<()> {
    if expected_height >= network.params().progpow_start_block {
        match header.pow {
            HeaderPow::ProgPow { height, .. } if height == expected_height => {}
            HeaderPow::ProgPow { height, .. } => {
                return Err(SyncError::Protocol(format!(
                    "ProgPow header height mismatch: expected {expected_height}, got {height}"
                )));
            }
            _ => {
                return Err(SyncError::Protocol(format!(
                    "expected ProgPow header at height {expected_height}, got {}",
                    PowEra::from_header(header).label()
                )));
            }
        }
    }
    Ok(())
}

fn get_or_build_epoch_context(
    cache: &Mutex<HashMap<u32, Arc<EpochContext>>>,
    epoch: u32,
    sample_height: u32,
) -> Result<Arc<EpochContext>> {
    {
        let guard = cache
            .lock()
            .map_err(|_| SyncError::Protocol("PowVerifier mutex poisoned".into()))?;
        if let Some(existing) = guard.get(&epoch) {
            return Ok(Arc::clone(existing));
        }
    }
    info!("building FiroPoW EpochContext for epoch {epoch} (height {sample_height})");
    let built = Arc::new(EpochContext::new(epoch));
    let mut guard = cache
        .lock()
        .map_err(|_| SyncError::Protocol("PowVerifier mutex poisoned".into()))?;
    if let Some(existing) = guard.get(&epoch) {
        return Ok(Arc::clone(existing));
    }
    if guard.len() >= POW_EPOCH_CACHE_MAX {
        guard.clear();
    }
    guard.insert(epoch, Arc::clone(&built));
    Ok(built)
}

fn ensure_epoch_contexts(
    cache: &Mutex<HashMap<u32, Arc<EpochContext>>>,
    needed: &[(u32, u32)],
) -> Result<HashMap<u32, Arc<EpochContext>>> {
    let mut ctxs: HashMap<u32, Arc<EpochContext>> = HashMap::with_capacity(needed.len());
    let mut missing: Vec<(u32, u32)> = Vec::new();
    {
        let guard = cache
            .lock()
            .map_err(|_| SyncError::Protocol("PowVerifier mutex poisoned".into()))?;
        for &(epoch, sample_height) in needed {
            if let Some(existing) = guard.get(&epoch) {
                ctxs.insert(epoch, Arc::clone(existing));
            } else {
                missing.push((epoch, sample_height));
            }
        }
    }

    if !missing.is_empty() {
        let built: Vec<(u32, Arc<EpochContext>)> = if missing.len() == 1 {
            let (epoch, sample_height) = missing[0];
            info!("building FiroPoW EpochContext for epoch {epoch} (height {sample_height})");
            vec![(epoch, Arc::new(EpochContext::new(epoch)))]
        } else {
            std::thread::scope(|s| {
                let handles: Vec<_> = missing
                    .iter()
                    .map(|&(epoch, sample_height)| {
                        s.spawn(move || {
                            info!(
                                "building FiroPoW EpochContext for epoch {epoch} (height {sample_height})"
                            );
                            (epoch, Arc::new(EpochContext::new(epoch)))
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("EpochContext builder thread panicked"))
                    .collect()
            })
        };

        let mut guard = cache
            .lock()
            .map_err(|_| SyncError::Protocol("PowVerifier mutex poisoned".into()))?;
        let keep_start = needed.len().saturating_sub(POW_EPOCH_CACHE_MAX);
        let retain_epochs = &needed[keep_start..];
        guard.retain(|ep, _| retain_epochs.iter().any(|&(req, _)| req == *ep));
        for (epoch, ctx) in built {
            let shared = if retain_epochs.iter().any(|&(req, _)| req == epoch) {
                Arc::clone(guard.entry(epoch).or_insert(ctx))
            } else {
                ctx
            };
            ctxs.insert(epoch, shared);
        }
    }

    Ok(ctxs)
}

fn verify_batch_blocking(
    batch: &[BlockHeader],
    first_prev: BlockHash,
    batch_parent_height: u32,
    batch_parent_work: [u8; 32],
    verify_pow_from: u32,
    network: Network,
    pow_cache: &Mutex<HashMap<u32, Arc<EpochContext>>>,
) -> Result<Vec<(u32, HeaderMeta)>> {
    let mut out = Vec::with_capacity(batch.len());
    let mut pow_jobs: Vec<(usize, u32)> = Vec::new();
    let mut needed_epochs: Vec<(u32, u32)> = Vec::new();

    let mut prev_hash = first_prev;
    let mut work = batch_parent_work;
    let mut cached_bits: Option<u32> = None;
    let mut cached_work = [0u8; 32];

    for (i, hdr) in batch.iter().enumerate() {
        if hdr.prev_blockhash != prev_hash {
            return Err(SyncError::Protocol(format!(
                "non-contiguous header batch at offset {i}"
            )));
        }
        let height = batch_parent_height.saturating_add(1 + i as u32);
        let hash = hdr.block_hash();

        // Verify hardcoded checkpoints along the chain.
        verify_checkpoint(network, height, hash)?;

        let pow_verified = if height >= verify_pow_from {
            validate_progpow_height_requirement(hdr, height, network)?;
            if let HeaderPow::ProgPow {
                height: pow_height, ..
            } = hdr.pow
            {
                let epoch = clamped_epoch_number(pow_height, network);
                if !needed_epochs.iter().any(|&(ep, _)| ep == epoch) {
                    needed_epochs.push((epoch, pow_height));
                }
                pow_jobs.push((i, epoch));
                true
            } else {
                false
            }
        } else {
            false
        };

        let hdr_work = if cached_bits == Some(hdr.bits) {
            cached_work
        } else {
            let w = block_work_from_bits(hdr.bits);
            cached_bits = Some(hdr.bits);
            cached_work = w;
            w
        };
        work = add_u256_be(work, hdr_work);

        out.push((
            height,
            HeaderMeta {
                hash: *hash.as_bytes(),
                prev_hash: *hdr.prev_blockhash.as_bytes(),
                merkle_root: *hdr.merkle_root.as_bytes(),
                version: hdr.version,
                time: hdr.time,
                bits: hdr.bits,
                pow_era: PowEra::from_header(hdr),
                chain_work: work,
                pow_verified,
            },
        ));
        prev_hash = hash;
    }

    if !pow_jobs.is_empty() {
        let ctxs = ensure_epoch_contexts(pow_cache, &needed_epochs)?;
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(pow_jobs.len())
            .max(1);

        if workers <= 1 || pow_jobs.len() < 4 {
            for &(idx, epoch) in &pow_jobs {
                let ctx = &ctxs[&epoch];
                verify_header(&batch[idx], network, ctx)?;
            }
        } else {
            const CHUNK: usize = 8;
            let next_job = AtomicUsize::new(0);
            let failed = AtomicBool::new(false);
            let first_err: Mutex<Option<(usize, SyncError)>> = Mutex::new(None);

            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        while !failed.load(Ordering::Relaxed) {
                            let start = next_job.fetch_add(CHUNK, Ordering::Relaxed);
                            if start >= pow_jobs.len() {
                                break;
                            }
                            let end = (start + CHUNK).min(pow_jobs.len());
                            for &(idx, epoch) in &pow_jobs[start..end] {
                                if failed.load(Ordering::Relaxed) {
                                    break;
                                }
                                let ctx = &ctxs[&epoch];
                                if let Err(e) = verify_header(&batch[idx], network, ctx) {
                                    failed.store(true, Ordering::Relaxed);
                                    if let Ok(mut guard) = first_err.lock() {
                                        let replace = guard
                                            .as_ref()
                                            .is_none_or(|(prev_idx, _)| idx < *prev_idx);
                                        if replace {
                                            *guard = Some((idx, SyncError::from(e)));
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            if let Some((_, err)) = first_err.into_inner().ok().flatten() {
                return Err(err);
            }
        }
    }

    Ok(out)
}

/// Ensures height `0` (the canonical genesis header) is present in `headers_by_height`.
pub fn ensure_genesis_header(store: &ChainStore) -> Result<()> {
    if store.get_header(0)?.is_some() {
        return Ok(());
    }
    let network = store.network();
    let genesis = Block::genesis(network);
    let hdr = &genesis.header;
    let hash = hdr.block_hash();
    let meta = HeaderMeta {
        hash: *hash.as_bytes(),
        prev_hash: *hdr.prev_blockhash.as_bytes(),
        merkle_root: *hdr.merkle_root.as_bytes(),
        version: hdr.version,
        time: hdr.time,
        bits: hdr.bits,
        pow_era: PowEra::from_header(hdr),
        chain_work: block_work_from_bits(hdr.bits),
        pow_verified: true,
    };
    store.put_headers_batch(&[(0, meta)])?;
    Ok(())
}

/// Outcome of a `sync_headers_from_peer` run.
#[derive(Debug, Default)]
pub struct HeaderSyncReport {
    /// Total new headers accepted and persisted.
    pub headers_added: u32,
    /// Resulting header tip height.
    pub tip_height: u32,
    /// Additional clearnet peer addresses harvested from trickled `addr`/`addrv2` frames.
    pub discovered_peers: Vec<SocketAddr>,
}

async fn flush_coalesced_headers(
    store: &Arc<ChainStore>,
    coalesced: &mut Vec<(u32, HeaderMeta)>,
    undurable: &mut u32,
    persisted: &mut (u32, [u8; 32], [u8; 32]),
    locator_cache: &mut Option<Vec<BlockHash>>,
    rep: &mut HeaderSyncReport,
    force_durable: bool,
) -> Result<()> {
    if coalesced.is_empty() {
        if force_durable && *undurable > 0 {
            let store_bg = Arc::clone(store);
            tokio::task::spawn_blocking(move || store_bg.flush_durable())
                .await
                .map_err(|e| SyncError::Protocol(format!("header flush task failed: {e}")))??;
            *undurable = 0;
        }
        return Ok(());
    }
    let added = coalesced.len() as u32;
    let last_tip = coalesced.last().map(|(h, m)| (*h, m.hash, m.chain_work));
    let durable = force_durable || undurable.saturating_add(added) >= HEADER_DURABLE_INTERVAL;
    let mut batch = std::mem::take(coalesced);
    let store_bg = Arc::clone(store);
    let returned = tokio::task::spawn_blocking(move || -> Result<Vec<(u32, HeaderMeta)>> {
        store_bg.put_headers_batch_with_durability(&batch, durable)?;
        batch.clear();
        Ok(batch)
    })
    .await
    .map_err(|e| SyncError::Protocol(format!("header persist task failed: {e}")))??;
    *coalesced = returned;

    if let Some((last_h, last_hash, last_work)) = last_tip {
        *persisted = (last_h, last_hash, last_work);
        rep.tip_height = last_h;
    }
    rep.headers_added = rep.headers_added.saturating_add(added);
    *undurable = if durable {
        0
    } else {
        undurable.saturating_add(added)
    };
    *locator_cache = None;

    info!(
        "synced headers to height {} (+{} in batch)",
        rep.tip_height, added
    );
    Ok(())
}

/// Pulls headers from `peer` via `getheaders` until the peer is caught up, `max_headers`
/// is reached (when `Some`), or `shutdown` triggers.
pub async fn sync_headers_from_peer(
    store: &Arc<ChainStore>,
    peer: &mut PeerConnection,
    pow_verifier: &PowVerifier,
    verify_pow_from: u32,
    max_headers: Option<u32>,
    shutdown: &watch::Receiver<bool>,
) -> Result<HeaderSyncReport> {
    ensure_genesis_header(store)?;
    let network = store.network();
    let initial_tip_h = store.chain_summary()?.header_height.unwrap_or(0);
    let initial_tip_meta = store.get_header(initial_tip_h)?.ok_or_else(|| {
        SyncError::Protocol(format!("missing header tip at height {initial_tip_h}"))
    })?;
    let mut persisted_tip = (
        initial_tip_h,
        initial_tip_meta.hash,
        initial_tip_meta.chain_work,
    );
    let mut cached_store_locator: Option<Vec<BlockHash>> = None;

    let mut report = HeaderSyncReport {
        tip_height: initial_tip_h,
        ..Default::default()
    };

    // Pipeline `getaddr` once so we harvest more clearnet peers for parallel block downloads.
    let _ = peer.request_addr().await;
    let mut stop_rx = shutdown.clone();
    let mut pending_anchor_height: Option<u32> = None;
    let mut pending_unanchored: Vec<(u32, HeaderMeta)> = Vec::new();
    let mut coalesced_ready: Vec<(u32, HeaderMeta)> = Vec::new();
    let mut undurable_headers = 0u32;
    let mut stopped_by_cap_or_shutdown = false;
    let mut next_request_inflight = false;

    let pow_cache = pow_verifier.cache_handle();

    let loop_res: Result<()> = async {
        loop {
            if *stop_rx.borrow_and_update() {
                stopped_by_cap_or_shutdown = true;
                break;
            }
            let counted_headers = report
                .headers_added
                .saturating_add(coalesced_ready.len() as u32)
                .saturating_add(pending_unanchored.len() as u32);
            if let Some(cap) = max_headers
                && counted_headers >= cap
            {
                stopped_by_cap_or_shutdown = true;
                break;
            }

            if !next_request_inflight {
                let locator = build_locator_with_buffers(
                    store,
                    &mut cached_store_locator,
                    &coalesced_ready,
                    &pending_unanchored,
                    None,
                )?;
                peer.request_headers(locator, BlockHash::ZERO).await?;
            }
            next_request_inflight = false;

            let deadline = Instant::now() + HEADER_REPLY_DEADLINE;
            let mut non_matching_frames = 0usize;
            let mut unsolicited_headers = 0usize;
            let batch_opt = loop {
                if *stop_rx.borrow_and_update() {
                    stopped_by_cap_or_shutdown = true;
                    break None;
                }
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(SyncError::Protocol(
                        "timed out waiting for headers reply".into(),
                    ));
                };
                let msg = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut stop_rx) => {
                        stopped_by_cap_or_shutdown = true;
                        break None;
                    }
                    res = tokio::time::timeout(remaining, peer.recv()) => {
                        res.map_err(|_| SyncError::Protocol("timed out waiting for headers reply".into()))??
                    }
                };
                match msg {
                    NetworkMessage::Headers(h) => {
                        if h.headers.is_empty() {
                            break Some(h.headers);
                        }
                        let first_prev = h.headers[0].prev_blockhash;
                        let first_prev_bytes = *first_prev.as_bytes();
                        let expected_tip_hash =
                            if let Some((_, last_meta)) = pending_unanchored.last() {
                                last_meta.hash
                            } else if let Some((_, last_meta)) = coalesced_ready.last() {
                                last_meta.hash
                            } else {
                                persisted_tip.1
                            };
                        if first_prev_bytes == expected_tip_hash {
                            break Some(h.headers);
                        }
                        let parent_known = pending_unanchored
                            .iter()
                            .any(|(_, m)| m.hash == first_prev_bytes)
                            || coalesced_ready
                                .iter()
                                .any(|(_, m)| m.hash == first_prev_bytes)
                            || store.get_header_height_by_hash(&first_prev)?.is_some();
                        if parent_known {
                            break Some(h.headers);
                        }
                        if h.headers.len() <= MAX_UNSOLICITED_HEADER_ANNOUNCEMENT
                            && unsolicited_headers < MAX_UNSOLICITED_HEADER_FRAMES
                        {
                            unsolicited_headers += 1;
                            non_matching_frames += 1;
                            if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                                return Err(SyncError::Protocol(
                                    "peer sent too many non-headers frames while waiting for headers"
                                        .into(),
                                ));
                            }
                            debug!(
                                "ignoring unsolicited disconnected headers announcement ({} header(s), unknown parent {first_prev}) while waiting for getheaders reply",
                                h.headers.len()
                            );
                            continue;
                        }
                        if !pending_unanchored.is_empty() {
                            break Some(h.headers);
                        }
                        return Err(SyncError::Protocol(format!(
                            "received disconnected headers starting from unknown parent {first_prev}"
                        )));
                    }
                    other => {
                        non_matching_frames += 1;
                        if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                            return Err(SyncError::Protocol(
                                "peer sent too many non-headers frames while waiting for headers"
                                    .into(),
                            ));
                        }
                        match other {
                            NetworkMessage::Ping(n) => {
                                peer.send(&NetworkMessage::Pong(n)).await?;
                            }
                            NetworkMessage::Addr(addrs) => {
                                let expected_port = store.network().default_p2p_port();
                                for a in addrs {
                                    if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                        break;
                                    }
                                    let sock = a.addr.addr.to_socket_addr();
                                    if sock.port() == expected_port
                                        && firodata_db::is_routable_ip(sock.ip())
                                    {
                                        report.discovered_peers.push(sock);
                                    }
                                }
                            }
                            NetworkMessage::AddrV2(addrs) => {
                                let expected_port = store.network().default_p2p_port();
                                for a in addrs {
                                    if report.discovered_peers.len() >= MAX_DISCOVERED_PEERS {
                                        break;
                                    }
                                    if let Some(sock) = a.addr.to_socket_addr(a.port)
                                        && sock.port() == expected_port
                                        && firodata_db::is_routable_ip(sock.ip())
                                    {
                                        report.discovered_peers.push(sock);
                                    } else if matches!(a.addr, AddrV2::TorV3(_) | AddrV2::I2p(_)) {
                                        // Handled by crawler; ignored by clearnet sync engine.
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            };

            let Some(mut batch) = batch_opt else {
                break;
            };
            if batch.is_empty() {
                break;
            }

            let raw_batch_len = batch.len();
            let first_prev = batch[0].prev_blockhash;
            let (batch_parent_height, batch_parent_work, is_direct_extension) =
                if let Some(&(last_h, ref last_meta)) = pending_unanchored.last() {
                    if *first_prev.as_bytes() != last_meta.hash {
                        return Err(SyncError::Protocol(format!(
                            "peer interrupted pre-checkpoint header stream at height {last_h}"
                        )));
                    }
                    (last_h, last_meta.chain_work, true)
                } else if let Some(&(last_h, ref last_meta)) = coalesced_ready.last()
                    && *first_prev.as_bytes() == last_meta.hash
                {
                    (last_h, last_meta.chain_work, true)
                } else if coalesced_ready.is_empty()
                    && *first_prev.as_bytes() == persisted_tip.1
                {
                    (persisted_tip.0, persisted_tip.2, true)
                } else {
                    // Fork or out-of-tip anchor: flush any buffered canonical headers first so
                    // `store` reflects the complete active chain before fork resolution.
                    flush_coalesced_headers(
                        store,
                        &mut coalesced_ready,
                        &mut undurable_headers,
                        &mut persisted_tip,
                        &mut cached_store_locator,
                        &mut report,
                        true,
                    )
                    .await?;
                    let Some(anchor_height) = store.get_header_height_by_hash(&first_prev)? else {
                        return Err(SyncError::Protocol(format!(
                            "received disconnected headers starting from unknown parent {first_prev}"
                        )));
                    };
                    let anchor = store.get_header(anchor_height)?.ok_or_else(|| {
                        SyncError::Protocol(format!(
                            "missing anchor header at height {anchor_height}"
                        ))
                    })?;

                    let current_tip_height = persisted_tip.0;
                    if anchor_height < current_tip_height
                        && let Some(cp_h) =
                            highest_checkpoint_at_or_below(network, current_tip_height)
                        && anchor_height < cp_h
                    {
                        return Err(SyncError::Protocol(format!(
                            "rejecting header fork at height {anchor_height} below reached checkpoint {cp_h}"
                        )));
                    }
                    (
                        anchor_height,
                        anchor.chain_work,
                        anchor_height == current_tip_height,
                    )
                };

            let (effective_len, hit_cap) = if let Some(cap) = max_headers {
                let rem = cap.saturating_sub(counted_headers) as usize;
                if rem <= batch.len() {
                    (rem, true)
                } else {
                    (batch.len(), false)
                }
            } else {
                (batch.len(), false)
            };
            batch.truncate(effective_len);

            // Pipeline the next `getheaders` while CPU/blocking threads verify this full
            // direct-extension batch so WAN RTT overlaps with FiroPoW verification and DB writes.
            if is_direct_extension
                && !hit_cap
                && raw_batch_len >= MAX_HEADERS_RESULTS
                && !*stop_rx.borrow()
                && let Some(last_hdr) = batch.last()
            {
                let pipelined_tip = last_hdr.block_hash();
                let locator = build_locator_with_buffers(
                    store,
                    &mut cached_store_locator,
                    &coalesced_ready,
                    &pending_unanchored,
                    Some(pipelined_tip),
                )?;
                peer.request_headers(locator, BlockHash::ZERO).await?;
                next_request_inflight = true;
            }

            let cache_for_task = Arc::clone(&pow_cache);
            let verified_batch = tokio::task::spawn_blocking(move || {
                verify_batch_blocking(
                    &batch,
                    first_prev,
                    batch_parent_height,
                    batch_parent_work,
                    verify_pow_from,
                    network,
                    &cache_for_task,
                )
            })
            .await
            .map_err(|e| SyncError::Protocol(format!("header verification task failed: {e}")))??;

            let mut ready_to_persist: Vec<(u32, HeaderMeta)> = Vec::new();
            let mut ready_anchor_height: Option<u32> = None;

            for (height, meta) in verified_batch {
                // Buffer unverified-PoW headers that lie below a future hardcoded checkpoint
                // until the segment reaches and passes that checkpoint hash.
                let needs_checkpoint_anchor = !meta.pow_verified
                    && next_checkpoint_above(network, height.saturating_sub(1)).is_some();

                if needs_checkpoint_anchor || !pending_unanchored.is_empty() {
                    if pending_unanchored.is_empty() {
                        pending_anchor_height = Some(
                            ready_to_persist
                                .last()
                                .map_or(batch_parent_height, |(h, _)| *h),
                        );
                    }
                    pending_unanchored.push((height, meta));
                    if pending_unanchored.len() > MAX_UNANCHORED_BUFFER_HEADERS {
                        return Err(SyncError::Protocol(
                            "unanchored pre-checkpoint header buffer exceeded limit".into(),
                        ));
                    }
                    if is_checkpoint_height(network, height) {
                        if ready_to_persist.is_empty() {
                            ready_anchor_height = pending_anchor_height.take();
                        } else {
                            pending_anchor_height = None;
                        }
                        ready_to_persist.append(&mut pending_unanchored);
                    }
                } else {
                    if ready_to_persist.is_empty() {
                        ready_anchor_height = Some(batch_parent_height);
                    }
                    ready_to_persist.push((height, meta));
                }
            }

            if !ready_to_persist.is_empty() {
                let seg_anchor = ready_anchor_height.unwrap_or(batch_parent_height);
                let current_tip_height = coalesced_ready
                    .last()
                    .map_or(persisted_tip.0, |(h, _)| *h);
                if seg_anchor < current_tip_height {
                    flush_coalesced_headers(
                        store,
                        &mut coalesced_ready,
                        &mut undurable_headers,
                        &mut persisted_tip,
                        &mut cached_store_locator,
                        &mut report,
                        true,
                    )
                    .await?;
                    let current_tip_height = persisted_tip.0;
                    if let Some(cp_h) =
                        highest_checkpoint_at_or_below(network, current_tip_height)
                        && seg_anchor < cp_h
                    {
                        return Err(SyncError::Protocol(format!(
                            "rejecting header fork at height {seg_anchor} below reached checkpoint {cp_h}"
                        )));
                    }
                    let all_pow_verified = ready_to_persist.iter().all(|(_, m)| m.pow_verified);
                    if current_tip_height >= verify_pow_from && !all_pow_verified {
                        return Err(SyncError::Protocol(format!(
                            "rejecting unverified-PoW header fork from height {seg_anchor}"
                        )));
                    }
                    let current_tip_work = persisted_tip.2;
                    let new_tip_work = ready_to_persist
                        .last()
                        .map_or([0u8; 32], |(_, m)| m.chain_work);
                    if new_tip_work <= current_tip_work {
                        warn!(
                            "ignoring shorter/lower-work header fork from height {seg_anchor} (tip={current_tip_height})"
                        );
                        pending_unanchored.clear();
                        break;
                    }
                    warn!(
                        "switching header chain at fork height {seg_anchor} (old tip={current_tip_height}, new tip={})",
                        ready_to_persist.last().map_or(seg_anchor, |(h, _)| *h)
                    );
                    let added = ready_to_persist.len() as u32;
                    let last_tip = ready_to_persist
                        .last()
                        .map(|(h, m)| (*h, m.hash, m.chain_work));
                    let store_bg = Arc::clone(store);
                    let fork_batch = ready_to_persist;
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        store_bg.truncate_headers_above(seg_anchor)?;
                        store_bg.put_headers_batch_with_durability(&fork_batch, true)?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| SyncError::Protocol(format!("header fork task failed: {e}")))??;
                    if let Some((last_h, last_hash, last_work)) = last_tip {
                        persisted_tip = (last_h, last_hash, last_work);
                        report.tip_height = last_h;
                    }
                    report.headers_added = report.headers_added.saturating_add(added);
                    undurable_headers = 0;
                    cached_store_locator = None;

                    info!(
                        "synced headers to height {} (+{} in batch)",
                        report.tip_height, added
                    );
                } else {
                    coalesced_ready.append(&mut ready_to_persist);
                    if coalesced_ready.len() >= HEADER_DB_COALESCE_SIZE {
                        flush_coalesced_headers(
                            store,
                            &mut coalesced_ready,
                            &mut undurable_headers,
                            &mut persisted_tip,
                            &mut cached_store_locator,
                            &mut report,
                            false,
                        )
                        .await?;
                    }
                }
            }

            if hit_cap {
                stopped_by_cap_or_shutdown = true;
                break;
            }
            if raw_batch_len < MAX_HEADERS_RESULTS {
                break;
            }
        }
        Ok(())
    }
    .await;

    // Always durably persist any verified extension headers (and any prior non-durable header
    // transactions) before returning, while never persisting unanchored pre-checkpoint headers.
    let flush_res = flush_coalesced_headers(
        store,
        &mut coalesced_ready,
        &mut undurable_headers,
        &mut persisted_tip,
        &mut cached_store_locator,
        &mut report,
        true,
    )
    .await;
    loop_res?;
    flush_res?;

    if !pending_unanchored.is_empty() && !stopped_by_cap_or_shutdown && !*stop_rx.borrow() {
        let last_h = pending_unanchored.last().map_or(0, |(h, _)| *h);
        let next_cp = next_checkpoint_above(network, last_h).map_or(0, |c| c.height);
        return Err(SyncError::Protocol(format!(
            "peer header stream ended at unanchored height {last_h} before next checkpoint {next_cp}"
        )));
    }

    Ok(report)
}

fn build_locator_with_buffers(
    store: &ChainStore,
    cached_store_locator: &mut Option<Vec<BlockHash>>,
    coalesced: &[(u32, HeaderMeta)],
    pending: &[(u32, HeaderMeta)],
    pipelined_tip: Option<BlockHash>,
) -> Result<Vec<BlockHash>> {
    let base = if let Some(ref cached) = *cached_store_locator {
        cached
    } else {
        *cached_store_locator = Some(store.build_header_locator()?);
        cached_store_locator.as_ref().expect("just populated")
    };

    if coalesced.is_empty() && pending.is_empty() && pipelined_tip.is_none() {
        return Ok(base.clone());
    }

    let total_buffered = coalesced.len().saturating_add(pending.len());
    let mut locator = Vec::with_capacity(base.len() + 26);
    if let Some(tip) = pipelined_tip {
        locator.push(tip);
    }

    if total_buffered > 0 {
        let mut idx = total_buffered - 1;
        let mut step = 1usize;
        let mut pushed = 0usize;
        loop {
            let hash = if idx >= coalesced.len() {
                BlockHash::from_bytes(pending[idx - coalesced.len()].1.hash)
            } else {
                BlockHash::from_bytes(coalesced[idx].1.hash)
            };
            if locator.last() != Some(&hash) {
                locator.push(hash);
                pushed += 1;
            }
            if idx == 0 {
                break;
            }
            if pushed >= 10 {
                step = step.saturating_mul(2);
            }
            idx = idx.saturating_sub(step);
        }
    }

    for &h in base {
        if locator.last() != Some(&h) {
            locator.push(h);
        }
    }
    Ok(locator)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firo_rs::p2p::{HeadersMessage, NetAddr, ServiceFlags, TimestampedNetAddr};
    use tempfile::tempdir;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::checkpoints::{MAINNET_CHECKPOINTS, last_checkpoint_height};

    async fn mock_peer_pair(reply_headers: Vec<BlockHeader>) -> PeerConnection {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: reply_headers.clone(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let client_sock = TcpStream::connect(addr).await.unwrap();
        PeerConnection::from_stream(client_sock, Network::Mainnet, Duration::from_secs(5))
    }

    #[tokio::test]
    async fn header_sync_rejects_fork_below_checkpoint_and_non_progpow_at_progpow_height() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        ensure_genesis_header(&store).unwrap();

        let cp1 = MAINNET_CHECKPOINTS[1]; // height 1
        let cp_last = *MAINNET_CHECKPOINTS.last().unwrap(); // height 1_426_174
        let genesis_hash = *Network::Mainnet.params().genesis_hash.as_bytes();
        let work_one = block_work_from_bits(0x1e0f_fff0);
        let work_tip = add_u256_be(work_one, work_one);

        store
            .put_headers_batch(&[
                (
                    cp1.height,
                    HeaderMeta {
                        hash: *cp1.hash.as_bytes(),
                        prev_hash: genesis_hash,
                        merkle_root: [0u8; 32],
                        version: 2,
                        time: 1_475_020_800,
                        bits: 0x1e0f_fff0,
                        pow_era: PowEra::Legacy,
                        chain_work: work_one,
                        pow_verified: false,
                    },
                ),
                (
                    cp_last.height,
                    HeaderMeta {
                        hash: *cp_last.hash.as_bytes(),
                        prev_hash: *cp1.hash.as_bytes(),
                        merkle_root: [0u8; 32],
                        version: 4,
                        time: 1_750_000_000,
                        bits: 0x1c00_9e77,
                        pow_era: PowEra::FiroPow,
                        chain_work: work_tip,
                        pow_verified: true,
                    },
                ),
            ])
            .unwrap();

        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);

        // Attack 1: high-work 1-header fork anchored at height 1 (below checkpoint 1,426,174).
        let forged_below_cp = BlockHeader {
            version: 2,
            prev_blockhash: cp1.hash,
            merkle_root: firo_rs::MerkleRoot::from_bytes([0x11; 32]),
            time: 1_475_021_000,
            bits: 0x0300_0001, // huge claimed chainwork
            pow: HeaderPow::Legacy { nonce: 7 },
        };
        let mut peer1 = mock_peer_pair(vec![forged_below_cp]).await;
        let res1 = sync_headers_from_peer(
            &store,
            &mut peer1,
            &pow,
            last_checkpoint_height(Network::Mainnet),
            None,
            &shutdown,
        )
        .await;
        assert!(
            res1.is_err(),
            "fork anchored below reached checkpoint must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(cp_last.height),
            "verified checkpointed header chain must not be truncated"
        );

        // Attack 2: Legacy header presented at FiroPoW height (1_426_175 >= progpow_start_block).
        let forged_legacy_above_cp = BlockHeader {
            version: 2,
            prev_blockhash: cp_last.hash,
            merkle_root: firo_rs::MerkleRoot::from_bytes([0x22; 32]),
            time: 1_750_000_150,
            bits: 0x1c00_9e77,
            pow: HeaderPow::Legacy { nonce: 9 },
        };
        let mut peer2 = mock_peer_pair(vec![forged_legacy_above_cp]).await;
        let res2 = sync_headers_from_peer(
            &store,
            &mut peer2,
            &pow,
            last_checkpoint_height(Network::Mainnet),
            None,
            &shutdown,
        )
        .await;
        assert!(
            res2.is_err(),
            "non-ProgPow header at FiroPoW height must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(cp_last.height)
        );
    }

    #[tokio::test]
    async fn header_sync_bounds_discovered_peers_and_aborts_on_non_matching_flood() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        ensure_genesis_header(&store).unwrap();
        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);

        // Peer 1: sends 500 addresses in `Addr` before an empty `Headers` reply.
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener1.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let mut addrs: Vec<TimestampedNetAddr> = (0u16..500)
                        .map(|i| TimestampedNetAddr {
                            timestamp: 1_750_000_000,
                            addr: NetAddr::from_socket_addr(
                                ServiceFlags::NETWORK,
                                SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::new(
                                        198,
                                        51,
                                        (i / 250) as u8,
                                        (i % 250) as u8 + 1,
                                    )),
                                    8168,
                                ),
                            ),
                        })
                        .collect();
                    // Non-default port on a public IP must be filtered out before capping.
                    addrs.insert(
                        0,
                        TimestampedNetAddr {
                            timestamp: 1_750_000_000,
                            addr: NetAddr::from_socket_addr(
                                ServiceFlags::NETWORK,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189)), 80),
                            ),
                        },
                    );
                    let _ = server.send(&NetworkMessage::Addr(addrs)).await;
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: Vec::new(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let mut peer1 = PeerConnection::from_stream(
            TcpStream::connect(addr1).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let report = sync_headers_from_peer(&store, &mut peer1, &pow, 0, None, &shutdown)
            .await
            .unwrap();
        assert!(
            report.discovered_peers.len() <= 256,
            "discovered_peers must be capped at 256, got {}",
            report.discovered_peers.len()
        );
        assert!(
            report.discovered_peers.iter().all(|sa| sa.port() == 8168),
            "gossiped non-default ports must be rejected"
        );

        // Peer 2: responds to `GetHeaders` with continuous `Ping` frames and never sends `Headers`.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    for nonce in 0u64..1000 {
                        if server.send(&NetworkMessage::Ping(nonce)).await.is_err() {
                            break;
                        }
                    }
                    break;
                }
            }
        });
        let mut peer2 = PeerConnection::from_stream(
            TcpStream::connect(addr2).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let flooded = tokio::time::timeout(
            Duration::from_secs(2),
            sync_headers_from_peer(&store, &mut peer2, &pow, 0, None, &shutdown),
        )
        .await
        .expect("sync_headers_from_peer must abort promptly on non-matching frame flood");
        assert!(
            flooded.is_err(),
            "peer flooding non-Headers frames must return an error"
        );
    }

    #[tokio::test]
    async fn header_sync_rejects_unanchored_pre_checkpoint_headers_and_non_routable_gossip() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        ensure_genesis_header(&store).unwrap();

        let cp1 = MAINNET_CHECKPOINTS[1];
        let genesis_hash = *Network::Mainnet.params().genesis_hash.as_bytes();
        store
            .put_headers_batch(&[(
                cp1.height,
                HeaderMeta {
                    hash: *cp1.hash.as_bytes(),
                    prev_hash: genesis_hash,
                    merkle_root: [0u8; 32],
                    version: 2,
                    time: 1_475_020_800,
                    bits: 0x1e0f_fff0,
                    pow_era: PowEra::Legacy,
                    chain_work: block_work_from_bits(0x1e0f_fff0),
                    pow_verified: false,
                },
            )])
            .unwrap();

        // Build forged headers 2..=6 stopping well short of checkpoint 14,000.
        let mut forged = Vec::new();
        let mut prev = cp1.hash;
        for i in 2u32..=6 {
            let hdr = BlockHeader {
                version: 2,
                prev_blockhash: prev,
                merkle_root: firo_rs::MerkleRoot::from_bytes([i as u8; 32]),
                time: 1_475_020_800 + i * 150,
                bits: 0x0300_0001,
                pow: HeaderPow::Legacy { nonce: i },
            };
            prev = hdr.block_hash();
            forged.push(hdr);
        }

        let pow = PowVerifier::new();
        let (_tx, shutdown) = watch::channel(false);
        let mut peer = mock_peer_pair(forged).await;
        let res = sync_headers_from_peer(
            &store,
            &mut peer,
            &pow,
            Network::Mainnet.params().progpow_start_block,
            None,
            &shutdown,
        )
        .await;
        assert!(
            res.is_err(),
            "unanchored pre-checkpoint header segment must be rejected"
        );
        assert_eq!(
            store.chain_summary().unwrap().header_height,
            Some(1),
            "unanchored headers must never be persisted to chain.redb"
        );

        // Verify non-routable gossip addresses are filtered out of discovered_peers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Mainnet, Duration::from_secs(5));
            while let Ok(msg) = server.recv().await {
                if matches!(msg, NetworkMessage::GetHeaders(_)) {
                    let addrs = vec![
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8168),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 8168),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189)), 8168),
                    ]
                    .into_iter()
                    .map(|sock| TimestampedNetAddr {
                        timestamp: 1_750_000_000,
                        addr: NetAddr::from_socket_addr(ServiceFlags::NETWORK, sock),
                    })
                    .collect();
                    let _ = server.send(&NetworkMessage::Addr(addrs)).await;
                    let _ = server
                        .send(&NetworkMessage::Headers(HeadersMessage {
                            headers: Vec::new(),
                        }))
                        .await;
                    break;
                }
            }
        });
        let mut peer2 = PeerConnection::from_stream(
            TcpStream::connect(addr).await.unwrap(),
            Network::Mainnet,
            Duration::from_secs(5),
        );
        let report = sync_headers_from_peer(&store, &mut peer2, &pow, 0, None, &shutdown)
            .await
            .unwrap();
        assert_eq!(
            report.discovered_peers,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189)),
                8168
            )]
        );
    }

    #[tokio::test]
    async fn header_sync_pipelines_multi_batch_and_persists_coalesced_durably() {
        let dir = tempdir().unwrap();
        let genesis = Block::genesis(Network::Regtest).header;
        let mut chain = vec![genesis.clone()];
        let mut prev = genesis.block_hash();
        for h in 1u32..=4_200 {
            let hdr = BlockHeader {
                version: 2,
                prev_blockhash: prev,
                merkle_root: firo_rs::MerkleRoot::from_bytes([(h & 0xff) as u8; 32]),
                time: genesis.time + h * 150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: h },
            };
            prev = hdr.block_hash();
            chain.push(hdr);
        }
        let tip_hash = prev;
        let hash_to_height: HashMap<BlockHash, usize> = chain
            .iter()
            .enumerate()
            .map(|(idx, hdr)| (hdr.block_hash(), idx))
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_chain = chain.clone();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut getheaders_count = 0usize;
            while let Ok(msg) = server.recv().await {
                if let NetworkMessage::GetHeaders(loc) = msg {
                    getheaders_count += 1;
                    let start = loc
                        .locator_hashes
                        .iter()
                        .find_map(|h| hash_to_height.get(h).copied())
                        .unwrap_or(0)
                        + 1;
                    let end = (start + MAX_HEADERS_RESULTS).min(server_chain.len());
                    let reply = server_chain[start..end].to_vec();
                    let done = reply.len() < MAX_HEADERS_RESULTS;
                    server
                        .send(&NetworkMessage::Headers(HeadersMessage { headers: reply }))
                        .await
                        .unwrap();
                    if done {
                        break;
                    }
                }
            }
            getheaders_count
        });

        {
            let store =
                Arc::new(ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap());
            let pow = PowVerifier::new();
            let (_tx, shutdown) = watch::channel(false);
            let mut peer = PeerConnection::from_stream(
                TcpStream::connect(addr).await.unwrap(),
                Network::Regtest,
                Duration::from_secs(5),
            );
            let report = sync_headers_from_peer(
                &store,
                &mut peer,
                &pow,
                Network::Regtest.params().progpow_start_block,
                None,
                &shutdown,
            )
            .await
            .unwrap();
            assert_eq!(report.headers_added, 4_200);
            assert_eq!(report.tip_height, 4_200);
        }

        let requests = server_task.await.unwrap();
        assert_eq!(requests, 3, "expected 2000 + 2000 + 200 header batches");

        let reopened = ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap();
        let summary = reopened.chain_summary().unwrap();
        assert_eq!(summary.header_height, Some(4_200));
        assert_eq!(summary.header_hash, *tip_hash.as_bytes());
        assert_eq!(
            reopened.get_header_height_by_hash(&tip_hash).unwrap(),
            Some(4_200)
        );
    }
}
