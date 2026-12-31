//! Pure-Rust Firo P2P network mapper crawler.
//!
//! Discovers public clearnet (IPv4/IPv6) and optional Tor `.onion` nodes via
//! DNS seeds, verified Deterministic Masternode Lists, and `getaddr` ->
//! `addr`/`addrv2` gossip, probes them concurrently, geolocates reachable nodes,
//! and publishes an atomic [`NetworkSnapshot`] via `ArcSwap`.

pub mod arti;
pub mod geo;
pub mod ip;
pub mod snapshot;
pub mod socks5;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use firo_rs::Network;
use firo_rs::evo::ServiceAddr;
use firo_rs::p2p::{AddrV2, NetworkMessage, PeerConfig, PeerConnection, TimestampedNetAddr};
use firodata_db::{ChainStore, CrawledNode, CrawlerStore};
use tokio::net::lookup_host;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use arti::ArtiDialer;
pub use geo::{DEFAULT_GEO_TTL_SECS, GeoLocator};
pub use ip::{canonical_key, is_routable_ip};
pub use snapshot::{NetworkNode, NetworkSnapshot, NetworkSummary, RankedCount, build_snapshot};

/// Maximum Tor v3 `.onion` candidates accepted from any single peer's `addrv2` reply.
const MAX_ONION_PER_PEER: usize = 64;
/// Maximum Tor `.onion` endpoints probed per crawl cycle to prevent gossip amplification stalls.
const MAX_ONION_PROBES_PER_CYCLE: usize = 256;
/// Maximum tracked endpoints per clearnet host/IPv6 `/64` subnet or per `.onion` hostname.
const MAX_ENDPOINTS_PER_SUBNET: usize = 4;
/// Maximum newly discovered gossip endpoints admitted per crawl cycle.
const MAX_NEW_CANDIDATES_PER_CYCLE: usize = 4_096;
/// Retention window for cached GeoIP entries before pruning (30 days).
const GEO_RETENTION_SECS: u64 = 30 * 24 * 3600;
/// Maximum non-matching P2P frames tolerated while awaiting `addr`/`addrv2` replies in `probe_node`.
const MAX_NON_MATCHING_FRAMES: usize = 256;
/// Maximum sanitized `user_agent` character length persisted from remote P2P peers.
const MAX_USER_AGENT_CHARS: usize = 128;
/// Maximum cached GeoIP entries retained in `crawler.redb`.
const MAX_GEO_CACHE_ENTRIES: usize = 100_000;

/// Configuration for [`NetworkCrawler`].
#[derive(Debug, Clone)]
pub struct CrawlerConfig {
    /// Target Firo network.
    pub network: Network,
    /// Maximum simultaneous clearnet TCP probes.
    pub max_concurrent_clearnet: usize,
    /// Maximum simultaneous Tor `.onion` probes via Arti or SOCKS5.
    pub max_concurrent_onion: usize,
    /// Per-probe TCP/handshake timeout for clearnet peers.
    pub probe_timeout: Duration,
    /// Per-probe timeout for `.onion` peers via Tor/Arti.
    pub onion_timeout: Duration,
    /// Wait budget after sending `getaddr` for immediate `addr`/`addrv2` responses.
    pub addr_wait: Duration,
    /// Seconds before a reachable node is considered stale and re-probed.
    pub stale_after_secs: u64,
    /// Seconds before an unreachable/unseen node is pruned from the table.
    pub prune_after_secs: u64,
    /// Hard ceiling on tracked endpoints to prevent memory floods from hostile peers.
    pub max_nodes: usize,
    /// Maximum discovery/probe sweeps per crawl cycle.
    pub max_passes: usize,
    /// Optional cap on probes per cycle (useful for quick smoke tests; `None` = full network).
    pub max_probes_per_cycle: Option<usize>,
    /// Interval between crawl cycles in continuous mode.
    pub crawl_interval: Duration,
    /// Optional local SOCKS5 proxy (e.g. `127.0.0.1:9050`) for dialing `.onion` peers.
    /// When set, takes precedence over `arti_dir`.
    pub socks5_proxy: Option<SocketAddr>,
    /// Optional directory for the embedded pure-Rust Arti Tor client state & cache.
    /// Used for `.onion` probing whenever `socks5_proxy` is `None`.
    pub arti_dir: Option<PathBuf>,
    /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
    pub geo_city_mmdb: Option<PathBuf>,
    /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
    pub geo_asn_mmdb: Option<PathBuf>,
    /// Skip geolocation lookups (useful in offline tests).
    pub skip_geo: bool,
}

impl CrawlerConfig {
    /// Sensible production defaults for `network`.
    pub fn for_network(network: Network) -> Self {
        Self {
            network,
            max_concurrent_clearnet: 256,
            max_concurrent_onion: 8,
            probe_timeout: Duration::from_secs(8),
            onion_timeout: Duration::from_secs(45),
            // Firo Core flushes `getaddr` replies on a Poisson(~30s) trickle timer;
            // concurrent probes wait up to 35s and exit immediately once `addr`/`addrv2` arrives.
            addr_wait: Duration::from_secs(35),
            stale_after_secs: 15 * 60,
            prune_after_secs: 24 * 60 * 60,
            max_nodes: 100_000,
            max_passes: 3,
            max_probes_per_cycle: None,
            crawl_interval: Duration::from_mins(5),
            socks5_proxy: None,
            arti_dir: None,
            geo_city_mmdb: None,
            geo_asn_mmdb: None,
            skip_geo: false,
        }
    }
}

#[derive(Debug, Clone)]
struct DiscoveredAddr {
    host: String,
    port: u16,
    net_type: &'static str,
}

struct ProbeOutcome {
    key: String,
    reachable: bool,
    user_agent: String,
    protocol_version: i32,
    services: u64,
    start_height: i32,
    latency_ms: u32,
    discovered: Vec<DiscoveredAddr>,
}

#[derive(Clone)]
enum OnionTransport {
    Socks5(SocketAddr),
    Arti(ArtiDialer),
}

/// Firo P2P network crawler and snapshot publisher.
pub struct NetworkCrawler {
    cfg: CrawlerConfig,
    store: Arc<CrawlerStore>,
    chain_store: Option<Arc<ChainStore>>,
    geo: GeoLocator,
    onion: Option<OnionTransport>,
    snap: Arc<ArcSwap<NetworkSnapshot>>,
    last_failed: Mutex<HashMap<String, u64>>,
}

impl NetworkCrawler {
    /// Creates a new [`NetworkCrawler`] and returns `(crawler, snapshot_handle)`.
    pub fn new(
        cfg: CrawlerConfig,
        store: Arc<CrawlerStore>,
        chain_store: Option<Arc<ChainStore>>,
    ) -> Result<(Self, Arc<ArcSwap<NetworkSnapshot>>), String> {
        let geo = GeoLocator::new(
            cfg.geo_city_mmdb.as_deref(),
            cfg.geo_asn_mmdb.as_deref(),
            DEFAULT_GEO_TTL_SECS,
        )?;
        let onion = if let Some(proxy) = cfg.socks5_proxy {
            Some(OnionTransport::Socks5(proxy))
        } else if let Some(dir) = &cfg.arti_dir {
            Some(OnionTransport::Arti(ArtiDialer::new(dir.clone())?))
        } else {
            None
        };
        let snap = Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default()));
        let crawler = Self {
            cfg,
            store,
            chain_store,
            geo,
            onion,
            snap: Arc::clone(&snap),
            last_failed: Mutex::new(HashMap::new()),
        };
        crawler.hydrate_snapshot_from_store();
        Ok((crawler, snap))
    }

    /// Hydrates the in-memory [`NetworkSnapshot`] from `crawler.redb` on startup so
    /// `/map` renders immediately before the first live crawl cycle completes.
    pub fn hydrate_snapshot_from_store(&self) {
        let Ok(all_nodes) = self.store.load_nodes() else {
            return;
        };
        if all_nodes.is_empty() {
            return;
        }
        let reachable: Vec<CrawledNode> = all_nodes
            .iter()
            .filter(|n| n.last_success > 0)
            .cloned()
            .collect();
        let mut geo_map = HashMap::new();
        if !self.cfg.skip_geo {
            let now = unix_now();
            if self.geo.uses_mmdb() {
                for n in &reachable {
                    if !geo_map.contains_key(&n.host)
                        && let Ok(ip) = n.host.parse::<IpAddr>()
                        && let Some(g) = self.geo.lookup_mmdb(ip, now)
                    {
                        geo_map.insert(n.host.clone(), g);
                    }
                }
            } else {
                let hosts: Vec<&str> = reachable.iter().map(|n| n.host.as_str()).collect();
                geo_map = self.store.get_geo_batch(&hosts).unwrap_or_default();
            }
        }
        let mut mn_endpoints = HashMap::new();
        if let Some(cs) = &self.chain_store
            && let Ok(mns) = cs.list_masternodes(50_000)
        {
            for mn in mns {
                let svc = ServiceAddr {
                    ip: mn.service_ip,
                    port: mn.service_port,
                };
                if !svc.is_null() {
                    let sock = svc.to_socket_addr();
                    mn_endpoints.insert(
                        canonical_key(&sock.ip().to_string(), sock.port()),
                        mn.is_valid,
                    );
                }
            }
        }
        let updated_at = reachable.iter().map(|n| n.last_success).max().unwrap_or(0);
        let snap = build_snapshot(
            all_nodes.len(),
            &reachable,
            &geo_map,
            &mn_endpoints,
            updated_at,
        );
        self.snap.store(Arc::new(snap));
    }

    /// Executes one full crawl cycle: seed -> probe -> discover -> prune -> geolocate -> publish.
    pub async fn crawl_once(&self, shutdown: &watch::Receiver<bool>) -> NetworkSnapshot {
        // Kick off embedded Arti bootstrap concurrently with pass 1 clearnet probing.
        if let Some(OnionTransport::Arti(arti)) = &self.onion {
            arti.ensure_bootstrapping();
        }

        let now = unix_now();
        let mut nodes: HashMap<String, CrawledNode> = self
            .store
            .load_nodes()
            .unwrap_or_default()
            .into_iter()
            .map(|n| (n.key.clone(), n))
            .collect();
        let mut subnet_counts: HashMap<EndpointGroup, usize> =
            HashMap::with_capacity(nodes.len() + 1);
        for node in nodes.values() {
            if (node.net_type == "ipv4" || node.net_type == "ipv6")
                && let Some(subnet) = clearnet_subnet_key(&node.host)
            {
                *subnet_counts
                    .entry(EndpointGroup::Clearnet(subnet))
                    .or_insert(0) += 1;
            } else if node.net_type == "onion" {
                *subnet_counts
                    .entry(EndpointGroup::OnionHost(node.host.clone()))
                    .or_insert(0) += 1;
                *subnet_counts.entry(EndpointGroup::TotalOnion).or_insert(0) += 1;
            }
        }
        let mut new_candidates_this_cycle = 0usize;

        // 1. Seed from official DNS seeds.
        let default_port = self.cfg.network.default_p2p_port();
        let mut seed_shutdown = shutdown.clone();
        for seed in self.cfg.network.dns_seeds() {
            if *seed_shutdown.borrow_and_update() {
                break;
            }
            let target = format!("{seed}:{default_port}");
            let lookup_res = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut seed_shutdown) => break,
                res = tokio::time::timeout(Duration::from_secs(4), lookup_host(&target)) => res,
            };
            if let Ok(Ok(iter)) = lookup_res {
                for sock in iter {
                    if is_routable_ip(sock.ip()) {
                        insert_candidate(
                            &mut nodes,
                            &mut subnet_counts,
                            &DiscoveredAddr {
                                host: sock.ip().to_string(),
                                port: sock.port(),
                                net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                            },
                            now,
                            false,
                            self.cfg.max_nodes,
                        );
                    }
                }
            }
        }

        // 2. Seed and cross-reference verified Deterministic Masternodes from `chain.redb`.
        let mut mn_endpoints: HashMap<String, bool> = HashMap::new();
        if let Some(cs) = &self.chain_store
            && let Ok(mns) = cs.list_masternodes(50_000)
        {
            for mn in mns {
                let svc = ServiceAddr {
                    ip: mn.service_ip,
                    port: mn.service_port,
                };
                if svc.is_null() {
                    continue;
                }
                let sock = svc.to_socket_addr();
                if is_routable_ip(sock.ip()) && sock.port() > 0 {
                    let key = canonical_key(&sock.ip().to_string(), sock.port());
                    mn_endpoints.insert(key.clone(), mn.is_valid);
                    insert_candidate(
                        &mut nodes,
                        &mut subnet_counts,
                        &DiscoveredAddr {
                            host: sock.ip().to_string(),
                            port: sock.port(),
                            net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                        },
                        now,
                        true,
                        self.cfg.max_nodes,
                    );
                }
            }
        }

        info!(
            "starting crawl cycle with {} seeded/persisted nodes ({} verified masternodes)",
            nodes.len(),
            mn_endpoints.len()
        );

        // 3. Multi-pass concurrent probing with bounded `JoinSet` concurrency.
        let max_clearnet = self.cfg.max_concurrent_clearnet.max(1);
        let max_onion = self.cfg.max_concurrent_onion.max(1);
        let mut probed_this_cycle: HashSet<String> = HashSet::new();
        let mut onion_probed_this_cycle = 0usize;

        let recent_failed: HashSet<String> = {
            let mut guard = self
                .last_failed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, ts| now.saturating_sub(*ts) < self.cfg.stale_after_secs);
            guard.keys().cloned().collect()
        };

        for pass in 0..self.cfg.max_passes {
            if *shutdown.borrow() {
                break;
            }
            let mut targets: Vec<CrawledNode> = nodes
                .values()
                .filter(|n| {
                    if probed_this_cycle.contains(&n.key) {
                        return false;
                    }
                    if n.net_type == "onion" && self.onion.is_none() {
                        return false;
                    }
                    if n.last_success == 0 {
                        return !recent_failed.contains(&n.key);
                    }
                    now.saturating_sub(n.last_success) >= self.cfg.stale_after_secs
                })
                .cloned()
                .collect();

            // Cap `.onion` probes per cycle while prioritizing previously reachable onion nodes.
            let onion_budget = MAX_ONION_PROBES_PER_CYCLE.saturating_sub(onion_probed_this_cycle);
            let mut clearnet_targets = Vec::with_capacity(targets.len());
            let mut onion_targets = Vec::new();
            for node in targets {
                if node.net_type == "onion" {
                    onion_targets.push(node);
                } else {
                    clearnet_targets.push(node);
                }
            }
            if onion_targets.len() > onion_budget {
                onion_targets.sort_by_key(|n| u8::from(n.last_success == 0));
                onion_targets.truncate(onion_budget);
            }
            targets = clearnet_targets;
            targets.extend(onion_targets);

            if targets.is_empty() {
                break;
            }
            if let Some(cap) = self.cfg.max_probes_per_cycle {
                let remaining_budget = cap.saturating_sub(probed_this_cycle.len());
                if remaining_budget == 0 {
                    break;
                }
                targets.sort_by_key(|n| u8::from(n.net_type != "onion"));
                targets.truncate(remaining_budget);
            }

            let v4_t = targets.iter().filter(|n| n.net_type == "ipv4").count();
            let v6_t = targets.iter().filter(|n| n.net_type == "ipv6").count();
            let onion_t = targets.iter().filter(|n| n.net_type == "onion").count();
            info!(
                "crawl pass {}: probing {} endpoints ({} v4, {} v6, {} onion)",
                pass + 1,
                targets.len(),
                v4_t,
                v6_t,
                onion_t,
            );
            let mut clearnet_queue = Vec::with_capacity(targets.len());
            let mut onion_queue = Vec::new();
            for node in targets {
                probed_this_cycle.insert(node.key.clone());
                if node.net_type == "onion" {
                    onion_probed_this_cycle += 1;
                    onion_queue.push(node);
                } else {
                    clearnet_queue.push(node);
                }
            }
            let mut clearnet_iter = clearnet_queue.into_iter();
            let mut onion_iter = onion_queue.into_iter();
            let mut join_set: JoinSet<(bool, Option<ProbeOutcome>)> = JoinSet::new();
            let mut active_clearnet = 0usize;
            let mut active_onion = 0usize;

            let spawn_probe =
                |set: &mut JoinSet<(bool, Option<ProbeOutcome>)>,
                 node: CrawledNode,
                 is_onion: bool,
                 network: Network,
                 probe_timeout: Duration,
                 addr_wait: Duration,
                 onion: Option<OnionTransport>,
                 mut task_shutdown: watch::Receiver<bool>| {
                    set.spawn(async move {
                    if *task_shutdown.borrow_and_update() {
                        return (is_onion, None);
                    }
                    let outcome = tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut task_shutdown) => None,
                        res = probe_node(node, network, probe_timeout, addr_wait, onion) => Some(res),
                    };
                    (is_onion, outcome)
                });
                };

            while active_clearnet < max_clearnet {
                let Some(node) = clearnet_iter.next() else {
                    break;
                };
                active_clearnet += 1;
                spawn_probe(
                    &mut join_set,
                    node,
                    false,
                    self.cfg.network,
                    self.cfg.probe_timeout,
                    self.cfg.addr_wait,
                    self.onion.clone(),
                    shutdown.clone(),
                );
            }
            while active_onion < max_onion {
                let Some(node) = onion_iter.next() else {
                    break;
                };
                active_onion += 1;
                spawn_probe(
                    &mut join_set,
                    node,
                    true,
                    self.cfg.network,
                    self.cfg.onion_timeout,
                    self.cfg.addr_wait,
                    self.onion.clone(),
                    shutdown.clone(),
                );
            }

            let mut pass_reachable = 0usize;
            let mut pass_discovered = 0usize;
            let mut newly_failed = Vec::new();
            let mut newly_succeeded = Vec::new();

            while let Some(res) = join_set.join_next().await {
                if let Ok((is_onion, outcome_opt)) = res {
                    if is_onion {
                        active_onion = active_onion.saturating_sub(1);
                    } else {
                        active_clearnet = active_clearnet.saturating_sub(1);
                    }
                    if !*shutdown.borrow() {
                        if is_onion {
                            if let Some(node) = onion_iter.next() {
                                active_onion += 1;
                                spawn_probe(
                                    &mut join_set,
                                    node,
                                    true,
                                    self.cfg.network,
                                    self.cfg.onion_timeout,
                                    self.cfg.addr_wait,
                                    self.onion.clone(),
                                    shutdown.clone(),
                                );
                            }
                        } else if let Some(node) = clearnet_iter.next() {
                            active_clearnet += 1;
                            spawn_probe(
                                &mut join_set,
                                node,
                                false,
                                self.cfg.network,
                                self.cfg.probe_timeout,
                                self.cfg.addr_wait,
                                self.onion.clone(),
                                shutdown.clone(),
                            );
                        }
                    }

                    let probe_done_now = unix_now();
                    if let Some(outcome) = outcome_opt {
                        if outcome.reachable {
                            pass_reachable += 1;
                            newly_succeeded.push(outcome.key.clone());
                            if let Some(entry) = nodes.get_mut(&outcome.key) {
                                entry.user_agent = outcome.user_agent;
                                entry.protocol_version = outcome.protocol_version;
                                entry.services = outcome.services;
                                entry.start_height = outcome.start_height;
                                entry.latency_ms = outcome.latency_ms;
                                entry.last_seen = probe_done_now;
                                entry.last_success = probe_done_now;
                            }
                            for disc in outcome.discovered {
                                if disc.port != default_port {
                                    continue;
                                }
                                if disc.net_type == "onion" && self.onion.is_none() {
                                    continue;
                                }
                                if new_candidates_this_cycle >= MAX_NEW_CANDIDATES_PER_CYCLE {
                                    break;
                                }
                                if insert_candidate(
                                    &mut nodes,
                                    &mut subnet_counts,
                                    &disc,
                                    probe_done_now,
                                    false,
                                    self.cfg.max_nodes,
                                ) {
                                    pass_discovered += 1;
                                    new_candidates_this_cycle += 1;
                                }
                            }
                        } else if nodes.get(&outcome.key).is_some_and(|n| n.last_success == 0) {
                            newly_failed.push(outcome.key);
                        }
                    }
                }
            }
            let probe_done_now = unix_now();

            if !newly_failed.is_empty() || !newly_succeeded.is_empty() {
                let mut guard = self
                    .last_failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for key in newly_succeeded {
                    guard.remove(&key);
                }
                for key in newly_failed {
                    guard.insert(key, probe_done_now);
                }
            }

            info!(
                "crawl pass {} complete: {pass_reachable} reachable, +{pass_discovered} newly discovered (total={})",
                pass + 1,
                nodes.len()
            );

            if pass_discovered == 0 {
                break;
            }
        }

        if *shutdown.borrow() {
            return (**self.snap.load()).clone();
        }

        // 4. Prune dead nodes that have neither answered nor been gossiped recently.
        let finish_now = unix_now();
        let prune_cutoff = finish_now.saturating_sub(self.cfg.prune_after_secs);
        nodes.retain(|k, n| {
            n.last_success >= prune_cutoff
                || n.last_seen >= prune_cutoff
                || mn_endpoints.contains_key(k)
        });

        // 5. Persist node table to `crawler.redb` and prune expired geo cache entries.
        let total_discovered = nodes.len();
        let all_nodes: Vec<CrawledNode> = nodes.into_values().collect();
        if let Err(e) = self.store.save_nodes(&all_nodes) {
            warn!("failed saving crawled nodes to crawler.redb: {e}");
        }
        let geo_cutoff = finish_now.saturating_sub(GEO_RETENTION_SECS);
        if let Err(e) = self
            .store
            .prune_geo_older_than(geo_cutoff, MAX_GEO_CACHE_ENTRIES)
        {
            warn!("failed pruning stale geo cache entries: {e}");
        }

        // 6. Select recently reachable nodes and geolocate their unique IPs.
        let active_cutoff = finish_now.saturating_sub(self.cfg.stale_after_secs.max(3600));
        let reachable: Vec<CrawledNode> = all_nodes
            .into_iter()
            .filter(|n| n.last_success >= active_cutoff && n.last_success > 0)
            .collect();

        let geo_map = if self.cfg.skip_geo {
            HashMap::new()
        } else {
            let unique_ips: Vec<String> = reachable
                .iter()
                .filter(|n| n.net_type == "ipv4" || n.net_type == "ipv6")
                .map(|n| n.host.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            self.geo
                .resolve_batch(&unique_ips, &self.store, shutdown)
                .await
        };

        let snapshot = build_snapshot(
            total_discovered,
            &reachable,
            &geo_map,
            &mn_endpoints,
            finish_now,
        );
        self.snap.store(Arc::new(snapshot.clone()));
        info!(
            "published network snapshot: {} reachable ({} v4, {} v6, {} onion, {} MNs), {} countries, {} ASNs",
            snapshot.summary.total_reachable,
            snapshot.summary.ipv4_count,
            snapshot.summary.ipv6_count,
            snapshot.summary.onion_count,
            snapshot.summary.masternode_reachable,
            snapshot.summary.countries.len(),
            snapshot.summary.asns.len(),
        );
        snapshot
    }

    /// Runs crawl cycles continuously until `shutdown` transitions to `true`.
    pub async fn run_forever(&self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow_and_update() {
                break;
            }
            let _ = self.crawl_once(&shutdown).await;
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(self.cfg.crawl_interval) => {}
            }
        }
    }
}

async fn probe_node(
    node: CrawledNode,
    network: Network,
    timeout: Duration,
    addr_wait: Duration,
    onion: Option<OnionTransport>,
) -> ProbeOutcome {
    let mut cfg = PeerConfig::new(network);
    cfg.user_agent = format!("/firodata-crawler:{}/", env!("CARGO_PKG_VERSION"));
    cfg.timeout = timeout;
    cfg.min_peer_protocol_version = 0; // Record outdated nodes instead of rejecting them.
    cfg.send_addrv2 = true;
    cfg.relay = false;

    let started = Instant::now();
    let conn_res = if node.net_type == "onion" {
        let stream_res = match onion {
            Some(OnionTransport::Socks5(proxy)) => {
                socks5::connect_socks5(proxy, &node.host, node.port, timeout).await
            }
            Some(OnionTransport::Arti(arti)) => arti.connect(&node.host, node.port, timeout).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no Tor transport configured",
            )),
        };
        match stream_res {
            Ok(stream) => {
                let mut conn = PeerConnection::from_stream(stream, network, timeout);
                match conn
                    .handshake_outbound_with_receiver(&cfg, TimestampedNetAddr::empty())
                    .await
                {
                    Ok(_) => Ok(conn),
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e.to_string()),
        }
    } else if let Ok(ip) = node.host.parse::<IpAddr>() {
        PeerConnection::connect(SocketAddr::new(ip, node.port), &cfg)
            .await
            .map_err(|e| e.to_string())
    } else {
        Err("invalid IP address".into())
    };

    let mut conn = match conn_res {
        Ok(c) => c,
        Err(e) => {
            debug!("probe failed for {}: {e}", node.key);
            return ProbeOutcome {
                key: node.key,
                reachable: false,
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                start_height: 0,
                latency_ms: 0,
                discovered: Vec::new(),
            };
        }
    };

    let latency_ms = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    let (user_agent, protocol_version, services, start_height) =
        conn.peer_version().map_or_else(Default::default, |v| {
            (
                firodata_db::sanitize_peer_str(&v.user_agent, MAX_USER_AGENT_CHARS),
                v.version,
                v.services.0,
                v.start_height,
            )
        });

    // Firo Core 0.14.x ignores `sendaddrv2` received before `verack` (due to
    // `!pfrom->fSuccessfullyConnected`) and only sets `m_wants_addrv2 = true`
    // when `sendaddrv2` arrives *after* `verack`. Sending it post-handshake
    // ensures both Firo Core and spec-strict BIP155 peers reply with `addrv2`.
    let _ = conn.send(&NetworkMessage::SendAddrV2).await;

    // Pipeline `getaddr` immediately after handshake and collect up to 1,000 peers within `addr_wait`.
    let default_port = network.default_p2p_port();
    let mut discovered = Vec::new();
    let mut onion_discovered = 0usize;
    let mut non_matching_frames = 0usize;
    if conn.request_addr().await.is_ok() {
        let deadline = Instant::now() + addr_wait;
        while discovered.len() < 1_000 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            conn.set_timeout(remaining);
            match conn.recv().await {
                Ok(NetworkMessage::Addr(entries)) => {
                    let count = entries.len();
                    for e in entries {
                        let sock = e.addr.addr.to_socket_addr();
                        if sock.port() == default_port && is_routable_ip(sock.ip()) {
                            discovered.push(DiscoveredAddr {
                                host: sock.ip().to_string(),
                                port: sock.port(),
                                net_type: if sock.is_ipv4() { "ipv4" } else { "ipv6" },
                            });
                        }
                    }
                    if count > 5 {
                        break;
                    }
                }
                Ok(NetworkMessage::AddrV2(entries)) => {
                    let count = entries.len();
                    for e in entries {
                        if e.port != default_port {
                            continue;
                        }
                        match &e.addr {
                            AddrV2::Ipv4(ip) if is_routable_ip(IpAddr::V4(*ip)) => {
                                discovered.push(DiscoveredAddr {
                                    host: ip.to_string(),
                                    port: e.port,
                                    net_type: "ipv4",
                                });
                            }
                            AddrV2::Ipv6(ip) if is_routable_ip(IpAddr::V6(*ip)) => {
                                discovered.push(DiscoveredAddr {
                                    host: ip.to_string(),
                                    port: e.port,
                                    net_type: "ipv6",
                                });
                            }
                            AddrV2::TorV3(_) if onion_discovered < MAX_ONION_PER_PEER => {
                                if let Some(host) = e.addr.to_tor_v3_hostname() {
                                    discovered.push(DiscoveredAddr {
                                        host,
                                        port: e.port,
                                        net_type: "onion",
                                    });
                                    onion_discovered += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    if count > 5 {
                        break;
                    }
                }
                Ok(NetworkMessage::Ping(n)) => {
                    non_matching_frames += 1;
                    if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                        break;
                    }
                    let _ = conn.send(&NetworkMessage::Pong(n)).await;
                }
                Ok(_) => {
                    non_matching_frames += 1;
                    if non_matching_frames > MAX_NON_MATCHING_FRAMES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    ProbeOutcome {
        key: node.key,
        reachable: true,
        user_agent,
        protocol_version,
        services,
        start_height,
        latency_ms,
        discovered,
    }
}

fn clearnet_subnet_key(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>()
        .ok()
        .map(firodata_db::normalize_ip_subnet)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum EndpointGroup {
    Clearnet(IpAddr),
    OnionHost(String),
    TotalOnion,
}

fn insert_candidate(
    map: &mut HashMap<String, CrawledNode>,
    subnet_counts: &mut HashMap<EndpointGroup, usize>,
    addr: &DiscoveredAddr,
    now: u64,
    is_masternode: bool,
    max_nodes: usize,
) -> bool {
    let key = canonical_key(&addr.host, addr.port);
    if let Some(existing) = map.get_mut(&key) {
        existing.last_seen = now;
        if is_masternode {
            existing.is_masternode = true;
        }
        return false;
    }
    if map.len() >= max_nodes {
        return false;
    }
    if addr.net_type == "onion" {
        let max_onion = (max_nodes / 5).max(1);
        if subnet_counts
            .get(&EndpointGroup::TotalOnion)
            .copied()
            .unwrap_or(0)
            >= max_onion
        {
            return false;
        }
        let host_group = EndpointGroup::OnionHost(addr.host.clone());
        if subnet_counts.get(&host_group).copied().unwrap_or(0) >= MAX_ENDPOINTS_PER_SUBNET {
            return false;
        }
        *subnet_counts.entry(host_group).or_insert(0) += 1;
        *subnet_counts.entry(EndpointGroup::TotalOnion).or_insert(0) += 1;
    } else if (addr.net_type == "ipv4" || addr.net_type == "ipv6")
        && let Some(subnet) = clearnet_subnet_key(&addr.host)
    {
        let group = EndpointGroup::Clearnet(subnet);
        if !is_masternode
            && subnet_counts.get(&group).copied().unwrap_or(0) >= MAX_ENDPOINTS_PER_SUBNET
        {
            return false;
        }
        *subnet_counts.entry(group).or_insert(0) += 1;
    }
    map.insert(
        key.clone(),
        CrawledNode {
            key,
            host: addr.host.clone(),
            port: addr.port,
            net_type: addr.net_type.to_string(),
            user_agent: String::new(),
            protocol_version: 0,
            services: 0,
            start_height: 0,
            latency_ms: 0,
            is_masternode,
            first_seen: now,
            last_seen: now,
            last_success: 0,
        },
    );
    true
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use firo_rs::p2p::{AddrV2Entry, ServiceFlags};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn crawl_once_exits_promptly_on_shutdown_and_caps_onion_gossip() {
        // Part 1: A peer returning 200 TorV3 `.onion` entries in AddrV2 must be capped per peer.
        let gossip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gossip_addr = gossip_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = gossip_listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut replied_handshake = false;
            while let Ok(msg) = server.recv().await {
                match msg {
                    NetworkMessage::Version(mut v) => {
                        if !replied_handshake {
                            replied_handshake = true;
                            v.nonce = v.nonce.wrapping_add(1);
                            let _ = server.send(&NetworkMessage::Version(v)).await;
                            let _ = server.send(&NetworkMessage::Verack).await;
                        }
                    }
                    NetworkMessage::GetAddr => {
                        let entries: Vec<AddrV2Entry> = (0u16..200)
                            .map(|i| {
                                let mut pk = [0u8; 32];
                                pk[0] = (i >> 8) as u8;
                                pk[1] = (i & 0xff) as u8;
                                pk[31] = 1;
                                AddrV2Entry {
                                    timestamp: 1_750_000_000,
                                    services: ServiceFlags::NETWORK,
                                    addr: AddrV2::TorV3(pk),
                                    port: 8168,
                                }
                            })
                            .collect();
                        let _ = server.send(&NetworkMessage::AddrV2(entries)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let gossip_node = CrawledNode {
            key: canonical_key(&gossip_addr.ip().to_string(), gossip_addr.port()),
            host: gossip_addr.ip().to_string(),
            port: gossip_addr.port(),
            net_type: "ipv4".into(),
            user_agent: String::new(),
            protocol_version: 0,
            services: 0,
            start_height: 0,
            latency_ms: 0,
            is_masternode: false,
            first_seen: 1,
            last_seen: 1,
            last_success: 0,
        };
        let outcome = probe_node(
            gossip_node,
            Network::Regtest,
            Duration::from_secs(3),
            Duration::from_secs(2),
            None,
        )
        .await;
        assert!(outcome.reachable, "mock gossip peer should be reachable");
        let onion_count = outcome
            .discovered
            .iter()
            .filter(|d| d.net_type == "onion")
            .count();
        assert!(
            onion_count <= 64,
            "per-peer discovered .onion entries must be capped at 64, got {onion_count}"
        );

        // Part 2: `crawl_once` must exit promptly when `shutdown` flips during an in-flight slow probe.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let _stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = stall_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let now = unix_now();
        store
            .save_nodes(&[CrawledNode {
                key: canonical_key(&stall_addr.ip().to_string(), stall_addr.port()),
                host: stall_addr.ip().to_string(),
                port: stall_addr.port(),
                net_type: "ipv4".into(),
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                start_height: 0,
                latency_ms: 0,
                is_masternode: false,
                first_seen: now,
                last_seen: now,
                last_success: 0,
            }])
            .unwrap();

        let mut cfg = CrawlerConfig::for_network(Network::Regtest);
        cfg.probe_timeout = Duration::from_secs(10);
        cfg.skip_geo = true;
        let (crawler, _snap) = NetworkCrawler::new(cfg, store, None).unwrap();

        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(true);
        });

        tokio::time::timeout(Duration::from_secs(1), crawler.crawl_once(&rx))
            .await
            .expect("crawl_once must abort in-flight probes promptly on shutdown");
    }

    #[tokio::test]
    async fn onion_gossip_cannot_exhaust_max_nodes_and_filters_disabled_or_non_default_ports() {
        // 1. Per-host `.onion` port cap and total `.onion` table cap (`max_nodes / 5`).
        let mut nodes = HashMap::new();
        let mut subnet_counts = HashMap::new();
        let max_nodes = 25usize; // max_onion = 5
        let same_host = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
        let mut same_host_added = 0usize;
        for port in 8168u16..(8168 + 10) {
            if insert_candidate(
                &mut nodes,
                &mut subnet_counts,
                &DiscoveredAddr {
                    host: same_host.into(),
                    port,
                    net_type: "onion",
                },
                100,
                false,
                max_nodes,
            ) {
                same_host_added += 1;
            }
        }
        assert_eq!(
            same_host_added, MAX_ENDPOINTS_PER_SUBNET,
            "per-host .onion endpoints must cap at MAX_ENDPOINTS_PER_SUBNET"
        );

        let mut total_onion_added = same_host_added;
        for i in 0u8..30 {
            let host = format!("{:056x}.onion", i + 1);
            if insert_candidate(
                &mut nodes,
                &mut subnet_counts,
                &DiscoveredAddr {
                    host,
                    port: 8168,
                    net_type: "onion",
                },
                100,
                false,
                max_nodes,
            ) {
                total_onion_added += 1;
            }
        }
        assert_eq!(
            total_onion_added,
            max_nodes / 5,
            "total .onion residency must cap at max_nodes / 5"
        );
        // Clearnet peers must still be admitted into remaining capacity.
        assert!(
            insert_candidate(
                &mut nodes,
                &mut subnet_counts,
                &DiscoveredAddr {
                    host: "95.179.153.189".into(),
                    port: 8168,
                    net_type: "ipv4",
                },
                100,
                false,
                max_nodes,
            ),
            "clearnet discovery must not be blocked by .onion gossip cap"
        );

        // 2. When Tor probing is disabled (`onion = None`), `crawl_once` must skip gossiped
        //    `.onion` records completely, and when enabled it must skip non-default ports.
        let gossip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gossip_addr = gossip_listener.local_addr().unwrap();
        let default_port = Network::Regtest.default_p2p_port();
        tokio::spawn(async move {
            let (sock, _) = gossip_listener.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut replied = false;
            while let Ok(msg) = server.recv().await {
                match msg {
                    NetworkMessage::Version(mut v) => {
                        if !replied {
                            replied = true;
                            v.nonce = v.nonce.wrapping_add(1);
                            let _ = server.send(&NetworkMessage::Version(v)).await;
                            let _ = server.send(&NetworkMessage::Verack).await;
                        }
                    }
                    NetworkMessage::GetAddr => {
                        let entries = vec![
                            AddrV2Entry {
                                timestamp: 1_750_000_000,
                                services: ServiceFlags::NETWORK,
                                addr: AddrV2::TorV3([0x11; 32]),
                                port: default_port,
                            },
                            AddrV2Entry {
                                timestamp: 1_750_000_000,
                                services: ServiceFlags::NETWORK,
                                addr: AddrV2::TorV3([0x22; 32]),
                                port: default_port.wrapping_add(1),
                            },
                        ];
                        let _ = server.send(&NetworkMessage::AddrV2(entries)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let now = unix_now();
        store
            .save_nodes(&[CrawledNode {
                key: canonical_key(&gossip_addr.ip().to_string(), gossip_addr.port()),
                host: gossip_addr.ip().to_string(),
                port: gossip_addr.port(),
                net_type: "ipv4".into(),
                user_agent: String::new(),
                protocol_version: 0,
                services: 0,
                start_height: 0,
                latency_ms: 0,
                is_masternode: false,
                first_seen: now,
                last_seen: now,
                last_success: 0,
            }])
            .unwrap();

        let mut cfg = CrawlerConfig::for_network(Network::Regtest);
        cfg.probe_timeout = Duration::from_secs(3);
        cfg.addr_wait = Duration::from_secs(2);
        cfg.max_passes = 1;
        cfg.skip_geo = true;
        let (crawler, _snap) = NetworkCrawler::new(cfg, Arc::clone(&store), None).unwrap();
        let (_tx, rx) = watch::channel(false);
        let _ = crawler.crawl_once(&rx).await;

        let persisted = store.load_nodes().unwrap();
        assert!(
            persisted.iter().all(|n| n.net_type != "onion"),
            "gossiped .onion addresses must not be admitted when Tor probing is disabled"
        );
    }

    #[test]
    fn hydrate_snapshot_from_store_uses_mmdb_and_respects_skip_geo() {
        use crate::geo::test_mmdb::{
            build_single_record_mmdb, mmdb_double, mmdb_map, mmdb_str, mmdb_u32,
        };
        use firodata_db::GeoRecord;

        let dir = tempdir().unwrap();
        let store = Arc::new(CrawlerStore::open(dir.path()).unwrap());
        let now = unix_now();
        store
            .save_nodes(&[CrawledNode {
                key: "95.179.153.189:8168".into(),
                host: "95.179.153.189".into(),
                port: 8168,
                net_type: "ipv4".into(),
                user_agent: "/Firo:0.14.14/".into(),
                protocol_version: 90032,
                services: 1,
                start_height: 1_000_000,
                latency_ms: 42,
                is_masternode: false,
                first_seen: now,
                last_seen: now,
                last_success: now,
            }])
            .unwrap();

        let city_record = mmdb_map(&[
            (
                "country",
                mmdb_map(&[
                    ("iso_code", mmdb_str("DE")),
                    ("names", mmdb_map(&[("en", mmdb_str("Germany"))])),
                ]),
            ),
            (
                "city",
                mmdb_map(&[("names", mmdb_map(&[("en", mmdb_str("Frankfurt"))]))]),
            ),
            (
                "location",
                mmdb_map(&[
                    ("latitude", mmdb_double(50.1109)),
                    ("longitude", mmdb_double(8.6821)),
                ]),
            ),
        ]);
        let asn_record = mmdb_map(&[
            ("autonomous_system_number", mmdb_u32(20473)),
            ("autonomous_system_organization", mmdb_str("Vultr")),
        ]);
        let city_path = dir.path().join("city.mmdb");
        let asn_path = dir.path().join("asn.mmdb");
        std::fs::write(
            &city_path,
            build_single_record_mmdb("GeoIP2-City", &city_record),
        )
        .unwrap();
        std::fs::write(
            &asn_path,
            build_single_record_mmdb("GeoLite2-ASN", &asn_record),
        )
        .unwrap();

        let mut mmdb_cfg = CrawlerConfig::for_network(Network::Mainnet);
        mmdb_cfg.geo_city_mmdb = Some(city_path);
        mmdb_cfg.geo_asn_mmdb = Some(asn_path);
        let (_crawler, snap) = NetworkCrawler::new(mmdb_cfg, Arc::clone(&store), None).unwrap();
        let hydrated = snap.load();
        assert_eq!(hydrated.nodes[0].country_code, "DE");
        assert_eq!(hydrated.nodes[0].country_name, "Germany");
        assert_eq!(hydrated.nodes[0].city, "Frankfurt");
        assert_eq!(hydrated.nodes[0].asn, "AS20473 Vultr");
        assert_eq!(hydrated.summary.countries.len(), 1);
        assert_eq!(hydrated.summary.asns.len(), 1);

        // When `skip_geo = true`, startup hydration must omit cached `geo_cache` entries too.
        store
            .put_geo_batch(&[(
                "95.179.153.189".into(),
                GeoRecord {
                    country_code: "US".into(),
                    country_name: "United States".into(),
                    city: "New York".into(),
                    lat: 40.7,
                    lon: -74.0,
                    asn: "AS64512 Example".into(),
                    fetched_at: now,
                },
            )])
            .unwrap();
        let mut skip_cfg = CrawlerConfig::for_network(Network::Mainnet);
        skip_cfg.skip_geo = true;
        let (_crawler2, snap2) = NetworkCrawler::new(skip_cfg, Arc::clone(&store), None).unwrap();
        let hydrated2 = snap2.load();
        assert_eq!(hydrated2.nodes[0].country_code, "");
        assert_eq!(hydrated2.summary.countries.len(), 0);
    }

    #[tokio::test]
    async fn probe_node_sanitizes_user_agent_enforces_clearnet_default_port_and_caps_getaddr_frames()
     {
        use std::net::Ipv4Addr;

        use firo_rs::p2p::{AddrV2Entry, ServiceFlags};
        use tokio::net::TcpListener;

        let default_port = Network::Regtest.default_p2p_port();

        // Part 1: user_agent control characters/length sanitization + clearnet default-port filter.
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener1.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut replied = false;
            while let Ok(msg) = server.recv().await {
                match msg {
                    NetworkMessage::Version(mut v) => {
                        if !replied {
                            replied = true;
                            v.nonce = v.nonce.wrapping_add(1);
                            v.user_agent = format!("\x00/Firo:\r\nEvil\x1f/{}", "a".repeat(200));
                            let _ = server.send(&NetworkMessage::Version(v)).await;
                            let _ = server.send(&NetworkMessage::Verack).await;
                        }
                    }
                    NetworkMessage::GetAddr => {
                        let entries = vec![
                            AddrV2Entry {
                                timestamp: 1_750_000_000,
                                services: ServiceFlags::NETWORK,
                                addr: AddrV2::Ipv4(Ipv4Addr::new(95, 179, 153, 189)),
                                port: default_port,
                            },
                            AddrV2Entry {
                                timestamp: 1_750_000_000,
                                services: ServiceFlags::NETWORK,
                                addr: AddrV2::Ipv4(Ipv4Addr::new(95, 179, 153, 190)),
                                port: default_port.wrapping_add(1),
                            },
                        ];
                        let _ = server.send(&NetworkMessage::AddrV2(entries)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });

        let node1 = CrawledNode {
            key: canonical_key(&addr1.ip().to_string(), addr1.port()),
            host: addr1.ip().to_string(),
            port: addr1.port(),
            net_type: "ipv4".into(),
            user_agent: String::new(),
            protocol_version: 0,
            services: 0,
            start_height: 0,
            latency_ms: 0,
            is_masternode: false,
            first_seen: 0,
            last_seen: 0,
            last_success: 0,
        };
        let outcome1 = probe_node(
            node1,
            Network::Regtest,
            Duration::from_secs(3),
            Duration::from_secs(2),
            None,
        )
        .await;
        assert!(outcome1.reachable);
        assert!(
            !outcome1.user_agent.chars().any(char::is_control),
            "user_agent must strip control characters: {:?}",
            outcome1.user_agent
        );
        assert!(outcome1.user_agent.chars().count() <= MAX_USER_AGENT_CHARS);
        assert_eq!(
            outcome1.discovered.len(),
            1,
            "non-default clearnet gossip port must be filtered out: {:?}",
            outcome1.discovered
        );
        assert_eq!(outcome1.discovered[0].host, "95.179.153.189");
        assert_eq!(outcome1.discovered[0].port, default_port);

        // Part 2: flooding > MAX_NON_MATCHING_FRAMES Ping frames aborts getaddr loop promptly.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let mut server =
                PeerConnection::from_stream(sock, Network::Regtest, Duration::from_secs(5));
            let mut replied = false;
            while let Ok(msg) = server.recv().await {
                match msg {
                    NetworkMessage::Version(mut v) => {
                        if !replied {
                            replied = true;
                            v.nonce = v.nonce.wrapping_add(2);
                            let _ = server.send(&NetworkMessage::Version(v)).await;
                            let _ = server.send(&NetworkMessage::Verack).await;
                        }
                    }
                    NetworkMessage::GetAddr => {
                        for n in 0u64..400 {
                            if server.send(&NetworkMessage::Ping(n)).await.is_err() {
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        break;
                    }
                    _ => {}
                }
            }
        });
        let node2 = CrawledNode {
            key: canonical_key(&addr2.ip().to_string(), addr2.port()),
            host: addr2.ip().to_string(),
            port: addr2.port(),
            net_type: "ipv4".into(),
            user_agent: String::new(),
            protocol_version: 0,
            services: 0,
            start_height: 0,
            latency_ms: 0,
            is_masternode: false,
            first_seen: 0,
            last_seen: 0,
            last_success: 0,
        };
        let outcome2 = tokio::time::timeout(
            Duration::from_secs(2),
            probe_node(
                node2,
                Network::Regtest,
                Duration::from_secs(3),
                Duration::from_secs(10),
                None,
            ),
        )
        .await
        .expect("probe_node must abort getaddr loop promptly on non-matching frame flood");
        assert!(outcome2.reachable);
    }
}
