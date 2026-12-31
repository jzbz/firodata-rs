//! Multi-peer P2P discovery, connection helper, and peer scoring.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use firo_rs::Network;
use firo_rs::p2p::{PeerConfig, PeerConnection, ServiceFlags};
use tokio::net::lookup_host;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::error::{Result, SyncError};

/// Metadata about a connected sync peer.
#[derive(Debug, Clone)]
pub struct ConnectedPeerInfo {
    /// Socket address of the remote node.
    pub addr: SocketAddr,
    /// Remote user agent string.
    pub user_agent: String,
    /// Negotiated protocol version.
    pub protocol_version: i32,
    /// Remote service flags.
    pub services: ServiceFlags,
    /// Peer's advertised start height.
    pub start_height: i32,
    /// Whether the peer supports BIP155 `addrv2`.
    pub supports_addrv2: bool,
}

impl ConnectedPeerInfo {
    /// Returns `true` if this peer advertises `NODE_BLOOM` (required before sending `mempool`).
    #[inline]
    pub const fn supports_bloom(&self) -> bool {
        self.services.contains(ServiceFlags::BLOOM)
    }

    /// Returns `true` if this peer advertises `NODE_NETWORK` (capable of serving historical blocks).
    #[inline]
    pub const fn is_full_node(&self) -> bool {
        self.services.contains(ServiceFlags::NETWORK)
    }
}

/// Resolves candidate P2P socket addresses from explicit `seed_peers` plus the network's DNS seeds.
pub async fn discover_candidates(
    network: Network,
    explicit_peers: &[SocketAddr],
    limit: usize,
) -> Vec<SocketAddr> {
    let (_tx, rx) = watch::channel(false);
    discover_candidates_with_shutdown(network, explicit_peers, limit, &rx).await
}

/// Resolves candidate P2P socket addresses, aborting in-flight DNS lookups immediately if
/// `shutdown` transitions to `true`.
pub async fn discover_candidates_with_shutdown(
    network: Network,
    explicit_peers: &[SocketAddr],
    limit: usize,
    shutdown: &watch::Receiver<bool>,
) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut stop_rx = shutdown.clone();

    for &addr in explicit_peers {
        if seen.insert(addr) {
            out.push(addr);
        }
    }

    let port = network.default_p2p_port();
    for seed in network.dns_seeds() {
        if out.len() >= limit || *stop_rx.borrow_and_update() {
            break;
        }
        let target = format!("{seed}:{port}");
        let lookup_res = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut stop_rx) => break,
            res = tokio::time::timeout(Duration::from_secs(4), lookup_host(&target)) => res,
        };
        match lookup_res {
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    if seen.insert(addr) {
                        out.push(addr);
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(Err(e)) => debug!("DNS seed {seed} lookup failed: {e}"),
            Err(_) => debug!("DNS seed {seed} lookup timed out"),
        }
    }

    info!("discovered {} candidate P2P peers for {network}", out.len());
    out
}

/// Builds a sync-oriented [`PeerConfig`] for `network` with transaction relay and
/// `sendheaders` enabled (suitable for live mempool/tip streaming).
pub fn sync_peer_config(network: Network, start_height: u32, timeout: Duration) -> PeerConfig {
    let mut cfg = PeerConfig::new(network);
    cfg.user_agent = format!("/firodata:{}/", env!("CARGO_PKG_VERSION"));
    cfg.start_height = start_height as i32;
    cfg.relay = true;
    cfg.send_addrv2 = true;
    cfg.send_headers = true;
    cfg.timeout = timeout;
    cfg
}

/// Builds a bulk-sync [`PeerConfig`] for header and block downloads (`relay = false`,
/// `send_headers = false`) so peers do not push unsolicited mempool `inv` or
/// `sendheaders` tip announcements mid-IBD.
pub fn bulk_sync_peer_config(network: Network, start_height: u32, timeout: Duration) -> PeerConfig {
    let mut cfg = PeerConfig::new(network);
    cfg.user_agent = format!("/firodata:{}/", env!("CARGO_PKG_VERSION"));
    cfg.start_height = start_height as i32;
    cfg.relay = false;
    cfg.send_addrv2 = true;
    cfg.send_headers = false;
    cfg.timeout = timeout;
    cfg
}

/// Connects to a single candidate full-node peer using `cfg` and returns
/// `(PeerConnection, ConnectedPeerInfo)`.
pub async fn connect_peer_with_config(
    addr: SocketAddr,
    cfg: &PeerConfig,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let conn = PeerConnection::connect(addr, cfg).await?;
    let v = conn
        .peer_version()
        .ok_or_else(|| SyncError::Protocol("missing peer version after handshake".into()))?;
    let info = ConnectedPeerInfo {
        addr,
        user_agent: v.user_agent.clone(),
        protocol_version: v.version,
        services: v.services,
        start_height: v.start_height,
        supports_addrv2: conn.peer_supports_addrv2(),
    };
    Ok((conn, info))
}

/// Connects to a single candidate full-node peer and returns `(PeerConnection, ConnectedPeerInfo)`.
pub async fn connect_peer(
    addr: SocketAddr,
    network: Network,
    start_height: u32,
    timeout: Duration,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let cfg = sync_peer_config(network, start_height, timeout);
    connect_peer_with_config(addr, &cfg).await
}

/// Connects to the best available full-node peer from `candidates` (requiring `NODE_NETWORK`).
pub async fn connect_best_full_node(
    candidates: &[SocketAddr],
    network: Network,
    start_height: u32,
    timeout: Duration,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let (_tx, rx) = watch::channel(false);
    connect_best_full_node_with_shutdown(candidates, network, start_height, timeout, &rx).await
}

/// Connects to the best available full-node peer from `candidates` using `cfg`, cancelling
/// promptly if `shutdown` transitions to `true`.
pub async fn connect_best_full_node_with_config_and_shutdown(
    candidates: &[SocketAddr],
    cfg: &PeerConfig,
    shutdown: &watch::Receiver<bool>,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let mut dial_cfg = cfg.clone();
    dial_cfg.timeout = cfg.timeout.min(Duration::from_secs(5));
    let mut stop_rx = shutdown.clone();
    for &addr in candidates {
        if *stop_rx.borrow_and_update() {
            return Err(SyncError::Shutdown);
        }
        let conn_res = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut stop_rx) => return Err(SyncError::Shutdown),
            res = connect_peer_with_config(addr, &dial_cfg) => res,
        };
        match conn_res {
            Ok((conn, info)) if info.is_full_node() => {
                info!(
                    "connected sync peer {addr} ({}, height={}, services=0x{:x})",
                    info.user_agent, info.start_height, info.services.0
                );
                return Ok((conn, info));
            }
            Ok((_, info)) => {
                debug!(
                    "skipping non-full peer {addr} (services=0x{:x})",
                    info.services.0
                );
            }
            Err(e) => {
                warn!("failed connecting to peer {addr}: {e}");
            }
        }
    }
    Err(SyncError::NoPeers)
}

/// Connects to the best available full-node peer from `candidates`, cancelling promptly if
/// `shutdown` transitions to `true`.
pub async fn connect_best_full_node_with_shutdown(
    candidates: &[SocketAddr],
    network: Network,
    start_height: u32,
    timeout: Duration,
    shutdown: &watch::Receiver<bool>,
) -> Result<(PeerConnection, ConnectedPeerInfo)> {
    let cfg = sync_peer_config(network, start_height, timeout);
    connect_best_full_node_with_config_and_shutdown(candidates, &cfg, shutdown).await
}
