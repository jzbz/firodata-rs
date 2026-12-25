//! Immutable point-in-time network map snapshot published via `ArcSwap`
//! (modeled on `map.dcr.pw`, extended with Firo Masternode correlation).

use std::collections::HashMap;

use firodata_db::{CrawledNode, GeoRecord};
use serde::Serialize;

/// Ranked breakdown row for Top Countries, Top Networks (ASNs), and User Agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RankedCount {
    /// Display label (country name, ASN string, or user agent).
    pub value: String,
    /// Optional ISO country code for country rankings.
    pub code: Option<String>,
    /// Number of reachable nodes matching this label.
    pub count: usize,
    /// Percentage of total reachable nodes (0..=100).
    pub abs_percent: u8,
    /// Percentage relative to the #1 item for proportional progress bars (0..=100).
    pub rel_percent: u8,
}

/// Complete reachable node entry rendered on `/map`, `/map/nodes`, and `/map/node/:key`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NetworkNode {
    /// Canonical endpoint key (`1.2.3.4:8168`, `[2001:db8::1]:8168`, `xxx.onion:8168`).
    pub key: String,
    /// Host or IP string.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Network class (`ipv4`, `ipv6`, `onion`, `i2p`).
    pub net_type: String,
    /// Advertised user-agent string.
    pub user_agent: String,
    /// Negotiated P2P protocol version.
    pub protocol_version: i32,
    /// Advertised service flags bitmask.
    pub services: u64,
    /// Last reported chain height.
    pub start_height: i32,
    /// Measured handshake RTT in milliseconds.
    pub latency_ms: u32,
    /// Whether this node is in the verified Deterministic Masternode List.
    pub is_masternode: bool,
    /// Whether the masternode is active/valid (false if PoSe-banned or not an MN).
    pub mn_valid: bool,
    /// Country code (`US`, `DE`, …) if geolocated.
    pub country_code: String,
    /// Country name if geolocated.
    pub country_name: String,
    /// City name if geolocated.
    pub city: String,
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Autonomous System string.
    pub asn: String,
    /// First seen Unix timestamp.
    pub first_seen: u64,
    /// Last seen Unix timestamp.
    pub last_seen: u64,
    /// Last successful probe Unix timestamp.
    pub last_success: u64,
}

/// Aggregated counters and rankings for the network map header and panels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkSummary {
    /// Total currently reachable P2P nodes.
    pub total_reachable: usize,
    /// Total discovered endpoints tracked in the crawler map.
    pub total_discovered: usize,
    /// Reachable IPv4 nodes.
    pub ipv4_count: usize,
    /// Reachable IPv6 nodes.
    pub ipv6_count: usize,
    /// Reachable Tor `.onion` nodes.
    pub onion_count: usize,
    /// Reachable nodes that are registered Firo Masternodes.
    pub masternode_reachable: usize,
    /// Total Masternodes in the verified deterministic list (if synced).
    pub masternode_total: usize,
    /// Ranked country breakdown (descending by count).
    pub countries: Vec<RankedCount>,
    /// Ranked ASN/ISP breakdown (descending by count).
    pub asns: Vec<RankedCount>,
    /// Ranked User-Agent breakdown (descending by count).
    pub user_agents: Vec<RankedCount>,
    /// Unix timestamp (seconds) when this snapshot was published.
    pub updated_at: u64,
}

/// Atomic snapshot served lock-free to web and API handlers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkSnapshot {
    /// Summary counters and rankings.
    pub summary: NetworkSummary,
    /// Reachable nodes sorted stably by `key`.
    pub nodes: Vec<NetworkNode>,
}

/// Builds a fresh [`NetworkSnapshot`] from reachable crawled nodes, geolocation records,
/// and verified masternode endpoint statuses (`endpoint_key -> is_valid`).
pub fn build_snapshot<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    all_discovered: usize,
    reachable: &[CrawledNode],
    geo_map: &HashMap<String, GeoRecord, S1>,
    mn_endpoints: &HashMap<String, bool, S2>,
    updated_at: u64,
) -> NetworkSnapshot {
    let mut nodes: Vec<NetworkNode> = Vec::with_capacity(reachable.len());
    let mut ipv4_count = 0usize;
    let mut ipv6_count = 0usize;
    let mut onion_count = 0usize;
    let mut masternode_reachable = 0usize;

    let mut country_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut asn_counts: HashMap<String, usize> = HashMap::new();
    let mut ua_counts: HashMap<String, usize> = HashMap::new();

    for n in reachable {
        match n.net_type.as_str() {
            "ipv4" => ipv4_count += 1,
            "ipv6" => ipv6_count += 1,
            "onion" => onion_count += 1,
            _ => {}
        }
        let mn_entry = mn_endpoints.get(&n.key).copied();
        let is_mn = n.is_masternode || mn_entry.is_some();
        let mn_valid = mn_entry.unwrap_or(false);
        if is_mn {
            masternode_reachable += 1;
        }

        let geo = geo_map.get(&n.host);
        let country_code = geo.map_or_default(|g| g.country_code.clone());
        let country_name = geo.map_or_default(|g| g.country_name.clone());
        let city = geo.map_or_default(|g| g.city.clone());
        let lat = geo.map_or(0.0, |g| g.lat);
        let lon = geo.map_or(0.0, |g| g.lon);
        let asn = geo.map_or_default(|g| g.asn.clone());

        if !country_name.is_empty() {
            *country_counts
                .entry((country_name.clone(), country_code.clone()))
                .or_insert(0) += 1;
        }
        if !asn.is_empty() {
            *asn_counts.entry(asn.clone()).or_insert(0) += 1;
        }
        let clean_ua = firodata_db::sanitize_peer_str(&n.user_agent, 128);
        let ua_label = if clean_ua.is_empty() {
            "Unknown".to_string()
        } else {
            clean_ua.clone()
        };
        *ua_counts.entry(ua_label).or_insert(0) += 1;

        nodes.push(NetworkNode {
            key: n.key.clone(),
            host: n.host.clone(),
            port: n.port,
            net_type: n.net_type.clone(),
            user_agent: clean_ua,
            protocol_version: n.protocol_version,
            services: n.services,
            start_height: n.start_height,
            latency_ms: n.latency_ms,
            is_masternode: is_mn,
            mn_valid,
            country_code,
            country_name,
            city,
            lat,
            lon,
            asn,
            first_seen: n.first_seen,
            last_seen: n.last_seen,
            last_success: n.last_success,
        });
    }

    nodes.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    let total = nodes.len();

    let countries = rank_pairs(
        country_counts
            .into_iter()
            .map(|((name, code), c)| (name, Some(code), c))
            .collect(),
        total,
    );
    let asns = rank_pairs(
        asn_counts.into_iter().map(|(k, c)| (k, None, c)).collect(),
        total,
    );
    let user_agents = rank_pairs(
        ua_counts.into_iter().map(|(k, c)| (k, None, c)).collect(),
        total,
    );

    NetworkSnapshot {
        summary: NetworkSummary {
            total_reachable: total,
            total_discovered: all_discovered,
            ipv4_count,
            ipv6_count,
            onion_count,
            masternode_reachable,
            masternode_total: mn_endpoints.len(),
            countries,
            asns,
            user_agents,
            updated_at,
        },
        nodes,
    }
}

fn rank_pairs(mut items: Vec<(String, Option<String>, usize)>, total: usize) -> Vec<RankedCount> {
    items.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let top = items.first().map_or(0, |x| x.2);
    items
        .into_iter()
        .map(|(value, code, count)| RankedCount {
            value,
            code,
            count,
            abs_percent: pct(count, total),
            rel_percent: pct(count, top),
        })
        .collect()
}

fn pct(a: usize, b: usize) -> u8 {
    a.saturating_mul(100)
        .checked_div(b)
        .map_or(0, |v| v.min(100) as u8)
}
