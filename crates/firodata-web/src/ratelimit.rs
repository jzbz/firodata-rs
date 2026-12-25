//! Lightweight, bounded per-IP token-bucket rate limiter middleware for Axum.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use axum::middleware::Next;

/// Maximum distinct client buckets tracked in memory.
const MAX_TRACKED_IPS: usize = 32_768;

/// Idle duration after which a bucket is eligible for pruning.
const STALE_BUCKET_SECS: u64 = 120;

/// Minimum interval between full-table stale-bucket pruning sweeps.
const PRUNE_INTERVAL_SECS: u64 = 10;

/// Rate-limit configuration for HTTP, API, and broadcast endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Sustained requests/second for standard HTML & static routes.
    pub web_rps: f64,
    /// Burst capacity for standard routes.
    pub web_burst: f64,
    /// Sustained requests/second for `/api/v1/*`.
    pub api_rps: f64,
    /// Burst capacity for API routes.
    pub api_burst: f64,
    /// Sustained requests/second for `/download/*` CSV exports.
    pub download_rps: f64,
    /// Burst capacity for `/download/*` CSV exports.
    pub download_burst: f64,
    /// Maximum concurrent `/download/*` CSV exports across all clients.
    pub max_concurrent_downloads: usize,
    /// Sustained requests/second for `POST /api/v1/tools/broadcast`.
    pub broadcast_rps: f64,
    /// Burst capacity for broadcast requests.
    pub broadcast_burst: f64,
    /// Sustained requests/second for `POST /api/v1/tools/decode` and `verify-message`.
    pub tools_rps: f64,
    /// Burst capacity for `POST /api/v1/tools/decode` and `verify-message`.
    pub tools_burst: f64,
    /// Maximum concurrent `POST /api/v1/tools/decode` operations across all clients.
    pub max_concurrent_decodes: usize,
    /// Whether to trust reverse-proxy-overwritten `X-Real-IP` headers (e.g. from Caddy/Nginx).
    pub trust_proxy: bool,
    /// Maximum concurrent active `/ws` WebSocket connections.
    pub max_ws_connections: usize,
    /// Maximum concurrent active `/ws` WebSocket connections per client IP (or IPv6 `/64`).
    pub max_ws_per_ip: usize,
    /// Per-frame write timeout for `/ws` WebSocket sends.
    pub ws_send_timeout: Duration,
    /// Interval between server-initiated WebSocket `Ping` keepalive frames on `/ws`.
    pub ws_ping_interval: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            web_rps: 25.0,
            web_burst: 80.0,
            api_rps: 10.0,
            api_burst: 30.0,
            download_rps: 0.5,
            download_burst: 2.0,
            max_concurrent_downloads: 4,
            broadcast_rps: 0.5,
            broadcast_burst: 3.0,
            tools_rps: 2.0,
            tools_burst: 6.0,
            max_concurrent_decodes: 4,
            trust_proxy: false,
            max_ws_connections: 1_024,
            max_ws_per_ip: 16,
            ws_send_timeout: Duration::from_secs(10),
            ws_ping_interval: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    seq: u64,
}

struct BucketTable {
    buckets: HashMap<(IpAddr, u8), Bucket>,
    order: VecDeque<((IpAddr, u8), u64)>,
    next_seq: u64,
    last_prune: Instant,
}

impl BucketTable {
    fn compact_order(&mut self) {
        let buckets = &self.buckets;
        self.order
            .retain(|&(k, s)| buckets.get(&k).is_some_and(|b| b.seq == s));
    }

    fn evict_lru(&mut self) {
        while let Some((old_key, old_seq)) = self.order.pop_front() {
            if self.buckets.get(&old_key).is_some_and(|b| b.seq == old_seq) {
                self.buckets.remove(&old_key);
                return;
            }
        }
        if let Some(stalest_key) = self
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_refill)
            .map(|(k, _)| *k)
        {
            self.buckets.remove(&stalest_key);
        }
    }
}

/// Shared per-IP token-bucket limiter state.
#[derive(Clone)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    table: Arc<Mutex<BucketTable>>,
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`].
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            table: Arc::new(Mutex::new(BucketTable {
                buckets: HashMap::new(),
                order: VecDeque::new(),
                next_seq: 0,
                last_prune: Instant::now(),
            })),
        }
    }

    fn allow(&self, ip: IpAddr, tier: u8, rps: f64, burst: f64) -> bool {
        let Ok(mut table_guard) = self.table.lock() else {
            return true;
        };
        let table = &mut *table_guard;
        let now = Instant::now();
        let key = (normalize_ip(ip), tier);

        if table.buckets.len() >= MAX_TRACKED_IPS
            && now.duration_since(table.last_prune).as_secs() >= PRUNE_INTERVAL_SECS
        {
            table
                .buckets
                .retain(|_, b| now.duration_since(b.last_refill).as_secs() < STALE_BUCKET_SECS);
            table.compact_order();
            table.last_prune = now;
        }

        if let Some(entry) = table.buckets.get_mut(&key) {
            let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * rps).min(burst);
            entry.last_refill = now;
            let allowed = if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                true
            } else {
                false
            };
            table.next_seq = table.next_seq.wrapping_add(1);
            let seq = table.next_seq;
            entry.seq = seq;
            table.order.push_back((key, seq));
            if table.order.len() > MAX_TRACKED_IPS * 2 {
                table.compact_order();
            }
            return allowed;
        }

        while table.buckets.len() >= MAX_TRACKED_IPS {
            table.evict_lru();
        }

        table.next_seq = table.next_seq.wrapping_add(1);
        let seq = table.next_seq;
        let mut bucket = Bucket {
            tokens: burst,
            last_refill: now,
            seq,
        };
        let allowed = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        };
        table.buckets.insert(key, bucket);
        table.order.push_back((key, seq));
        allowed
    }

    fn client_ip(&self, req: &Request<Body>) -> IpAddr {
        client_ip_from_parts(
            req.headers(),
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0),
            self.cfg.trust_proxy,
        )
    }
}

/// Extracts the client IP from request headers and TCP peer address.
///
/// When `trust_proxy` is enabled, only `X-Real-IP` (which reverse proxies such as Caddy
/// and Nginx overwrite from the actual peer socket) is trusted; client-spoofable
/// `X-Forwarded-For` leftmost entries are never used as a fallback.
pub(crate) fn client_ip_from_parts(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_proxy: bool,
) -> IpAddr {
    if trust_proxy
        && let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer_addr.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |sa| sa.ip())
}

/// Axum middleware enforcing tiered per-IP token-bucket rate limits.
pub async fn rate_limit_middleware(
    axum::extract::State(limiter): axum::extract::State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let path = req.uri().path();
    let ip = limiter.client_ip(&req);

    let (tier, rps, burst) = if path == "/api/v1/tools/broadcast" {
        (2u8, limiter.cfg.broadcast_rps, limiter.cfg.broadcast_burst)
    } else if path == "/api/v1/tools/decode" || path == "/api/v1/tools/verify-message" {
        (4u8, limiter.cfg.tools_rps, limiter.cfg.tools_burst)
    } else if path.starts_with("/download/") {
        (3u8, limiter.cfg.download_rps, limiter.cfg.download_burst)
    } else if path.starts_with("/api/") {
        (1u8, limiter.cfg.api_rps, limiter.cfg.api_burst)
    } else {
        (0u8, limiter.cfg.web_rps, limiter.cfg.web_burst)
    };

    if !limiter.allow(ip, tier, rps, burst) {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, HeaderValue::from_static("2"))
            .body(Body::from("rate limit exceeded"))
            .expect("valid 429 response");
    }

    next.run(req).await
}

/// Collapses IPv6 clients to their `/64` subnet prefix and unwraps IPv4-mapped IPv6
/// addresses so a single IPv6 allocation cannot create unbounded rate-limit buckets.
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    firodata_db::normalize_ip_subnet(ip)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn rate_limiter_bounds_tracked_buckets_and_groups_ipv6_slash_64() {
        let limiter = RateLimiter::new(RateLimitConfig::default());
        for i in 0..MAX_TRACKED_IPS {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(limiter.allow(ip, 0, 25.0, 80.0));
        }
        // Touch IP #1 so it becomes most-recently-used before overflow eviction.
        let ip1 = IpAddr::V4(Ipv4Addr::from(1u32));
        let ip2 = IpAddr::V4(Ipv4Addr::from(2u32));
        assert!(limiter.allow(ip1, 0, 25.0, 80.0));

        // Further distinct IPs must be admitted by evicting the stalest buckets without growing the map.
        for i in MAX_TRACKED_IPS..(MAX_TRACKED_IPS + 256) {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32) + 1));
            assert!(
                limiter.allow(ip, 0, 25.0, 80.0),
                "new client at table ceiling must be admitted via LRU eviction"
            );
        }
        let guard = limiter.table.lock().unwrap();
        assert_eq!(
            guard.buckets.len(),
            MAX_TRACKED_IPS,
            "rate limiter must remain bounded at MAX_TRACKED_IPS ({MAX_TRACKED_IPS})"
        );
        assert!(
            guard.buckets.contains_key(&(ip1, 0)),
            "recently refreshed IP #1 must be retained"
        );
        assert!(
            !guard.buckets.contains_key(&(ip2, 0)),
            "least-recently-used IP #2 must be evicted"
        );
        drop(guard);

        let v6_limiter = RateLimiter::new(RateLimitConfig {
            web_rps: 0.0,
            web_burst: 1.0,
            ..RateLimitConfig::default()
        });
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 2));
        assert!(v6_limiter.allow(a, 0, 0.0, 1.0));
        assert!(
            !v6_limiter.allow(b, 0, 0.0, 1.0),
            "hosts in the same IPv6 /64 should share one rate-limit bucket"
        );
    }

    #[test]
    fn client_ip_from_parts_trusts_only_x_real_ip_not_x_forwarded_for() {
        let peer = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            44321,
        ));
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 198.51.100.7"),
        );

        // X-Forwarded-For alone must never override peer IP even when trust_proxy=true.
        assert_eq!(
            client_ip_from_parts(&headers, peer, true),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );

        // X-Real-IP is honored only when trust_proxy=true.
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.42"));
        assert_eq!(
            client_ip_from_parts(&headers, peer, true),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert_eq!(
            client_ip_from_parts(&headers, peer, false),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }
}
