//! Background FIRO/USD and FIRO/BTC exchange-rate oracle with lock-free `ArcSwap`
//! caching, per-source backoff, and UI formatting helpers.

pub mod aggregate;
pub mod sources;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use firodata_sync::LiveEvent;
use reqwest::Client;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use aggregate::{
    ApiPriceResponse, MarketPair, PairQuote, PriceAggregator, PricePairs, PriceSnapshot,
    PriceSource, parse_price_sources,
};
pub use sources::{FetchError, SourceUrls};

/// Minimum allowed background polling interval (`15 seconds`).
pub const MIN_PRICE_POLL_INTERVAL_SECS: u64 = 15;
/// Default background polling interval (`60 seconds`).
pub const DEFAULT_PRICE_POLL_INTERVAL_SECS: u64 = 60;
/// Maximum exponential backoff applied to a failing/rate-limited source (`15 minutes`).
const MAX_SOURCE_BACKOFF_SECS: u64 = 15 * 60;

/// Configuration for [`PriceService`].
#[derive(Debug, Clone)]
pub struct PriceConfig {
    /// Enabled third-party exchange/aggregator/index sources.
    pub sources: Vec<PriceSource>,
    /// Polling interval between background refresh cycles.
    pub poll_interval: Duration,
    /// Age threshold after which a cached quote is marked `stale: true`.
    pub stale_after: Duration,
    /// Per-source endpoint URLs.
    pub urls: SourceUrls,
    /// Require HTTPS for all outbound requests (`true` in production; `false` only in mock tests).
    pub https_only: bool,
}

impl Default for PriceConfig {
    fn default() -> Self {
        Self {
            sources: PriceSource::DEFAULT_SOURCES.to_vec(),
            poll_interval: Duration::from_secs(DEFAULT_PRICE_POLL_INTERVAL_SECS),
            stale_after: Duration::from_secs(300),
            urls: SourceUrls::default(),
            https_only: true,
        }
    }
}

#[derive(Debug, Default)]
struct BackoffState {
    consecutive_failures: u32,
    next_attempt_at: Option<Instant>,
}

impl BackoffState {
    fn should_skip(&self, now: Instant) -> bool {
        self.next_attempt_at.is_some_and(|t| now < t)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.next_attempt_at = None;
    }

    fn record_failure(&mut self, err: &FetchError, now: Instant, base_interval: Duration) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = match err {
            FetchError::RateLimited {
                retry_after: Some(d),
            } => (*d).min(Duration::from_secs(MAX_SOURCE_BACKOFF_SECS)),
            FetchError::GeoBlocked => Duration::from_secs(MAX_SOURCE_BACKOFF_SECS),
            _ => {
                if self.consecutive_failures <= 1 {
                    return;
                }
                let shift = (self.consecutive_failures - 1).min(5);
                let secs = base_interval
                    .as_secs()
                    .max(15)
                    .saturating_mul(1u64 << shift)
                    .min(MAX_SOURCE_BACKOFF_SECS);
                Duration::from_secs(secs)
            }
        };
        self.next_attempt_at = Some(now + delay);
    }
}

/// Background price oracle polling configured exchanges and publishing immutable
/// [`PriceSnapshot`]s via [`ArcSwap`].
pub struct PriceService {
    cfg: PriceConfig,
    client: Client,
    snapshot: Arc<ArcSwap<PriceSnapshot>>,
    aggregator: PriceAggregator,
    backoffs: HashMap<PriceSource, BackoffState>,
    events_tx: Option<broadcast::Sender<LiveEvent>>,
}

impl PriceService {
    /// Creates a new [`PriceService`] and returns `(service, shared_snapshot)`.
    pub fn new(cfg: PriceConfig) -> Result<(Self, Arc<ArcSwap<PriceSnapshot>>), String> {
        let client = sources::build_http_client(cfg.https_only)?;
        let firo_btc_direct = cfg.sources.iter().any(|s| s.provides_firo_btc());
        let snapshot = Arc::new(ArcSwap::from_pointee(PriceSnapshot::default()));
        let svc = Self {
            cfg,
            client,
            snapshot: Arc::clone(&snapshot),
            aggregator: PriceAggregator::new(firo_btc_direct),
            backoffs: HashMap::new(),
            events_tx: None,
        };
        Ok((svc, snapshot))
    }

    /// Attaches the `/ws` live event broadcast channel so price updates emit `price` frames.
    #[must_use]
    pub fn with_events(mut self, events_tx: broadcast::Sender<LiveEvent>) -> Self {
        self.events_tx = Some(events_tx);
        self
    }

    /// Runs a single concurrent refresh cycle across all configured (non-backed-off) sources,
    /// updates the shared [`ArcSwap<PriceSnapshot>`], and returns the resulting snapshot.
    pub async fn fetch_once(&mut self) -> PriceSnapshot {
        let now_instant = Instant::now();
        let now_unix = unix_now();
        let mut set: JoinSet<(PriceSource, Result<sources::SourceFetchOutput, FetchError>)> =
            JoinSet::new();

        for &source in &self.cfg.sources {
            if self
                .backoffs
                .get(&source)
                .is_some_and(|b| b.should_skip(now_instant))
            {
                debug!("skipping backed-off price source {source}");
                continue;
            }
            let client = self.client.clone();
            let urls = self.cfg.urls.clone();
            set.spawn(async move {
                let res = sources::fetch_source(&client, source, &urls, now_unix).await;
                (source, res)
            });
        }

        let mut markets = Vec::new();
        let mut indices = Vec::new();
        let mut ok_count = 0usize;
        let mut err_count = 0usize;

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((source, Ok(out))) => {
                    ok_count += 1;
                    self.backoffs.entry(source).or_default().record_success();
                    markets.extend(out.markets);
                    indices.extend(out.indices);
                }
                Ok((source, Err(err))) => {
                    err_count += 1;
                    let entry = self.backoffs.entry(source).or_default();
                    entry.record_failure(&err, now_instant, self.cfg.poll_interval);
                    if entry.consecutive_failures <= 2
                        || entry.consecutive_failures.is_multiple_of(10)
                    {
                        warn!("price fetch failed for {source}: {err}");
                    } else {
                        debug!("price fetch failed for {source}: {err}");
                    }
                }
                Err(join_err) => {
                    err_count += 1;
                    warn!("price fetch task panicked: {join_err}");
                }
            }
        }

        let prev = self.snapshot.load();
        let snap =
            self.aggregator
                .update(&markets, &indices, now_unix, self.cfg.stale_after.as_secs());
        self.snapshot.store(Arc::new(snap.clone()));

        if snap.has_data() {
            let changed = prev.firo_usd_price() != snap.firo_usd_price()
                || prev.firo_btc_price() != snap.firo_btc_price()
                || prev.is_stale() != snap.is_stale();
            if changed {
                debug!(
                    "price updated: firo_usd={:?} firo_btc={:?} stale={} (ok={ok_count}, err={err_count})",
                    snap.firo_usd_price(),
                    snap.firo_btc_price(),
                    snap.is_stale()
                );
                if let Some(tx) = &self.events_tx {
                    let _ = tx.send(LiveEvent::Price {
                        firo_usd: snap.firo_usd_price(),
                        firo_btc: snap.firo_btc_price(),
                        btc_usd: snap.btc_usd.as_ref().map(|q| q.price),
                        updated_at: snap.updated_at(),
                        stale: snap.is_stale(),
                    });
                }
            }
        } else if err_count > 0 {
            warn!("no price data available yet after initial fetch (errors={err_count})");
        }

        snap
    }

    /// Runs the background refresh loop until `shutdown` signals `true`.
    pub async fn run_forever(mut self, mut shutdown: watch::Receiver<bool>) {
        let src_list: Vec<&str> = self.cfg.sources.iter().map(|s| s.as_str()).collect();
        info!(
            "starting price feed (interval={}s, sources={})",
            self.cfg.poll_interval.as_secs(),
            src_list.join(",")
        );

        tokio::select! {
            _ = self.fetch_once() => {}
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }

        let mut ticker = tokio::time::interval(self.cfg.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;

        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = self.fetch_once() => {}
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ── UI Display Formatting Helpers ────────────────────────────────────────────

/// Formats a USD unit price (e.g. `"$0.6055"`, `"$7.73"`, `"$49,950"`).
#[must_use]
pub fn fmt_usd_price(usd: f64) -> String {
    if !usd.is_finite() || usd < 0.0 {
        return "—".to_string();
    }
    if usd >= 10_000.0 {
        format!("${}", crate::state::fmt_float(usd, 0))
    } else if usd >= 1.0 {
        format!("${}", crate::state::fmt_float(usd, 2))
    } else {
        format!("${usd:.4}")
    }
}

/// Formats a FIRO amount (in satoshis) converted to USD, using compact `M`/`B` suffixes for
/// large multi-million network totals and exact cents below `$1M`.
#[allow(clippy::cast_precision_loss)]
#[must_use]
pub fn fmt_sat_usd(sat: u64, firo_usd: f64) -> String {
    if !firo_usd.is_finite() || firo_usd <= 0.0 {
        return "—".to_string();
    }
    let val = (sat as f64 / 1e8) * firo_usd;
    fmt_usd_value(val)
}

/// Formats a USD value (compact `B`/`M` above `$1M`, two decimals below `$1M`).
#[must_use]
pub fn fmt_usd_value(val: f64) -> String {
    if !val.is_finite() || val < 0.0 {
        return "—".to_string();
    }
    if val >= 1_000_000_000.0 {
        format!("${:.2}B", val / 1_000_000_000.0)
    } else if val >= 1_000_000.0 {
        format!("${:.2}M", val / 1_000_000.0)
    } else if val >= 1_000.0 {
        format!("${}", crate::state::fmt_float(val, 2))
    } else if val >= 0.01 || val == 0.0 {
        format!("${val:.2}")
    } else {
        format!("${val:.4}")
    }
}

/// Formats a `FIRO/BTC` rate (e.g. `"0.00001212"`).
#[must_use]
pub fn fmt_btc_rate(firo_btc: f64) -> String {
    if !firo_btc.is_finite() || firo_btc <= 0.0 {
        return "—".to_string();
    }
    format!("{firo_btc:.8}")
}
