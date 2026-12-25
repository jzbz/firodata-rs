//! Pure, deterministic FIRO price validation, outlier-filtered median aggregation,
//! and per-pair staleness tracking.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::Serialize;

/// Maximum age accepted for a CEX-reported ticker timestamp (`1 hour`).
pub const MAX_CEX_TICK_AGE_SECS: u64 = 3_600;
/// Maximum age accepted for an aggregator-reported ticker timestamp (`2 hours`).
pub const MAX_AGGREGATOR_TICK_AGE_SECS: u64 = 2 * 3_600;
/// Maximum future clock skew tolerated on venue timestamps (`5 minutes`).
pub const MAX_FUTURE_SKEW_SECS: u64 = 300;
/// Maximum bid/ask spread ratio (`(ask - bid) / mid <= 5%`) accepted for liveness.
pub const MAX_BID_ASK_SPREAD_RATIO: f64 = 0.05;
/// Soft 24h FIRO volume floor (`100 FIRO`): applied whenever at least one valid venue meets it.
pub const MIN_FIRO_VOLUME_24H: f64 = 100.0;
/// Cross-source outlier filter band (`±10%` from unweighted median when `>= 3` sources exist).
pub const OUTLIER_DEVIATION_RATIO: f64 = 0.10;
/// Sanity-check band (`±15%`) for a lone direct/reported `FIRO/BTC` source against `firo_usd / btc_usd`.
pub const FIRO_BTC_SANITY_BAND_RATIO: f64 = 0.15;
/// Grace window (`15 minutes`) during which a recently-lost reported `FIRO/BTC` quote is served
/// as `stale: true` before falling back to cross-derived `firo_usd / btc_usd`.
pub const FIRO_BTC_DERIVED_GRACE_SECS: u64 = 15 * 60;
/// Sanity bounds for `USDT/USD` peg normalization.
pub const USDT_USD_MIN: f64 = 0.50;
pub const USDT_USD_MAX: f64 = 1.50;

/// Supported third-party exchange, aggregator, and fiat reference index sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PriceSource {
    /// MEXC (`FIROUSDT`).
    Mexc,
    /// Biconomy (`FIRO_USDT`).
    Biconomy,
    /// NonKYC (`FIRO_USDT`).
    Nonkyc,
    /// CoinGecko (`zcoin` USD/BTC + `bitcoin` USD).
    CoinGecko,
    /// CoinPaprika (`firo-firo` USD/BTC).
    CoinPaprika,
    /// Kraken (`XXBTZUSD`, `USDTZUSD` fiat reference indices).
    Kraken,
    /// Coinbase (`BTC`, `USDT` fiat reference indices).
    Coinbase,
    /// Bitstamp (`btcusd`, `usdtusd` fiat reference indices).
    Bitstamp,
}

impl PriceSource {
    /// Default enabled sources: 3 live CEX `FIRO/USDT` markets (`mexc`, `biconomy`, `nonkyc`),
    /// 2 aggregators (`coingecko`, `coinpaprika` supplying `FIRO/USD` and `FIRO/BTC`), and
    /// 3 independent `BTC/USD` + `USDT/USD` fiat reference indices (`kraken`, `coinbase`, `bitstamp`).
    pub const DEFAULT_SOURCES: &'static [Self] = &[
        Self::Mexc,
        Self::Biconomy,
        Self::Nonkyc,
        Self::CoinGecko,
        Self::CoinPaprika,
        Self::Kraken,
        Self::Coinbase,
        Self::Bitstamp,
    ];

    /// Every recognized source token accepted by `--price-sources`.
    pub const ALL_SOURCES: &'static [Self] = Self::DEFAULT_SOURCES;

    /// Canonical lowercase identifier used in CLI flags and `GET /api/v1/price`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mexc => "mexc",
            Self::Biconomy => "biconomy",
            Self::Nonkyc => "nonkyc",
            Self::CoinGecko => "coingecko",
            Self::CoinPaprika => "coinpaprika",
            Self::Kraken => "kraken",
            Self::Coinbase => "coinbase",
            Self::Bitstamp => "bitstamp",
        }
    }

    /// Whether this source directly supplies a `FIRO/BTC` quote.
    #[must_use]
    pub const fn provides_firo_btc(self) -> bool {
        matches!(self, Self::CoinGecko | Self::CoinPaprika)
    }

    /// Whether this source is an aggregator rather than a single exchange order book.
    #[must_use]
    pub const fn is_aggregator(self) -> bool {
        matches!(self, Self::CoinGecko | Self::CoinPaprika)
    }

    /// Comma-separated list of all valid source names for CLI error messages.
    #[must_use]
    pub fn valid_names_list() -> String {
        Self::ALL_SOURCES
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl fmt::Display for PriceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PriceSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mexc" => Ok(Self::Mexc),
            "biconomy" => Ok(Self::Biconomy),
            "nonkyc" | "nonkyc.io" => Ok(Self::Nonkyc),
            "coingecko" | "cg" => Ok(Self::CoinGecko),
            "coinpaprika" | "paprika" => Ok(Self::CoinPaprika),
            "kraken" => Ok(Self::Kraken),
            "coinbase" => Ok(Self::Coinbase),
            "bitstamp" => Ok(Self::Bitstamp),
            other => Err(format!(
                "unknown price source {other:?}; valid sources: {}",
                Self::valid_names_list()
            )),
        }
    }
}

/// Parses `--price-sources` CLI/env values into a deduplicated, ordered list.
pub fn parse_price_sources(raw: &[String]) -> Result<Vec<PriceSource>, String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in raw {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let src = PriceSource::from_str(trimmed)?;
            if seen.insert(src) {
                out.push(src);
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "at least one price source is required (valid sources: {})",
            PriceSource::valid_names_list()
        ));
    }
    Ok(out)
}

/// Native pair reported by a FIRO market or aggregator source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MarketPair {
    /// `FIRO/USD`.
    FiroUsd,
    /// `FIRO/USDT` (normalized via median `USDT/USD`).
    FiroUsdt,
    /// `FIRO/BTC`.
    FiroBtc,
}

/// Single FIRO market ticker fetched from one venue or aggregator.
#[derive(Debug, Clone)]
pub struct MarketTick {
    /// Source identifier.
    pub source: PriceSource,
    /// Quoted pair.
    pub pair: MarketPair,
    /// Spot / last price in quote currency.
    pub price: f64,
    /// Optional 24h volume in FIRO (base asset).
    pub volume_base: Option<f64>,
    /// Optional best bid for liveness/spread screening.
    pub bid: Option<f64>,
    /// Optional best ask for liveness/spread screening.
    pub ask: Option<f64>,
    /// Optional venue-reported tick timestamp (Unix seconds).
    pub venue_timestamp: Option<u64>,
    /// Local fetch timestamp (Unix seconds).
    pub fetched_at: u64,
}

/// Reference `BTC/USD` and `USDT/USD` rates fetched from an index provider.
#[derive(Debug, Clone)]
pub struct IndexTick {
    /// Index source identifier.
    pub source: PriceSource,
    /// `BTC/USD` rate.
    pub btc_usd: Option<f64>,
    /// `USDT/USD` rate.
    pub usdt_usd: Option<f64>,
    /// Local fetch timestamp (Unix seconds).
    pub fetched_at: u64,
}

/// Per-pair aggregated quote exposed under `pairs.*` in `GET /api/v1/price`.
#[derive(Debug, Clone, Serialize)]
pub struct PairQuote {
    /// Aggregated exchange rate.
    pub price: f64,
    /// Source identifiers contributing to this quote (sorted).
    pub sources: Vec<String>,
    /// Whether this pair was cross-derived from `firo_usd / btc_usd` (populated on `firo_btc`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived: Option<bool>,
    /// Unix timestamp (seconds) of the last successful update for this pair.
    pub updated_at: u64,
    /// `true` when serving a cached quote after all sources for this pair failed or expired.
    pub stale: bool,
}

/// Per-pair breakdown section in `GET /api/v1/price`.
#[derive(Debug, Clone, Serialize)]
pub struct PricePairs {
    /// Aggregated `FIRO/USD` quote (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firo_usd: Option<PairQuote>,
    /// Aggregated `FIRO/BTC` quote (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firo_btc: Option<PairQuote>,
}

/// Native `GET /api/v1/price` JSON payload.
#[derive(Debug, Clone, Serialize)]
pub struct ApiPriceResponse {
    /// Aggregated `FIRO/USD` exchange rate.
    pub firo_usd: Option<f64>,
    /// Aggregated `FIRO/BTC` exchange rate.
    pub firo_btc: Option<f64>,
    /// Reference `BTC/USD` exchange rate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btc_usd: Option<f64>,
    /// Sorted list of sources contributing to the returned rates.
    pub sources: Vec<String>,
    /// Per-pair provenance, derivation, and staleness details.
    pub pairs: PricePairs,
    /// Unix timestamp (seconds) of the last successful price update.
    pub updated_at: u64,
    /// `true` if any active pair is serving a cached stale quote.
    pub stale: bool,
}

/// Immutable snapshot stored in `ArcSwap` and read lock-free by HTTP/UI/WS handlers.
#[derive(Debug, Clone, Default)]
pub struct PriceSnapshot {
    /// Aggregated `FIRO/USD` quote.
    pub firo_usd: Option<PairQuote>,
    /// Aggregated `FIRO/BTC` quote (reported or cross-derived).
    pub firo_btc: Option<PairQuote>,
    /// Reference `BTC/USD` quote.
    pub btc_usd: Option<PairQuote>,
    /// Reference `USDT/USD` rate used for normalization.
    pub usdt_usd: Option<f64>,
}

impl PriceSnapshot {
    /// Returns `true` once at least one FIRO price pair has been fetched.
    #[must_use]
    pub const fn has_data(&self) -> bool {
        self.firo_usd.is_some() || self.firo_btc.is_some()
    }

    /// Returns `true` if any available FIRO pair is stale.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.firo_usd.as_ref().is_some_and(|q| q.stale)
            || self.firo_btc.as_ref().is_some_and(|q| q.stale)
    }

    /// Returns the latest `updated_at` across available FIRO pairs.
    #[must_use]
    pub fn updated_at(&self) -> u64 {
        let u = self.firo_usd.as_ref().map_or(0, |q| q.updated_at);
        let b = self.firo_btc.as_ref().map_or(0, |q| q.updated_at);
        u.max(b)
    }

    /// Returns the `FIRO/USD` price if available.
    #[must_use]
    pub fn firo_usd_price(&self) -> Option<f64> {
        self.firo_usd.as_ref().map(|q| q.price)
    }

    /// Returns the `FIRO/BTC` price if available.
    #[must_use]
    pub fn firo_btc_price(&self) -> Option<f64> {
        self.firo_btc.as_ref().map(|q| q.price)
    }

    /// Builds the native `GET /api/v1/price` JSON body.
    #[must_use]
    pub fn to_api_response(&self) -> Option<ApiPriceResponse> {
        if !self.has_data() {
            return None;
        }
        let mut all_sources = BTreeSet::new();
        if let Some(q) = &self.firo_usd {
            for s in &q.sources {
                all_sources.insert(s.clone());
            }
        }
        if let Some(q) = &self.firo_btc {
            for s in &q.sources {
                all_sources.insert(s.clone());
            }
        }
        Some(ApiPriceResponse {
            firo_usd: self.firo_usd.as_ref().map(|q| q.price),
            firo_btc: self.firo_btc.as_ref().map(|q| q.price),
            btc_usd: self.btc_usd.as_ref().map(|q| q.price),
            sources: all_sources.into_iter().collect(),
            pairs: PricePairs {
                firo_usd: self.firo_usd.clone(),
                firo_btc: self.firo_btc.clone(),
            },
            updated_at: self.updated_at(),
            stale: self.is_stale(),
        })
    }
}

/// Stateful aggregator retaining last-good quotes across poll cycles for staleness and
/// reported-vs-derived `FIRO/BTC` grace-window handling.
#[derive(Debug, Default)]
pub struct PriceAggregator {
    firo_btc_direct_configured: bool,
    last_firo_usd: Option<PairQuote>,
    last_firo_btc_direct: Option<PairQuote>,
    last_btc_usd: Option<PairQuote>,
    last_usdt_usd: Option<f64>,
}

impl PriceAggregator {
    /// Creates a new [`PriceAggregator`]. `firo_btc_direct_configured` controls whether a
    /// brief grace window is observed before falling back to cross-derived `FIRO/BTC`.
    #[must_use]
    pub fn new(firo_btc_direct_configured: bool) -> Self {
        Self {
            firo_btc_direct_configured,
            ..Self::default()
        }
    }

    /// Validates incoming ticks, computes outlier-filtered medians, applies staleness and
    /// `FIRO/BTC` fallback rules, and returns the updated [`PriceSnapshot`].
    pub fn update(
        &mut self,
        markets: &[MarketTick],
        indices: &[IndexTick],
        now: u64,
        stale_after_secs: u64,
    ) -> PriceSnapshot {
        // 1. USDT/USD peg normalization (median across valid index ticks, else last good, else 1.0).
        let usdt_samples: Vec<(PriceSource, f64)> = indices
            .iter()
            .filter_map(|t| {
                let v = t.usdt_usd?;
                (v.is_finite() && (USDT_USD_MIN..=USDT_USD_MAX).contains(&v))
                    .then_some((t.source, v))
            })
            .collect();
        if let Some((usdt_price, _)) = aggregate_median_filtered(&usdt_samples) {
            self.last_usdt_usd = Some(usdt_price);
        }
        let usdt_usd = self.last_usdt_usd.unwrap_or(1.0);

        // 2. BTC/USD reference index.
        let btc_samples: Vec<(PriceSource, f64)> = indices
            .iter()
            .filter_map(|t| {
                let v = t.btc_usd?;
                (v.is_finite() && v > 0.0).then_some((t.source, v))
            })
            .collect();
        let btc_usd_quote = if let Some((price, sources)) = aggregate_median_filtered(&btc_samples)
        {
            let q = PairQuote {
                price,
                sources,
                derived: None,
                updated_at: now,
                stale: false,
            };
            self.last_btc_usd = Some(q.clone());
            Some(q)
        } else {
            self.last_btc_usd.as_ref().map(|prev| {
                let mut q = prev.clone();
                q.stale = true;
                q
            })
        };

        // 3. Validate all incoming FIRO market ticks.
        let valid_markets: Vec<&MarketTick> = markets
            .iter()
            .filter(|t| is_valid_market_tick(t, now))
            .collect();

        // 4. Aggregate FIRO/USD from direct FIRO/USD and USDT-normalized FIRO/USDT ticks.
        let usd_candidates: Vec<&MarketTick> = valid_markets
            .iter()
            .copied()
            .filter(|t| matches!(t.pair, MarketPair::FiroUsd | MarketPair::FiroUsdt))
            .collect();
        let usd_filtered = apply_soft_volume_floor(&usd_candidates);
        let usd_samples: Vec<(PriceSource, f64)> = usd_filtered
            .into_iter()
            .filter_map(|t| {
                let norm = match t.pair {
                    MarketPair::FiroUsd => t.price,
                    MarketPair::FiroUsdt => t.price * usdt_usd,
                    MarketPair::FiroBtc => return None,
                };
                (norm.is_finite() && norm > 0.0).then_some((t.source, norm))
            })
            .collect();

        let firo_usd_quote = if let Some((price, sources)) = aggregate_median_filtered(&usd_samples)
        {
            let q = PairQuote {
                price,
                sources,
                derived: None,
                updated_at: now,
                stale: false,
            };
            self.last_firo_usd = Some(q.clone());
            Some(q)
        } else {
            self.last_firo_usd.as_ref().map(|prev| {
                let mut q = prev.clone();
                q.stale = true;
                q
            })
        };

        // 5. Aggregate reported FIRO/BTC markets, with lone-source cross-rate sanity check and
        // 15-minute grace window before falling back to cross-derived firo_usd / btc_usd.
        let btc_candidates: Vec<&MarketTick> = valid_markets
            .iter()
            .copied()
            .filter(|t| t.pair == MarketPair::FiroBtc)
            .collect();
        let btc_filtered = apply_soft_volume_floor(&btc_candidates);
        let firo_btc_samples: Vec<(PriceSource, f64)> = btc_filtered
            .into_iter()
            .map(|t| (t.source, t.price))
            .collect();

        let cross_rate = match (&firo_usd_quote, &btc_usd_quote) {
            (Some(f), Some(b)) if !f.stale && !b.stale && b.price > 0.0 => Some(f.price / b.price),
            _ => None,
        };

        let fresh_direct_firo_btc =
            aggregate_median_filtered(&firo_btc_samples).and_then(|(price, sources)| {
                if sources.len() == 1
                    && let Some(cross) = cross_rate
                    && ((price - cross).abs() / cross) > FIRO_BTC_SANITY_BAND_RATIO
                {
                    return None;
                }
                Some((price, sources))
            });

        let firo_btc_quote = if let Some((price, sources)) = fresh_direct_firo_btc {
            let q = PairQuote {
                price,
                sources,
                derived: Some(false),
                updated_at: now,
                stale: false,
            };
            self.last_firo_btc_direct = Some(q.clone());
            Some(q)
        } else {
            let within_grace = self.firo_btc_direct_configured
                && self.last_firo_btc_direct.as_ref().is_some_and(|prev| {
                    now.saturating_sub(prev.updated_at) < FIRO_BTC_DERIVED_GRACE_SECS
                });

            if within_grace {
                self.last_firo_btc_direct.as_ref().map(|prev| {
                    let mut q = prev.clone();
                    q.stale = true;
                    q
                })
            } else if let (Some(f), Some(b)) = (&firo_usd_quote, &btc_usd_quote)
                && b.price > 0.0
            {
                let mut combined = BTreeSet::new();
                for s in &f.sources {
                    combined.insert(s.clone());
                }
                for s in &b.sources {
                    combined.insert(s.clone());
                }
                Some(PairQuote {
                    price: f.price / b.price,
                    sources: combined.into_iter().collect(),
                    derived: Some(true),
                    updated_at: f.updated_at.min(b.updated_at),
                    stale: f.stale || b.stale,
                })
            } else {
                self.last_firo_btc_direct.as_ref().map(|prev| {
                    let mut q = prev.clone();
                    q.stale = true;
                    q
                })
            }
        };

        let mark_expired = |opt: Option<PairQuote>| -> Option<PairQuote> {
            opt.map(|mut q| {
                if now.saturating_sub(q.updated_at) > stale_after_secs {
                    q.stale = true;
                }
                q
            })
        };

        PriceSnapshot {
            firo_usd: mark_expired(firo_usd_quote),
            firo_btc: mark_expired(firo_btc_quote),
            btc_usd: mark_expired(btc_usd_quote),
            usdt_usd: self.last_usdt_usd,
        }
    }
}

/// Validates a single market tick before it may enter aggregation.
#[must_use]
pub fn is_valid_market_tick(tick: &MarketTick, now: u64) -> bool {
    if !tick.price.is_finite() || tick.price <= 0.0 {
        return false;
    }
    if let Some(v) = tick.volume_base
        && (!v.is_finite() || v < 0.0)
    {
        return false;
    }
    if let (Some(bid), Some(ask)) = (tick.bid, tick.ask) {
        if !bid.is_finite() || !ask.is_finite() || bid <= 0.0 || ask <= 0.0 || ask < bid {
            return false;
        }
        let mid = f64::midpoint(bid, ask);
        if mid <= 0.0 || ((ask - bid) / mid) > MAX_BID_ASK_SPREAD_RATIO {
            return false;
        }
    }
    if let Some(ts) = tick.venue_timestamp {
        if ts == 0 {
            return false;
        }
        let max_age = if tick.source.is_aggregator() {
            MAX_AGGREGATOR_TICK_AGE_SECS
        } else {
            MAX_CEX_TICK_AGE_SECS
        };
        if now.saturating_sub(ts) > max_age {
            return false;
        }
        if ts.saturating_sub(now) > MAX_FUTURE_SKEW_SECS {
            return false;
        }
    }
    true
}

fn apply_soft_volume_floor<'a>(ticks: &[&'a MarketTick]) -> Vec<&'a MarketTick> {
    let liquid: Vec<&'a MarketTick> = ticks
        .iter()
        .copied()
        .filter(|t| t.volume_base.is_none_or(|v| v >= MIN_FIRO_VOLUME_24H))
        .collect();
    if liquid.is_empty() {
        ticks.to_vec()
    } else {
        liquid
    }
}

/// Computes the outlier-filtered median over `(source, price)` samples.
#[must_use]
pub fn aggregate_median_filtered(samples: &[(PriceSource, f64)]) -> Option<(f64, Vec<String>)> {
    let mut clean: Vec<(PriceSource, f64)> = samples
        .iter()
        .copied()
        .filter(|(_, p)| p.is_finite() && *p > 0.0)
        .collect();
    if clean.is_empty() {
        return None;
    }

    clean.sort_by(|a, b| a.1.total_cmp(&b.1));
    let raw_med = median_sorted(&clean);

    let kept: Vec<(PriceSource, f64)> = if clean.len() >= 3 {
        let filtered: Vec<(PriceSource, f64)> = clean
            .iter()
            .copied()
            .filter(|(_, p)| ((p - raw_med).abs() / raw_med) <= OUTLIER_DEVIATION_RATIO)
            .collect();
        if filtered.is_empty() { clean } else { filtered }
    } else {
        clean
    };

    let price = median_sorted(&kept);
    let mut sources: Vec<String> = kept
        .iter()
        .map(|(s, _)| s.as_str().to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sources.sort();
    Some((price, sources))
}

fn median_sorted(sorted: &[(PriceSource, f64)]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2].1
    } else {
        f64::midpoint(sorted[n / 2 - 1].1, sorted[n / 2].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tick(
        source: PriceSource,
        pair: MarketPair,
        price: f64,
        vol: Option<f64>,
        now: u64,
    ) -> MarketTick {
        MarketTick {
            source,
            pair,
            price,
            volume_base: vol,
            bid: Some(price * 0.996),
            ask: Some(price * 1.004),
            venue_timestamp: Some(now),
            fetched_at: now,
        }
    }

    #[test]
    fn rejects_halted_wide_spread_and_stale_ticks() {
        let now = 1_800_000_000;
        let mut halted = mk_tick(
            PriceSource::Mexc,
            MarketPair::FiroUsdt,
            0.30,
            Some(10_000.0),
            now,
        );
        halted.bid = Some(0.0);
        halted.ask = Some(0.0);
        assert!(!is_valid_market_tick(&halted, now));

        let mut wide = mk_tick(
            PriceSource::Nonkyc,
            MarketPair::FiroUsdt,
            0.60,
            Some(500.0),
            now,
        );
        wide.bid = Some(0.50);
        wide.ask = Some(0.70);
        assert!(!is_valid_market_tick(&wide, now));

        let mut old_cex = mk_tick(
            PriceSource::Mexc,
            MarketPair::FiroUsdt,
            0.60,
            Some(50_000.0),
            now,
        );
        old_cex.venue_timestamp = Some(now - MAX_CEX_TICK_AGE_SECS - 10);
        assert!(!is_valid_market_tick(&old_cex, now));
    }

    #[test]
    fn median_drops_rogue_outlier_and_normalizes_usdt_depeg() {
        let now = 1_800_000_000;
        let mut agg = PriceAggregator::new(true);

        // Simulated USDT depeg to $0.95: FIRO/USDT trades at 0.6316 (= $0.6000 USD).
        let indices = vec![
            IndexTick {
                source: PriceSource::Kraken,
                btc_usd: Some(50_000.0),
                usdt_usd: Some(0.95),
                fetched_at: now,
            },
            IndexTick {
                source: PriceSource::Bitstamp,
                btc_usd: Some(50_020.0),
                usdt_usd: Some(0.95),
                fetched_at: now,
            },
        ];
        let markets = vec![
            mk_tick(
                PriceSource::Mexc,
                MarketPair::FiroUsdt,
                0.6316,
                Some(90_000.0),
                now,
            ),
            mk_tick(
                PriceSource::Biconomy,
                MarketPair::FiroUsdt,
                0.6320,
                Some(30_000.0),
                now,
            ),
            mk_tick(
                PriceSource::CoinGecko,
                MarketPair::FiroUsd,
                0.600,
                None,
                now,
            ),
            // Rogue 2x outlier tick on NonKYC should be dropped by median band.
            mk_tick(
                PriceSource::Nonkyc,
                MarketPair::FiroUsdt,
                1.30,
                Some(200.0),
                now,
            ),
            mk_tick(
                PriceSource::CoinGecko,
                MarketPair::FiroBtc,
                0.000_012_0,
                None,
                now,
            ),
            mk_tick(
                PriceSource::CoinPaprika,
                MarketPair::FiroBtc,
                0.000_012_1,
                None,
                now,
            ),
        ];

        let snap = agg.update(&markets, &indices, now, 300);
        let usd = snap.firo_usd.as_ref().unwrap();
        assert!(!usd.stale);
        assert!((usd.price - 0.600).abs() < 0.005, "got {}", usd.price);
        assert_eq!(usd.sources, vec!["biconomy", "coingecko", "mexc"]);

        let btc = snap.firo_btc.as_ref().unwrap();
        assert_eq!(btc.derived, Some(false));
        assert!(!btc.stale);
        assert!((btc.price - 0.000_012_05).abs() < 1e-9);
        assert_eq!(btc.sources, vec!["coingecko", "coinpaprika"]);
    }

    #[test]
    fn firo_btc_grace_window_then_derived_fallback_and_outage_stale() {
        let t0 = 1_800_000_000;
        let mut agg = PriceAggregator::new(true);

        let indices_at = |t: u64| {
            vec![IndexTick {
                source: PriceSource::Kraken,
                btc_usd: Some(50_000.0),
                usdt_usd: Some(1.0),
                fetched_at: t,
            }]
        };
        let cex_at = |t: u64, price: f64| {
            vec![
                mk_tick(
                    PriceSource::Mexc,
                    MarketPair::FiroUsdt,
                    price,
                    Some(90_000.0),
                    t,
                ),
                mk_tick(
                    PriceSource::Biconomy,
                    MarketPair::FiroUsdt,
                    price,
                    Some(30_000.0),
                    t,
                ),
            ]
        };

        let mut initial = cex_at(t0, 0.60);
        initial.push(mk_tick(
            PriceSource::CoinGecko,
            MarketPair::FiroBtc,
            0.000_012_2,
            None,
            t0,
        ));
        let snap0 = agg.update(&initial, &indices_at(t0), t0, 300);
        assert_eq!(snap0.firo_btc.as_ref().unwrap().derived, Some(false));
        assert!(!snap0.is_stale());

        // 5m later (< 15m grace): aggregators down -> keep serving stale reported FIRO/BTC.
        let t1 = t0 + 300;
        let snap1 = agg.update(&cex_at(t1, 0.62), &indices_at(t1), t1, 300);
        let btc1 = snap1.firo_btc.as_ref().unwrap();
        assert_eq!(btc1.derived, Some(false));
        assert!(btc1.stale);
        assert_eq!(btc1.updated_at, t0);
        assert!(snap1.is_stale());

        // 16m later (>= 15m grace): falls back to fresh cross-derived firo_usd / btc_usd.
        let t2 = t0 + FIRO_BTC_DERIVED_GRACE_SECS + 60;
        let snap2 = agg.update(&cex_at(t2, 0.60), &indices_at(t2), t2, 300);
        let btc2 = snap2.firo_btc.as_ref().unwrap();
        assert_eq!(btc2.derived, Some(true));
        assert!(!btc2.stale);
        assert!((btc2.price - 0.000_012).abs() < 1e-9);
        assert!(!snap2.is_stale());

        // Total outage: keeps last values with stale=true.
        let t3 = t2 + 60;
        let snap3 = agg.update(&[], &[], t3, 300);
        assert!(snap3.is_stale());
        assert_eq!(snap3.firo_usd.as_ref().unwrap().updated_at, t2);
        assert!(snap3.firo_usd.as_ref().unwrap().stale);
        assert!(snap3.firo_btc.as_ref().unwrap().stale);
    }
}
