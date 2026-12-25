//! Hardened HTTPS public ticker fetchers and strict JSON parsers for each
//! supported Firo exchange, aggregator, and reference fiat index.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;

use super::aggregate::{IndexTick, MarketPair, MarketTick, PriceSource};

/// Standard response size cap (`256 KiB`) for single-symbol ticker endpoints.
pub const MAX_PRICE_RESPONSE_BYTES: usize = 256 * 1024;
/// Higher response size cap (`1 MiB`) for Biconomy's multi-symbol `/api/v1/tickers` payload (~280 KiB).
const MAX_BICONOMY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Endpoint URL table (defaults to live HTTPS APIs; overridable in tests for local mock servers).
#[derive(Debug, Clone)]
pub struct SourceUrls {
    /// MEXC `FIROUSDT` 24h ticker.
    pub mexc: String,
    /// Biconomy `/api/v1/tickers` (filtered for `FIRO_USDT`).
    pub biconomy: String,
    /// NonKYC `FIRO_USDT` ticker.
    pub nonkyc: String,
    /// CoinGecko simple price (`zcoin,bitcoin` in `usd,btc`).
    pub coingecko: String,
    /// CoinPaprika `firo-firo` ticker (`USD,BTC`).
    pub coinpaprika: String,
    /// Kraken `XXBTZUSD,USDTZUSD` reference ticker.
    pub kraken: String,
    /// Coinbase `BTC` exchange rates.
    pub coinbase_btc: String,
    /// Coinbase `USDT` exchange rates.
    pub coinbase_usdt: String,
    /// Bitstamp `BTC/USD` ticker.
    pub bitstamp_btc: String,
    /// Bitstamp `USDT/USD` ticker.
    pub bitstamp_usdt: String,
}

impl Default for SourceUrls {
    fn default() -> Self {
        Self {
            mexc: "https://api.mexc.com/api/v3/ticker/24hr?symbol=FIROUSDT".to_string(),
            biconomy: "https://api.biconomy.com/api/v1/tickers".to_string(),
            nonkyc: "https://api.nonkyc.io/api/v2/ticker/FIRO_USDT".to_string(),
            coingecko: "https://api.coingecko.com/api/v3/simple/price?ids=zcoin,bitcoin&vs_currencies=usd,btc"
                .to_string(),
            coinpaprika: "https://api.coinpaprika.com/v1/tickers/firo-firo?quotes=USD,BTC"
                .to_string(),
            kraken: "https://api.kraken.com/0/public/Ticker?pair=XXBTZUSD,USDTZUSD".to_string(),
            coinbase_btc: "https://api.coinbase.com/v2/exchange-rates?currency=BTC".to_string(),
            coinbase_usdt: "https://api.coinbase.com/v2/exchange-rates?currency=USDT".to_string(),
            bitstamp_btc: "https://www.bitstamp.net/api/v2/ticker/btcusd/".to_string(),
            bitstamp_usdt: "https://www.bitstamp.net/api/v2/ticker/usdtusd/".to_string(),
        }
    }
}

/// Output produced by fetching a single [`PriceSource`].
#[derive(Debug, Clone, Default)]
pub struct SourceFetchOutput {
    /// FIRO market ticks extracted from this source.
    pub markets: Vec<MarketTick>,
    /// Reference `BTC/USD` and `USDT/USD` index ticks extracted from this source.
    pub indices: Vec<IndexTick>,
}

/// Failure category returned by a single source fetch (drives per-source backoff).
#[derive(Debug, Clone)]
pub enum FetchError {
    /// HTTP 429 rate-limit response with optional `Retry-After` duration.
    RateLimited { retry_after: Option<Duration> },
    /// HTTP 451 geo-block response.
    GeoBlocked,
    /// Unexpected non-2xx HTTP status.
    HttpStatus(u16),
    /// Response body exceeded its configured byte limit.
    TooLarge,
    /// Transport / timeout / TLS error.
    Transport(String),
    /// JSON decode or missing expected fields.
    Parse(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RateLimited { retry_after } => match retry_after {
                Some(d) => write!(f, "HTTP 429 rate limited (retry after {}s)", d.as_secs()),
                None => write!(f, "HTTP 429 rate limited"),
            },
            Self::GeoBlocked => write!(f, "HTTP 451 geo-blocked"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP {code}"),
            Self::TooLarge => write!(f, "response exceeded configured byte limit"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Parse(e) => write!(f, "parse error: {e}"),
        }
    }
}

/// Builds the hardened outbound HTTP client for exchange polling (`https_only`, no redirects,
/// strict connect and total timeouts).
pub fn build_http_client(https_only: bool) -> Result<Client, String> {
    Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent(format!("firodata/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed building price HTTP client: {e}"))
}

async fn fetch_bounded_bytes(
    client: &Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, FetchError> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| FetchError::Transport(e.to_string()))?;

    let status = resp.status().as_u16();
    if status == 429 {
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| Duration::from_secs(secs.clamp(5, 900)));
        return Err(FetchError::RateLimited { retry_after });
    }
    if status == 451 {
        return Err(FetchError::GeoBlocked);
    }
    if !(200..300).contains(&status) {
        return Err(FetchError::HttpStatus(status));
    }

    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(FetchError::TooLarge);
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FetchError::Transport(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FetchError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Fetches and parses a single [`PriceSource`].
pub async fn fetch_source(
    client: &Client,
    source: PriceSource,
    urls: &SourceUrls,
    now: u64,
) -> Result<SourceFetchOutput, FetchError> {
    match source {
        PriceSource::Mexc => {
            let body = fetch_bounded_bytes(client, &urls.mexc, MAX_PRICE_RESPONSE_BYTES).await?;
            parse_mexc(&body, now)
        }
        PriceSource::Biconomy => {
            let body =
                fetch_bounded_bytes(client, &urls.biconomy, MAX_BICONOMY_RESPONSE_BYTES).await?;
            parse_biconomy(&body, now)
        }
        PriceSource::Nonkyc => {
            let body = fetch_bounded_bytes(client, &urls.nonkyc, MAX_PRICE_RESPONSE_BYTES).await?;
            parse_nonkyc(&body, now)
        }
        PriceSource::CoinGecko => {
            let body =
                fetch_bounded_bytes(client, &urls.coingecko, MAX_PRICE_RESPONSE_BYTES).await?;
            parse_coingecko(&body, now)
        }
        PriceSource::CoinPaprika => {
            let body =
                fetch_bounded_bytes(client, &urls.coinpaprika, MAX_PRICE_RESPONSE_BYTES).await?;
            parse_coinpaprika(&body, now)
        }
        PriceSource::Kraken => {
            let body = fetch_bounded_bytes(client, &urls.kraken, MAX_PRICE_RESPONSE_BYTES).await?;
            parse_kraken_indices(&body, now)
        }
        PriceSource::Coinbase => {
            let (btc_res, usdt_res) = tokio::join!(
                fetch_bounded_bytes(client, &urls.coinbase_btc, MAX_PRICE_RESPONSE_BYTES),
                fetch_bounded_bytes(client, &urls.coinbase_usdt, MAX_PRICE_RESPONSE_BYTES),
            );
            let mut btc_usd = None;
            let mut usdt_usd = None;
            let mut first_err = None;

            match btc_res {
                Ok(body) => match parse_coinbase_usd(&body) {
                    Ok(v) => btc_usd = Some(v),
                    Err(e) => first_err = Some(e),
                },
                Err(e) => first_err = Some(e),
            }
            match usdt_res {
                Ok(body) => match parse_coinbase_usd(&body) {
                    Ok(v) => usdt_usd = Some(v),
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                },
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }

            if btc_usd.is_none() && usdt_usd.is_none() {
                return Err(first_err.unwrap_or_else(|| {
                    FetchError::Parse("coinbase returned no USD rates".to_string())
                }));
            }
            Ok(SourceFetchOutput {
                markets: Vec::new(),
                indices: vec![IndexTick {
                    source: PriceSource::Coinbase,
                    btc_usd,
                    usdt_usd,
                    fetched_at: now,
                }],
            })
        }
        PriceSource::Bitstamp => {
            let (btc_res, usdt_res) = tokio::join!(
                fetch_bounded_bytes(client, &urls.bitstamp_btc, MAX_PRICE_RESPONSE_BYTES),
                fetch_bounded_bytes(client, &urls.bitstamp_usdt, MAX_PRICE_RESPONSE_BYTES),
            );
            let mut btc_usd = None;
            let mut usdt_usd = None;
            let mut first_err = None;

            match btc_res {
                Ok(body) => match parse_bitstamp_last(&body) {
                    Ok(v) => btc_usd = Some(v),
                    Err(e) => first_err = Some(e),
                },
                Err(e) => first_err = Some(e),
            }
            match usdt_res {
                Ok(body) => match parse_bitstamp_last(&body) {
                    Ok(v) => usdt_usd = Some(v),
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                },
                Err(e) if first_err.is_none() => first_err = Some(e),
                Err(_) => {}
            }

            if btc_usd.is_none() && usdt_usd.is_none() {
                return Err(first_err.unwrap_or_else(|| {
                    FetchError::Parse("bitstamp returned no valid tickers".to_string())
                }));
            }
            Ok(SourceFetchOutput {
                markets: Vec::new(),
                indices: vec![IndexTick {
                    source: PriceSource::Bitstamp,
                    btc_usd,
                    usdt_usd,
                    fetched_at: now,
                }],
            })
        }
    }
}

fn parse_pos_f64(s: &str) -> Option<f64> {
    let v = s.trim().parse::<f64>().ok()?;
    (v.is_finite() && v > 0.0).then_some(v)
}

fn parse_nonneg_f64(s: &str) -> Option<f64> {
    let v = s.trim().parse::<f64>().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn ms_to_secs(ms: u64) -> Option<u64> {
    if ms == 0 {
        None
    } else if ms > 10_000_000_000 {
        Some(ms / 1_000)
    } else {
        Some(ms)
    }
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix seconds.
fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let s = s.trim().strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let time = time.split('.').next()?;
    let mut tp = time.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let min: u64 = tp.next()?.parse().ok()?;
    let sec: u64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

// ── MEXC ─────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct MexcTicker {
    #[serde(rename = "lastPrice")]
    last_price: Option<String>,
    #[serde(rename = "bidPrice")]
    bid_price: Option<String>,
    #[serde(rename = "askPrice")]
    ask_price: Option<String>,
    volume: Option<String>,
    #[serde(rename = "closeTime")]
    close_time: Option<u64>,
}

/// Parses MEXC `/api/v3/ticker/24hr?symbol=FIROUSDT`.
pub fn parse_mexc(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let t: MexcTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let price = t
        .last_price
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("mexc missing or invalid lastPrice".to_string()))?;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Mexc,
            pair: MarketPair::FiroUsdt,
            price,
            volume_base: t.volume.as_deref().and_then(parse_nonneg_f64),
            bid: t.bid_price.as_deref().and_then(parse_nonneg_f64),
            ask: t.ask_price.as_deref().and_then(parse_nonneg_f64),
            venue_timestamp: t.close_time.and_then(ms_to_secs),
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── Biconomy ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct BiconomyResponse {
    #[serde(default)]
    ticker: Vec<BiconomyTicker>,
}

#[derive(Deserialize)]
struct BiconomyTicker {
    symbol: Option<String>,
    last: Option<String>,
    buy: Option<String>,
    sell: Option<String>,
    vol: Option<String>,
}

/// Parses Biconomy `/api/v1/tickers`, extracting `FIRO_USDT`.
pub fn parse_biconomy(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: BiconomyResponse =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let t = resp
        .ticker
        .into_iter()
        .find(|row| row.symbol.as_deref() == Some("FIRO_USDT"))
        .ok_or_else(|| FetchError::Parse("biconomy FIRO_USDT ticker missing".to_string()))?;
    let price = t
        .last
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("biconomy last price invalid".to_string()))?;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Biconomy,
            pair: MarketPair::FiroUsdt,
            price,
            volume_base: t.vol.as_deref().and_then(parse_nonneg_f64),
            bid: t.buy.as_deref().and_then(parse_nonneg_f64),
            ask: t.sell.as_deref().and_then(parse_nonneg_f64),
            venue_timestamp: None,
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── NonKYC ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct NonkycTicker {
    last_price: Option<String>,
    bid: Option<String>,
    ask: Option<String>,
    base_volume: Option<String>,
}

/// Parses NonKYC `/api/v2/ticker/FIRO_USDT`.
pub fn parse_nonkyc(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let t: NonkycTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let price = t
        .last_price
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("nonkyc last_price invalid".to_string()))?;
    Ok(SourceFetchOutput {
        markets: vec![MarketTick {
            source: PriceSource::Nonkyc,
            pair: MarketPair::FiroUsdt,
            price,
            volume_base: t.base_volume.as_deref().and_then(parse_nonneg_f64),
            bid: t.bid.as_deref().and_then(parse_nonneg_f64),
            ask: t.ask.as_deref().and_then(parse_nonneg_f64),
            venue_timestamp: None,
            fetched_at: now,
        }],
        indices: Vec::new(),
    })
}

// ── CoinGecko ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CoinGeckoSimple {
    zcoin: Option<CoinGeckoCoin>,
    bitcoin: Option<CoinGeckoCoin>,
}

#[derive(Deserialize)]
struct CoinGeckoCoin {
    usd: Option<f64>,
    btc: Option<f64>,
}

/// Parses CoinGecko `/api/v3/simple/price?ids=zcoin,bitcoin&vs_currencies=usd,btc`.
pub fn parse_coingecko(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: CoinGeckoSimple =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let mut out = SourceFetchOutput::default();
    if let Some(firo) = resp.zcoin {
        if let Some(usd) = firo.usd.filter(|v| v.is_finite() && *v > 0.0) {
            out.markets.push(MarketTick {
                source: PriceSource::CoinGecko,
                pair: MarketPair::FiroUsd,
                price: usd,
                volume_base: None,
                bid: None,
                ask: None,
                venue_timestamp: None,
                fetched_at: now,
            });
        }
        if let Some(btc) = firo.btc.filter(|v| v.is_finite() && *v > 0.0) {
            out.markets.push(MarketTick {
                source: PriceSource::CoinGecko,
                pair: MarketPair::FiroBtc,
                price: btc,
                volume_base: None,
                bid: None,
                ask: None,
                venue_timestamp: None,
                fetched_at: now,
            });
        }
    }
    if let Some(btc_usd) = resp
        .bitcoin
        .and_then(|b| b.usd)
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        out.indices.push(IndexTick {
            source: PriceSource::CoinGecko,
            btc_usd: Some(btc_usd),
            usdt_usd: None,
            fetched_at: now,
        });
    }
    if out.markets.is_empty() && out.indices.is_empty() {
        return Err(FetchError::Parse(
            "coingecko returned no valid zcoin/bitcoin prices".to_string(),
        ));
    }
    Ok(out)
}

// ── CoinPaprika ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CoinPaprikaTicker {
    last_updated: Option<String>,
    #[serde(default)]
    quotes: BTreeMap<String, CoinPaprikaQuote>,
}

#[derive(Deserialize)]
struct CoinPaprikaQuote {
    price: Option<f64>,
}

/// Parses CoinPaprika `/v1/tickers/firo-firo?quotes=USD,BTC`.
pub fn parse_coinpaprika(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: CoinPaprikaTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let ts = resp.last_updated.as_deref().and_then(parse_rfc3339_utc);
    let mut out = SourceFetchOutput::default();
    if let Some(usd) = resp
        .quotes
        .get("USD")
        .and_then(|q| q.price)
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        out.markets.push(MarketTick {
            source: PriceSource::CoinPaprika,
            pair: MarketPair::FiroUsd,
            price: usd,
            volume_base: None,
            bid: None,
            ask: None,
            venue_timestamp: ts,
            fetched_at: now,
        });
    }
    if let Some(btc) = resp
        .quotes
        .get("BTC")
        .and_then(|q| q.price)
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        out.markets.push(MarketTick {
            source: PriceSource::CoinPaprika,
            pair: MarketPair::FiroBtc,
            price: btc,
            volume_base: None,
            bid: None,
            ask: None,
            venue_timestamp: ts,
            fetched_at: now,
        });
    }
    if out.markets.is_empty() {
        return Err(FetchError::Parse(
            "coinpaprika returned no valid USD/BTC quotes".to_string(),
        ));
    }
    Ok(out)
}

// ── Kraken / Coinbase / Bitstamp reference indices ───────────────────────────

#[derive(Deserialize)]
struct KrakenResponse {
    #[serde(default)]
    error: Vec<String>,
    #[serde(default)]
    result: BTreeMap<String, KrakenPairTicker>,
}

#[derive(Deserialize)]
struct KrakenPairTicker {
    #[serde(default)]
    c: Vec<String>,
}

/// Parses Kraken `/0/public/Ticker?pair=XXBTZUSD,USDTZUSD`.
pub fn parse_kraken_indices(body: &[u8], now: u64) -> Result<SourceFetchOutput, FetchError> {
    let resp: KrakenResponse =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    if !resp.error.is_empty() {
        return Err(FetchError::Parse(resp.error.join("; ")));
    }
    let btc_usd = resp
        .result
        .get("XXBTZUSD")
        .or_else(|| resp.result.get("XBTUSD"))
        .and_then(|t| t.c.first())
        .and_then(|s| parse_pos_f64(s));
    let usdt_usd = resp
        .result
        .get("USDTZUSD")
        .or_else(|| resp.result.get("USDTUSD"))
        .and_then(|t| t.c.first())
        .and_then(|s| parse_pos_f64(s));
    if btc_usd.is_none() && usdt_usd.is_none() {
        return Err(FetchError::Parse(
            "kraken response contained no recognized pairs".to_string(),
        ));
    }
    Ok(SourceFetchOutput {
        markets: Vec::new(),
        indices: vec![IndexTick {
            source: PriceSource::Kraken,
            btc_usd,
            usdt_usd,
            fetched_at: now,
        }],
    })
}

#[derive(Deserialize)]
struct CoinbaseRatesEnvelope {
    data: CoinbaseRatesData,
}

#[derive(Deserialize)]
struct CoinbaseRatesData {
    rates: BTreeMap<String, String>,
}

/// Parses Coinbase `/v2/exchange-rates?currency=BTC|USDT` USD rate.
pub fn parse_coinbase_usd(body: &[u8]) -> Result<f64, FetchError> {
    let env: CoinbaseRatesEnvelope =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    env.data
        .rates
        .get("USD")
        .and_then(|s| parse_pos_f64(s))
        .ok_or_else(|| FetchError::Parse("coinbase USD rate missing".to_string()))
}

#[derive(Deserialize)]
struct BitstampTicker {
    last: Option<String>,
    bid: Option<String>,
    ask: Option<String>,
}

/// Parses Bitstamp `/api/v2/ticker/{pair}/`.
pub fn parse_bitstamp_last(body: &[u8]) -> Result<f64, FetchError> {
    let t: BitstampTicker =
        serde_json::from_slice(body).map_err(|e| FetchError::Parse(e.to_string()))?;
    let last = t
        .last
        .as_deref()
        .and_then(parse_pos_f64)
        .ok_or_else(|| FetchError::Parse("bitstamp last price invalid".to_string()))?;
    if let (Some(bid), Some(ask)) = (
        t.bid.as_deref().and_then(parse_nonneg_f64),
        t.ask.as_deref().and_then(parse_nonneg_f64),
    ) && (bid <= 0.0 || ask < bid || ((ask - bid) / f64::midpoint(bid, ask)) > 0.05)
    {
        return Err(FetchError::Parse(
            "bitstamp spread/liveness failed".to_string(),
        ));
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::price::aggregate::is_valid_market_tick;

    #[test]
    fn parses_all_firo_exchange_aggregator_and_index_fixtures() {
        let now = 1_798_189_700;

        let mexc = br#"{"symbol":"FIROUSDT","lastPrice":"0.6067","bidPrice":"0.6017","askPrice":"0.6072","volume":"93832.11","closeTime":1798189679653}"#;
        let mexc_out = parse_mexc(mexc, now).unwrap();
        assert!(is_valid_market_tick(&mexc_out.markets[0], now));
        assert!((mexc_out.markets[0].price - 0.6067).abs() < 1e-6);

        let biconomy = br#"{"ticker":[{"symbol":"OTHER_USDT","last":"1.0"},{"symbol":"FIRO_USDT","buy":"0.6025","sell":"0.6085","last":"0.6049","vol":"30037.0944"}]}"#;
        let biconomy_out = parse_biconomy(biconomy, now).unwrap();
        assert!(is_valid_market_tick(&biconomy_out.markets[0], now));
        assert!((biconomy_out.markets[0].price - 0.6049).abs() < 1e-6);

        let nonkyc = br#"{"ticker_id":"FIRO_USDT","last_price":"0.60291","base_volume":"208.6581","bid":"0.60109","ask":"0.60442"}"#;
        let nonkyc_out = parse_nonkyc(nonkyc, now).unwrap();
        assert!(is_valid_market_tick(&nonkyc_out.markets[0], now));

        let cg = br#"{"zcoin":{"usd":0.606073,"btc":1.212e-05},"bitcoin":{"usd":49954,"btc":1.0}}"#;
        let cg_out = parse_coingecko(cg, now).unwrap();
        assert_eq!(cg_out.markets.len(), 2);
        assert_eq!(cg_out.indices.len(), 1);
        assert!((cg_out.indices[0].btc_usd.unwrap() - 49_954.0).abs() < 1e-3);

        let cp = br#"{"id":"firo-firo","last_updated":"2026-12-25T09:08:06Z","quotes":{"USD":{"price":0.606},"BTC":{"price":0.00001214}}}"#;
        let cp_out = parse_coinpaprika(cp, now).unwrap();
        assert_eq!(cp_out.markets.len(), 2);
        assert!(is_valid_market_tick(&cp_out.markets[0], now));

        let kraken = br#"{"result":{"XXBTZUSD":{"c":["49950.0","1"]},"USDTZUSD":{"c":["0.9994","1"]}},"error":[]}"#;
        let kr_out = parse_kraken_indices(kraken, now).unwrap();
        assert!((kr_out.indices[0].btc_usd.unwrap() - 49_950.0).abs() < 1e-3);
        assert!((kr_out.indices[0].usdt_usd.unwrap() - 0.9994).abs() < 1e-6);

        let cb = br#"{"data":{"currency":"BTC","rates":{"USD":"49960.50"}}}"#;
        assert!((parse_coinbase_usd(cb).unwrap() - 49_960.50).abs() < 1e-3);

        let bs = br#"{"last":"49955.00","bid":"49950.00","ask":"49960.00"}"#;
        assert!((parse_bitstamp_last(bs).unwrap() - 49_955.00).abs() < 1e-3);
    }

    #[tokio::test]
    #[ignore = "live network smoke test against real exchange and aggregator HTTPS endpoints"]
    async fn live_sources_smoke_test() {
        let cfg = crate::price::PriceConfig::default();
        let (mut svc, _) = crate::price::PriceService::new(cfg).unwrap();
        let snap = svc.fetch_once().await;
        eprintln!(
            "live firo price snapshot: firo_usd={:?} firo_btc={:?} btc_usd={:?} stale={}",
            snap.firo_usd,
            snap.firo_btc,
            snap.btc_usd,
            snap.is_stale()
        );
        assert!(snap.firo_usd.is_some(), "expected live FIRO/USD");
        assert!(snap.firo_btc.is_some(), "expected live FIRO/BTC");
    }
}
