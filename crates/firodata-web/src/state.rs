//! Shared web server state and formatting/SVG helpers.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use axum::body::Bytes;
use firo_rs::{Network, TxType, Txid};
use firodata_crawler::NetworkSnapshot;
use firodata_db::{AddrKey, ChainStore, DailyStats, ScriptKind, SparkNameRecord};
use firodata_sync::{LiveEvent, Mempool, MempoolSnapshot, SyncStatus, TxBroadcaster};
use tokio::sync::{broadcast, watch};

use crate::price::{PriceSnapshot, fmt_btc_rate, fmt_usd_price};

/// Shared state injected into all Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    /// Embedded `chain.redb` + LZ4 block store.
    pub store: Arc<ChainStore>,
    /// Lock-free sync status snapshot.
    pub sync_status: Arc<ArcSwap<SyncStatus>>,
    /// Lock-free live mempool.
    pub mempool: Arc<Mempool>,
    /// Raw transaction P2P broadcaster.
    pub broadcaster: Arc<TxBroadcaster>,
    /// Lock-free network map snapshot.
    pub crawler_snap: Arc<ArcSwap<NetworkSnapshot>>,
    /// Lock-free FIRO/USD and FIRO/BTC exchange-rate snapshot (`None` when disabled).
    pub price: Option<Arc<ArcSwap<PriceSnapshot>>>,
    /// Broadcast channel pushing real-time events to `/ws` subscribers.
    pub events_tx: broadcast::Sender<LiveEvent>,
    /// Graceful shutdown signal watched by long-lived `/ws` tasks.
    pub shutdown: watch::Receiver<bool>,
    /// Configured Firo network.
    pub network: Network,
}

/// Shared layout chrome data embedded into every Askama page template.
#[derive(Debug, Clone)]
pub struct Chrome {
    /// Page `<title>` prefix.
    pub title: String,
    /// Active sidebar navigation key (`dashboard`, `blocks`, `mempool`, `names`, `masternodes`, `map`, `nodes`, `charts`, `tools`).
    pub active_nav: &'static str,
    /// Network label (`Mainnet`, `Testnet`, `Devnet`, `Regtest`).
    pub net_name: &'static str,
    /// Whether IBD/catch-up syncing is active.
    pub syncing: bool,
    /// Current indexed block height (formatted with commas).
    pub tip_height: String,
    /// Current header tip height (formatted with commas).
    pub header_height: String,
    /// Reachable network peers count.
    pub peer_count: usize,
    /// Versioned CSS URL.
    pub css_url: String,
    /// Versioned theme bootstrap JS URL (loaded synchronously in `<head>`).
    pub theme_js_url: String,
    /// Versioned JS URL.
    pub js_url: String,
    /// Versioned worldmap JS URL.
    pub map_js_url: String,
    /// Versioned Firo SVG mark URL.
    pub logo_url: String,
    /// Absolute versioned Open Graph card PNG URL.
    pub og_image_url: String,
    /// Binary version string.
    pub version: &'static str,
    /// Formatted FIRO/USD price for the sidebar status card (when enabled & available).
    pub firo_usd: Option<String>,
    /// Formatted FIRO/BTC rate for the sidebar status card (when enabled & available).
    pub firo_btc: Option<String>,
    /// Whether the displayed sidebar price is stale.
    pub price_stale: bool,
}

impl AppState {
    /// Loads the latest cached [`PriceSnapshot`] if the price feed is enabled and has data.
    #[must_use]
    pub fn live_price(&self) -> Option<Arc<PriceSnapshot>> {
        let snap = self.price.as_ref()?.load_full();
        snap.has_data().then_some(snap)
    }

    /// Builds [`Chrome`] for the given page title and active nav section.
    pub fn chrome(&self, title: impl Into<String>, active_nav: &'static str) -> Chrome {
        let sync = self.sync_status.load();
        let net = self.crawler_snap.load();
        let price = self.live_price();
        let firo_usd = price
            .as_deref()
            .and_then(PriceSnapshot::firo_usd_price)
            .map(fmt_usd_price);
        let firo_btc = price
            .as_deref()
            .and_then(PriceSnapshot::firo_btc_price)
            .map(fmt_btc_rate);
        let price_stale = price.as_deref().is_some_and(PriceSnapshot::is_stale);
        let net_name = match self.network {
            Network::Mainnet => "Mainnet",
            Network::Testnet => "Testnet",
            Network::Devnet => "Devnet",
            Network::Regtest => "Regtest",
        };
        Chrome {
            title: title.into(),
            active_nav,
            net_name,
            syncing: sync.syncing,
            tip_height: fmt_int(u64::from(sync.indexed_height)),
            header_height: fmt_int(u64::from(sync.header_height)),
            peer_count: net.summary.total_reachable,
            css_url: crate::assets::asset_url("css/main.css"),
            theme_js_url: crate::assets::asset_url("js/theme.js"),
            js_url: crate::assets::asset_url("js/app.js"),
            map_js_url: crate::assets::asset_url("js/worldmap.js"),
            logo_url: crate::assets::asset_url("images/firo.svg"),
            og_image_url: format!(
                "https://data.firo.one{}",
                crate::assets::asset_url("images/og-card.png")
            ),
            version: env!("APP_BUILD_VERSION"),
            firo_usd,
            firo_btc,
            price_stale,
        }
    }
}

/// Precomputed Spark Name directory entry cached per [`ChainStore::write_generation`].
#[derive(Debug, Clone)]
pub struct SparkNameCachedRow {
    /// Underlying database record.
    pub record: SparkNameRecord,
    /// Full lowercase hex txid string.
    pub txid_hex: String,
    /// Shortened txid display string.
    pub txid_short: String,
    /// Alphabet filter bucket (`0` = `#`, `1..=26` = `A..=Z`).
    pub bucket: usize,
}

struct CachedMapPayloads {
    snapshot: Arc<NetworkSnapshot>,
    nodes_html_json: Arc<str>,
    api_nodes_json: Bytes,
    api_summary_json: Bytes,
}

struct CachedMempoolJson {
    snapshot: Arc<MempoolSnapshot>,
    bytes: Bytes,
}

struct CachedApiDocsExamples {
    indexed_height: Option<u32>,
    indexed_hash: [u8; 32],
    network: Network,
    example_height: String,
    example_txid: String,
    example_address: String,
}

/// Cache slot paired with a per-slot miss coalescing mutex so concurrent readers
/// on a generation bump do not stampede into duplicate DB scans or JSON encodes.
struct CoalescedSlot<T> {
    value: RwLock<Option<T>>,
    build_lock: Mutex<()>,
}

impl<T> Default for CoalescedSlot<T> {
    fn default() -> Self {
        Self {
            value: RwLock::new(None),
            build_lock: Mutex::new(()),
        }
    }
}

type DailyStatsCache = CoalescedSlot<(u64, Arc<[(u32, DailyStats)]>)>;

#[derive(Default)]
struct WebCachesInner {
    spark_names_api: CoalescedSlot<(u64, u32, Bytes)>,
    masternodes_api: CoalescedSlot<(u64, Bytes)>,
    quorums_api: CoalescedSlot<(u64, Bytes)>,
    daily_stats: DailyStatsCache,
    charts_api: CoalescedSlot<(u64, Bytes)>,
    spark_names_dir: CoalescedSlot<(u64, Arc<[SparkNameCachedRow]>)>,
    map_cache: CoalescedSlot<CachedMapPayloads>,
    mempool_api: CoalescedSlot<CachedMempoolJson>,
    api_docs_examples: CoalescedSlot<CachedApiDocsExamples>,
}

/// Router-scoped response and directory caches invalidated by [`ChainStore::write_generation`]
/// and `Arc::ptr_eq` on immutable [`NetworkSnapshot`] / [`MempoolSnapshot`] instances.
#[derive(Clone, Default)]
pub struct WebCaches(Arc<WebCachesInner>);

impl WebCaches {
    /// Returns cached `/api/v1/spark/names` JSON bytes for `(store.write_generation(), tip_height)`.
    pub fn spark_names_api_json(&self, store: &ChainStore, tip_height: u32) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.spark_names_api.value.read()
            && let Some((cached_gen, cached_tip, ref bytes)) = *guard
            && cached_gen == gen_before
            && cached_tip == tip_height
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .spark_names_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.spark_names_api.value.read()
            && let Some((cached_gen, cached_tip, ref bytes)) = *guard
            && cached_gen == gen_before
            && cached_tip == tip_height
        {
            return bytes.clone();
        }
        let dir = self.spark_names_dir(store);
        let mut active = Vec::with_capacity(dir.len());
        let mut inactive = Vec::new();
        for entry in dir.iter() {
            let mut rec = entry.record.clone();
            rec.active = firodata_db::is_spark_name_active(&rec, tip_height);
            if rec.active {
                active.push(rec);
            } else {
                inactive.push(rec);
            }
        }
        active.extend(inactive);
        let bytes = Bytes::from(serde_json::to_vec(&active).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.spark_names_api.value.write()
        {
            *guard = Some((gen_before, tip_height, bytes.clone()));
        }
        bytes
    }

    /// Returns cached `/api/v1/masternodes` JSON bytes for `store.write_generation()`.
    pub fn masternodes_api_json(&self, store: &ChainStore) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.masternodes_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .masternodes_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.masternodes_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let list = store.list_masternodes(10_000).unwrap_or_default();
        let bytes = Bytes::from(serde_json::to_vec(&list).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.masternodes_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns cached `/api/v1/quorums` JSON bytes for `store.write_generation()`.
    pub fn quorums_api_json(&self, store: &ChainStore) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.quorums_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .quorums_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.quorums_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let list = store.cached_quorums().unwrap_or_else(|_| Arc::from([]));
        let bytes = Bytes::from(serde_json::to_vec(&*list).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.quorums_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns cached daily chart rows for `store.write_generation()`.
    pub fn daily_stats(&self, store: &ChainStore) -> Arc<[(u32, DailyStats)]> {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.daily_stats.value.read()
            && let Some((cached_gen, ref rows)) = *guard
            && cached_gen == gen_before
        {
            return Arc::clone(rows);
        }
        let _build = self
            .0
            .daily_stats
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.daily_stats.value.read()
            && let Some((cached_gen, ref rows)) = *guard
            && cached_gen == gen_before
        {
            return Arc::clone(rows);
        }
        let rows: Arc<[(u32, DailyStats)]> =
            Arc::from(store.list_daily_stats().unwrap_or_default());
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.daily_stats.value.write()
        {
            *guard = Some((gen_before, Arc::clone(&rows)));
        }
        rows
    }

    /// Returns cached `/api/v1/charts` JSON bytes for `store.write_generation()`.
    pub fn charts_api_json(&self, store: &ChainStore) -> Bytes {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.charts_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let _build = self
            .0
            .charts_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.charts_api.value.read()
            && let Some((cached_gen, ref bytes)) = *guard
            && cached_gen == gen_before
        {
            return bytes.clone();
        }
        let daily = self.daily_stats(store);
        let bytes = Bytes::from(serde_json::to_vec(&*daily).unwrap_or_else(|_| b"[]".to_vec()));
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.charts_api.value.write()
        {
            *guard = Some((gen_before, bytes.clone()));
        }
        bytes
    }

    /// Returns the cached Spark Names directory for `/names`, pre-sorted by `name` ascending
    /// and precomputing txid hex strings and letter buckets once per [`ChainStore::write_generation`].
    pub fn spark_names_dir(&self, store: &ChainStore) -> Arc<[SparkNameCachedRow]> {
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.spark_names_dir.value.read()
            && let Some((cached_gen, ref rows)) = *guard
            && cached_gen == gen_before
        {
            return Arc::clone(rows);
        }
        let _build = self
            .0
            .spark_names_dir
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_before = store.write_generation();
        if let Ok(guard) = self.0.spark_names_dir.value.read()
            && let Some((cached_gen, ref rows)) = *guard
            && cached_gen == gen_before
        {
            return Arc::clone(rows);
        }
        let mut all = store.list_spark_names(10_000).unwrap_or_default();
        all.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let rows: Arc<[SparkNameCachedRow]> = all
            .into_iter()
            .map(|record| {
                let txid_hex = Txid::from_bytes(record.txid).to_string();
                let txid_short = short_hash(&txid_hex);
                let bucket = match record.name.as_bytes().first().copied() {
                    Some(b) if b.is_ascii_alphabetic() => {
                        (b.to_ascii_lowercase() - b'a') as usize + 1
                    }
                    _ => 0,
                };
                SparkNameCachedRow {
                    record,
                    txid_hex,
                    txid_short,
                    bucket,
                }
            })
            .collect();
        if store.write_generation() == gen_before
            && let Ok(mut guard) = self.0.spark_names_dir.value.write()
        {
            *guard = Some((gen_before, Arc::clone(&rows)));
        }
        rows
    }

    /// Fast-path lookup for cached map JSON payloads matching `snap` by pointer identity.
    pub fn try_map_payloads_cached(
        &self,
        snap: &Arc<NetworkSnapshot>,
    ) -> Option<(Arc<str>, Bytes, Bytes)> {
        let guard = self.0.map_cache.value.read().ok()?;
        let entry = guard.as_ref()?;
        if Arc::ptr_eq(&entry.snapshot, snap) {
            Some((
                Arc::clone(&entry.nodes_html_json),
                entry.api_nodes_json.clone(),
                entry.api_summary_json.clone(),
            ))
        } else {
            None
        }
    }

    fn map_payloads(&self, snap: &Arc<NetworkSnapshot>) -> (Arc<str>, Bytes, Bytes) {
        if let Some(hit) = self.try_map_payloads_cached(snap) {
            return hit;
        }
        let _build = self
            .0
            .map_cache
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = self.try_map_payloads_cached(snap) {
            return hit;
        }
        let raw_nodes = serde_json::to_string(&snap.nodes).unwrap_or_else(|_| "[]".to_string());
        let api_nodes_json = Bytes::copy_from_slice(raw_nodes.as_bytes());
        let nodes_html_json: Arc<str> = Arc::from(escape_json_for_html_script(raw_nodes));
        let api_summary_json =
            Bytes::from(serde_json::to_vec(&snap.summary).unwrap_or_else(|_| b"{}".to_vec()));
        if let Ok(mut guard) = self.0.map_cache.value.write() {
            *guard = Some(CachedMapPayloads {
                snapshot: Arc::clone(snap),
                nodes_html_json: Arc::clone(&nodes_html_json),
                api_nodes_json: api_nodes_json.clone(),
                api_summary_json: api_summary_json.clone(),
            });
        }
        (nodes_html_json, api_nodes_json, api_summary_json)
    }

    /// Returns cached HTML-escaped nodes JSON for `/map`, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_nodes_html_json(&self, snap: &Arc<NetworkSnapshot>) -> Arc<str> {
        self.map_payloads(snap).0
    }

    /// Returns cached `/api/v1/map/nodes` JSON bytes, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_nodes_api_json(&self, snap: &Arc<NetworkSnapshot>) -> Bytes {
        self.map_payloads(snap).1
    }

    /// Returns cached `/api/v1/map/summary` JSON bytes, keyed by `Arc::ptr_eq(snap)`.
    pub fn map_summary_api_json(&self, snap: &Arc<NetworkSnapshot>) -> Bytes {
        self.map_payloads(snap).2
    }

    /// Fast-path lookup for cached `/api/v1/mempool` JSON matching `snap` by pointer identity.
    pub fn try_mempool_api_json_cached(&self, snap: &Arc<MempoolSnapshot>) -> Option<Bytes> {
        let guard = self.0.mempool_api.value.read().ok()?;
        let entry = guard.as_ref()?;
        if Arc::ptr_eq(&entry.snapshot, snap) {
            Some(entry.bytes.clone())
        } else {
            None
        }
    }

    /// Returns cached `/api/v1/mempool` JSON bytes, keyed by `Arc::ptr_eq(snap)`.
    pub fn mempool_api_json(&self, snap: &Arc<MempoolSnapshot>) -> Bytes {
        if let Some(hit) = self.try_mempool_api_json_cached(snap) {
            return hit;
        }
        let _build = self
            .0
            .mempool_api
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = self.try_mempool_api_json_cached(snap) {
            return hit;
        }
        let bytes = Bytes::from(serde_json::to_vec(&**snap).unwrap_or_else(|_| b"{}".to_vec()));
        if let Ok(mut guard) = self.0.mempool_api.value.write() {
            *guard = Some(CachedMempoolJson {
                snapshot: Arc::clone(snap),
                bytes: bytes.clone(),
            });
        }
        bytes
    }

    /// Returns cached `(example_height, example_txid, example_address)` for `/api`, keyed by
    /// the current indexed tip `(height, hash)`.
    pub fn api_docs_examples(
        &self,
        store: &ChainStore,
        network: Network,
    ) -> (String, String, String) {
        let summary = store.chain_summary().unwrap_or_default();
        if let Ok(guard) = self.0.api_docs_examples.value.read()
            && let Some(ref entry) = *guard
            && entry.indexed_height == summary.indexed_height
            && entry.indexed_hash == summary.indexed_hash
            && entry.network == network
        {
            return (
                entry.example_height.clone(),
                entry.example_txid.clone(),
                entry.example_address.clone(),
            );
        }
        let _build = self
            .0
            .api_docs_examples
            .build_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let summary = store.chain_summary().unwrap_or_default();
        if let Ok(guard) = self.0.api_docs_examples.value.read()
            && let Some(ref entry) = *guard
            && entry.indexed_height == summary.indexed_height
            && entry.indexed_hash == summary.indexed_hash
            && entry.network == network
        {
            return (
                entry.example_height.clone(),
                entry.example_txid.clone(),
                entry.example_address.clone(),
            );
        }

        let example_height = summary
            .indexed_height
            .map_or_else(|| "best".to_string(), |h| h.to_string());
        let mut example_txid = String::new();
        let mut example_address = String::new();
        if let Some(h) = summary.indexed_height
            && let Ok(Some(block)) = store.read_block(h)
            && let Some(tx) = block.transactions.first()
        {
            example_txid = tx.txid().to_string();
            for out in &tx.outputs {
                if let Some(addr) = AddrKey::from_script(&out.script_pubkey, network)
                    .and_then(|k| k.to_address(network))
                {
                    example_address = addr.to_string();
                    break;
                }
            }
        }
        let after = store.chain_summary().unwrap_or_default();
        if after.indexed_height == summary.indexed_height
            && after.indexed_hash == summary.indexed_hash
            && let Ok(mut guard) = self.0.api_docs_examples.value.write()
        {
            *guard = Some(CachedApiDocsExamples {
                indexed_height: summary.indexed_height,
                indexed_hash: summary.indexed_hash,
                network,
                example_height: example_height.clone(),
                example_txid: example_txid.clone(),
                example_address: example_address.clone(),
            });
        }
        (example_height, example_txid, example_address)
    }
}

/// Allocation-free ASCII case-insensitive substring check (`needle_lower_ascii` must be lowercase).
#[inline]
pub fn contains_ascii_ci(haystack: &str, needle_lower_ascii: &str) -> bool {
    if needle_lower_ascii.is_empty() {
        return true;
    }
    let needle = needle_lower_ascii.as_bytes();
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Escapes already-serialized JSON so it is safe to embed inside an HTML
/// `<script type="application/json">` tag without an extra serialization pass.
pub fn escape_json_for_html_script(raw: String) -> String {
    if !raw.bytes().any(|b| matches!(b, b'&' | b'<' | b'>' | 0xe2)) {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + 64);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("\\u0026"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

/// Serializes `val` as JSON safe for embedding inside an HTML `<script type="application/json">`
/// tag in a single pass, avoiding intermediate allocation passes when no escaping is needed.
pub fn json_for_html_script_single_pass<T: serde::Serialize>(val: &T) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "[]".into());
    escape_json_for_html_script(raw)
}

/// Formats satoshis as a clean FIRO decimal string (e.g. `12,345.67890000`).
pub fn fmt_firo(sat: u64) -> String {
    let whole = sat / 100_000_000;
    let frac = sat % 100_000_000;
    format!("{}.{frac:08}", fmt_int(whole))
}

/// Formats satoshis as a compact 2-decimal FIRO string for KPI cards (e.g. `25,001.16`).
pub fn fmt_firo_short(sat: u64) -> String {
    let whole = sat / 100_000_000;
    let cents = (sat % 100_000_000) / 1_000_000;
    format!("{}.{cents:02}", fmt_int(whole))
}

/// Formats a signed satoshi delta (`+1.25000000` / `-0.50000000`).
pub fn fmt_firo_signed(delta: i64) -> String {
    if delta >= 0 {
        format!("+{}", fmt_firo(delta as u64))
    } else {
        format!("-{}", fmt_firo(delta.unsigned_abs()))
    }
}

/// Formats a signed satoshi delta as a plain decimal FIRO string without thousands
/// separators, safe for unquoted CSV numeric columns (e.g. `+1234.50000000` / `-0.50000000`).
pub fn fmt_firo_signed_plain(delta: i64) -> String {
    let sign = if delta >= 0 { '+' } else { '-' };
    let sat = delta.unsigned_abs();
    let whole = sat / 100_000_000;
    let frac = sat % 100_000_000;
    format!("{sign}{whole}.{frac:08}")
}

/// Inserts ASCII comma thousands separators into an unsigned decimal digit string.
fn fmt_digits(digits: &str) -> String {
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Formats an unsigned integer with thousands separators.
pub fn fmt_int(n: u64) -> String {
    fmt_digits(&n.to_string())
}

/// Formats a signed integer with thousands separators.
pub fn fmt_signed_int(n: i128) -> String {
    if n < 0 {
        format!("-{}", fmt_digits(&n.unsigned_abs().to_string()))
    } else {
        fmt_digits(&n.to_string())
    }
}

/// Formats a floating-point number with thousands separators and fixed decimals.
pub fn fmt_float(v: f64, decimals: usize) -> String {
    if !v.is_finite() {
        return "—".to_string();
    }
    let formatted = format!("{v:.decimals$}");
    let (sign, rest) = formatted
        .strip_prefix('-')
        .map_or(("", formatted.as_str()), |r| ("-", r));
    match rest.split_once('.') {
        Some((int_part, frac_part)) => format!("{sign}{}.{frac_part}", fmt_digits(int_part)),
        None => format!("{sign}{}", fmt_digits(rest)),
    }
}

/// Shortens a 64-char hex hash for table display (`4a2cf033…adc7bf4c`).
pub fn short_hash(hex_str: &str) -> String {
    if hex_str.len() <= 18 {
        hex_str.to_string()
    } else {
        format!("{}…{}", &hex_str[..10], &hex_str[hex_str.len() - 8..])
    }
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn fmt_utc(ts: u64) -> String {
    if ts == 0 {
        return "—".to_string();
    }
    let days = (ts / 86_400) as i64;
    let secs_of_day = ts % 86_400;
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

/// Howard Hinnant's civil-from-days algorithm (UTC, no external datetime crate needed).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Computes floating-point mining difficulty from compact `nBits` (Bitcoin/Firo standard).
pub fn difficulty_from_bits(bits: u32) -> f64 {
    let shift = (bits >> 24) & 0xff;
    let mant = f64::from(bits & 0x00ff_ffff);
    if mant == 0.0 {
        return 0.0;
    }
    let mut diff = f64::from(0x0000_ffff) / mant;
    let mut s = shift;
    while s < 29 {
        diff *= 256.0;
        s += 1;
    }
    while s > 29 {
        diff /= 256.0;
        s -= 1;
    }
    diff
}

/// Human-readable label for a Firo [`TxType`].
pub const fn tx_type_label(tx_type: i16) -> &'static str {
    match TxType::from_i16(tx_type) {
        TxType::Normal => "Standard",
        TxType::ProviderRegister => "ProRegTx",
        TxType::ProviderUpdateService => "ProUpServTx",
        TxType::ProviderUpdateRegistrar => "ProUpRegTx",
        TxType::ProviderUpdateRevoke => "ProUpRevTx",
        TxType::Coinbase => "CbTx",
        TxType::QuorumCommitment => "QuorumCommit",
        TxType::Spork => "Spork",
        TxType::Lelantus => "Lelantus",
        TxType::Spark => "Spark V1",
        TxType::Alias => "Spark Name",
        TxType::SparkV2 => "Spark V2",
        TxType::Unknown(_) => "Special",
    }
}

/// Human-readable label for a [`ScriptKind`].
pub const fn script_kind_label(kind: ScriptKind) -> &'static str {
    match kind {
        ScriptKind::P2pkh => "P2PKH",
        ScriptKind::P2sh => "P2SH",
        ScriptKind::Exchange => "Exchange",
        ScriptKind::P2pk => "P2PK",
        ScriptKind::OpReturn => "OP_RETURN",
        ScriptKind::SparkMint => "Spark Mint",
        ScriptKind::SparkSMint => "Spark Shielded",
        ScriptKind::ZerocoinMint => "Zerocoin Mint",
        ScriptKind::SigmaMint => "Sigma Mint",
        ScriptKind::LelantusMint => "Lelantus Mint",
        ScriptKind::NonStandard => "Non-standard",
    }
}

/// Builds an inline SVG polyline + area polygon for a series of `f64` values (zero JS needed).
#[allow(clippy::cast_precision_loss)]
pub fn build_svg_series(values: &[f64], width: f64, height: f64) -> (String, String, f64, f64) {
    if values.is_empty() {
        return (String::new(), String::new(), 0.0, 0.0);
    }
    let min_v = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max_v - min_v).max(1e-9);
    let pad_y = 14.0;
    let usable_h = (height - pad_y * 2.0).max(1.0);
    let n = values.len();

    let mut line_pts = String::with_capacity(n * 14);
    for (i, &v) in values.iter().enumerate() {
        let x = if n == 1 {
            width / 2.0
        } else {
            (i as f64) / ((n - 1) as f64) * width
        };
        let y = height - pad_y - ((v - min_v) / span) * usable_h;
        if i > 0 {
            line_pts.push(' ');
        }
        let _ = write!(line_pts, "{x:.1},{y:.1}");
    }

    let area_pts = format!("0,{height:.1} {line_pts} {width:.1},{height:.1}");
    (line_pts, area_pts, min_v, max_v)
}

#[cfg(test)]
mod tests {
    use super::{fmt_float, fmt_int, fmt_signed_int};

    #[test]
    fn number_formatters_add_thousands_commas() {
        assert_eq!(fmt_int(0), "0");
        assert_eq!(fmt_int(999), "999");
        assert_eq!(fmt_int(1_000), "1,000");
        assert_eq!(fmt_int(1_234_567), "1,234,567");

        assert_eq!(fmt_signed_int(-1_234_567), "-1,234,567");
        assert_eq!(fmt_signed_int(-999), "-999");
        assert_eq!(fmt_signed_int(0), "0");
        assert_eq!(fmt_signed_int(1_000), "1,000");

        assert_eq!(fmt_float(0.0, 2), "0.00");
        assert_eq!(fmt_float(12_345.678_9, 2), "12,345.68");
        assert_eq!(fmt_float(999.999, 2), "1,000.00");
        assert_eq!(fmt_float(-1_234.5, 4), "-1,234.5000");
        assert_eq!(fmt_float(f64::NAN, 2), "—");
    }
}
