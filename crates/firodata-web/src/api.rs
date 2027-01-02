//! REST JSON API (`/api/v1/*`) and live WebSocket (`/ws`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ConnectInfo;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine as _;
use firo_rs::crypto::verify_message;
use firo_rs::primitives::encoding::{deserialize, serialized_size};
use firo_rs::{BlockHash, Transaction, TransparentAddress, TransparentAddressKind, Txid};
use firodata_db::{AddrKey, SparkEventKind};
use firodata_sync::live::MAX_BROADCAST_TX_BYTES;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

use crate::pages::decode_extra_payload_value;
use crate::state::{AppState, WebCaches, difficulty_from_bits, fmt_firo, tx_type_label};

/// Maximum number of transaction outputs materialized in a `POST /api/v1/tools/decode` response.
pub const MAX_DECODE_OUTPUTS: usize = 2_000;

/// Maximum base64 length accepted for a 65-byte compact message signature (88 chars + headroom).
const MAX_VERIFY_SIG_BASE64_LEN: usize = 128;

/// Bounds concurrent blocking `/api/v1/tools/decode` operations across all HTTP clients.
#[derive(Clone)]
pub struct DecodeLimiter {
    permits: Arc<Semaphore>,
}

impl DecodeLimiter {
    /// Creates a new [`DecodeLimiter`] allowing up to `max_concurrent` active decodes.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }
}

async fn run_blocking(f: impl FnOnce() -> Response + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(resp) => resp,
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "worker task failed").into_response(),
    }
}

/// Returns pre-serialized JSON bytes with `application/json` content type without copying.
fn json_bytes_response(bytes: Bytes) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response()
}

/// `GET /api/v1` — machine-readable index of available API endpoints.
pub async fn api_index(State(state): State<AppState>) -> Response {
    Json(json!({
        "service": "firodata-rs",
        "network": state.network.network_id(),
        "version": env!("CARGO_PKG_VERSION"),
        "docs": "/api",
        "endpoints": [
            { "method": "GET",  "path": "/api/v1",                      "description": "API endpoint index" },
            { "method": "GET",  "path": "/api/v1/status",               "description": "Chain, mempool, and network-map health summary" },
            { "method": "GET",  "path": "/api/v1/supply",               "description": "Mined block subsidy, Firo Core gettotalsupply historical adjustments, and circulating supply" },
            { "method": "GET",  "path": "/api/v1/price",                "description": "Cached multi-source FIRO/USD and FIRO/BTC exchange rates" },
            { "method": "GET",  "path": "/api/v1/blocks",               "query": "from=<height>&limit=<1..100>", "description": "Paginated block summaries" },
            { "method": "GET",  "path": "/api/v1/block/{id}",           "description": "Block header metadata and txids (height, hash, or 'best')" },
            { "method": "GET",  "path": "/api/v1/tx/{txid}",            "description": "Confirmed or mempool transaction details and decoded payload" },
            { "method": "GET",  "path": "/api/v1/address/{addr}",       "description": "Address totals and up to 200 UTXOs" },
            { "method": "GET",  "path": "/api/v1/mempool",              "description": "Live mempool snapshot and InstantSend locks" },
            { "method": "GET",  "path": "/api/v1/spark",                "query": "before=<h:idx>&limit=<1..100>", "description": "Spark shielded pool balance, flows, daily series, and paginated recent events" },
            { "method": "GET",  "path": "/api/v1/spark/names",          "description": "Registered Spark Names directory" },
            { "method": "GET",  "path": "/api/v1/richlist",             "query": "limit=<1..500>", "description": "Transparent balance distribution and top funded addresses" },
            { "method": "GET",  "path": "/api/v1/masternodes",          "description": "Verified Deterministic Masternode List" },
            { "method": "GET",  "path": "/api/v1/quorums",              "description": "Verified LLMQ quorums" },
            { "method": "GET",  "path": "/api/v1/charts",               "description": "Daily chain statistics time series" },
            { "method": "GET",  "path": "/api/v1/map/summary",          "description": "Network map summary, top countries, ASNs, and user agents" },
            { "method": "GET",  "path": "/api/v1/map/nodes",            "description": "Reachable public P2P nodes" },
            { "method": "POST", "path": "/api/v1/tools/decode",         "description": "Decode a raw hex Firo transaction" },
            { "method": "POST", "path": "/api/v1/tools/broadcast",      "description": "Validate and relay a signed raw Firo transaction over P2P" },
            { "method": "POST", "path": "/api/v1/tools/verify-message", "description": "Verify a signed Firo message" },
            { "method": "GET",  "path": "/ws",                          "description": "WebSocket live event stream" },
            { "method": "GET",  "path": "/download/address/{addr}.csv", "description": "Address transaction history CSV export" }
        ]
    }))
    .into_response()
}

/// `GET /api/v1/price` — returns cached multi-source FIRO/USD and FIRO/BTC exchange rates.
pub async fn api_price(State(state): State<AppState>) -> Response {
    let Some(price_slot) = &state.price else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "price feed disabled" })),
        )
            .into_response();
    };
    let snap = price_slot.load();
    let Some(body) = snap.to_api_response() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "price data not yet available" })),
        )
            .into_response();
    };
    let cache_control = if body.stale {
        HeaderValue::from_static("no-cache")
    } else {
        HeaderValue::from_static("public, max-age=30")
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, cache_control)],
        Json(body),
    )
        .into_response()
}

/// `GET /api/v1/supply` — returns mined block subsidy, Firo Core `gettotalsupply`
/// mainnet historical adjustments, and effective circulating supply.
pub async fn api_supply(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let summary = state.store.chain_summary().unwrap_or_default();
        let supply = firodata_db::supply_breakdown(
            state.network,
            summary.indexed_height,
            summary.total_issued_sat,
        );
        let code = if summary.indexed_height.is_some() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (
            code,
            Json(json!({
                "network": state.network.network_id(),
                "height": supply.indexed_height,
                "mined_subsidy_sat": supply.mined_issued_sat,
                "mined_subsidy_firo": fmt_firo(supply.mined_issued_sat),
                "adjustments": {
                    "zerocoin_forge_sat": supply.zerocoin_forge_sat,
                    "cve_2018_17144_sat": supply.cve_2018_17144_sat,
                    "unrecoverable_burn_sat": supply.unrecoverable_burn_sat,
                    "net_sat": supply.net_adjustment_sat,
                },
                "circulating_supply_sat": supply.circulating_supply_sat,
                "circulating_supply_firo": fmt_firo(supply.circulating_supply_sat),
            })),
        )
            .into_response()
    })
    .await
}

#[derive(Serialize)]
struct ApiStatusResponse {
    network: &'static str,
    version: &'static str,
    syncing: bool,
    header_height: Option<u32>,
    indexed_height: Option<u32>,
    indexed_hash: String,
    total_txs: u64,
    live_utxo_count: u64,
    funded_address_count: u64,
    total_issued_sat: u64,
    total_issued_firo: String,
    circulating_supply_sat: u64,
    circulating_supply_firo: String,
    spark_pool_sat: u64,
    spark_pool_firo: String,
    spark_pool_percent: f64,
    spark_minted_sat: u64,
    spark_unshielded_sat: u64,
    spark_fees_sat: u64,
    spark_coins: u64,
    spark_tags: u64,
    spark_mints: u64,
    spark_spends: u64,
    masternodes_valid: u32,
    masternodes_total: u32,
    mempool_txs: usize,
    mempool_bytes: usize,
    reachable_nodes: usize,
    discovered_nodes: usize,
}

/// `GET /api/v1/status` — returns chain, mempool, and network-map health summary.
pub async fn api_status(State(state): State<AppState>) -> Response {
    run_blocking(move || {
        let summary = state.store.chain_summary().unwrap_or_default();
        let supply = firodata_db::supply_breakdown(
            state.network,
            summary.indexed_height,
            summary.total_issued_sat,
        );
        let sync = state.sync_status.load();
        let (mempool_txs, mempool_bytes) = state.mempool.stats();
        let net = state.crawler_snap.load();

        let code = if summary.indexed_height.is_some() || net.summary.total_reachable > 0 {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };

        (
            code,
            Json(ApiStatusResponse {
                network: state.network.network_id(),
                version: env!("CARGO_PKG_VERSION"),
                syncing: sync.syncing,
                header_height: summary.header_height,
                indexed_height: summary.indexed_height,
                indexed_hash: BlockHash::from_bytes(summary.indexed_hash).to_string(),
                total_txs: summary.total_txs,
                live_utxo_count: summary.live_utxo_count,
                funded_address_count: summary.funded_address_count,
                total_issued_sat: summary.total_issued_sat,
                total_issued_firo: fmt_firo(summary.total_issued_sat),
                circulating_supply_sat: supply.circulating_supply_sat,
                circulating_supply_firo: fmt_firo(supply.circulating_supply_sat),
                spark_pool_sat: summary.spark_pool_sat,
                spark_pool_firo: fmt_firo(summary.spark_pool_sat),
                spark_pool_percent: summary.spark_pool_percent(supply.circulating_supply_sat),
                spark_minted_sat: summary.total_spark_minted_sat,
                spark_unshielded_sat: summary.total_spark_unshielded_sat,
                spark_fees_sat: summary.total_spark_fees_sat,
                spark_coins: summary.total_spark_coins,
                spark_tags: summary.total_spark_tags,
                spark_mints: summary.total_spark_mints,
                spark_spends: summary.total_spark_spends,
                masternodes_valid: summary.mn_valid,
                masternodes_total: summary.mn_total,
                mempool_txs,
                mempool_bytes,
                reachable_nodes: net.summary.total_reachable,
                discovered_nodes: net.summary.total_discovered,
            }),
        )
            .into_response()
    })
    .await
}

#[derive(Deserialize)]
pub struct ApiBlocksQuery {
    from: Option<u32>,
    limit: Option<u32>,
}

/// `GET /api/v1/blocks`
pub async fn api_blocks(
    State(state): State<AppState>,
    Query(q): Query<ApiBlocksQuery>,
) -> Response {
    run_blocking(move || {
        let limit = q.limit.unwrap_or(20).clamp(1, 100);
        let Some(tip) = state
            .store
            .chain_summary()
            .ok()
            .and_then(|s| s.indexed_height)
        else {
            return Json(json!([])).into_response();
        };
        let start = q.from.map_or(tip, |f| f.min(tip));
        let end = start.saturating_sub(limit - 1);
        let metas = state
            .store
            .list_block_metas_desc(end, start)
            .unwrap_or_default();
        let rows: Vec<_> = metas
            .into_iter()
            .map(|m| {
                json!({
                    "height": m.height,
                    "hash": BlockHash::from_bytes(m.hash).to_string(),
                    "prev_hash": BlockHash::from_bytes(m.prev_hash).to_string(),
                    "time": m.time,
                    "bits": format!("{:08x}", m.bits),
                    "difficulty": difficulty_from_bits(m.bits),
                    "pow_era": m.pow_era.label(),
                    "size": m.size,
                    "tx_count": m.tx_count,
                    "fees_sat": m.total_fees_sat,
                    "coinbase_sat": m.coinbase_value_sat,
                    "spark_mints": m.spark_mints,
                    "spark_spends": m.spark_spends,
                    "chainlocked": m.chainlocked,
                })
            })
            .collect();
        Json(rows).into_response()
    })
    .await
}

/// `GET /api/v1/block/{id}` (height, hash, or `"best"`)
pub async fn api_block(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    run_blocking(move || {
        let meta = if id == "best" {
            state
                .store
                .chain_summary()
                .ok()
                .and_then(|s| s.indexed_height)
                .and_then(|h| state.store.get_block_meta(h).ok().flatten())
        } else if let Ok(h) = id.parse::<u32>() {
            state.store.get_block_meta(h).ok().flatten()
        } else if let Ok(hash) = id.parse::<BlockHash>() {
            state.store.get_block_by_hash(&hash).ok().flatten()
        } else {
            None
        };

        let Some(m) = meta else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "block not found" })),
            )
                .into_response();
        };
        let txids: Vec<String> = state
            .store
            .get_block_txids(m.height)
            .ok()
            .flatten()
            .map_or_default(|ids| ids.into_iter().map(|t| t.to_string()).collect());

        Json(json!({
            "height": m.height,
            "hash": BlockHash::from_bytes(m.hash).to_string(),
            "prev_hash": BlockHash::from_bytes(m.prev_hash).to_string(),
            "merkle_root": BlockHash::from_bytes(m.merkle_root).to_string(),
            "version": m.version,
            "time": m.time,
            "bits": format!("{:08x}", m.bits),
            "difficulty": difficulty_from_bits(m.bits),
            "pow_era": m.pow_era.label(),
            "nonce": m.nonce,
            "mix_hash": m.mix_hash.map(|x| BlockHash::from_bytes(x).to_string()),
            "size": m.size,
            "tx_count": m.tx_count,
            "fees_sat": m.total_fees_sat,
            "coinbase_sat": m.coinbase_value_sat,
            "spark_mints": m.spark_mints,
            "spark_spends": m.spark_spends,
            "chainlocked": m.chainlocked,
            "txids": txids,
        }))
        .into_response()
    })
    .await
}

/// `GET /api/v1/tx/{txid}`
pub async fn api_tx(State(state): State<AppState>, Path(txid_str): Path<String>) -> Response {
    run_blocking(move || {
        let Ok(txid) = txid_str.parse::<Txid>() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid txid" })),
            )
                .into_response();
        };

        if let Ok(Some((loc, tx))) = state.store.read_tx(&txid) {
            return Json(json!({
                "txid": txid.to_string(),
                "confirmed": true,
                "block_height": loc.height,
                "tx_index": loc.tx_index,
                "tx_type": tx_type_label(loc.tx_type),
                "version": tx.version,
                "lock_time": tx.lock_time,
                "size": serialized_size(&tx),
                "total_in_sat": loc.total_in_sat,
                "total_out_sat": loc.total_out_sat,
                "fee_sat": loc.fee_sat,
                "is_locked": loc.is_locked,
                "vin_count": tx.inputs.len(),
                "vout_count": tx.outputs.len(),
                "extra_payload": decode_extra_payload_value(&tx),
            }))
            .into_response();
        }

        if let Some(entry) = state.mempool.get(&txid) {
            return Json(json!({
                "txid": txid.to_string(),
                "confirmed": false,
                "summary": entry.summary,
                "vin_count": entry.tx.inputs.len(),
                "vout_count": entry.tx.outputs.len(),
            }))
            .into_response();
        }

        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "transaction not found" })),
        )
            .into_response()
    })
    .await
}

/// `GET /api/v1/address/{addr}`
pub async fn api_address(State(state): State<AppState>, Path(addr_str): Path<String>) -> Response {
    run_blocking(move || {
        let Ok(addr) = TransparentAddress::parse_for_network(&addr_str, state.network) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid Firo address" })),
            )
                .into_response();
        };
        let key = AddrKey::from_address(&addr);
        let totals = state
            .store
            .get_addr_summary(&key)
            .ok()
            .flatten()
            .unwrap_or_default();
        let utxos: Vec<_> = state
            .store
            .list_addr_utxos(&key, 200)
            .unwrap_or_default()
            .into_iter()
            .map(
                |(txid, vout, val)| json!({ "txid": txid.to_string(), "vout": vout, "value_sat": val }),
            )
            .collect();

        Json(json!({
            "address": addr.to_string(),
            "is_exchange": addr.is_exchange(),
            "balance_sat": totals.balance_sat,
            "received_sat": totals.received_sat,
            "spent_sat": totals.spent_sat,
            "tx_count": totals.tx_count,
            "utxo_count": totals.utxo_count,
            "utxos": utxos,
        }))
        .into_response()
    })
    .await
}

/// `GET /api/v1/mempool`
pub async fn api_mempool(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.mempool.snapshot();
    if let Some(bytes) = caches.try_mempool_api_json_cached(&snap) {
        return json_bytes_response(bytes);
    }
    run_blocking(move || json_bytes_response(caches.mempool_api_json(&snap))).await
}

#[derive(Deserialize)]
pub struct ApiSparkQuery {
    before: Option<String>,
    limit: Option<usize>,
}

/// `GET /api/v1/spark` — Spark shielded pool summary, daily flows, and paginated recent events.
pub async fn api_spark(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
    Query(q): Query<ApiSparkQuery>,
) -> Response {
    run_blocking(move || {
        let limit = q.limit.unwrap_or(50).clamp(1, 100);
        let before = q.before.as_deref().and_then(|s| {
            let (a, b) = s.split_once(':')?;
            Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?))
        });
        let summary = state.store.chain_summary().unwrap_or_default();
        let supply = firodata_db::supply_breakdown(
            state.network,
            summary.indexed_height,
            summary.total_issued_sat,
        );
        let daily_all = caches.daily_stats(&state.store);
        let daily: Vec<_> = daily_all
            .iter()
            .filter(|(_, d)| {
                d.spark_mints > 0
                    || d.spark_spends > 0
                    || d.spark_minted_sat > 0
                    || d.spark_unshielded_sat > 0
                    || d.end_spark_pool_sat > 0
            })
            .map(|(day, d)| {
                json!({
                    "day": day,
                    "spark_mints": d.spark_mints,
                    "spark_spends": d.spark_spends,
                    "spark_minted_sat": d.spark_minted_sat,
                    "spark_unshielded_sat": d.spark_unshielded_sat,
                    "spark_fees_sat": d.spark_fees_sat,
                    "end_spark_pool_sat": d.end_spark_pool_sat,
                })
            })
            .collect();

        let raw_events = state
            .store
            .list_spark_events(before, limit)
            .unwrap_or_default();
        let next_cursor = if raw_events.len() == limit {
            raw_events.last().map(|(h, idx, _)| format!("{h}:{idx}"))
        } else {
            None
        };
        let events: Vec<_> = raw_events
            .into_iter()
            .map(|(height, tx_index, ev)| {
                let kind = match ev.kind {
                    SparkEventKind::Mint => "mint",
                    SparkEventKind::SpendV1 => "spend_v1",
                    SparkEventKind::SpendV2 => "spend_v2",
                };
                json!({
                    "height": height,
                    "tx_index": tx_index,
                    "txid": Txid::from_bytes(ev.txid).to_string(),
                    "kind": kind,
                    "coin_count": ev.coin_count,
                    "tag_count": ev.tag_count,
                    "minted_sat": ev.minted_sat,
                    "minted_firo": fmt_firo(ev.minted_sat),
                    "transparent_out_sat": ev.transparent_out_sat,
                    "transparent_out_firo": fmt_firo(ev.transparent_out_sat),
                    "fee_sat": ev.fee_sat,
                    "fee_firo": fmt_firo(ev.fee_sat),
                })
            })
            .collect();

        Json(json!({
            "height": summary.indexed_height,
            "spark_pool_sat": summary.spark_pool_sat,
            "spark_pool_firo": fmt_firo(summary.spark_pool_sat),
            "spark_pool_percent": summary.spark_pool_percent(supply.circulating_supply_sat),
            "circulating_supply_sat": supply.circulating_supply_sat,
            "total_minted_sat": summary.total_spark_minted_sat,
            "total_minted_firo": fmt_firo(summary.total_spark_minted_sat),
            "total_unshielded_sat": summary.total_spark_unshielded_sat,
            "total_unshielded_firo": fmt_firo(summary.total_spark_unshielded_sat),
            "total_fees_sat": summary.total_spark_fees_sat,
            "total_fees_firo": fmt_firo(summary.total_spark_fees_sat),
            "total_mints": summary.total_spark_mints,
            "total_spends": summary.total_spark_spends,
            "total_coins": summary.total_spark_coins,
            "total_tags": summary.total_spark_tags,
            "daily": daily,
            "events": events,
            "next_cursor": next_cursor,
        }))
        .into_response()
    })
    .await
}

#[derive(Deserialize)]
pub struct ApiRichlistQuery {
    limit: Option<usize>,
}

/// `GET /api/v1/richlist` — transparent wealth distribution and top funded Firo addresses.
#[allow(clippy::cast_precision_loss)]
pub async fn api_richlist(
    State(state): State<AppState>,
    Query(q): Query<ApiRichlistQuery>,
) -> Response {
    run_blocking(move || {
        let limit = q.limit.unwrap_or(100).clamp(1, 500);
        let summary = state.store.chain_summary().unwrap_or_default();
        let supply = firodata_db::supply_breakdown(
            state.network,
            summary.indexed_height,
            summary.total_issued_sat,
        );
        let brackets = state
            .store
            .wealth_distribution_arc()
            .unwrap_or_else(|_| Arc::new(Default::default()));
        let top = state.store.list_rich_addresses(limit).unwrap_or_default();

        let pct = |sat: u64| -> f64 {
            if supply.circulating_supply_sat == 0 {
                0.0
            } else {
                (sat as f64) * 100.0 / (supply.circulating_supply_sat as f64)
            }
        };

        let distribution: Vec<_> = brackets
            .iter()
            .map(|b| {
                json!({
                    "label": b.label,
                    "min_sat": b.min_sat,
                    "max_sat_excl": b.max_sat_excl,
                    "address_count": b.address_count,
                    "balance_sat": b.balance_sat,
                    "balance_firo": fmt_firo(b.balance_sat),
                    "supply_percent": pct(b.balance_sat),
                })
            })
            .collect();

        let addresses: Vec<_> = top
            .into_iter()
            .enumerate()
            .filter_map(|(i, (ak, totals))| {
                let addr = ak.to_address(state.network)?;
                let kind = match addr.kind() {
                    TransparentAddressKind::P2pkh(_) => "P2PKH",
                    TransparentAddressKind::P2sh(_) => "P2SH",
                    TransparentAddressKind::Exchange(_) => "Exchange",
                };
                Some(json!({
                    "rank": i + 1,
                    "address": addr.to_string(),
                    "kind": kind,
                    "balance_sat": totals.balance_sat,
                    "balance_firo": fmt_firo(totals.balance_sat),
                    "supply_percent": pct(totals.balance_sat),
                    "received_sat": totals.received_sat,
                    "spent_sat": totals.spent_sat,
                    "tx_count": totals.tx_count,
                    "utxo_count": totals.utxo_count,
                }))
            })
            .collect();

        Json(json!({
            "height": summary.indexed_height,
            "circulating_supply_sat": supply.circulating_supply_sat,
            "circulating_supply_firo": fmt_firo(supply.circulating_supply_sat),
            "spark_pool_sat": summary.spark_pool_sat,
            "spark_pool_firo": fmt_firo(summary.spark_pool_sat),
            "live_utxo_count": summary.live_utxo_count,
            "funded_address_count": summary.funded_address_count,
            "distribution": distribution,
            "addresses": addresses,
        }))
        .into_response()
    })
    .await
}

/// `GET /api/v1/spark/names`
pub async fn api_spark_names(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || {
        let tip_height = state.sync_status.load().indexed_height;
        json_bytes_response(caches.spark_names_api_json(&state.store, tip_height))
    })
    .await
}

/// `GET /api/v1/masternodes`
pub async fn api_masternodes(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || json_bytes_response(caches.masternodes_api_json(&state.store))).await
}

/// `GET /api/v1/quorums`
pub async fn api_quorums(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || json_bytes_response(caches.quorums_api_json(&state.store))).await
}

/// `GET /api/v1/map/summary`
pub async fn api_map_summary(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((_, _, summary)) = caches.try_map_payloads_cached(&snap) {
        return json_bytes_response(summary);
    }
    run_blocking(move || json_bytes_response(caches.map_summary_api_json(&snap))).await
}

/// `GET /api/v1/map/nodes`
pub async fn api_map_nodes(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((_, nodes, _)) = caches.try_map_payloads_cached(&snap) {
        return json_bytes_response(nodes);
    }
    run_blocking(move || json_bytes_response(caches.map_nodes_api_json(&snap))).await
}

/// `GET /api/v1/charts`
pub async fn api_charts(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || json_bytes_response(caches.charts_api_json(&state.store))).await
}

// ── Protocol Tools APIs ──────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct HexPayload {
    hex: String,
}

#[derive(Serialize)]
struct DecodedTxOutput {
    vout: usize,
    value_sat: u64,
    value_firo: String,
    address: Option<String>,
    script_hex: String,
}

#[derive(Serialize)]
struct DecodedTxResponse {
    txid: String,
    wtxid: String,
    version: i16,
    tx_type: &'static str,
    lock_time: u32,
    size: usize,
    vin_count: usize,
    vout_count: usize,
    outputs_truncated: bool,
    outputs: Vec<DecodedTxOutput>,
    extra_payload: Option<serde_json::Value>,
}

/// `POST /api/v1/tools/decode` — decodes a raw hex Firo transaction using `firo-rs`.
pub async fn api_tool_decode(
    State(state): State<AppState>,
    Extension(decode_limiter): Extension<DecodeLimiter>,
    Json(body): Json<HexPayload>,
) -> Response {
    let Ok(permit) = Arc::clone(&decode_limiter.permits).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "too many concurrent transaction decode requests" })),
        )
            .into_response();
    };
    run_blocking(move || {
        let _permit = permit;
        let hex_str = body.hex.trim();
        if hex_str.len() > 8 * 1024 * 1024 {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "hex payload exceeds 4 MiB decode limit" })),
            )
                .into_response();
        }
        let Ok(bytes) = hex::decode(hex_str) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid hex string" })),
            )
                .into_response();
        };
        let tx: Transaction = match deserialize(&bytes) {
            Ok(t) => t,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("failed decoding Firo transaction: {e}") })),
                )
                    .into_response();
            }
        };
        let vout_count = tx.outputs.len();
        let outputs_truncated = vout_count > MAX_DECODE_OUTPUTS;
        let outputs: Vec<DecodedTxOutput> = tx
            .outputs
            .iter()
            .take(MAX_DECODE_OUTPUTS)
            .enumerate()
            .map(|(i, o)| {
                let addr = AddrKey::from_script(&o.script_pubkey, state.network)
                    .and_then(|k| k.to_address(state.network))
                    .map(|a| a.to_string());
                DecodedTxOutput {
                    vout: i,
                    value_sat: o.value.to_sat(),
                    value_firo: fmt_firo(o.value.to_sat()),
                    address: addr,
                    script_hex: hex::encode(o.script_pubkey.as_bytes()),
                }
            })
            .collect();

        Json(DecodedTxResponse {
            txid: tx.txid().to_string(),
            wtxid: tx.wtxid().to_string(),
            version: tx.version,
            tx_type: tx_type_label(tx.tx_type.to_i16()),
            lock_time: tx.lock_time,
            size: bytes.len(),
            vin_count: tx.inputs.len(),
            vout_count,
            outputs_truncated,
            outputs,
            extra_payload: decode_extra_payload_value(&tx),
        })
        .into_response()
    })
    .await
}

/// `POST /api/v1/tools/broadcast` — decodes and queues a raw Firo tx for P2P relay.
pub async fn api_tool_broadcast(
    State(state): State<AppState>,
    Json(body): Json<HexPayload>,
) -> Response {
    run_blocking(move || {
        let hex_str = body.hex.trim();
        if hex_str.len() > MAX_BROADCAST_TX_BYTES * 2 {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "transaction exceeds 1 MiB broadcast limit" })),
            )
                .into_response();
        }
        let Ok(bytes) = hex::decode(hex_str) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid hex string" })),
            )
                .into_response();
        };
        if bytes.len() > MAX_BROADCAST_TX_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "transaction exceeds 1 MiB broadcast limit" })),
            )
                .into_response();
        }
        let tx: Transaction = match deserialize(&bytes) {
            Ok(t) => t,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid transaction: {e}") })),
                )
                    .into_response();
            }
        };
        if let Err(reason) = firodata_sync::live::validate_broadcast_tx(&tx) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason }))).into_response();
        }
        let txid = tx.txid();
        if matches!(state.store.get_tx_loc(&txid), Ok(Some(_))) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "transaction is already confirmed on-chain" })),
            )
                .into_response();
        }
        let txid = match state.broadcaster.try_queue_broadcast(tx) {
            Ok(id) => id,
            Err(msg) => {
                return (StatusCode::PAYLOAD_TOO_LARGE, Json(json!({ "error": msg })))
                    .into_response();
            }
        };
        Json(json!({
            "status": "announced",
            "txid": txid.to_string(),
        }))
        .into_response()
    })
    .await
}

#[derive(Deserialize)]
pub struct VerifyMessagePayload {
    address: String,
    signature: String,
    message: String,
}

/// `POST /api/v1/tools/verify-message` — verifies a `"Zcoin Signed Message:\n"` signature.
pub async fn api_tool_verify_message(
    State(state): State<AppState>,
    Json(body): Json<VerifyMessagePayload>,
) -> Response {
    run_blocking(move || {
        let Ok(addr) = TransparentAddress::parse_for_network(body.address.trim(), state.network)
        else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid Firo address" })),
            )
                .into_response();
        };
        let sig_trimmed = body.signature.trim();
        if sig_trimmed.len() > MAX_VERIFY_SIG_BASE64_LEN {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "signature exceeds maximum length" })),
            )
                .into_response();
        }
        let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(sig_trimmed) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid base64 signature" })),
            )
                .into_response();
        };
        let Ok(sig_arr): std::result::Result<[u8; 65], _> = sig_bytes.try_into() else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "signature must decode to 65 bytes" })),
            )
                .into_response();
        };
        match verify_message(&addr, body.message.as_bytes(), &sig_arr) {
            Ok(valid) => {
                Json(json!({ "valid": valid, "address": addr.to_string() })).into_response()
            }
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "valid": false, "error": e.to_string() })),
            )
                .into_response(),
        }
    })
    .await
}

// ── WebSocket (/ws) ──────────────────────────────────────────────────────────

/// Default interval between server-initiated WebSocket `Ping` keepalive frames on `/ws`.
const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Default per-IP (or IPv6 `/64`) concurrent `/ws` connection limit.
const DEFAULT_MAX_WS_PER_IP: usize = 16;

/// Maximum incoming client WebSocket frame/message size on the server-push `/ws` feed.
const MAX_WS_CLIENT_PAYLOAD_BYTES: usize = 4 * 1024;

struct WsIpPermit {
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for WsIpPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_ip.lock()
            && let Some(count) = map.get_mut(&self.ip)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Bounds concurrent active `/ws` WebSocket connections (globally and per IP), enforces
/// per-frame write timeouts, and shares serialized event JSON across subscribers.
#[derive(Clone)]
pub struct WsLimiter {
    permits: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
    trust_proxy: bool,
    send_timeout: Duration,
    ping_interval: Duration,
    ws_json_tx: Arc<OnceLock<broadcast::Sender<Utf8Bytes>>>,
}

impl WsLimiter {
    /// Creates a new [`WsLimiter`] allowing up to `max_connections` simultaneous sockets.
    pub fn new(max_connections: usize, send_timeout: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_connections.max(1))),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: DEFAULT_MAX_WS_PER_IP,
            trust_proxy: false,
            send_timeout,
            ping_interval: DEFAULT_WS_PING_INTERVAL,
            ws_json_tx: Arc::new(OnceLock::new()),
        }
    }

    /// Sets the interval between server-initiated WebSocket `Ping` keepalive frames.
    pub fn with_ping_interval(mut self, interval: Duration) -> Self {
        self.ping_interval = interval;
        self
    }

    /// Sets the maximum simultaneous `/ws` connections per client IP (or IPv6 `/64`).
    pub fn with_per_ip_limit(mut self, max_per_ip: usize) -> Self {
        self.max_per_ip = max_per_ip.max(1);
        self
    }

    /// Sets whether proxy-overwritten `X-Real-IP` headers are trusted for per-IP caps.
    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    fn try_acquire_ip(&self, ip: IpAddr) -> Option<WsIpPermit> {
        let key = crate::ratelimit::normalize_ip(ip);
        let mut map = self.per_ip.lock().ok()?;
        let count = map.entry(key).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(WsIpPermit {
            ip: key,
            per_ip: Arc::clone(&self.per_ip),
        })
    }

    fn try_acquire_global(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).try_acquire_owned().ok()
    }

    fn subscribe_ws_json(&self, state: &AppState) -> broadcast::Receiver<Utf8Bytes> {
        let tx = self.ws_json_tx.get_or_init(|| {
            let (json_tx, _) = broadcast::channel::<Utf8Bytes>(256);
            let mut raw_rx = state.events_tx.subscribe();
            let mut shutdown = state.shutdown.clone();
            let fanout_tx = json_tx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        ev = raw_rx.recv() => {
                            match ev {
                                Ok(event) => {
                                    if let Ok(text) = serde_json::to_string(&event) {
                                        let _ = fanout_tx.send(Utf8Bytes::from(text));
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {}
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });
            json_tx
        });
        tx.subscribe()
    }
}

/// `GET /ws` — live JSON event stream for dashboard/mempool/ChainLock updates.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(ws_limiter): Extension<WsLimiter>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if *state.shutdown.borrow() {
        return (StatusCode::SERVICE_UNAVAILABLE, "server shutting down").into_response();
    }
    let client_ip = crate::ratelimit::client_ip_from_parts(
        &headers,
        connect_info.map(|Extension(ci)| ci.0),
        ws_limiter.trust_proxy,
    );
    let Some(ip_permit) = ws_limiter.try_acquire_ip(client_ip) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many active WebSocket connections from this IP",
        )
            .into_response();
    };
    let Some(permit) = ws_limiter.try_acquire_global() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many active WebSocket connections",
        )
            .into_response();
    };
    let send_timeout = ws_limiter.send_timeout;
    let ping_interval = ws_limiter.ping_interval;
    ws.max_frame_size(MAX_WS_CLIENT_PAYLOAD_BYTES)
        .max_message_size(MAX_WS_CLIENT_PAYLOAD_BYTES)
        .on_upgrade(move |socket| {
            handle_ws(
                socket,
                state,
                ws_limiter,
                permit,
                ip_permit,
                send_timeout,
                ping_interval,
            )
        })
}

async fn send_ws_timed(socket: &mut WebSocket, msg: Message, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn wait_ws_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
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

async fn handle_ws(
    mut socket: WebSocket,
    state: AppState,
    ws_limiter: WsLimiter,
    _permit: OwnedSemaphorePermit,
    _ip_permit: WsIpPermit,
    send_timeout: Duration,
    ping_interval: Duration,
) {
    let mut rx = ws_limiter.subscribe_ws_json(&state);
    let mut shutdown = state.shutdown.clone();
    // Send an immediate hello frame with current heights and sync state.
    let sync = state.sync_status.load();
    let price = state.live_price();
    let hello = json!({
        "type": "hello",
        "network": state.network.network_id(),
        "indexed_height": sync.indexed_height,
        "header_height": sync.header_height,
        "syncing": sync.syncing,
        "firo_usd": price.as_deref().and_then(crate::price::PriceSnapshot::firo_usd_price),
        "firo_btc": price.as_deref().and_then(crate::price::PriceSnapshot::firo_btc_price),
        "price_stale": price.as_deref().is_some_and(crate::price::PriceSnapshot::is_stale),
    });
    if !send_ws_timed(
        &mut socket,
        Message::Text(hello.to_string().into()),
        send_timeout,
    )
    .await
    {
        return;
    }

    if *shutdown.borrow() {
        let _ = send_ws_timed(
            &mut socket,
            Message::Close(None),
            Duration::from_millis(250),
        )
        .await;
        return;
    }

    let period = ping_interval.max(Duration::from_millis(10));
    let liveness_deadline = period.saturating_mul(2);
    let mut last_rx = Instant::now();
    let mut ping_ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = wait_ws_shutdown(&mut shutdown) => {
                let _ = send_ws_timed(
                    &mut socket,
                    Message::Close(None),
                    Duration::from_millis(250),
                )
                .await;
                break;
            }
            _ = ping_ticker.tick() => {
                if last_rx.elapsed() >= liveness_deadline {
                    let _ = send_ws_timed(
                        &mut socket,
                        Message::Close(None),
                        Duration::from_millis(250),
                    )
                    .await;
                    break;
                }
                if !send_ws_timed(
                    &mut socket,
                    Message::Ping(axum::body::Bytes::new()),
                    send_timeout,
                )
                .await
                {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(text) => {
                        if !send_ws_timed(&mut socket, Message::Text(text), send_timeout).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        last_rx = Instant::now();
                        if !send_ws_timed(&mut socket, Message::Pong(p), send_timeout).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_) | Message::Text(_) | Message::Binary(_))) => {
                        last_rx = Instant::now();
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                }
            }
        }
    }
}
