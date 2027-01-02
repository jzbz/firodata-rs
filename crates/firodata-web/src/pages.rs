//! Askama server-rendered HTML pages, universal `/search`, and CSV address export.

use std::fmt::Write as _;
use std::sync::Arc;

use askama::Template;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use firo_rs::evo::{
    CbTx, LlmqType, ProRegTx, ProUpRegTx, ProUpRevTx, ProUpServTx, QuorumCommitmentTx, ServiceAddr,
    SporkTx,
};
use firo_rs::primitives::encoding::{deserialize, serialized_size};
use firo_rs::spark::SparkNameTxData;
use firo_rs::{BlockHash, Transaction, TransparentAddress, TransparentAddressKind, TxType, Txid};
use firodata_crawler::{NetworkNode, NetworkSummary, RankedCount};
use firodata_db::{AddrKey, BlockMeta, ScriptKind, SparkEventKind};
use serde::Deserialize;
use tokio::sync::Semaphore;

use crate::price::{PriceSnapshot, fmt_btc_rate, fmt_sat_usd, fmt_usd_price};
use crate::state::{
    AppState, Chrome, WebCaches, build_svg_series, contains_ascii_ci, difficulty_from_bits,
    fmt_firo, fmt_firo_short, fmt_firo_signed, fmt_firo_signed_plain, fmt_float, fmt_int, fmt_utc,
    json_for_html_script_single_pass, script_kind_label, short_hash, tx_type_label,
};

/// Firo masternode collateral in satoshis (1,000 FIRO).
const MASTERNODE_COLLATERAL_SAT: u64 = 1_000 * 100_000_000;

async fn run_blocking(f: impl FnOnce() -> Response + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(resp) => resp,
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "worker task failed").into_response(),
    }
}

#[allow(clippy::inline_always, clippy::unused_self, clippy::unnecessary_wraps)]
mod filters {
    use askama::{Result, Values};

    use crate::state::fmt_signed_int;

    pub trait CommaInt {
        fn into_i128(self) -> i128;
    }

    macro_rules! impl_comma_int {
        ($($t:ty),+ $(,)?) => {
            $(
                impl CommaInt for $t {
                    fn into_i128(self) -> i128 {
                        i128::from(self)
                    }
                }
            )+
        };
    }

    impl_comma_int!(u8, u16, u32, u64, i8, i16, i32, i64, i128);

    impl CommaInt for usize {
        fn into_i128(self) -> i128 {
            self as i128
        }
    }

    impl CommaInt for isize {
        fn into_i128(self) -> i128 {
            self as i128
        }
    }

    impl<T: CommaInt + Copy> CommaInt for &T {
        fn into_i128(self) -> i128 {
            (*self).into_i128()
        }
    }

    #[askama::filter_fn]
    pub fn commas<T: CommaInt>(n: T, _: &dyn Values) -> Result<String> {
        Ok(fmt_signed_int(n.into_i128()))
    }
}

fn render_html<T: Template>(tmpl: &T) -> Response {
    match tmpl.render() {
        Ok(body) => Html(body).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("template render error: {e}"),
        )
            .into_response(),
    }
}

fn not_found(state: &AppState, heading: &str, message: impl Into<String>) -> Response {
    let tmpl = NotFoundTemplate {
        chrome: state.chrome("Not Found", ""),
        heading: heading.to_string(),
        message: message.into(),
    };
    (StatusCode::NOT_FOUND, render_html(&tmpl)).into_response()
}

// ── Shared view rows ─────────────────────────────────────────────────────────

struct BlockRow {
    height: u32,
    height_fmt: String,
    hash: String,
    hash_short: String,
    pow_era: &'static str,
    chainlocked: bool,
    tx_count: u32,
    spark_mints: u32,
    spark_spends: u32,
    coinbase_firo: String,
    fees_firo: String,
    size_fmt: String,
    time_utc: String,
}

impl BlockRow {
    fn from_meta(b: &BlockMeta) -> Self {
        let hash = BlockHash::from_bytes(b.hash).to_string();
        Self {
            height: b.height,
            height_fmt: fmt_int(u64::from(b.height)),
            hash_short: short_hash(&hash),
            hash,
            pow_era: b.pow_era.label(),
            chainlocked: b.chainlocked,
            tx_count: b.tx_count,
            spark_mints: b.spark_mints,
            spark_spends: b.spark_spends,
            coinbase_firo: fmt_firo(b.coinbase_value_sat),
            fees_firo: fmt_firo(b.total_fees_sat),
            size_fmt: fmt_int(u64::from(b.size)),
            time_utc: fmt_utc(u64::from(b.time)),
        }
    }
}

struct MempoolRow {
    txid: String,
    txid_short: String,
    tx_type_label: &'static str,
    is_locked: bool,
    spark_mints: u32,
    out_firo: String,
    fee_firo: String,
    size: usize,
    first_seen_utc: String,
}

// ── Dashboard (/) ────────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    chrome: Chrome,
    best_height: String,
    best_era: &'static str,
    best_diff: String,
    circulating_supply: String,
    total_txs: String,
    mn_valid: String,
    mn_total: String,
    net_reachable: String,
    net_discovered: String,
    net_countries: usize,
    mempool_count: usize,
    mempool_bytes: String,
    mempool_islocks: usize,
    spark_pool: String,
    spark_pool_pct: String,
    spark_mints: String,
    spark_spends: String,
    price_usd: Option<String>,
    price_btc: Option<String>,
    price_stale: bool,
    price_usd_sources: usize,
    price_btc_sub: String,
    market_cap_usd: Option<String>,
    mn_collateral_usd: Option<String>,
    blocks: Vec<BlockRow>,
    mempool_txs: Vec<MempoolRow>,
    top_countries: Vec<RankedCount>,
}

pub async fn dashboard(State(state): State<AppState>) -> Response {
    run_blocking(move || dashboard_blocking(&state)).await
}

fn dashboard_blocking(state: &AppState) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let tip = summary.indexed_height;

    let mut blocks = Vec::new();
    let mut best_era = "—";
    let mut best_diff = "—".to_string();
    if let Some(h) = tip {
        let low = h.saturating_sub(14);
        for meta in state
            .store
            .list_block_metas_desc(low, h)
            .unwrap_or_default()
        {
            if meta.height == h {
                best_era = meta.pow_era.label();
                best_diff = fmt_float(difficulty_from_bits(meta.bits), 2);
            }
            blocks.push(BlockRow::from_meta(&meta));
        }
    }

    let mp = state.mempool.snapshot();
    let mempool_txs: Vec<MempoolRow> = mp
        .txs
        .iter()
        .take(8)
        .map(|t| MempoolRow {
            txid_short: short_hash(&t.txid),
            txid: t.txid.clone(),
            tx_type_label: tx_type_label(t.tx_type),
            is_locked: t.is_locked,
            spark_mints: t.spark_mints,
            out_firo: fmt_firo(t.total_out_sat),
            fee_firo: fmt_firo(t.fee_sat),
            size: t.size,
            first_seen_utc: fmt_utc(t.first_seen),
        })
        .collect();

    let net = state.crawler_snap.load();
    let top_countries: Vec<RankedCount> = net.summary.countries.iter().take(8).cloned().collect();

    let price = state.live_price();
    let firo_usd_num = price.as_deref().and_then(PriceSnapshot::firo_usd_price);
    let price_usd = firo_usd_num.map(fmt_usd_price);
    let price_usd_sources = price
        .as_deref()
        .and_then(|p| p.firo_usd.as_ref())
        .map_or(0, |q| q.sources.len());
    let price_btc_quote = price.as_deref().and_then(|p| p.firo_btc.as_ref());
    let price_btc = price_btc_quote.map(|q| fmt_btc_rate(q.price));
    let price_btc_sub = match price_btc_quote {
        Some(q) if q.derived == Some(true) => "Derived via BTC/USD".to_string(),
        Some(q) => {
            let n = q.sources.len();
            format!(
                "Median of {n} {}",
                if n == 1 { "source" } else { "sources" }
            )
        }
        None => String::new(),
    };
    let price_stale = price.as_deref().is_some_and(PriceSnapshot::is_stale);
    let supply = firodata_db::supply_breakdown(
        state.network,
        summary.indexed_height,
        summary.total_issued_sat,
    );
    let market_cap_usd = firo_usd_num
        .filter(|_| supply.circulating_supply_sat > 0)
        .map(|u| fmt_sat_usd(supply.circulating_supply_sat, u));
    let mn_collateral_usd = firo_usd_num.map(|u| fmt_sat_usd(MASTERNODE_COLLATERAL_SAT, u));

    let tmpl = DashboardTemplate {
        chrome: state.chrome("Dashboard", "dashboard"),
        best_height: tip.map_or_else(|| "—".into(), |h| fmt_int(u64::from(h))),
        best_era,
        best_diff,
        circulating_supply: fmt_firo_short(supply.circulating_supply_sat),
        total_txs: fmt_int(summary.total_txs),
        mn_valid: fmt_int(u64::from(summary.mn_valid)),
        mn_total: fmt_int(u64::from(summary.mn_total)),
        net_reachable: fmt_int(net.summary.total_reachable as u64),
        net_discovered: fmt_int(net.summary.total_discovered as u64),
        net_countries: net.summary.countries.len(),
        mempool_count: mp.tx_count,
        mempool_bytes: fmt_int(mp.total_bytes as u64),
        mempool_islocks: mp.islock_count,
        spark_pool: fmt_firo_short(summary.spark_pool_sat),
        spark_pool_pct: format!(
            "{:.2}",
            summary.spark_pool_percent(supply.circulating_supply_sat)
        ),
        spark_mints: fmt_int(summary.total_spark_mints),
        spark_spends: fmt_int(summary.total_spark_spends),
        price_usd,
        price_btc,
        price_stale,
        price_usd_sources,
        price_btc_sub,
        market_cap_usd,
        mn_collateral_usd,
        blocks,
        mempool_txs,
        top_countries,
    };
    render_html(&tmpl)
}

// ── Blocks (/blocks) ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct BlocksQuery {
    from: Option<u32>,
}

#[derive(Template)]
#[template(path = "blocks.html")]
struct BlocksTemplate {
    chrome: Chrome,
    tip_height: String,
    blocks: Vec<BlockRow>,
    newer_from: Option<u32>,
    older_from: Option<u32>,
    range_label: String,
}

pub async fn blocks_list(State(state): State<AppState>, Query(q): Query<BlocksQuery>) -> Response {
    run_blocking(move || blocks_list_blocking(&state, &q)).await
}

fn blocks_list_blocking(state: &AppState, q: &BlocksQuery) -> Response {
    const PAGE: u32 = 30;
    let tip = state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height);

    let mut blocks = Vec::new();
    let mut newer_from = None;
    let mut older_from = None;
    let mut range_label = "—".to_string();

    if let Some(tip_h) = tip {
        let start = q.from.map_or(tip_h, |f| f.min(tip_h));
        let end = start.saturating_sub(PAGE - 1);
        for meta in state
            .store
            .list_block_metas_desc(end, start)
            .unwrap_or_default()
        {
            blocks.push(BlockRow::from_meta(&meta));
        }
        if start < tip_h {
            newer_from = Some((start + PAGE).min(tip_h));
        }
        if end > 0 {
            older_from = Some(end - 1);
        }
        range_label = format!(
            "{}..={}",
            fmt_int(u64::from(end)),
            fmt_int(u64::from(start))
        );
    }

    let tmpl = BlocksTemplate {
        chrome: state.chrome("Blocks", "blocks"),
        tip_height: tip.map_or_else(|| "—".into(), |h| fmt_int(u64::from(h))),
        blocks,
        newer_from,
        older_from,
        range_label,
    };
    render_html(&tmpl)
}

// ── Block Detail (/block/{id}) ───────────────────────────────────────────────

struct BlockTxRow {
    index: usize,
    txid: String,
    txid_short: String,
    is_coinbase: bool,
    tx_type_label: &'static str,
    is_locked: bool,
    vin_count: usize,
    vout_count: usize,
    out_firo: String,
    fee_firo: String,
}

#[derive(Template)]
#[template(path = "block.html")]
struct BlockDetailTemplate {
    chrome: Chrome,
    height: u32,
    height_fmt: String,
    hash: String,
    prev_hash: String,
    merkle_root: String,
    pow_era: &'static str,
    chainlocked: bool,
    time_utc: String,
    difficulty: String,
    bits_hex: String,
    nonce: u64,
    mix_hash: Option<String>,
    size_fmt: String,
    tx_count: u32,
    coinbase_firo: String,
    fees_firo: String,
    spark_mints: u32,
    spark_spends: u32,
    prev_height: Option<u32>,
    next_height: Option<u32>,
    txs: Vec<BlockTxRow>,
}

pub async fn block_detail(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    run_blocking(move || block_detail_blocking(&state, &id)).await
}

fn block_detail_blocking(state: &AppState, id: &str) -> Response {
    let meta = if let Ok(h) = id.parse::<u32>() {
        state.store.get_block_meta(h).ok().flatten()
    } else if let Ok(hash) = id.parse::<BlockHash>() {
        state.store.get_block_by_hash(&hash).ok().flatten()
    } else {
        None
    };

    let Some(meta) = meta else {
        return not_found(
            state,
            "Block Not Found",
            format!("No indexed block matches {id:?}."),
        );
    };
    let Ok(Some(block)) = state.store.read_block(meta.height) else {
        return not_found(
            state,
            "Block Blob Missing",
            format!("Block #{} raw bytes unavailable.", meta.height),
        );
    };

    let tip = state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height)
        .unwrap_or(meta.height);

    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    let locs = state
        .store
        .get_tx_locs_batch(&txids)
        .unwrap_or_else(|_| vec![None; txids.len()]);
    let mut txs = Vec::with_capacity(block.transactions.len());
    for (idx, ((tx, txid), loc)) in block
        .transactions
        .iter()
        .zip(txids.iter())
        .zip(locs)
        .enumerate()
    {
        let txid_s = txid.to_string();
        let out_sat: u64 = tx
            .outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.value.to_sat()));
        txs.push(BlockTxRow {
            index: idx,
            txid_short: short_hash(&txid_s),
            txid: txid_s,
            is_coinbase: idx == 0 && tx.is_coinbase(),
            tx_type_label: tx_type_label(tx.tx_type.to_i16()),
            is_locked: loc.as_ref().is_some_and(|l| l.is_locked),
            vin_count: tx.inputs.len(),
            vout_count: tx.outputs.len(),
            out_firo: fmt_firo(out_sat),
            fee_firo: fmt_firo(loc.map_or(0, |l| l.fee_sat)),
        });
    }

    let tmpl = BlockDetailTemplate {
        chrome: state.chrome(
            format!("Block #{}", fmt_int(u64::from(meta.height))),
            "blocks",
        ),
        height: meta.height,
        height_fmt: fmt_int(u64::from(meta.height)),
        hash: BlockHash::from_bytes(meta.hash).to_string(),
        prev_hash: BlockHash::from_bytes(meta.prev_hash).to_string(),
        merkle_root: BlockHash::from_bytes(meta.merkle_root).to_string(),
        pow_era: meta.pow_era.label(),
        chainlocked: meta.chainlocked,
        time_utc: fmt_utc(u64::from(meta.time)),
        difficulty: fmt_float(difficulty_from_bits(meta.bits), 4),
        bits_hex: format!("{:08x}", meta.bits),
        nonce: meta.nonce,
        mix_hash: meta.mix_hash.map(|m| BlockHash::from_bytes(m).to_string()),
        size_fmt: fmt_int(u64::from(meta.size)),
        tx_count: meta.tx_count,
        coinbase_firo: fmt_firo(meta.coinbase_value_sat),
        fees_firo: fmt_firo(meta.total_fees_sat),
        spark_mints: meta.spark_mints,
        spark_spends: meta.spark_spends,
        prev_height: meta.height.checked_sub(1),
        next_height: (meta.height < tip).then_some(meta.height + 1),
        txs,
    };
    render_html(&tmpl)
}

// ── Mempool (/mempool) ───────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "mempool.html")]
struct MempoolTemplate {
    chrome: Chrome,
    tx_count: usize,
    total_bytes: String,
    total_fees: String,
    islock_count: usize,
    txs: Vec<MempoolRow>,
}

pub async fn mempool_page(State(state): State<AppState>) -> Response {
    run_blocking(move || mempool_page_blocking(&state)).await
}

fn mempool_page_blocking(state: &AppState) -> Response {
    let mp = state.mempool.snapshot();
    let txs: Vec<MempoolRow> = mp
        .txs
        .iter()
        .map(|t| MempoolRow {
            txid_short: short_hash(&t.txid),
            txid: t.txid.clone(),
            tx_type_label: tx_type_label(t.tx_type),
            is_locked: t.is_locked,
            spark_mints: t.spark_mints,
            out_firo: fmt_firo(t.total_out_sat),
            fee_firo: fmt_firo(t.fee_sat),
            size: t.size,
            first_seen_utc: fmt_utc(t.first_seen),
        })
        .collect();

    let tmpl = MempoolTemplate {
        chrome: state.chrome("Mempool", "mempool"),
        tx_count: mp.tx_count,
        total_bytes: fmt_int(mp.total_bytes as u64),
        total_fees: fmt_firo(mp.total_fees_sat),
        islock_count: mp.islock_count,
        txs,
    };
    render_html(&tmpl)
}

// ── Transaction Detail (/tx/{txid}) ──────────────────────────────────────────

struct TxInView {
    index: usize,
    is_coinbase: bool,
    is_privacy: bool,
    prev_txid: String,
    prev_short: String,
    prev_vout: u32,
}

struct TxOutView {
    index: usize,
    address: Option<String>,
    kind_label: &'static str,
    value_firo: String,
    is_spendable: bool,
    spent_by: Option<String>,
}

#[derive(Template)]
#[template(path = "tx.html")]
struct TxDetailTemplate {
    chrome: Chrome,
    txid: String,
    block_height: Option<u32>,
    confirmed: bool,
    confirmations: u32,
    is_locked: bool,
    tx_type_label: &'static str,
    version: i16,
    lock_time: u32,
    size: usize,
    total_in_firo: String,
    total_out_firo: String,
    total_out_usd: Option<String>,
    fee_firo: String,
    fee_usd: Option<String>,
    extra_payload_len: usize,
    extra_json: Option<String>,
    inputs: Vec<TxInView>,
    outputs: Vec<TxOutView>,
}

pub async fn tx_detail(State(state): State<AppState>, Path(txid_str): Path<String>) -> Response {
    run_blocking(move || tx_detail_blocking(&state, &txid_str)).await
}

fn tx_detail_blocking(state: &AppState, txid_str: &str) -> Response {
    let Ok(txid) = txid_str.parse::<Txid>() else {
        return not_found(
            state,
            "Invalid Txid",
            format!("{txid_str:?} is not a valid 64-char hex txid."),
        );
    };

    let (tx, block_height, total_in, total_out, fee, is_locked) =
        if let Ok(Some((loc, tx))) = state.store.read_tx(&txid) {
            (
                tx,
                Some(loc.height),
                loc.total_in_sat,
                loc.total_out_sat,
                loc.fee_sat,
                loc.is_locked,
            )
        } else if let Some(entry) = state.mempool.get(&txid) {
            (
                entry.tx,
                None,
                entry.summary.total_in_sat,
                entry.summary.total_out_sat,
                entry.summary.fee_sat,
                entry.summary.is_locked,
            )
        } else {
            return not_found(
                state,
                "Transaction Not Found",
                format!("Transaction {txid} was not found in the index or mempool."),
            );
        };

    let tip = state
        .store
        .chain_summary()
        .ok()
        .and_then(|s| s.indexed_height)
        .unwrap_or(0);
    let confirmations = block_height.map_or(0, |h| tip.saturating_sub(h).saturating_add(1));

    let is_cb = tx.is_coinbase();
    let inputs: Vec<TxInView> = tx
        .inputs
        .iter()
        .enumerate()
        .map(|(i, inp)| {
            let prev = inp.previous_output.txid.to_string();
            let is_privacy = inp.previous_output.is_null() && !is_cb;
            TxInView {
                index: i,
                is_coinbase: is_cb && i == 0,
                is_privacy,
                prev_short: short_hash(&prev),
                prev_txid: prev,
                prev_vout: inp.previous_output.vout,
            }
        })
        .collect();

    let spent_by_list = state
        .store
        .get_spent_by_tx(&txid, tx.outputs.len())
        .unwrap_or_else(|_| vec![None; tx.outputs.len()]);

    let outputs: Vec<TxOutView> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(i, out)| {
            let kind = ScriptKind::classify(&out.script_pubkey);
            let address = AddrKey::from_script(&out.script_pubkey, state.network)
                .and_then(|k| k.to_address(state.network))
                .map(|a| a.to_string());
            let is_spendable = !matches!(
                kind,
                ScriptKind::OpReturn
                    | ScriptKind::SparkMint
                    | ScriptKind::SparkSMint
                    | ScriptKind::ZerocoinMint
                    | ScriptKind::SigmaMint
                    | ScriptKind::LelantusMint
            );
            let spent_by = spent_by_list
                .get(i)
                .and_then(|s| s.as_ref())
                .map(|(sp, _)| sp.to_string());
            TxOutView {
                index: i,
                address,
                kind_label: script_kind_label(kind),
                value_firo: fmt_firo(out.value.to_sat()),
                is_spendable,
                spent_by,
            }
        })
        .collect();

    let extra_json = decode_extra_payload_pretty(&tx);
    let size = serialized_size(&tx);
    let firo_usd_num = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::firo_usd_price);
    let total_out_usd = firo_usd_num.map(|u| fmt_sat_usd(total_out, u));
    let fee_usd = firo_usd_num
        .filter(|_| fee > 0)
        .map(|u| fmt_sat_usd(fee, u));

    let tmpl = TxDetailTemplate {
        chrome: state.chrome(format!("Tx {}", short_hash(&txid.to_string())), "mempool"),
        txid: txid.to_string(),
        block_height,
        confirmed: block_height.is_some(),
        confirmations,
        is_locked,
        tx_type_label: tx_type_label(tx.tx_type.to_i16()),
        version: tx.version,
        lock_time: tx.lock_time,
        size,
        total_in_firo: fmt_firo(total_in),
        total_out_firo: fmt_firo(total_out),
        total_out_usd,
        fee_firo: fmt_firo(fee),
        fee_usd,
        extra_payload_len: tx.extra_payload.len(),
        extra_json,
        inputs,
        outputs,
    };
    render_html(&tmpl)
}

/// Decodes Firo v3 special transaction payloads into a structured JSON value for
/// `/api/v1/tx/:txid`, `/api/v1/tools/decode`, and [`decode_extra_payload_pretty`].
pub fn decode_extra_payload_value(tx: &Transaction) -> Option<serde_json::Value> {
    if tx.extra_payload.is_empty() {
        return None;
    }
    let p = &tx.extra_payload;
    let val: serde_json::Value = match tx.tx_type {
        TxType::Coinbase => deserialize::<CbTx>(p).ok().map(|c| {
            serde_json::json!({
                "type": "CbTx",
                "version": c.version,
                "height": c.height,
                "merkle_root_mn_list": c.merkle_root_mn_list.to_string(),
                "merkle_root_quorums": c.merkle_root_quorums.map(|m| m.to_string()),
            })
        })?,
        TxType::ProviderRegister => deserialize::<ProRegTx>(p).ok().map(|r| {
            serde_json::json!({
                "type": "ProRegTx",
                "version": r.version,
                "service": r.addr.to_string(),
                "collateral": r.collateral_outpoint.to_string(),
                "operator_reward_bps": r.operator_reward,
                "operator_pubkey": hex::encode(r.pub_key_operator),
            })
        })?,
        TxType::ProviderUpdateService => deserialize::<ProUpServTx>(p).ok().map(|r| {
            serde_json::json!({
                "type": "ProUpServTx",
                "version": r.version,
                "pro_tx_hash": r.pro_tx_hash.to_string(),
                "service": r.addr.to_string(),
            })
        })?,
        TxType::ProviderUpdateRegistrar => deserialize::<ProUpRegTx>(p).ok().map(|r| {
            serde_json::json!({
                "type": "ProUpRegTx",
                "version": r.version,
                "pro_tx_hash": r.pro_tx_hash.to_string(),
                "operator_pubkey": hex::encode(r.pub_key_operator),
            })
        })?,
        TxType::ProviderUpdateRevoke => deserialize::<ProUpRevTx>(p).ok().map(|r| {
            serde_json::json!({
                "type": "ProUpRevTx",
                "version": r.version,
                "pro_tx_hash": r.pro_tx_hash.to_string(),
                "reason": format!("{:?}", r.reason),
            })
        })?,
        TxType::QuorumCommitment => deserialize::<QuorumCommitmentTx>(p).ok().map(|q| {
            serde_json::json!({
                "type": "QuorumCommitmentTx",
                "version": q.version,
                "height": q.height,
                "llmq_type": format!("{:?}", q.commitment.llmq_type),
                "quorum_hash": q.commitment.quorum_hash.to_string(),
                "valid_members": q.commitment.valid_members.count_ones(),
                "signers": q.commitment.signers.count_ones(),
            })
        })?,
        TxType::Spork => deserialize::<SporkTx>(p).ok().map(|s| {
            serde_json::json!({
                "type": "SporkTx",
                "actions": s.actions.len(),
            })
        })?,
        TxType::Spark | TxType::SparkV2 => {
            let (spend, name) = firodata_db::decode_spark_spend_payload(tx)?;
            let mut obj = serde_json::json!({
                "type": if tx.tx_type == TxType::SparkV2 { "SparkSpendV2" } else { "SparkSpendV1" },
                "tags": spend.tags.len(),
                "fee_sat": spend.fee,
            });
            if let Some(n) = name
                && let Some(map) = obj.as_object_mut()
            {
                map.insert(
                    "spark_name".to_string(),
                    serde_json::json!({
                        "version": n.version,
                        "name": n.name,
                        "operation": format!("{:?}", n.operation),
                        "spark_address": n.spark_address,
                        "validity_blocks": n.validity_blocks,
                        "additional_info": n.additional_info,
                    }),
                );
            }
            obj
        }
        TxType::Alias => deserialize::<SparkNameTxData>(p).ok().map(|n| {
            serde_json::json!({
                "type": "SparkNameTxData",
                "version": n.version,
                "name": n.name,
                "operation": format!("{:?}", n.operation),
                "spark_address": n.spark_address,
                "validity_blocks": n.validity_blocks,
                "additional_info": n.additional_info,
            })
        })?,
        _ => return None,
    };
    Some(val)
}

/// Decodes Firo v3 special transaction payloads into human-readable pretty JSON for `/tx/:txid`.
pub fn decode_extra_payload_pretty(tx: &Transaction) -> Option<String> {
    let val = decode_extra_payload_value(tx)?;
    serde_json::to_string_pretty(&val).ok()
}

// ── Address (/address/{addr}) & CSV Export ───────────────────────────────────

#[derive(Deserialize)]
pub struct AddrQuery {
    before: Option<String>,
}

struct AddrTxRow {
    height: u32,
    txid: String,
    txid_short: String,
    delta_firo: String,
    is_positive: bool,
}

#[derive(Template)]
#[template(path = "address.html")]
struct AddressTemplate {
    chrome: Chrome,
    address: String,
    kind_label: &'static str,
    is_exchange: bool,
    balance_firo: String,
    balance_usd: Option<String>,
    received_firo: String,
    spent_firo: String,
    tx_count: String,
    utxo_count: String,
    txs: Vec<AddrTxRow>,
    next_cursor: Option<String>,
}

pub async fn address_page(
    State(state): State<AppState>,
    Path(addr_str): Path<String>,
    Query(q): Query<AddrQuery>,
) -> Response {
    run_blocking(move || address_page_blocking(&state, &addr_str, &q)).await
}

fn address_page_blocking(state: &AppState, addr_str: &str, q: &AddrQuery) -> Response {
    let Ok(addr) = TransparentAddress::parse_for_network(addr_str, state.network) else {
        return not_found(
            state,
            "Invalid Firo Address",
            format!(
                "{addr_str:?} is not a valid transparent or Exchange address for {}.",
                state.network
            ),
        );
    };

    let addr_key = AddrKey::from_address(&addr);
    let totals = state
        .store
        .get_addr_summary(&addr_key)
        .ok()
        .flatten()
        .unwrap_or_default();

    let before = q.before.as_deref().and_then(parse_cursor);
    let raw_rows = state
        .store
        .list_addr_txs(&addr_key, before, 50)
        .unwrap_or_default();

    let next_cursor = if raw_rows.len() == 50 {
        raw_rows.last().map(|(h, i, _, _)| format!("{h}:{i}"))
    } else {
        None
    };

    let mut txs = Vec::with_capacity(raw_rows.len());
    for (height, _tx_idx, delta, txid) in raw_rows {
        let txid_str = txid.to_string();
        txs.push(AddrTxRow {
            height,
            txid_short: short_hash(&txid_str),
            txid: txid_str,
            delta_firo: fmt_firo_signed(delta),
            is_positive: delta >= 0,
        });
    }

    let (kind_label, is_exchange) = match addr.kind() {
        TransparentAddressKind::P2pkh(_) => ("P2PKH", false),
        TransparentAddressKind::P2sh(_) => ("P2SH", false),
        TransparentAddressKind::Exchange(_) => ("Exchange (EXX)", true),
    };

    let balance_usd = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::firo_usd_price)
        .map(|u| fmt_sat_usd(totals.balance_sat, u));

    let tmpl = AddressTemplate {
        chrome: state.chrome(format!("Address {}", short_hash(addr_str)), "blocks"),
        address: addr.to_string(),
        kind_label,
        is_exchange,
        balance_firo: fmt_firo(totals.balance_sat),
        balance_usd,
        received_firo: fmt_firo(totals.received_sat),
        spent_firo: fmt_firo(totals.spent_sat),
        tx_count: fmt_int(totals.tx_count),
        utxo_count: fmt_int(totals.utxo_count),
        txs,
        next_cursor,
    };
    render_html(&tmpl)
}

/// Bounds concurrent blocking CSV export tasks across all HTTP clients.
#[derive(Clone)]
pub struct DownloadLimiter {
    permits: Arc<Semaphore>,
}

impl DownloadLimiter {
    /// Creates a new [`DownloadLimiter`] allowing up to `max_concurrent` active exports.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }
}

pub async fn address_csv(
    State(state): State<AppState>,
    Extension(dl_limiter): Extension<DownloadLimiter>,
    Path(addr_csv): Path<String>,
) -> Response {
    let addr_str = addr_csv.strip_suffix(".csv").unwrap_or(&addr_csv);
    let Ok(addr) = TransparentAddress::parse_for_network(addr_str, state.network) else {
        return (StatusCode::BAD_REQUEST, "invalid Firo address").into_response();
    };
    let Ok(permit) = Arc::clone(&dl_limiter.permits).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent CSV exports",
        )
            .into_response();
    };

    let addr_key = AddrKey::from_address(&addr);
    let store = Arc::clone(&state.store);
    let Ok(csv) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let rows = store
            .list_addr_txs(&addr_key, None, 10_000)
            .unwrap_or_default();

        let mut csv = String::with_capacity(42 + rows.len().saturating_mul(96));
        csv.push_str("height,tx_index,txid,delta_sat,delta_firo\n");
        for (h, idx, delta, txid) in rows {
            let _ = writeln!(
                csv,
                "{h},{idx},{txid},{delta},{}",
                fmt_firo_signed_plain(delta)
            );
        }
        csv
    })
    .await
    else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "export failed").into_response();
    };

    let mut resp = Response::new(axum::body::Body::from(csv));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    resp
}

fn parse_cursor(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

// ── Spark Shielded Pool (/spark) ─────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SparkQuery {
    before: Option<String>,
}

struct SparkEventRow {
    height: u32,
    txid: String,
    txid_short: String,
    kind_label: &'static str,
    kind_badge: &'static str,
    coin_count: u16,
    tag_count: u16,
    minted_sat: u64,
    minted_firo: String,
    transparent_out_sat: u64,
    unshielded_firo: String,
    fee_firo: String,
}

#[derive(Template)]
#[template(path = "spark.html")]
struct SparkTemplate {
    chrome: Chrome,
    spark_pool_firo: String,
    spark_pool_pct: String,
    spark_pool_usd: Option<String>,
    total_minted_firo: String,
    total_unshielded_firo: String,
    total_fees_firo: String,
    total_mints: u64,
    total_spends: u64,
    total_coins: u64,
    total_tags: u64,
    charts: Vec<ChartCard>,
    events: Vec<SparkEventRow>,
    next_cursor: Option<String>,
}

pub async fn spark_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
    Query(q): Query<SparkQuery>,
) -> Response {
    run_blocking(move || spark_page_blocking(&state, &caches, &q)).await
}

#[allow(clippy::cast_precision_loss)]
fn spark_page_blocking(state: &AppState, caches: &WebCaches, q: &SparkQuery) -> Response {
    const PAGE: usize = 50;
    let summary = state.store.chain_summary().unwrap_or_default();
    let supply = firodata_db::supply_breakdown(
        state.network,
        summary.indexed_height,
        summary.total_issued_sat,
    );
    let before = q.before.as_deref().and_then(parse_cursor);
    let raw = state
        .store
        .list_spark_events(before, PAGE)
        .unwrap_or_default();
    let next_cursor = if raw.len() == PAGE {
        raw.last().map(|(h, idx, _)| format!("{h}:{idx}"))
    } else {
        None
    };

    let events: Vec<SparkEventRow> = raw
        .into_iter()
        .map(|(height, _idx, ev)| {
            let txid = Txid::from_bytes(ev.txid).to_string();
            let (kind_label, kind_badge) = match ev.kind {
                SparkEventKind::Mint => ("Mint", "badge-crimson"),
                SparkEventKind::SpendV1 => ("Spend V1", "badge-violet"),
                SparkEventKind::SpendV2 => ("Spend V2", "badge-violet"),
            };
            SparkEventRow {
                height,
                txid_short: short_hash(&txid),
                txid,
                kind_label,
                kind_badge,
                coin_count: ev.coin_count,
                tag_count: ev.tag_count,
                minted_sat: ev.minted_sat,
                minted_firo: fmt_firo(ev.minted_sat),
                transparent_out_sat: ev.transparent_out_sat,
                unshielded_firo: fmt_firo(ev.transparent_out_sat),
                fee_firo: fmt_firo(ev.fee_sat),
            }
        })
        .collect();

    let daily = caches.daily_stats(&state.store);
    let spark_days: Vec<_> = daily
        .iter()
        .filter(|(_, d)| {
            d.spark_mints > 0
                || d.spark_spends > 0
                || d.spark_minted_sat > 0
                || d.spark_unshielded_sat > 0
                || d.end_spark_pool_sat > 0
        })
        .collect();
    let mut charts = Vec::new();
    if !spark_days.is_empty() {
        let pool_vals: Vec<f64> = spark_days
            .iter()
            .map(|(_, d)| (d.end_spark_pool_sat as f64) / 1e8)
            .collect();
        let activity_vals: Vec<f64> = spark_days
            .iter()
            .map(|(_, d)| (d.spark_mints + d.spark_spends) as f64)
            .collect();
        for (title, color, vals, is_firo) in [
            ("Spark Shielded Pool (FIRO)", "#b59bff", pool_vals, true),
            ("Daily Spark Events", "#f0566b", activity_vals, false),
        ] {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            let fmt = |v: f64| {
                if is_firo {
                    fmt_float(v, 2)
                } else {
                    fmt_int(v.max(0.0) as u64)
                }
            };
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt(min_v),
                max_fmt: fmt(max_v),
                latest_fmt: fmt(latest),
            });
        }
    }

    let spark_pool_usd = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::firo_usd_price)
        .filter(|_| summary.spark_pool_sat > 0)
        .map(|u| fmt_sat_usd(summary.spark_pool_sat, u));

    render_html(&SparkTemplate {
        chrome: state.chrome("Spark Shielded Pool", "spark"),
        spark_pool_firo: fmt_firo_short(summary.spark_pool_sat),
        spark_pool_pct: format!(
            "{:.2}",
            summary.spark_pool_percent(supply.circulating_supply_sat)
        ),
        spark_pool_usd,
        total_minted_firo: fmt_firo_short(summary.total_spark_minted_sat),
        total_unshielded_firo: fmt_firo_short(summary.total_spark_unshielded_sat),
        total_fees_firo: fmt_firo(summary.total_spark_fees_sat),
        total_mints: summary.total_spark_mints,
        total_spends: summary.total_spark_spends,
        total_coins: summary.total_spark_coins,
        total_tags: summary.total_spark_tags,
        charts,
        events,
        next_cursor,
    })
}

// ── Rich List & Wealth Distribution (/richlist) ──────────────────────────────

struct RichlistBracketRow {
    label: &'static str,
    address_count: u64,
    addr_pct: String,
    balance_firo: String,
    supply_pct: String,
    bar_pct: String,
}

struct RichlistAddrRow {
    rank: usize,
    address: String,
    kind_label: &'static str,
    is_exchange: bool,
    balance_firo: String,
    balance_usd: Option<String>,
    supply_pct: String,
    utxo_count: u64,
    tx_count: u64,
}

#[derive(Template)]
#[template(path = "richlist.html")]
struct RichlistTemplate {
    chrome: Chrome,
    funded_address_count: u64,
    live_utxo_count: u64,
    circulating_firo: String,
    top_combined_firo: String,
    top_combined_pct: String,
    spark_pool_firo: String,
    spark_pool_pct: String,
    has_usd: bool,
    brackets: Vec<RichlistBracketRow>,
    rows: Vec<RichlistAddrRow>,
}

pub async fn richlist_page(State(state): State<AppState>) -> Response {
    run_blocking(move || richlist_page_blocking(&state)).await
}

#[allow(clippy::cast_precision_loss)]
fn richlist_page_blocking(state: &AppState) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let supply = firodata_db::supply_breakdown(
        state.network,
        summary.indexed_height,
        summary.total_issued_sat,
    );
    let raw_brackets = state
        .store
        .wealth_distribution_arc()
        .unwrap_or_else(|_| Arc::new(Default::default()));
    let top = state.store.list_rich_addresses(100).unwrap_or_default();

    let firo_usd_num = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::firo_usd_price);
    let has_usd = firo_usd_num.is_some();

    let total_addrs: u64 = raw_brackets
        .iter()
        .fold(0u64, |acc, b| acc.saturating_add(b.address_count));
    let max_bracket_bal = raw_brackets
        .iter()
        .map(|b| b.balance_sat)
        .max()
        .unwrap_or(0);

    let pct_supply = |sat: u64| -> f64 {
        if supply.circulating_supply_sat == 0 {
            0.0
        } else {
            (sat as f64) * 100.0 / (supply.circulating_supply_sat as f64)
        }
    };

    let brackets: Vec<RichlistBracketRow> = raw_brackets
        .iter()
        .map(|b| {
            let addr_pct = if total_addrs == 0 {
                0.0
            } else {
                (b.address_count as f64) * 100.0 / (total_addrs as f64)
            };
            let bar_pct = if max_bracket_bal == 0 {
                0.0
            } else {
                ((b.balance_sat as f64) * 100.0 / (max_bracket_bal as f64)).clamp(0.0, 100.0)
            };
            RichlistBracketRow {
                label: b.label,
                address_count: b.address_count,
                addr_pct: format!("{addr_pct:.2}"),
                balance_firo: fmt_firo_short(b.balance_sat),
                supply_pct: format!("{:.2}", pct_supply(b.balance_sat)),
                bar_pct: format!("{bar_pct:.1}"),
            }
        })
        .collect();

    let mut top_combined_sat = 0u64;
    let rows: Vec<RichlistAddrRow> = top
        .into_iter()
        .enumerate()
        .filter_map(|(i, (ak, totals))| {
            let addr = ak.to_address(state.network)?;
            top_combined_sat = top_combined_sat.saturating_add(totals.balance_sat);
            let (kind_label, is_exchange) = match addr.kind() {
                TransparentAddressKind::P2pkh(_) => ("P2PKH", false),
                TransparentAddressKind::P2sh(_) => ("P2SH", false),
                TransparentAddressKind::Exchange(_) => ("Exchange", true),
            };
            Some(RichlistAddrRow {
                rank: i + 1,
                address: addr.to_string(),
                kind_label,
                is_exchange,
                balance_firo: fmt_firo(totals.balance_sat),
                balance_usd: firo_usd_num.map(|u| fmt_sat_usd(totals.balance_sat, u)),
                supply_pct: format!("{:.3}", pct_supply(totals.balance_sat)),
                utxo_count: totals.utxo_count,
                tx_count: totals.tx_count,
            })
        })
        .collect();

    render_html(&RichlistTemplate {
        chrome: state.chrome("Rich List", "richlist"),
        funded_address_count: summary.funded_address_count,
        live_utxo_count: summary.live_utxo_count,
        circulating_firo: fmt_firo_short(supply.circulating_supply_sat),
        top_combined_firo: fmt_firo_short(top_combined_sat),
        top_combined_pct: format!("{:.2}", pct_supply(top_combined_sat)),
        spark_pool_firo: fmt_firo_short(summary.spark_pool_sat),
        spark_pool_pct: format!(
            "{:.2}",
            summary.spark_pool_percent(supply.circulating_supply_sat)
        ),
        has_usd,
        brackets,
        rows,
    })
}

// ── Spark Names (/names) ─────────────────────────────────────────────────────

const LOWER_LETTERS: [&str; 26] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s",
    "t", "u", "v", "w", "x", "y", "z",
];

const UPPER_LETTERS: [&str; 26] = [
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R", "S",
    "T", "U", "V", "W", "X", "Y", "Z",
];

fn normalize_letter_filter(raw: Option<&str>) -> &'static str {
    let trimmed = raw.unwrap_or_default().trim();
    if trimmed == "#" || trimmed.eq_ignore_ascii_case("num") {
        return "num";
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        return LOWER_LETTERS[(bytes[0].to_ascii_lowercase() - b'a') as usize];
    }
    ""
}

fn letter_filter_bucket(filter_letter: &str) -> Option<usize> {
    if filter_letter == "num" {
        return Some(0);
    }
    let bytes = filter_letter.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_lowercase() {
        return Some((bytes[0] - b'a') as usize + 1);
    }
    None
}

fn urlencode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn build_names_letter_href(filter_q_enc: &str, filter_status: &str, letter_param: &str) -> String {
    let mut href = String::from("/names");
    let mut sep = '?';
    for (k, v) in [
        ("q", filter_q_enc),
        ("status", filter_status),
        ("letter", letter_param),
    ] {
        if !v.is_empty() {
            href.push(sep);
            href.push_str(k);
            href.push('=');
            href.push_str(v);
            sep = '&';
        }
    }
    href
}

struct LetterTab {
    label: &'static str,
    param: &'static str,
    href: String,
    count: usize,
    active: bool,
}

fn build_letter_tabs(
    filter_q_enc: &str,
    filter_status: &str,
    selected: Option<usize>,
    bucket_counts: &[usize; 27],
) -> Vec<LetterTab> {
    let mut tabs = Vec::with_capacity(28);
    tabs.push(LetterTab {
        label: "All",
        param: "",
        href: build_names_letter_href(filter_q_enc, filter_status, ""),
        count: bucket_counts.iter().sum(),
        active: selected.is_none(),
    });
    tabs.push(LetterTab {
        label: "#",
        param: "num",
        href: build_names_letter_href(filter_q_enc, filter_status, "num"),
        count: bucket_counts[0],
        active: selected == Some(0),
    });
    for i in 0..26 {
        let param = LOWER_LETTERS[i];
        tabs.push(LetterTab {
            label: UPPER_LETTERS[i],
            param,
            href: build_names_letter_href(filter_q_enc, filter_status, param),
            count: bucket_counts[i + 1],
            active: selected == Some(i + 1),
        });
    }
    tabs
}

#[derive(Deserialize)]
pub struct NamesQuery {
    page: Option<usize>,
    q: Option<String>,
    status: Option<String>,
    letter: Option<String>,
}

struct SparkNameRow {
    name: String,
    spark_address: String,
    active: bool,
    status_label: &'static str,
    updated_height: u32,
    expires_height: u32,
    txid: String,
    txid_short: String,
}

#[derive(Template)]
#[template(path = "names.html")]
struct NamesTemplate {
    chrome: Chrome,
    total_count: usize,
    active_count: usize,
    total_matched: usize,
    names: Vec<SparkNameRow>,
    page: usize,
    total_pages: usize,
    filter_q: String,
    filter_q_enc: String,
    filter_status: String,
    filter_status_enc: String,
    filter_letter: &'static str,
    letter_tabs: Vec<LetterTab>,
}

pub async fn spark_names_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
    Query(q): Query<NamesQuery>,
) -> Response {
    run_blocking(move || spark_names_page_blocking(&state, &caches, q)).await
}

fn spark_names_page_blocking(state: &AppState, caches: &WebCaches, q: NamesQuery) -> Response {
    const PER_PAGE: usize = 50;
    let tip_height = state.sync_status.load().indexed_height;
    let filter_q = q.q.unwrap_or_default().trim().to_string();
    let filter_q_enc = urlencode_query_val(&filter_q);
    let filter_status = q.status.unwrap_or_default().trim().to_string();
    let filter_status_enc = urlencode_query_val(&filter_status);
    let filter_letter = normalize_letter_filter(q.letter.as_deref());
    let selected_bucket = letter_filter_bucket(filter_letter);
    let ql = filter_q.to_ascii_lowercase();

    let all = caches.spark_names_dir(&state.store);
    let total_count = all.len();
    let mut active_count = 0usize;
    let mut bucket_counts = [0usize; 27];

    let mut active_matched: Vec<(&crate::state::SparkNameCachedRow, bool, &'static str)> =
        Vec::new();
    let mut inactive_matched: Vec<(&crate::state::SparkNameCachedRow, bool, &'static str)> =
        Vec::new();
    for entry in all.iter() {
        let n = &entry.record;
        let is_active = firodata_db::is_spark_name_active(n, tip_height);
        if is_active {
            active_count += 1;
        }
        let status_label = if is_active {
            "Active"
        } else if !n.active {
            "Unregistered"
        } else {
            "Expired"
        };
        let status_ok = match filter_status.as_str() {
            "active" => is_active,
            "inactive" => !is_active,
            _ => true,
        };
        if !status_ok {
            continue;
        }
        if !ql.is_empty()
            && !contains_ascii_ci(&n.name, &ql)
            && !contains_ascii_ci(&n.spark_address, &ql)
            && !contains_ascii_ci(&n.additional_info, &ql)
            && !entry.txid_hex.contains(&ql)
        {
            continue;
        }
        bucket_counts[entry.bucket] += 1;
        if selected_bucket.is_some_and(|want| entry.bucket != want) {
            continue;
        }
        if is_active {
            active_matched.push((entry, true, status_label));
        } else {
            inactive_matched.push((entry, false, status_label));
        }
    }

    active_matched.extend(inactive_matched);
    let matched = active_matched;

    let letter_tabs = build_letter_tabs(
        &filter_q_enc,
        &filter_status_enc,
        selected_bucket,
        &bucket_counts,
    );
    let total_matched = matched.len();
    let total_pages = total_matched.div_ceil(PER_PAGE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, total_pages);
    let start = (page - 1) * PER_PAGE;
    let names = matched
        .into_iter()
        .skip(start)
        .take(PER_PAGE)
        .map(|(entry, is_active, status_label)| SparkNameRow {
            name: entry.record.name.clone(),
            spark_address: entry.record.spark_address.clone(),
            active: is_active,
            status_label,
            updated_height: entry.record.updated_height,
            expires_height: entry.record.expires_height,
            txid_short: entry.txid_short.clone(),
            txid: entry.txid_hex.clone(),
        })
        .collect();

    render_html(&NamesTemplate {
        chrome: state.chrome("Spark Names", "names"),
        total_count,
        active_count,
        total_matched,
        names,
        page,
        total_pages,
        filter_q,
        filter_q_enc,
        filter_status,
        filter_status_enc,
        filter_letter,
        letter_tabs,
    })
}

// ── Masternodes & Quorums (/masternodes) ─────────────────────────────────────

struct MnRow {
    pro_reg_tx: String,
    pro_reg_short: String,
    service: String,
    is_valid: bool,
    operator_short: String,
}

struct QuorumRow {
    llmq_label: String,
    quorum_hash_short: String,
    valid_members: u32,
    signers: u32,
    pubkey_short: String,
}

#[derive(Template)]
#[template(path = "masternodes.html")]
struct MasternodesTemplate {
    chrome: Chrome,
    mn_total: String,
    mn_valid: String,
    mn_banned: String,
    mn_height: String,
    mn_collateral_usd: Option<String>,
    mn_locked_usd: Option<String>,
    quorums: Vec<QuorumRow>,
    mns: Vec<MnRow>,
}

pub async fn masternodes_page(State(state): State<AppState>) -> Response {
    run_blocking(move || masternodes_page_blocking(&state)).await
}

fn masternodes_page_blocking(state: &AppState) -> Response {
    let summary = state.store.chain_summary().unwrap_or_default();
    let quorums = state
        .store
        .cached_quorums()
        .unwrap_or_else(|_| Arc::from([]))
        .iter()
        .map(|q| {
            let qh = BlockHash::from_bytes(q.quorum_hash).to_string();
            let pk = hex::encode(&q.quorum_pubkey);
            QuorumRow {
                llmq_label: format!("{:?}", LlmqType::from_u8(q.llmq_type)),
                quorum_hash_short: short_hash(&qh),
                valid_members: q.valid_members,
                signers: q.signers,
                pubkey_short: short_hash(&pk),
            }
        })
        .collect();

    let mns = state
        .store
        .list_masternodes(200)
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            let tx = Txid::from_bytes(m.pro_reg_tx_hash).to_string();
            let svc = ServiceAddr {
                ip: m.service_ip,
                port: m.service_port,
            }
            .to_string();
            let op = hex::encode(&m.operator_pubkey);
            MnRow {
                pro_reg_short: short_hash(&tx),
                pro_reg_tx: tx,
                service: svc,
                is_valid: m.is_valid,
                operator_short: short_hash(&op),
            }
        })
        .collect();

    let firo_usd_num = state
        .live_price()
        .as_deref()
        .and_then(PriceSnapshot::firo_usd_price);
    let mn_collateral_usd = firo_usd_num.map(|u| fmt_sat_usd(MASTERNODE_COLLATERAL_SAT, u));
    let mn_locked_usd = firo_usd_num.filter(|_| summary.mn_total > 0).map(|u| {
        fmt_sat_usd(
            u64::from(summary.mn_total).saturating_mul(MASTERNODE_COLLATERAL_SAT),
            u,
        )
    });

    render_html(&MasternodesTemplate {
        chrome: state.chrome("Masternodes", "masternodes"),
        mn_total: fmt_int(u64::from(summary.mn_total)),
        mn_valid: fmt_int(u64::from(summary.mn_valid)),
        mn_banned: fmt_int(u64::from(summary.mn_total.saturating_sub(summary.mn_valid))),
        mn_height: summary
            .mn_list_height
            .map_or_else(|| "—".into(), |h| fmt_int(u64::from(h))),
        mn_collateral_usd,
        mn_locked_usd,
        quorums,
        mns,
    })
}

// ── Network Map (/map, /map/nodes, /map/node/{key}) ──────────────────────────

struct MapSummaryView {
    total_reachable: usize,
    total_discovered: usize,
    ipv4_count: usize,
    ipv6_count: usize,
    onion_count: usize,
    masternode_reachable: usize,
    masternode_total: usize,
    countries_total: usize,
    asns_total: usize,
    countries: Vec<RankedCount>,
    asns: Vec<RankedCount>,
    user_agents: Vec<RankedCount>,
}

impl MapSummaryView {
    fn from_summary(s: &NetworkSummary) -> Self {
        Self {
            total_reachable: s.total_reachable,
            total_discovered: s.total_discovered,
            ipv4_count: s.ipv4_count,
            ipv6_count: s.ipv6_count,
            onion_count: s.onion_count,
            masternode_reachable: s.masternode_reachable,
            masternode_total: s.masternode_total,
            countries_total: s.countries.len(),
            asns_total: s.asns.len(),
            countries: s.countries.iter().take(12).cloned().collect(),
            asns: s.asns.iter().take(12).cloned().collect(),
            user_agents: s.user_agents.iter().take(12).cloned().collect(),
        }
    }
}

#[derive(Template)]
#[template(path = "map.html")]
struct MapTemplate {
    chrome: Chrome,
    summary: MapSummaryView,
    updated_utc: String,
    nodes_json: Arc<str>,
}

pub async fn map_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    let snap = state.crawler_snap.load_full();
    if let Some((nodes_json, _, _)) = caches.try_map_payloads_cached(&snap) {
        return render_html(&MapTemplate {
            chrome: state.chrome("Network Map", "map"),
            updated_utc: fmt_utc(snap.summary.updated_at),
            summary: MapSummaryView::from_summary(&snap.summary),
            nodes_json,
        });
    }
    run_blocking(move || {
        let nodes_json = caches.map_nodes_html_json(&snap);
        render_html(&MapTemplate {
            chrome: state.chrome("Network Map", "map"),
            updated_utc: fmt_utc(snap.summary.updated_at),
            summary: MapSummaryView::from_summary(&snap.summary),
            nodes_json,
        })
    })
    .await
}

#[derive(Deserialize)]
pub struct NodesQuery {
    page: Option<usize>,
    q: Option<String>,
    net: Option<String>,
}

#[derive(Template)]
#[template(path = "map_nodes.html")]
struct MapNodesTemplate {
    chrome: Chrome,
    total_matched: usize,
    nodes: Vec<NetworkNode>,
    page: usize,
    total_pages: usize,
    filter_q: String,
    filter_q_enc: String,
    filter_net: String,
    filter_net_enc: String,
}

pub async fn map_nodes_page(
    State(state): State<AppState>,
    Query(q): Query<NodesQuery>,
) -> Response {
    const PER_PAGE: usize = 50;
    let snap = state.crawler_snap.load();
    let filter_q = q.q.unwrap_or_default().trim().to_string();
    let filter_q_enc = urlencode_query_val(&filter_q);
    let filter_net = q.net.unwrap_or_default().trim().to_string();
    let filter_net_enc = urlencode_query_val(&filter_net);
    let ql = filter_q.to_ascii_lowercase();

    let filtered: Vec<&NetworkNode> = snap
        .nodes
        .iter()
        .filter(|n| {
            let net_ok = match filter_net.as_str() {
                "" => true,
                "mn" => n.is_masternode,
                other => n.net_type == other,
            };
            if !net_ok {
                return false;
            }
            if ql.is_empty() {
                return true;
            }
            contains_ascii_ci(&n.key, &ql)
                || contains_ascii_ci(&n.country_name, &ql)
                || contains_ascii_ci(&n.city, &ql)
                || contains_ascii_ci(&n.user_agent, &ql)
                || contains_ascii_ci(&n.asn, &ql)
        })
        .collect();

    let total_matched = filtered.len();
    let total_pages = total_matched.div_ceil(PER_PAGE).max(1);
    let page = q.page.unwrap_or(1).clamp(1, total_pages);
    let start = (page - 1) * PER_PAGE;
    let nodes = filtered
        .into_iter()
        .skip(start)
        .take(PER_PAGE)
        .cloned()
        .collect();

    render_html(&MapNodesTemplate {
        chrome: state.chrome("Network Nodes", "nodes"),
        total_matched,
        nodes,
        page,
        total_pages,
        filter_q,
        filter_q_enc,
        filter_net,
        filter_net_enc,
    })
}

#[derive(Template)]
#[template(path = "map_node.html")]
struct MapNodeDetailTemplate {
    chrome: Chrome,
    node: NetworkNode,
    node_json: String,
    services_hex: String,
    first_seen_utc: String,
    last_success_utc: String,
}

pub async fn map_node_detail(State(state): State<AppState>, Path(key): Path<String>) -> Response {
    let snap = state.crawler_snap.load();
    let Some(node) = snap
        .nodes
        .iter()
        .find(|n| n.key == key || n.host == key)
        .cloned()
    else {
        return not_found(
            &state,
            "Node Not Found",
            format!("No reachable node matching {key:?} in the current crawl snapshot."),
        );
    };

    let node_json = json_for_html_script_single_pass(&[&node]);
    render_html(&MapNodeDetailTemplate {
        chrome: state.chrome(format!("Node {}", node.key), "nodes"),
        services_hex: format!("{:x}", node.services),
        first_seen_utc: fmt_utc(node.first_seen),
        last_success_utc: fmt_utc(node.last_success),
        node,
        node_json,
    })
}

// ── Charts (/charts) ─────────────────────────────────────────────────────────

struct ChartCard {
    title: &'static str,
    color: &'static str,
    line_pts: String,
    area_pts: String,
    min_fmt: String,
    max_fmt: String,
    latest_fmt: String,
}

#[derive(Template)]
#[template(path = "charts.html")]
struct ChartsTemplate {
    chrome: Chrome,
    day_count: usize,
    charts: Vec<ChartCard>,
}

#[allow(clippy::cast_precision_loss)]
pub async fn charts_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || charts_page_blocking(&state, &caches)).await
}

#[allow(clippy::cast_precision_loss)]
fn charts_page_blocking(state: &AppState, caches: &WebCaches) -> Response {
    let daily = caches.daily_stats(&state.store);
    let day_count = daily.len();
    let mut charts = Vec::new();

    if !daily.is_empty() {
        let tx_vals: Vec<f64> = daily.iter().map(|(_, d)| d.tx_count as f64).collect();
        let blk_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| f64::from(d.block_count))
            .collect();
        let fee_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.total_fees_sat as f64) / 1e8)
            .collect();
        let spark_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.spark_mints + d.spark_spends) as f64)
            .collect();
        let spark_pool_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| (d.end_spark_pool_sat as f64) / 1e8)
            .collect();
        let spark_vol_vals: Vec<f64> = daily
            .iter()
            .map(|(_, d)| ((d.spark_minted_sat + d.spark_unshielded_sat) as f64) / 1e8)
            .collect();

        let specs: [(&'static str, &'static str, Vec<f64>, bool); 6] = [
            ("Daily Transactions", "#f0566b", tx_vals, false),
            ("Blocks Mined / Day", "#f2a84b", blk_vals, false),
            ("Daily Fees (FIRO)", "#42c997", fee_vals, true),
            ("Daily Spark Events", "#b59bff", spark_vals, false),
            (
                "Spark Shielded Pool (FIRO)",
                "#72c4ff",
                spark_pool_vals,
                true,
            ),
            ("Daily Spark Volume (FIRO)", "#f2d379", spark_vol_vals, true),
        ];

        for (title, color, vals, is_firo) in specs {
            let (line_pts, area_pts, min_v, max_v) = build_svg_series(&vals, 600.0, 220.0);
            let latest = vals.last().copied().unwrap_or(0.0);
            let fmt = |v: f64| {
                if is_firo {
                    fmt_float(v, 4)
                } else {
                    fmt_int(v.max(0.0) as u64)
                }
            };
            charts.push(ChartCard {
                title,
                color,
                line_pts,
                area_pts,
                min_fmt: fmt(min_v),
                max_fmt: fmt(max_v),
                latest_fmt: fmt(latest),
            });
        }
    }

    render_html(&ChartsTemplate {
        chrome: state.chrome("Charts", "charts"),
        day_count,
        charts,
    })
}

// ── Tools (/tools) ───────────────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "tools.html")]
struct ToolsTemplate {
    chrome: Chrome,
}

pub async fn tools_page(State(state): State<AppState>) -> Response {
    render_html(&ToolsTemplate {
        chrome: state.chrome("Tools", "tools"),
    })
}

// ── API Documentation (/api) ─────────────────────────────────────────────────

#[derive(Template)]
#[template(path = "api.html")]
struct ApiDocsTemplate {
    chrome: Chrome,
    example_height: String,
    example_txid: String,
    example_address: String,
}

pub async fn api_docs_page(
    State(state): State<AppState>,
    Extension(caches): Extension<WebCaches>,
) -> Response {
    run_blocking(move || api_docs_page_blocking(&state, &caches)).await
}

fn api_docs_page_blocking(state: &AppState, caches: &WebCaches) -> Response {
    let (example_height, example_txid, example_address) =
        caches.api_docs_examples(&state.store, state.network);

    render_html(&ApiDocsTemplate {
        chrome: state.chrome("API", "api"),
        example_height,
        example_txid,
        example_address,
    })
}

// ── Universal Search (/search?q=...) ─────────────────────────────────────────

#[derive(Deserialize)]
pub struct SearchQuery {
    q: Option<String>,
}

pub async fn search(State(state): State<AppState>, Query(query): Query<SearchQuery>) -> Response {
    run_blocking(move || search_blocking(&state, query)).await
}

fn search_blocking(state: &AppState, query: SearchQuery) -> Response {
    let q = query.q.unwrap_or_default().trim().to_string();
    if q.is_empty() {
        return Redirect::to("/").into_response();
    }

    // 1. Numeric block height.
    if let Ok(h) = q.parse::<u32>()
        && state.store.get_block_meta(h).ok().flatten().is_some()
    {
        return Redirect::to(&format!("/block/{h}")).into_response();
    }

    // 2. 64-char hex: block hash or txid (confirmed or mempool).
    if q.len() == 64 {
        if let Ok(bh) = q.parse::<BlockHash>()
            && state.store.get_block_by_hash(&bh).ok().flatten().is_some()
        {
            return Redirect::to(&format!("/block/{bh}")).into_response();
        }
        if let Ok(txid) = q.parse::<Txid>()
            && (state.store.get_tx_loc(&txid).ok().flatten().is_some()
                || state.mempool.contains(&txid))
        {
            return Redirect::to(&format!("/tx/{txid}")).into_response();
        }
    }

    // 3. Transparent / Exchange address.
    if TransparentAddress::parse_for_network(&q, state.network).is_ok() {
        return Redirect::to(&format!("/address/{q}")).into_response();
    }

    // 4. Network node IP or endpoint.
    let snap = state.crawler_snap.load();
    if let Some(node) = snap.nodes.iter().find(|n| n.key == q || n.host == q) {
        return Redirect::to(&format!("/map/node/{}", node.key)).into_response();
    }

    // 5. Spark Name fallback via O(log N) point lookup.
    let lower = q.to_ascii_lowercase();
    if state.store.get_spark_name(&lower).ok().flatten().is_some() {
        let lower_enc = urlencode_query_val(&lower);
        return Redirect::to(&format!("/names?q={lower_enc}")).into_response();
    }

    not_found(
        state,
        "No Match Found",
        format!(
            "Could not find a block, transaction, address, Spark name, or node matching {q:?}."
        ),
    )
}

#[derive(Template)]
#[template(path = "not_found.html")]
struct NotFoundTemplate {
    chrome: Chrome,
    heading: String,
    message: String,
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::{NamesTemplate, SparkNameRow, build_letter_tabs};
    use crate::state::Chrome;

    fn test_chrome() -> Chrome {
        Chrome {
            title: "Spark Names".to_string(),
            active_nav: "names",
            net_name: "Mainnet",
            syncing: false,
            tip_height: "1,234,567".to_string(),
            header_height: "1,234,567".to_string(),
            peer_count: 1_234,
            css_url: "/public/css/main.css".to_string(),
            theme_js_url: "/public/js/theme.js".to_string(),
            js_url: "/public/js/app.js".to_string(),
            map_js_url: "/public/js/worldmap.js".to_string(),
            logo_url: "/public/images/firo.svg".to_string(),
            og_image_url: "https://data.firo.one/public/images/og-card.png".to_string(),
            version: "0.1.0",
            firo_usd: None,
            firo_btc: None,
            price_stale: false,
        }
    }

    #[test]
    fn names_template_formats_counts_and_heights_with_commas() {
        let tmpl = NamesTemplate {
            chrome: test_chrome(),
            total_count: 1_500,
            active_count: 1_234,
            total_matched: 1_100,
            names: vec![SparkNameRow {
                name: "alice".to_string(),
                spark_address: "sm1alice".to_string(),
                active: true,
                status_label: "Active",
                updated_height: 1_104_500,
                expires_height: 1_209_620,
                txid: "aa".repeat(32),
                txid_short: "aaaaaaaaaa…aaaaaaaa".to_string(),
            }],
            page: 1_000,
            total_pages: 1_024,
            filter_q: String::new(),
            filter_q_enc: String::new(),
            filter_status: String::new(),
            filter_status_enc: String::new(),
            filter_letter: "",
            letter_tabs: build_letter_tabs("", "", None, &[0; 27]),
        };

        let html = tmpl.render().unwrap();
        assert!(html.contains("<h1>Spark Names (1,100)</h1>"));
        assert!(html.contains("1,234 active · 1,500 total on-chain Spark aliases"));
        assert!(html.contains(r#"<a class="link" href="/block/1104500">1,104,500</a>"#));
        assert!(html.contains("<td class=\"num\">1,209,620</td>"));
        assert!(html.contains("Page 1,000 of 1,024"));
        assert!(html.contains(r#"href="/names?page=999&q=&status=""#));
        assert!(html.contains(r#"href="/names?page=1001&q=&status=""#));
        assert!(html.contains(r#"class="alpha-bar""#));
        assert!(html.contains(r#"href="/names?letter=num""#));
        assert!(html.contains(r#"href="/names?letter=a""#));
        assert!(html.contains(r#"href="/names?letter=z""#));
    }
}
