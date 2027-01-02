//! Unified Axum web server for `firodata-rs` (Block Explorer + Network Map + API + WS).

pub mod api;
pub mod assets;
pub mod pages;
pub mod price;
pub mod ratelimit;
pub mod state;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, header};
use axum::routing::{get, post};
use axum::{Extension, Router, middleware};
use tower_http::compression::CompressionLayer;
use tower_http::set_header::SetResponseHeaderLayer;

pub use price::{
    DEFAULT_PRICE_POLL_INTERVAL_SECS, MIN_PRICE_POLL_INTERVAL_SECS, PriceConfig, PriceService,
    PriceSnapshot, PriceSource, parse_price_sources,
};
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use state::{AppState, Chrome};

/// Route-scoped HTTP body ceiling for `POST /api/v1/tools/decode`: 8 MiB hex
/// (4 MiB raw tx) plus 64 KiB JSON envelope headroom so valid >1 MiB decodes
/// reach `api_tool_decode` and slightly oversized payloads receive a structured
/// JSON 413 error while all other routes keep Axum's 2 MiB default.
const DECODE_TX_ROUTE_BODY_LIMIT: usize = 8 * 1024 * 1024 + 64 * 1024;

/// Route-scoped HTTP body ceiling for `POST /api/v1/tools/broadcast`: 2 MiB hex
/// (`MAX_BROADCAST_TX_BYTES * 2`) plus 64 KiB JSON envelope headroom so full 1 MiB
/// transactions reach `api_tool_broadcast` and slightly oversized payloads receive
/// a structured JSON 413 error.
const BROADCAST_TX_ROUTE_BODY_LIMIT: usize =
    firodata_sync::live::MAX_BROADCAST_TX_BYTES * 2 + 64 * 1024;

/// Route-scoped HTTP body ceiling for `POST /api/v1/tools/verify-message` (64 KiB).
const VERIFY_MESSAGE_ROUTE_BODY_LIMIT: usize = 64 * 1024;

/// Builds the complete `firodata-rs` Axum [`Router`] with default rate limiting,
/// CSP/security headers, and gzip compression.
pub fn build_router(state: AppState) -> Router {
    build_router_with_config(state, RateLimitConfig::default())
}

/// Builds the complete `firodata-rs` Axum [`Router`] with explicit [`RateLimitConfig`].
pub fn build_router_with_config(state: AppState, rate_limit: RateLimitConfig) -> Router {
    let limiter = RateLimiter::new(rate_limit);
    let ws_limiter = api::WsLimiter::new(rate_limit.max_ws_connections, rate_limit.ws_send_timeout)
        .with_ping_interval(rate_limit.ws_ping_interval)
        .with_per_ip_limit(rate_limit.max_ws_per_ip)
        .with_trust_proxy(rate_limit.trust_proxy);
    let dl_limiter = pages::DownloadLimiter::new(rate_limit.max_concurrent_downloads);
    let decode_limiter = api::DecodeLimiter::new(rate_limit.max_concurrent_decodes);
    let web_caches = state::WebCaches::default();
    Router::new()
        // Static assets embedded at compile time
        .route("/public/{*path}", get(assets::serve_asset))
        // HTML Explorer + Network Map routes
        .route("/", get(pages::dashboard))
        .route("/blocks", get(pages::blocks_list))
        .route("/block/{id}", get(pages::block_detail))
        .route("/mempool", get(pages::mempool_page))
        .route("/tx/{txid}", get(pages::tx_detail))
        .route("/address/{addr}", get(pages::address_page))
        .route("/download/address/{addr_csv}", get(pages::address_csv))
        .route("/spark", get(pages::spark_page))
        .route("/richlist", get(pages::richlist_page))
        .route("/names", get(pages::spark_names_page))
        .route("/masternodes", get(pages::masternodes_page))
        .route("/map", get(pages::map_page))
        .route("/map/nodes", get(pages::map_nodes_page))
        .route("/map/node/{key}", get(pages::map_node_detail))
        .route("/charts", get(pages::charts_page))
        .route("/tools", get(pages::tools_page))
        .route("/api", get(pages::api_docs_page))
        .route("/search", get(pages::search))
        // REST JSON API (/api/v1)
        .route("/api/v1", get(api::api_index))
        .route("/api/v1/status", get(api::api_status))
        .route("/api/v1/supply", get(api::api_supply))
        .route("/api/v1/price", get(api::api_price))
        .route("/api/v1/blocks", get(api::api_blocks))
        .route("/api/v1/block/{id}", get(api::api_block))
        .route("/api/v1/tx/{txid}", get(api::api_tx))
        .route("/api/v1/address/{addr}", get(api::api_address))
        .route("/api/v1/mempool", get(api::api_mempool))
        .route("/api/v1/spark", get(api::api_spark))
        .route("/api/v1/spark/names", get(api::api_spark_names))
        .route("/api/v1/richlist", get(api::api_richlist))
        .route("/api/v1/masternodes", get(api::api_masternodes))
        .route("/api/v1/quorums", get(api::api_quorums))
        .route("/api/v1/map/summary", get(api::api_map_summary))
        .route("/api/v1/map/nodes", get(api::api_map_nodes))
        .route("/api/v1/charts", get(api::api_charts))
        .route(
            "/api/v1/tools/decode",
            post(api::api_tool_decode).layer(DefaultBodyLimit::max(DECODE_TX_ROUTE_BODY_LIMIT)),
        )
        .route(
            "/api/v1/tools/broadcast",
            post(api::api_tool_broadcast)
                .layer(DefaultBodyLimit::max(BROADCAST_TX_ROUTE_BODY_LIMIT)),
        )
        .route(
            "/api/v1/tools/verify-message",
            post(api::api_tool_verify_message)
                .layer(DefaultBodyLimit::max(VERIFY_MESSAGE_ROUTE_BODY_LIMIT)),
        )
        // Live WebSocket feed
        .route("/ws", get(api::ws_handler))
        .layer(Extension(ws_limiter))
        .layer(Extension(dl_limiter))
        .layer(Extension(decode_limiter))
        .layer(Extension(web_caches))
        .with_state(state)
        .layer(middleware::from_fn_with_state(
            limiter,
            ratelimit::rate_limit_middleware,
        ))
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use firo_rs::{Block, Network};
    use firodata_crawler::NetworkSnapshot;
    use firodata_db::ChainStore;
    use firodata_sync::{Mempool, SyncStatus, TxBroadcaster};
    use tempfile::tempdir;
    use tokio::sync::broadcast;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn core_html_and_api_routes_respond_ok() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 0,
                indexed_height: 0,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        for path in [
            "/",
            "/blocks",
            "/block/0",
            "/mempool",
            "/spark",
            "/richlist",
            "/names",
            "/masternodes",
            "/map",
            "/map/nodes",
            "/charts",
            "/tools",
            "/api",
            "/api/v1",
            "/api/v1/status",
            "/api/v1/supply",
            "/api/v1/spark",
            "/api/v1/richlist",
            "/api/v1/blocks",
            "/api/v1/block/0",
            "/api/v1/map/summary",
            "/public/css/main.css",
            "/public/fonts/space-grotesk-latin.woff2",
            "/public/fonts/jetbrains-mono-latin.woff2",
            "/public/js/worldmap.js",
            "/public/images/firo.svg",
            "/public/images/og-card.png",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route {path} failed");
        }

        let resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("<title>Firo Dashboard · data.firo.one</title>"));
        assert!(html.contains(r#"property="og:title" content="Firo Dashboard · data.firo.one""#));
        assert!(html.contains(
            r#"property="og:image" content="https://data.firo.one/public/images/og-card.png?v="#
        ));
        assert!(html.contains(r#"name="twitter:card" content="summary_large_image""#));
        assert!(html.contains(r#"<div class="row"><span>firodata-rs</span><span class="v">v"#));
        assert!(html.contains(r#"<a href="/api">api</a>"#));
        assert!(!html.contains(r#"<a href="/api">API</a>"#));
        assert!(html.contains(
            r#"<link rel="preload" href="/public/fonts/space-grotesk-latin.woff2" as="font" type="font/woff2" crossorigin>"#
        ));
        assert!(html.contains(
            r#"<link rel="preload" href="/public/fonts/jetbrains-mono-latin.woff2" as="font" type="font/woff2" crossorigin>"#
        ));
        assert!(html.contains(r#"id="cmd-palette""#));
        assert!(html.contains("data-cmd-kbd"));
        assert!(html.contains(r#"<a href="https://github.com/jzbz/firodata-rs">firodata-rs<svg"#));
    }

    #[tokio::test]
    async fn mempool_page_renders_live_update_hooks_and_empty_state() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/mempool")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("data-mempool-live"));
        assert!(html.contains("data-mp-count"));
        assert!(html.contains("data-mp-bytes"));
        assert!(html.contains("data-mp-fees"));
        assert!(html.contains("data-mp-islock"));
        assert!(html.contains("data-mp-panel"));
        assert!(
            html.contains("Mempool is currently empty — waiting for new transactions over P2P.")
        );
    }

    #[tokio::test]
    async fn map_nodes_and_spark_names_format_thousands_with_commas() {
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};
        use firo_rs::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType, Uint256};
        use firodata_crawler::{NetworkNode, NetworkSummary, RankedCount};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);

        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xaa; 32]),
            name: "firotest".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 105_120,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut payload = Vec::new();
        reg.consensus_encode(&mut payload).unwrap();

        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let alias_tx = Transaction {
            version: 3,
            tx_type: TxType::Alias,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: payload,
        };
        let mut header = genesis.header.clone();
        header.prev_blockhash = genesis.block_hash();
        header.time = genesis.header.time + 150;
        let blk1 = Block {
            header,
            transactions: vec![coinbase, alias_tx],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let node = NetworkNode {
            key: "1.2.3.4:8168".to_string(),
            host: "1.2.3.4".to_string(),
            port: 8168,
            net_type: "ipv4".to_string(),
            user_agent: "/Firo:0.14.14.0/".to_string(),
            protocol_version: 90035,
            services: 1,
            start_height: 1_234_567,
            latency_ms: 1_250,
            is_masternode: true,
            mn_valid: true,
            country_code: "US".to_string(),
            country_name: "United States".to_string(),
            city: "Ashburn".to_string(),
            lat: 39.0438,
            lon: -77.4874,
            asn: "AS14061 DigitalOcean".to_string(),
            first_seen: 1_750_000_000,
            last_seen: 1_750_000_100,
            last_success: 1_750_000_100,
        };
        let snapshot = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1_234,
                total_discovered: 56_789,
                ipv4_count: 1_100,
                ipv6_count: 1_010,
                onion_count: 1_002,
                masternode_reachable: 1_050,
                masternode_total: 4_321,
                countries: vec![RankedCount {
                    value: "United States".to_string(),
                    code: Some("US".to_string()),
                    count: 1_024,
                    abs_percent: 83,
                    rel_percent: 100,
                }],
                asns: vec![RankedCount {
                    value: "AS14061 DigitalOcean".to_string(),
                    code: None,
                    count: 1_012,
                    abs_percent: 82,
                    rel_percent: 100,
                }],
                user_agents: vec![RankedCount {
                    value: "/Firo:0.14.14.0/".to_string(),
                    code: None,
                    count: 1_200,
                    abs_percent: 97,
                    rel_percent: 100,
                }],
                updated_at: 1_750_000_100,
            },
            nodes: vec![node],
        };

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 1_234_567,
                indexed_height: 1,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(snapshot)),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        // /map
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/map").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let map_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(map_html.contains("Node list (1,234)"));
        assert!(map_html.contains("56,789 discovered"));
        assert!(map_html.contains("1,100"));
        assert!(map_html.contains("/ 1,010 / 1,002"));
        assert!(map_html.contains("1,050"));
        assert!(map_html.contains("4,321 in DIP3 list"));
        assert!(map_html.contains("1,024 <span class=\"pct\">(83%)</span>"));
        assert!(map_html.contains("1,012 <span class=\"pct\">(82%)</span>"));
        assert!(map_html.contains("1,200 <span class=\"pct\">(97%)</span>"));
        // Sidebar peer count
        assert!(map_html.contains("<span>Peers</span><span class=\"v\">1,234</span>"));

        // /map/nodes
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/map/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let nodes_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(nodes_html.contains("<td class=\"num\">1,234,567</td>"));
        assert!(nodes_html.contains("<td class=\"num\">1,250 ms</td>"));

        // /map/node/{key}
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/map/node/1.2.3.4:8168")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let node_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(node_html.contains("<div class=\"v mono\">1,234,567</div>"));
        assert!(node_html.contains("<div class=\"v mono\">1,250 ms</div>"));
        // Protocol version stays unformatted
        assert!(node_html.contains("<div class=\"v mono\">90035</div>"));

        // /names
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/names")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let names_html = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(names_html.contains("<td class=\"num\">105,121</td>"));
    }

    #[tokio::test]
    async fn websocket_endpoint_enforces_max_concurrent_connections() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn open_ws(addr: std::net::SocketAddr) -> (TcpStream, String) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).await.unwrap();
            let status_line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            (stream, status_line)
        }

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router_with_config(
            state,
            RateLimitConfig {
                max_ws_connections: 2,
                ..RateLimitConfig::default()
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let (s1, line1) = open_ws(addr).await;
        assert!(line1.contains("101"), "expected 101, got {line1}");
        let (_s2, line2) = open_ws(addr).await;
        assert!(line2.contains("101"), "expected 101, got {line2}");
        let (_s3, line3) = open_ws(addr).await;
        assert!(
            line3.contains("503"),
            "expected 503 when concurrent WebSocket cap is exceeded, got {line3}"
        );

        // Closing one active socket releases its permit for a subsequent upgrade.
        drop(s1);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (_s4, line4) = open_ws(addr).await;
        assert!(
            line4.contains("101"),
            "expected 101 after releasing a WebSocket permit, got {line4}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn map_and_node_pages_escape_script_tags_in_embedded_json() {
        use firodata_crawler::{NetworkNode, NetworkSummary};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let malicious_ua = "/Firo:</script><script>alert(1)</script>/";
        let node = NetworkNode {
            key: "1.2.3.4:8168".to_string(),
            host: "1.2.3.4".to_string(),
            port: 8168,
            net_type: "ipv4".to_string(),
            user_agent: malicious_ua.to_string(),
            protocol_version: 90035,
            services: 1,
            start_height: 100,
            latency_ms: 42,
            is_masternode: false,
            mn_valid: false,
            country_code: "US".to_string(),
            country_name: "A&B<Country>".to_string(),
            city: "Test".to_string(),
            lat: 39.0,
            lon: -77.0,
            asn: "AS1".to_string(),
            first_seen: 1_750_000_000,
            last_seen: 1_750_000_000,
            last_success: 1_750_000_000,
        };
        let snapshot = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: 1,
                total_discovered: 1,
                ipv4_count: 1,
                ..Default::default()
            },
            nodes: vec![node],
        };
        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(snapshot)),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        for uri in ["/map", "/map/node/1.2.3.4:8168"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let html = String::from_utf8(
                axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(
                !html.contains("</script><script>"),
                "unescaped </script><script> injection found on {uri}"
            );
            let marker = r#"<script id="world-map-data" type="application/json">"#;
            let start = html.find(marker).expect("world-map-data tag") + marker.len();
            let end = html[start..].find("</script>").expect("closing script") + start;
            let parsed: Vec<serde_json::Value> =
                serde_json::from_str(&html[start..end]).expect("valid JSON inside script tag");
            assert_eq!(parsed[0]["user_agent"].as_str(), Some(malicious_ua));
            assert_eq!(parsed[0]["country_name"].as_str(), Some("A&B<Country>"));
        }
    }

    #[tokio::test]
    async fn download_csv_enforces_dedicated_rate_limit_and_handles_multi_tx_blocks() {
        use firo_rs::primitives::block::compute_merkle_root;
        use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
        use firo_rs::{
            Amount, BlockHeader, HeaderPow, PubkeyHash, ScriptBuf, Transaction, TransparentAddress,
            TxType,
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x44; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let mut sig = ScriptBuf::new();
        sig.push_int(1);
        let cb = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(
                Amount::from_sat(50_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb.txid(), 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(49_9999_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let txs = vec![cb, spend];
        let txids: Vec<_> = txs.iter().map(Transaction::txid).collect();
        let (mr, _) = compute_merkle_root(&txids);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr,
                time: 1_420_000_150,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: txs,
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);
        let uri = format!("/download/address/{alice}.csv");

        let resp1 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let csv = String::from_utf8(
            axum::body::to_bytes(resp1.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(csv.lines().count(), 3, "header + 2 tx rows expected: {csv}");

        let resp2 = app
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);

        let resp3 = app
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp3.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "third rapid CSV download burst must be rate-limited"
        );
    }

    #[tokio::test]
    async fn spark_names_letter_filter_supports_hash_and_alphabet() {
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};
        use firo_rs::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType, Uint256};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);

        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };

        let mut txs = vec![coinbase];
        for (i, alias) in ["7vault", "alice", "Alpha", "bob"].into_iter().enumerate() {
            let reg = SparkNameTxData {
                version: SparkNameTxData::CURRENT_VERSION,
                inputs_hash: Uint256::from_bytes([i as u8 + 1; 32]),
                name: alias.to_string(),
                spark_address: format!("sm1{alias}"),
                address_ownership_proof: vec![1, 2, 3],
                validity_blocks: 105_120,
                additional_info: Vec::new(),
                hash_failsafe: 0,
                operation: SparkNameOperation::Register,
                old_spark_address: String::new(),
                transfer_ownership_proof: Vec::new(),
            };
            let mut payload = Vec::new();
            reg.consensus_encode(&mut payload).unwrap();
            txs.push(Transaction {
                version: 3,
                tx_type: TxType::Alias,
                inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
                outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
                lock_time: 0,
                extra_payload: payload,
            });
        }

        let mut header = genesis.header.clone();
        header.prev_blockhash = genesis.block_hash();
        header.time = genesis.header.time + 150;
        let blk1 = Block {
            header,
            transactions: txs,
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 1,
                indexed_height: 1,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        let fetch_html = |uri: &'static str| {
            let app = app.clone();
            async move {
                let resp = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "GET {uri} failed");
                String::from_utf8(
                    axum::body::to_bytes(resp.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap()
            }
        };

        // Default /names lists all 4 names and displays accurate tooltip counts in .alpha-bar.
        let all_html = fetch_html("/names").await;
        assert!(all_html.contains("<h1>Spark Names (4)</h1>"));
        assert!(all_html.contains(r#"class="alpha-bar""#));
        assert!(all_html.contains(r#"title="All (4)""#));
        assert!(all_html.contains(r##"title="# (1)""##));
        assert!(all_html.contains(r#"title="A (2)""#));
        assert!(all_html.contains(r#"title="B (1)""#));
        assert!(all_html.contains(r#"title="Z (0)""#));

        // Both ?letter=num and ?letter=%23 select the `#` bucket (`7vault` only).
        for uri in ["/names?letter=num", "/names?letter=%23"] {
            let hash_html = fetch_html(uri).await;
            assert!(hash_html.contains("<h1>Spark Names (1)</h1>"));
            assert!(hash_html.contains(">7vault<"));
            assert!(!hash_html.contains(">alice<"));
            assert!(!hash_html.contains(">alpha<"));
            assert!(!hash_html.contains(">bob<"));
            assert!(hash_html.contains(r#"<input type="hidden" name="letter" value="num">"#));
        }

        // Both ?letter=a and ?letter=A match `alice` and `alpha` (lowercased on index).
        for uri in ["/names?letter=a", "/names?letter=A"] {
            let a_html = fetch_html(uri).await;
            assert!(a_html.contains("<h1>Spark Names (2)</h1>"));
            assert!(a_html.contains(">alice<"));
            assert!(a_html.contains(">alpha<"));
            assert!(!a_html.contains(">7vault<"));
            assert!(!a_html.contains(">bob<"));
            assert!(a_html.contains(r#"<input type="hidden" name="letter" value="a">"#));
        }

        // Empty letter bucket still keeps the alphabet bar visible with Z active.
        let z_html = fetch_html("/names?letter=z").await;
        assert!(z_html.contains("<h1>Spark Names (0)</h1>"));
        assert!(z_html.contains(r#"class="alpha-bar""#));
        assert!(z_html.contains("No matching Spark Names."));
        assert!(z_html.contains(r#"href="/names?letter=z""#));
    }

    #[tokio::test]
    async fn websocket_endpoint_closes_cleanly_on_shutdown() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: shutdown_rx.clone(),
            network: Network::Mainnet,
        };
        let app = build_router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hello_end = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "server closed before sending hello");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buf[..hdr_end]);
                    assert!(
                        headers.starts_with("HTTP/1.1 101"),
                        "expected 101, got {headers}"
                    );
                    let ws = &buf[hdr_end + 4..];
                    if ws.len() >= 2 {
                        let len_byte = (ws[1] & 0x7f) as usize;
                        let (hdr_len, payload_len) = if len_byte < 126 {
                            (2, len_byte)
                        } else if len_byte == 126 && ws.len() >= 4 {
                            (4, u16::from_be_bytes([ws[2], ws[3]]) as usize)
                        } else {
                            continue;
                        };
                        if ws.len() >= hdr_len + payload_len {
                            let payload = &ws[hdr_len..hdr_len + payload_len];
                            let text = std::str::from_utf8(payload).unwrap();
                            assert!(
                                text.contains("\"hello\""),
                                "expected hello frame, got {text}"
                            );
                            return hdr_end + 4 + hdr_len + payload_len;
                        }
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for initial hello frame");

        // Trigger shutdown while the WebSocket client remains open and idle.
        shutdown_tx.send(true).unwrap();

        let server_res = tokio::time::timeout(Duration::from_secs(1), server_handle)
            .await
            .expect("axum::serve must finish graceful shutdown within 1s with an open /ws client")
            .expect("server task panicked");
        assert!(
            server_res.is_ok(),
            "axum::serve returned error: {server_res:?}"
        );

        let mut trailing = buf[hello_end..].to_vec();
        if trailing.is_empty() {
            let n = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut tmp))
                .await
                .expect("timed out waiting for close frame or EOF")
                .unwrap();
            trailing.extend_from_slice(&tmp[..n]);
        }
        assert!(
            trailing.is_empty() || (trailing[0] & 0x0f) == 0x08,
            "expected WebSocket Close frame (opcode 0x8) or EOF, got {trailing:02x?}"
        );
    }

    #[tokio::test]
    async fn websocket_endpoint_sends_periodic_ping_keepalive() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: shutdown_rx.clone(),
            network: Network::Mainnet,
        };
        let app = build_router_with_config(
            state,
            RateLimitConfig {
                ws_ping_interval: Duration::from_millis(80),
                ..RateLimitConfig::default()
            },
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop_rx = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop_rx.borrow_and_update() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let hello_end = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "server closed before sending hello");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let ws = &buf[hdr_end + 4..];
                    if ws.len() >= 2 {
                        let len_byte = (ws[1] & 0x7f) as usize;
                        let (hdr_len, payload_len) = if len_byte < 126 {
                            (2, len_byte)
                        } else if len_byte == 126 && ws.len() >= 4 {
                            (4, u16::from_be_bytes([ws[2], ws[3]]) as usize)
                        } else {
                            continue;
                        };
                        if ws.len() >= hdr_len + payload_len {
                            let hello: serde_json::Value =
                                serde_json::from_slice(&ws[hdr_len..hdr_len + payload_len])
                                    .unwrap();
                            assert_eq!(hello["type"].as_str(), Some("hello"));
                            assert!(hello["indexed_height"].is_u64());
                            assert!(hello["header_height"].is_u64());
                            assert!(hello["syncing"].is_boolean());
                            return hdr_end + 4 + hdr_len + payload_len;
                        }
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for initial hello frame");

        let mut next_frame = buf[hello_end..].to_vec();
        if next_frame.len() < 2 {
            let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut tmp))
                .await
                .expect("timed out waiting for periodic WebSocket Ping keepalive")
                .unwrap();
            assert!(n > 0, "server closed before sending Ping frame");
            next_frame.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(
            next_frame[0] & 0x0f,
            0x09,
            "expected WebSocket Ping frame (opcode 0x9), got {next_frame:02x?}"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    }

    #[tokio::test]
    async fn pager_links_percent_encode_filters_and_caches_invalidate_on_updates() {
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};
        use firo_rs::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType, Uint256};
        use firodata_crawler::{NetworkNode, NetworkSummary};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let genesis = Block::genesis(Network::Mainnet);

        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(Amount::from_sat(50_0000_0000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let mut txs = vec![coinbase];
        for i in 0u32..55 {
            let reg = SparkNameTxData {
                version: SparkNameTxData::CURRENT_VERSION,
                inputs_hash: Uint256::from_bytes([i as u8 + 1; 32]),
                name: format!("alias{i:02}"),
                spark_address: format!("sm1alias{i:02}"),
                address_ownership_proof: vec![1, 2, 3],
                validity_blocks: 105_120,
                additional_info: Vec::new(),
                hash_failsafe: 0,
                operation: SparkNameOperation::Register,
                old_spark_address: String::new(),
                transfer_ownership_proof: Vec::new(),
            };
            let mut payload = Vec::new();
            reg.consensus_encode(&mut payload).unwrap();
            txs.push(Transaction {
                version: 3,
                tx_type: TxType::Alias,
                inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
                outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
                lock_time: 0,
                extra_payload: payload,
            });
        }
        let mut header = genesis.header.clone();
        header.prev_blockhash = genesis.block_hash();
        header.time = genesis.header.time + 150;
        let blk1 = Block {
            header,
            transactions: txs,
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let nodes: Vec<NetworkNode> = (0..55)
            .map(|i| NetworkNode {
                key: format!("node{i:02}.onion:8168"),
                host: format!("node{i:02}.onion"),
                port: 8168,
                net_type: "onion".to_string(),
                user_agent: "/Firo:a&b#c/".to_string(),
                protocol_version: 90035,
                services: 1,
                start_height: 100,
                latency_ms: 10,
                is_masternode: false,
                mn_valid: false,
                country_code: String::new(),
                country_name: String::new(),
                city: String::new(),
                lat: 0.0,
                lon: 0.0,
                asn: String::new(),
                first_seen: 1_750_000_000,
                last_seen: 1_750_000_000,
                last_success: 1_750_000_000,
            })
            .collect();
        let snap1 = NetworkSnapshot {
            summary: NetworkSummary {
                total_reachable: nodes.len(),
                total_discovered: nodes.len(),
                onion_count: nodes.len(),
                ..Default::default()
            },
            nodes,
        };
        let crawler_snap = Arc::new(ArcSwap::from_pointee(snap1));

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store: Arc::clone(&store),
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 1,
                indexed_height: 1,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::clone(&crawler_snap),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        // 1. /map/nodes pagination encodes &, #, and net properly and preserves matched count on page 2.
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/map/nodes?q=a%26b%23c&net=onion")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let html1 = String::from_utf8(
            axum::body::to_bytes(resp1.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html1.contains("<h1>Reachable Nodes (55)</h1>"));
        assert!(
            html1.contains(r#"href="/map/nodes?page=2&q=a%26b%23c&net=onion""#),
            "Next pager link must percent-encode q and net: {html1}"
        );

        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/map/nodes?page=2&q=a%26b%23c&net=onion")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let html2 = String::from_utf8(
            axum::body::to_bytes(resp2.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html2.contains("<h1>Reachable Nodes (55)</h1>"));

        // 2. /names encodes status in pager and letter tabs.
        let names_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/names?q=alias&status=active%26x")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(names_resp.status(), StatusCode::OK);
        let names_html = String::from_utf8(
            axum::body::to_bytes(names_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            names_html.contains("status=active%26x"),
            "status query value must be percent-encoded in /names links"
        );

        // 3. /search resolves Spark Name via O(log N) point lookup.
        let search_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/search?q=ALIAS00")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            search_resp
                .headers()
                .get(axum::http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/names?q=alias00")
        );

        // 4. /api/v1/map/nodes cache invalidates when crawler_snap swaps to a new Arc.
        let api_nodes1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/map/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body_nodes1 = axum::body::to_bytes(api_nodes1.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed1: Vec<serde_json::Value> = serde_json::from_slice(&body_nodes1).unwrap();
        assert_eq!(parsed1.len(), 55);

        crawler_snap.store(Arc::new(NetworkSnapshot::default()));
        let api_nodes2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/map/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body_nodes2 = axum::body::to_bytes(api_nodes2.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed2: Vec<serde_json::Value> = serde_json::from_slice(&body_nodes2).unwrap();
        assert_eq!(parsed2.len(), 0);

        // 5. POST /api/v1/tools/broadcast rejects payloads exceeding 1 MiB with structured JSON 413.
        let oversized_hex = "00".repeat(firodata_sync::live::MAX_BROADCAST_TX_BYTES + 1);
        let bcast_body = format!(r#"{{"hex":"{oversized_hex}"}}"#);
        let bcast_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/broadcast")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(bcast_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bcast_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let bcast_err_body = axum::body::to_bytes(bcast_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let bcast_json: serde_json::Value = serde_json::from_slice(&bcast_err_body)
            .expect("oversized broadcast within envelope headroom must return structured JSON 413");
        assert!(
            bcast_json["error"]
                .as_str()
                .is_some_and(|e| e.contains("1 MiB")),
            "unexpected broadcast 413 error payload: {bcast_json}"
        );

        // 6. POST /api/v1/tools/decode accepts raw transactions > 1 MiB (> 2 MiB hex body)
        //    instead of hitting Axum's 2 MiB default limit, while non-raw-tx POST routes keep 2 MiB.
        let big_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(firo_rs::Txid::from_bytes([0x11; 32]), 0),
                ScriptBuf::from_bytes(vec![0xaa; 1_100_000]),
            )],
            outputs: vec![TxOut::new(Amount::from_sat(1_000), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let big_hex = hex::encode(firo_rs::primitives::encoding::serialize(&big_tx));
        assert!(
            big_hex.len() > 2 * 1024 * 1024,
            "encoded hex payload must exceed Axum's 2 MiB default body limit"
        );
        let decode_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"hex":"{big_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(decode_resp.status(), StatusCode::OK);
        let decode_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(decode_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            decode_json["txid"].as_str(),
            Some(big_tx.txid().to_string().as_str())
        );

        // Slightly over 4 MiB raw tx (> 8 MiB hex) still reaches handler for structured JSON 413.
        let over_4mib_hex = "00".repeat(4 * 1024 * 1024 + 1);
        let over_decode_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"hex":"{over_4mib_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_decode_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let over_decode_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(over_decode_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .expect("oversized decode within envelope headroom must return structured JSON 413");
        assert!(over_decode_json["error"].as_str().is_some());

        // `verify-message` enforces a dedicated 64 KiB body limit.
        let huge_msg = "a".repeat(65 * 1024);
        let verify_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/verify-message")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"address":"a","signature":"b","message":"{huge_msg}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn csp_omits_unsafe_inline_and_theme_asset_serves_ok() {
        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        let home = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        let csp = home
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            csp.contains("script-src 'self';")
                && !csp.contains("script-src 'self' 'unsafe-inline'"),
            "CSP script-src must not permit 'unsafe-inline': {csp}"
        );
        let html = String::from_utf8(
            axum::body::to_bytes(home.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            html.contains("/public/js/theme.js?v="),
            "base.html must load versioned external theme bootstrap script"
        );
        let build_ver = env!("APP_BUILD_VERSION");
        let sha_suffix = build_ver
            .strip_prefix(concat!(env!("CARGO_PKG_VERSION"), "-"))
            .expect("APP_BUILD_VERSION must include -<short-sha> suffix inside git repo");
        assert!(
            sha_suffix.len() >= 7 && sha_suffix.bytes().all(|b| b.is_ascii_hexdigit()),
            "unexpected git sha suffix in APP_BUILD_VERSION: {build_ver}"
        );
        assert!(
            html.contains(&format!(
                r#"<span>firodata-rs</span><span class="v">v{build_ver}</span>"#
            )),
            "sidebar must display v{build_ver}"
        );

        let theme_resp = app
            .oneshot(
                Request::builder()
                    .uri("/public/js/theme.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(theme_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn websocket_enforces_per_ip_cap_and_closes_idle_no_pong_clients() {
        use std::net::SocketAddr;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: shutdown_rx.clone(),
            network: Network::Mainnet,
        };
        let app = build_router_with_config(
            state,
            RateLimitConfig {
                max_ws_connections: 10,
                max_ws_per_ip: 1,
                ws_ping_interval: Duration::from_millis(60),
                ws_send_timeout: Duration::from_secs(1),
                ..RateLimitConfig::default()
            },
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stop = shutdown_rx;
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*stop.borrow_and_update() {
                    if stop.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        });

        let ws_req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(ws_req.as_bytes()).await.unwrap();
        let mut buf1 = vec![0u8; 512];
        let n1 = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf1))
            .await
            .unwrap()
            .unwrap();
        let resp1 = String::from_utf8_lossy(&buf1[..n1]);
        assert!(
            resp1.starts_with("HTTP/1.1 101"),
            "first WS connection must succeed: {resp1}"
        );

        // Second connection from the same IP must be rejected with 429 Too Many Requests.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(ws_req.as_bytes()).await.unwrap();
        let mut buf2 = vec![0u8; 512];
        let n2 = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        let resp2 = String::from_utf8_lossy(&buf2[..n2]);
        assert!(
            resp2.starts_with("HTTP/1.1 429"),
            "second WS connection from same IP must hit 429 per-IP cap: {resp2}"
        );
        drop(s2);

        // Silent client never answers Pings; server must close it within ~2 * ping_interval.
        let mut closed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let mut chunk = [0u8; 256];
            match tokio::time::timeout(Duration::from_millis(500), s1.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    closed = true;
                    break;
                }
                Ok(Ok(n)) => {
                    // Check for WebSocket Close frame (opcode 0x8) or continue until EOF.
                    if chunk[..n]
                        .windows(2)
                        .any(|w| (w[0] & 0x0f) == 0x08 && (w[0] & 0x80) != 0)
                    {
                        closed = true;
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(
            closed,
            "silent /ws client failing to answer Pings must be closed by server"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    }

    #[tokio::test]
    async fn tools_csv_assets_and_spark_expiry_regression_checks() {
        use firo_rs::primitives::block::compute_merkle_root;
        use firo_rs::primitives::encoding::{Encodable, serialize};
        use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};
        use firo_rs::{
            Amount, BlockHeader, HeaderPow, PubkeyHash, ScriptBuf, Transaction, TransparentAddress,
            TxType, Uint256,
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0xab; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        // Block 1: 1,500 FIRO coinbase to `alice` + Spark Name expiring at height 2.
        let cb1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(1_500 * 100_000_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb1_hex = hex::encode(serialize(&cb1));
        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0x42; 32]),
            name: "boundaryname".to_string(),
            spark_address: "sm1boundary".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 1, // expires_height = 1 + 1 = 2
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut reg_payload = Vec::new();
        reg.consensus_encode(&mut reg_payload).unwrap();
        let alias_tx = Transaction {
            version: 3,
            tx_type: TxType::Alias,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: reg_payload,
        };
        let confirmed_spend = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1.txid(), 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(1_499 * 100_000_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let confirmed_spend_hex = hex::encode(serialize(&confirmed_spend));
        let (mr1, _) = compute_merkle_root(&[cb1.txid(), alias_tx.txid(), confirmed_spend.txid()]);
        let blk1 = Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: genesis.block_hash(),
                merkle_root: mr1,
                time: 1_750_000_000,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: 1 },
            },
            transactions: vec![cb1, alias_tx, confirmed_spend],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 2,
                indexed_height: 2,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        // 1. CSV export must emit plain numeric delta_firo without thousands commas (5 columns).
        let csv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/download/address/{alice}.csv"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        let csv_text = String::from_utf8(
            axum::body::to_bytes(csv_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            csv_text.contains(",+1500.00000000\n"),
            "CSV delta_firo must omit thousands separators: {csv_text}"
        );
        for line in csv_text.lines() {
            assert_eq!(
                line.split(',').count(),
                5,
                "every CSV line must have exactly 5 columns: {line}"
            );
        }

        // 2. Spark Name with expires_height == indexed_height (2) must report Expired/inactive.
        let api_names = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/spark/names")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let names_json: Vec<serde_json::Value> = serde_json::from_slice(
            &axum::body::to_bytes(api_names.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(names_json.len(), 1);
        assert_eq!(names_json[0]["active"].as_bool(), Some(false));

        let html_names = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/names")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html_names_str = String::from_utf8(
            axum::body::to_bytes(html_names.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html_names_str.contains("Expired"));
        assert!(html_names_str.contains("0 active · 1 total"));

        // 3. Static asset Cache-Control: immutable iff ?v= matches current hash.
        let unversioned = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/css/main.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unversioned
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=604800")
        );
        let stale_v = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/public/css/main.css?v=deadbeef")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            stale_v
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=604800")
        );
        let current_url = assets::asset_url("css/main.css");
        let matched_v = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&current_url)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            matched_v
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );

        // 4. Broadcast rejects coinbase and already-confirmed transactions with 400.
        for bad_hex in [&cb1_hex, &confirmed_spend_hex] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/tools/broadcast")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(format!(r#"{{"hex":"{bad_hex}"}}"#)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }

        // 5. Verify-message rejects oversized base64 signature with 400.
        let big_sig = "A".repeat(256);
        let sig_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/verify-message")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"address":"{alice}","signature":"{big_sig}","message":"hi"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sig_resp.status(), StatusCode::BAD_REQUEST);

        // 6. Decode truncates outputs at MAX_DECODE_OUTPUTS (2,000) and applies tools rate limit.
        let many_out_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(firo_rs::Txid::from_bytes([0x33; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: (0..2_050)
                .map(|_| TxOut::new(Amount::from_sat(1_000), ScriptBuf::new()))
                .collect(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let many_out_hex = hex::encode(serialize(&many_out_tx));
        let dec_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tools/decode")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(r#"{{"hex":"{many_out_hex}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dec_resp.status(), StatusCode::OK);
        let dec_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(dec_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(dec_json["vout_count"].as_u64(), Some(2_050));
        assert_eq!(dec_json["outputs_truncated"].as_bool(), Some(true));
        assert_eq!(
            dec_json["outputs"].as_array().map(Vec::len),
            Some(api::MAX_DECODE_OUTPUTS)
        );

        // Burst cap for tools tier is 6; we used 2 (1 verify-message + 1 decode), so 5 more
        // rapid requests must trigger 429 on the 5th.
        let mut saw_429 = false;
        for _ in 0..6 {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/tools/decode")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"hex":"00"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "tools endpoints must enforce dedicated rate limit");
    }

    #[tokio::test]
    async fn price_endpoint_ws_ui_and_stale_fallback_work_end_to_end() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let parsed =
            parse_price_sources(&["mexc, biconomy".into(), "coingecko".into(), "mexc".into()])
                .unwrap();
        assert_eq!(
            parsed,
            vec![
                PriceSource::Mexc,
                PriceSource::Biconomy,
                PriceSource::CoinGecko
            ]
        );
        assert!(parse_price_sources(&["unknown".into()]).is_err());

        let fail_all = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        let mock_router = {
            let f1 = Arc::clone(&fail_all);
            let h1 = Arc::clone(&hits);
            let f2 = Arc::clone(&fail_all);
            let h2 = Arc::clone(&hits);
            let f3 = Arc::clone(&fail_all);
            let h3 = Arc::clone(&hits);
            let f4 = Arc::clone(&fail_all);
            let h4 = Arc::clone(&hits);
            let f5 = Arc::clone(&fail_all);
            let h5 = Arc::clone(&hits);
            let f6 = Arc::clone(&fail_all);
            let h6 = Arc::clone(&hits);
            Router::new()
                .route(
                    "/mexc",
                    get(move || {
                        let f = Arc::clone(&f1);
                        let h = Arc::clone(&h1);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            let body = format!(
                                r#"{{"symbol":"FIROUSDT","lastPrice":"0.6000","bidPrice":"0.5980","askPrice":"0.6020","volume":"90000","closeTime":{now_ms}}}"#
                            );
                            (StatusCode::OK, body).into_response()
                        }
                    }),
                )
                .route(
                    "/biconomy",
                    get(move || {
                        let f = Arc::clone(&f2);
                        let h = Arc::clone(&h2);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"ticker":[{"symbol":"FIRO_USDT","buy":"0.6020","sell":"0.6080","last":"0.6050","vol":"30000"}]}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/nonkyc",
                    get(move || {
                        let f = Arc::clone(&f3);
                        let h = Arc::clone(&h3);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"ticker_id":"FIRO_USDT","last_price":"0.6100","base_volume":"250","bid":"0.6080","ask":"0.6120"}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/coingecko",
                    get(move || {
                        let f = Arc::clone(&f4);
                        let h = Arc::clone(&h4);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"zcoin":{"usd":0.6050,"btc":0.00001210},"bitcoin":{"usd":50000.0,"btc":1.0}}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/coinpaprika",
                    get(move || {
                        let f = Arc::clone(&f5);
                        let h = Arc::clone(&h5);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"id":"firo-firo","quotes":{"USD":{"price":0.6050},"BTC":{"price":0.00001210}}}"#,
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/kraken",
                    get(move || {
                        let f = Arc::clone(&f6);
                        let h = Arc::clone(&h6);
                        async move {
                            h.fetch_add(1, Ordering::Relaxed);
                            if f.load(Ordering::Relaxed) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "down").into_response();
                            }
                            (
                                StatusCode::OK,
                                r#"{"result":{"XXBTZUSD":{"c":["50000.0","1"]},"USDTZUSD":{"c":["1.0000","1"]}},"error":[]}"#,
                            )
                                .into_response()
                        }
                    }),
                )
        };

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_handle = tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_router).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());

        // 1. Disabled price feed returns 503 and omits FIRO / USD cards from dashboard.
        let (ev_dis, _) = broadcast::channel(16);
        let disabled_app = build_router(AppState {
            store: Arc::clone(&store),
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx: ev_dis,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        });
        let r_dis = disabled_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dis.status(), StatusCode::SERVICE_UNAVAILABLE);
        let dash_dis = disabled_app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let dash_dis_html = String::from_utf8(
            axum::body::to_bytes(dash_dis.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!dash_dis_html.contains("FIRO / USD"));

        // 2. Enabled feed: cold start returns 503 and triggers zero outbound calls.
        let base = format!("http://{mock_addr}");
        let mut cfg = PriceConfig {
            sources: vec![
                PriceSource::Mexc,
                PriceSource::Biconomy,
                PriceSource::Nonkyc,
                PriceSource::CoinGecko,
                PriceSource::CoinPaprika,
                PriceSource::Kraken,
            ],
            https_only: false,
            ..PriceConfig::default()
        };
        cfg.urls.mexc = format!("{base}/mexc");
        cfg.urls.biconomy = format!("{base}/biconomy");
        cfg.urls.nonkyc = format!("{base}/nonkyc");
        cfg.urls.coingecko = format!("{base}/coingecko");
        cfg.urls.coinpaprika = format!("{base}/coinpaprika");
        cfg.urls.kraken = format!("{base}/kraken");

        let (events_tx, mut ws_rx) = broadcast::channel(16);
        let (mut svc, price_snap) = PriceService::new(cfg).unwrap();
        svc = svc.with_events(events_tx.clone());
        let app = build_router(AppState {
            store: Arc::clone(&store),
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: Some(Arc::clone(&price_snap)),
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        });

        let cold = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 3. Background refresh populates cache and emits LiveEvent::Price.
        let snap = svc.fetch_once().await;
        assert!(snap.has_data());
        let hits_after = hits.load(Ordering::Relaxed);
        assert_eq!(hits_after, 6);

        let ev = ws_rx.try_recv().expect("expected LiveEvent::Price");
        let ev_json = serde_json::to_value(&ev).unwrap();
        assert_eq!(ev_json["type"].as_str(), Some("price"));
        assert!((ev_json["firo_usd"].as_f64().unwrap() - 0.605).abs() < 1e-6);
        assert!((ev_json["firo_btc"].as_f64().unwrap() - 0.000_012_1).abs() < 1e-9);

        // 4. GET /api/v1/price serves cached response with zero outbound calls.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=30")
        );
        let pj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!((pj["firo_usd"].as_f64().unwrap() - 0.605).abs() < 1e-6);
        assert!((pj["firo_btc"].as_f64().unwrap() - 0.000_012_1).abs() < 1e-9);
        assert_eq!(pj["stale"].as_bool(), Some(false));
        assert_eq!(hits.load(Ordering::Relaxed), hits_after);

        // 5. /api/v1 index, /api docs, and Dashboard HTML surface the price endpoint & figures.
        let idx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let idx_str = String::from_utf8(
            axum::body::to_bytes(idx.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(idx_str.contains("/api/v1/price"));

        let docs = app
            .clone()
            .oneshot(Request::builder().uri("/api").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let docs_html = String::from_utf8(
            axum::body::to_bytes(docs.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(docs_html.contains("/api/v1/price"));

        let dash = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let dash_html = String::from_utf8(
            axum::body::to_bytes(dash.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(dash_html.contains("FIRO / USD"));
        assert!(dash_html.contains("$0.6050"));
        assert!(dash_html.contains("0.00001210"));

        // 6. Full outage keeps serving cached prices with stale=true and Cache-Control: no-cache.
        fail_all.store(true, Ordering::Relaxed);
        let stale_snap = svc.fetch_once().await;
        assert!(stale_snap.is_stale());

        let stale_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/price")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_resp.status(), StatusCode::OK);
        assert_eq!(
            stale_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let sj: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(stale_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sj["stale"].as_bool(), Some(true));
        assert!((sj["firo_usd"].as_f64().unwrap() - 0.605).abs() < 1e-6);

        mock_handle.abort();
    }

    #[tokio::test]
    async fn api_supply_and_status_report_fee_free_issuance_and_adjustments() {
        use firo_rs::{
            Amount, OutPoint, PubkeyHash, ScriptBuf, Transaction, TransparentAddress, TxIn, TxOut,
            TxType,
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let (events_tx, _) = broadcast::channel(16);
        let app = build_router(AppState {
            store: Arc::clone(&store),
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus::default())),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        });

        // Before genesis is indexed, /api/v1/supply returns 503.
        let cold = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/supply")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Connect genesis + block 1 (50 FIRO) + block 2 (50 FIRO + 0.002 FIRO tx fee).
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x55; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x66; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(5_000_000_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb1_txid = cb1.txid();
        let mut h1 = genesis.header.clone();
        h1.prev_blockhash = genesis.block_hash();
        h1.time = 1_750_000_000;
        let blk1 = Block {
            header: h1,
            transactions: vec![cb1],
        };

        let spend = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(4_999_800_000),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb2 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 2]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(5_000_200_000),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let mut h2 = blk1.header.clone();
        h2.prev_blockhash = blk1.block_hash();
        h2.time = 1_750_000_150;
        let blk2 = Block {
            header: h2,
            transactions: vec![cb2, spend],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let sup_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/supply")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sup_resp.status(), StatusCode::OK);
        let sup: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(sup_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sup["height"].as_u64(), Some(2));
        assert_eq!(sup["mined_subsidy_sat"].as_u64(), Some(10_000_000_000));
        assert_eq!(sup["adjustments"]["net_sat"].as_i64(), Some(0));
        assert_eq!(sup["circulating_supply_sat"].as_u64(), Some(10_000_000_000));
        assert_eq!(
            sup["circulating_supply_firo"].as_str(),
            Some("100.00000000")
        );

        let st_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(st_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(st["total_issued_sat"].as_u64(), Some(10_000_000_000));
        assert_eq!(st["circulating_supply_sat"].as_u64(), Some(10_000_000_000));

        let dash_resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let dash_html = String::from_utf8(
            axum::body::to_bytes(dash_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(dash_html.contains("Circulating Supply"));
        assert!(dash_html.contains("100.00"));
    }

    #[tokio::test]
    async fn spark_and_richlist_pages_and_api_work_end_to_end() {
        use std::collections::BTreeMap;

        use firo_rs::primitives::script::Opcode;
        use firo_rs::spark::{
            BpPlusProof, ChaumProofV1, ChaumProofV2, GrootleProof, SchnorrProof, SparkPoint,
            SpendTransaction, SpendTransactionVersion,
        };
        use firo_rs::{
            Amount, OutPoint, PubkeyHash, ScriptBuf, Transaction, TransparentAddress, TxIn, TxOut,
            TxType, Uint256,
        };

        let dir = tempdir().unwrap();
        let store =
            Arc::new(ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap());
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob =
            TransparentAddress::exchange(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        let cb1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(200_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb1_txid = cb1.txid();
        let mut h1 = genesis.header.clone();
        h1.prev_blockhash = genesis.block_hash();
        h1.time = 1_750_000_000;
        let blk1 = Block {
            header: h1,
            transactions: vec![cb1],
        };

        let mut mint_script = vec![Opcode::OP_SPARKMINT.to_u8()];
        mint_script.extend_from_slice(&[0x42; 33]);
        let mint_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(
                    Amount::from_sat(80_0000_0000),
                    ScriptBuf::from_bytes(mint_script),
                ),
                TxOut::new(Amount::from_sat(119_9900_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb2 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 2]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let mut h2 = blk1.header.clone();
        h2.prev_blockhash = blk1.block_hash();
        h2.time = 1_750_000_150;
        let blk2 = Block {
            header: h2,
            transactions: vec![cb2, mint_tx],
        };

        let spend_obj = SpendTransaction {
            version: SpendTransactionVersion::V1,
            expected_output_count: 1,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash: BTreeMap::new(),
            cover_set_ids: vec![0],
            fee: 1_000_000,
            vout: 0,
            extension_commitment: Uint256::ZERO,
            s1: vec![SparkPoint::GENERATOR],
            c1: vec![SparkPoint::GENERATOR],
            tags: vec![SparkPoint::GENERATOR],
            grootle_proofs: vec![GrootleProof::default()],
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: ChaumProofV2::default(),
            balance_proof: SchnorrProof::default(),
            range_proof: BpPlusProof::default(),
        };
        let mut spend_payload = Vec::new();
        spend_obj.encode_payload(&mut spend_payload).unwrap();
        let mut smint_script = vec![Opcode::OP_SPARKSMINT.to_u8()];
        smint_script.extend_from_slice(&[0x55; 33]);
        let spark_spend = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(0), ScriptBuf::from_bytes(smint_script)),
                TxOut::new(Amount::from_sat(25_0000_0000), bob.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: spend_payload,
        };
        let cb3 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 3]))],
            outputs: vec![TxOut::new(
                Amount::from_sat(10_0000_0000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let mut h3 = blk2.header.clone();
        h3.prev_blockhash = blk2.block_hash();
        h3.time = 1_750_086_400;
        let blk3 = Block {
            header: h3,
            transactions: vec![cb3, spark_spend],
        };
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();

        let (events_tx, _) = broadcast::channel(16);
        let state = AppState {
            store,
            sync_status: Arc::new(ArcSwap::from_pointee(SyncStatus {
                network: "main".into(),
                header_height: 3,
                indexed_height: 3,
                ..Default::default()
            })),
            mempool: Arc::new(Mempool::new()),
            broadcaster: Arc::new(TxBroadcaster::new()),
            crawler_snap: Arc::new(ArcSwap::from_pointee(NetworkSnapshot::default())),
            price: None,
            events_tx,
            shutdown: tokio::sync::watch::channel(false).1,
            network: Network::Mainnet,
        };
        let app = build_router(state);

        // /api/v1/spark + cursor pagination
        let spark_json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/spark?limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spark_json_resp.status(), StatusCode::OK);
        let sp: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(spark_json_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sp["spark_pool_sat"].as_u64(), Some(54_9900_0000));
        assert_eq!(sp["total_minted_sat"].as_u64(), Some(80_0000_0000));
        assert_eq!(sp["total_unshielded_sat"].as_u64(), Some(25_0000_0000));
        assert_eq!(sp["total_fees_sat"].as_u64(), Some(1_000_000));
        assert_eq!(sp["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(sp["events"][0]["kind"].as_str(), Some("spend_v1"));
        let cursor = sp["next_cursor"].as_str().expect("next_cursor");
        let page2_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/spark?limit=5&before={cursor}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sp2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(page2_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sp2["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(sp2["events"][0]["kind"].as_str(), Some("mint"));

        // /spark HTML page
        let spark_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/spark")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(spark_html.contains("Spark Shielded Pool"));
        assert!(spark_html.contains("54.99"));
        assert!(spark_html.contains("Spend V1"));

        // /api/v1/richlist + /richlist HTML
        let rl_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/api/v1/richlist?limit=10")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rl_json["funded_address_count"].as_u64(), Some(2));
        assert_eq!(rl_json["distribution"].as_array().map(Vec::len), Some(7));
        let addrs = rl_json["addresses"].as_array().unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(
            addrs[0]["address"].as_str(),
            Some(alice.to_string().as_str())
        );
        assert_eq!(addrs[0]["balance_sat"].as_u64(), Some(139_9900_0000));
        assert_eq!(addrs[1]["address"].as_str(), Some(bob.to_string().as_str()));
        assert_eq!(addrs[1]["kind"].as_str(), Some("Exchange"));
        assert_eq!(addrs[1]["balance_sat"].as_u64(), Some(25_0000_0000));

        let rl_html = String::from_utf8(
            axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/richlist")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(rl_html.contains("Rich List &amp; Wealth Distribution"));
        assert!(rl_html.contains(&alice.to_string()));
        assert!(rl_html.contains(&bob.to_string()));

        // /api/v1/status includes spark_pool_sat, live_utxo_count, funded_address_count
        let st: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/api/v1/status")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(st["spark_pool_sat"].as_u64(), Some(54_9900_0000));
        assert_eq!(st["funded_address_count"].as_u64(), Some(2));
        assert!(st["live_utxo_count"].as_u64().unwrap() >= 4);

        // /api/v1/block/3 serves txids cleanly from block_txids
        let blk_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(
                app.oneshot(
                    Request::builder()
                        .uri("/api/v1/block/3")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(blk_json["txids"].as_array().map(Vec::len), Some(2));
    }
}
