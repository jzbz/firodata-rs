//! `firodata` — pure-Rust Firo block explorer and network mapper binary (`firodata-rs`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use firo_rs::{Amount, BlockHash, Network};
use firodata_crawler::{CrawlerConfig, NetworkCrawler};
use firodata_db::{ChainStore, CrawlerStore};
use firodata_sync::{
    BlockSyncConfig, LiveEvent, LivePeerPoolConfig, Mempool, SyncConfig, SyncEngine, TxBroadcaster,
    run_live_peer_pool,
};
use firodata_web::{
    AppState, DEFAULT_PRICE_POLL_INTERVAL_SECS, MIN_PRICE_POLL_INTERVAL_SECS, PriceConfig,
    PriceService, PriceSource, RateLimitConfig, build_router_with_config, parse_price_sources,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Wall-clock budget for background tasks (in-flight `redb` batch commits) to finish on shutdown.
/// Leaves headroom below systemd's `TimeoutStopSec=180s` for HTTP drain and `Database::drop()`.
const BG_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(150);

#[derive(Debug, Parser)]
#[command(
    name = "firodata",
    version,
    about = "Pure-Rust Firo block explorer and P2P network mapper (no firod required)"
)]
struct Cli {
    /// Target Firo network (`main`, `test`, `dev`, `regtest`).
    #[arg(long, env = "FIRODATA_NETWORK", default_value = "main")]
    network: Network,

    /// Data directory holding `chain.redb`, `crawler.redb`, and `blocks/`.
    #[arg(long, env = "FIRODATA_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// `redb` cache size in MiB (larger speeds up initial block download).
    #[arg(
        long,
        alias = "db-cache-mb",
        env = "FIRODATA_CACHE_MB",
        default_value_t = 1024
    )]
    cache_mb: usize,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the unified web server (Block Explorer + Network Map + API + WS) alongside
    /// background P2P syncing, live mempool/ChainLock streaming, and network crawling.
    Serve {
        /// HTTP listen address (`ip:port`).
        #[arg(
            long,
            alias = "bind",
            env = "FIRODATA_LISTEN",
            default_value = "127.0.0.1:7777"
        )]
        listen: SocketAddr,

        /// Optional explicit peer `ip:port` addresses to prioritize before DNS seeds.
        #[arg(long = "connect")]
        connect_peers: Vec<SocketAddr>,

        /// Number of parallel P2P block-download workers.
        #[arg(long, default_value_t = 6)]
        workers: usize,

        /// Maximum simultaneous clearnet crawler probes.
        #[arg(long, default_value_t = 256)]
        crawl_concurrency: usize,

        /// Interval in seconds between network crawl cycles.
        #[arg(long, env = "FIRODATA_CRAWL_INTERVAL_SECS", default_value_t = 300)]
        crawl_interval_secs: u64,

        /// Optional external SOCKS5 proxy (e.g. `127.0.0.1:9050`) for `.onion` peers
        /// (overrides the built-in Arti Tor client).
        #[arg(long, alias = "tor-socks5", env = "FIRODATA_TOR_SOCKS5")]
        socks5: Option<SocketAddr>,

        /// Disable Tor `.onion` probing (skip bootstrapping the built-in Arti client).
        #[arg(long, env = "FIRODATA_NO_TOR")]
        no_tor: bool,

        /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
        #[arg(long, alias = "geo-city-mmdb", env = "FIRODATA_GEO_CITY_MMDB")]
        geoip_city: Option<PathBuf>,

        /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
        #[arg(long, alias = "geo-asn-mmdb", env = "FIRODATA_GEO_ASN_MMDB")]
        geoip_asn: Option<PathBuf>,

        /// Trust reverse-proxy-overwritten `X-Real-IP` headers (e.g. from Caddy/Nginx).
        #[arg(long, env = "FIRODATA_TRUST_PROXY")]
        trust_proxy: bool,

        /// Disable background blockchain syncing (serve existing `chain.redb` only).
        #[arg(long)]
        no_sync: bool,

        /// Disable background network map crawling (serve existing `crawler.redb` only).
        #[arg(long, alias = "no-crawler")]
        no_crawl: bool,

        /// Disable the background FIRO/USD and FIRO/BTC price feed.
        #[arg(long, env = "FIRODATA_NO_PRICE", conflicts_with = "price")]
        no_price: bool,

        /// Force-enable the background FIRO/USD and FIRO/BTC price feed (default: enabled on
        /// `main` only; off on `test`, `dev`, and `regtest`).
        #[arg(long, env = "FIRODATA_PRICE", conflicts_with = "no_price")]
        price: bool,

        /// Comma-separated or repeated exchange/index sources for the price feed
        /// (`mexc`, `biconomy`, `nonkyc`, `coingecko`, `coinpaprika`, `kraken`, `coinbase`,
        /// `bitstamp`).
        #[arg(
            long,
            alias = "price-source",
            env = "FIRODATA_PRICE_SOURCES",
            value_delimiter = ','
        )]
        price_sources: Vec<String>,

        /// Interval in seconds between background price refreshes (minimum 15s).
        #[arg(
            long,
            env = "FIRODATA_PRICE_INTERVAL_SECS",
            default_value_t = DEFAULT_PRICE_POLL_INTERVAL_SECS
        )]
        price_interval_secs: u64,

        /// Sustained per-IP requests/sec allowed on `/api/v1/*` endpoints.
        #[arg(long, env = "FIRODATA_API_RPS", default_value_t = 10.0)]
        api_rps: f64,

        /// Burst capacity per IP for `/api/v1/*` endpoints.
        #[arg(long, env = "FIRODATA_API_BURST", default_value_t = 30.0)]
        api_burst: f64,

        /// Sustained per-IP requests/sec allowed on `POST /api/v1/tools/broadcast`.
        #[arg(long, env = "FIRODATA_BROADCAST_RPS", default_value_t = 0.5)]
        broadcast_rps: f64,

        /// Burst capacity per IP for `POST /api/v1/tools/broadcast`.
        #[arg(long, env = "FIRODATA_BROADCAST_BURST", default_value_t = 3.0)]
        broadcast_burst: f64,
    },
    /// Sync headers and blocks directly from the Firo P2P network into `chain.redb`.
    Sync {
        /// Optional explicit peer `ip:port` addresses to prioritize before DNS seeds.
        #[arg(long = "connect")]
        connect_peers: Vec<SocketAddr>,

        /// Number of parallel P2P block-download worker connections.
        #[arg(long, default_value_t = 6)]
        workers: usize,

        /// Number of blocks per `getdata` request chunk (Firo Core caps at 16).
        #[arg(long, default_value_t = 16)]
        chunk_size: usize,

        /// Number of blocks committed per `redb` transaction during IBD.
        #[arg(long, default_value_t = 512)]
        batch_size: usize,

        /// Optional maximum height to sync up to (useful for smoke tests).
        #[arg(long)]
        max_height: Option<u32>,

        /// Only sync and verify headers without downloading full blocks.
        #[arg(long)]
        headers_only: bool,

        /// Exit after a single sync cycle instead of following the chain tip continuously.
        #[arg(long)]
        once: bool,
    },
    /// Crawl the Firo P2P network, geolocate reachable nodes, and persist to `crawler.redb`.
    Crawl {
        /// Maximum simultaneous clearnet TCP probes.
        #[arg(long, default_value_t = 256)]
        concurrency: usize,

        /// Optional cap on probes per crawl cycle (useful for quick smoke checks).
        #[arg(long)]
        max_probes: Option<usize>,

        /// Optional external SOCKS5 proxy (e.g. `127.0.0.1:9050`) for `.onion` peers
        /// (overrides the built-in Arti Tor client).
        #[arg(long, alias = "tor-socks5", env = "FIRODATA_TOR_SOCKS5")]
        socks5: Option<SocketAddr>,

        /// Disable Tor `.onion` probing (skip bootstrapping the built-in Arti client).
        #[arg(long, env = "FIRODATA_NO_TOR")]
        no_tor: bool,

        /// Optional local `.mmdb` City database path (overrides `ip-api.com`).
        #[arg(long, alias = "geo-city-mmdb", env = "FIRODATA_GEO_CITY_MMDB")]
        geoip_city: Option<PathBuf>,

        /// Optional local `.mmdb` ASN database path (overrides `ip-api.com`).
        #[arg(long, alias = "geo-asn-mmdb", env = "FIRODATA_GEO_ASN_MMDB")]
        geoip_asn: Option<PathBuf>,

        /// Skip IP geolocation lookups.
        #[arg(long)]
        skip_geo: bool,

        /// Run a single crawl cycle and print the summary.
        #[arg(long)]
        once: bool,
    },
    /// Print current database sync status and chain statistics.
    Status,
    /// Roll back indexed blocks in `chain.redb` to a target height (within the 200-block undo log).
    Rollback {
        /// Target block height to roll back to (blocks strictly above this height are undone).
        #[arg(long = "to-height", alias = "height", value_name = "HEIGHT")]
        to_height: u32,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cache_bytes = cli.cache_mb.saturating_mul(1024 * 1024);

    if matches!(cli.command, Command::Status | Command::Rollback { .. })
        && !cli.data_dir.join("chain.redb").is_file()
    {
        error!("no chain.redb database found at {}", cli.data_dir.display());
        std::process::exit(1);
    }

    if !matches!(cli.command, Command::Status | Command::Rollback { .. }) {
        ensure_open_files_limit();
    }

    let open_chain_store = |log_open: bool, run_backfill: bool| -> Arc<ChainStore> {
        if log_open {
            info!(
                "opening blockchain database at {} (cache={} MiB)",
                cli.data_dir.display(),
                cli.cache_mb
            );
        }
        let store = match ChainStore::open(&cli.data_dir, cli.network, cache_bytes) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                error!(
                    "failed opening ChainStore at {}: {e}",
                    cli.data_dir.display()
                );
                std::process::exit(1);
            }
        };
        if run_backfill {
            match store.backfill_supply() {
                Ok(true) => info!("repaired historical supply accounting in chain.redb"),
                Ok(false) => {}
                Err(e) => error!("failed repairing supply accounting: {e}"),
            }
            match store.backfill_spark_names() {
                Ok(0) => {}
                Ok(n) => info!("backfilled {n} Spark Name update(s) from indexed Spark blocks"),
                Err(e) => error!("failed backfilling Spark Names: {e}"),
            }
        }
        store
    };

    match cli.command {
        Command::Serve {
            listen,
            connect_peers,
            workers,
            crawl_concurrency,
            crawl_interval_secs,
            socks5,
            no_tor,
            geoip_city,
            geoip_asn,
            trust_proxy,
            no_sync,
            no_crawl,
            no_price,
            price,
            price_sources,
            price_interval_secs,
            api_rps,
            api_burst,
            broadcast_rps,
            broadcast_burst,
        } => {
            let store = open_chain_store(true, true);
            let crawler_store = match CrawlerStore::open(&cli.data_dir) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("failed opening CrawlerStore: {e}");
                    std::process::exit(1);
                }
            };

            let mut sync_cfg = SyncConfig::for_network(cli.network);
            sync_cfg.connect_peers.clone_from(&connect_peers);
            sync_cfg.blocks.workers = workers.max(1);
            let (sync_engine, sync_status) = SyncEngine::new(Arc::clone(&store), sync_cfg);

            let mut crawl_cfg = CrawlerConfig::for_network(cli.network);
            crawl_cfg.max_concurrent_clearnet = crawl_concurrency.max(1);
            crawl_cfg.crawl_interval = Duration::from_secs(crawl_interval_secs.max(30));
            crawl_cfg.socks5_proxy = socks5;
            crawl_cfg.arti_dir = (!no_tor && socks5.is_none()).then(|| cli.data_dir.join("arti"));
            crawl_cfg.geo_city_mmdb = geoip_city;
            crawl_cfg.geo_asn_mmdb = geoip_asn;
            let (crawler, crawler_snap) = match NetworkCrawler::new(
                crawl_cfg,
                Arc::clone(&crawler_store),
                Some(Arc::clone(&store)),
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    error!("failed initializing NetworkCrawler: {e}");
                    std::process::exit(1);
                }
            };

            let mempool = Arc::new(Mempool::new());
            let broadcaster = Arc::new(TxBroadcaster::new());
            let (events_tx, _) = broadcast::channel::<LiveEvent>(256);
            let (tip_notify_tx, tip_notify_rx) = watch::channel(0u64);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let sync_engine = sync_engine
                .with_mempool(Arc::clone(&mempool))
                .with_events(events_tx.clone())
                .with_tip_notify(tip_notify_rx);

            spawn_shutdown_handler(shutdown_tx.clone());

            let mut bg_tasks: tokio::task::JoinSet<&'static str> = tokio::task::JoinSet::new();
            if no_sync {
                drop(sync_engine);
            } else {
                let rx = shutdown_rx.clone();
                bg_tasks.spawn(async move {
                    sync_engine.run_forever(rx).await;
                    "sync_engine"
                });

                // Spawn rotating P2P listeners for live mempool, clsig, islock & broadcasts.
                let live_cfg = LivePeerPoolConfig {
                    explicit_peers: connect_peers,
                    ..LivePeerPoolConfig::default()
                };
                let store_live = Arc::clone(&store);
                let mempool_live = Arc::clone(&mempool);
                let broadcaster_live = Arc::clone(&broadcaster);
                let events_live = events_tx.clone();
                let shutdown_live = shutdown_rx.clone();
                bg_tasks.spawn(async move {
                    run_live_peer_pool(
                        live_cfg,
                        store_live,
                        mempool_live,
                        broadcaster_live,
                        events_live,
                        tip_notify_tx,
                        shutdown_live,
                    )
                    .await;
                    "live_peer_pool"
                });
            }

            if no_crawl {
                drop(crawler);
            } else {
                let rx = shutdown_rx.clone();
                bg_tasks.spawn(async move {
                    crawler.run_forever(rx).await;
                    "crawler"
                });
            }

            let price_enabled = !no_price && (price || cli.network == Network::Mainnet);
            let price_snap = if price_enabled {
                let sources = if price_sources.is_empty() {
                    PriceSource::DEFAULT_SOURCES.to_vec()
                } else {
                    match parse_price_sources(&price_sources) {
                        Ok(s) => s,
                        Err(e) => {
                            error!("invalid --price-sources: {e}");
                            std::process::exit(1);
                        }
                    }
                };
                let interval_secs = price_interval_secs.max(MIN_PRICE_POLL_INTERVAL_SECS);
                let price_cfg = PriceConfig {
                    sources,
                    poll_interval: Duration::from_secs(interval_secs),
                    ..PriceConfig::default()
                };
                match PriceService::new(price_cfg) {
                    Ok((svc, snap)) => {
                        let svc = svc.with_events(events_tx.clone());
                        let rx = shutdown_rx.clone();
                        bg_tasks.spawn(async move {
                            svc.run_forever(rx).await;
                            "price_feed"
                        });
                        Some(snap)
                    }
                    Err(e) => {
                        error!("failed initializing PriceService: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };

            let state = AppState {
                store: Arc::clone(&store),
                sync_status,
                mempool,
                broadcaster,
                crawler_snap,
                price: price_snap,
                events_tx,
                shutdown: shutdown_rx.clone(),
                network: cli.network,
            };
            for (flag_name, val, min_val) in [
                ("--api-rps", api_rps, f64::EPSILON),
                ("--api-burst", api_burst, 1.0),
                ("--broadcast-rps", broadcast_rps, f64::EPSILON),
                ("--broadcast-burst", broadcast_burst, 1.0),
            ] {
                if !val.is_finite() || val < min_val {
                    error!("{flag_name} must be a finite number >= {min_val} (got {val})");
                    std::process::exit(1);
                }
            }
            let rl_cfg = RateLimitConfig {
                trust_proxy,
                api_rps,
                api_burst,
                broadcast_rps,
                broadcast_burst,
                ..RateLimitConfig::default()
            };
            let app = build_router_with_config(state, rl_cfg);

            let listener = match TcpListener::bind(listen).await {
                Ok(l) => l,
                Err(e) => {
                    error!("failed binding HTTP listener on {listen}: {e}");
                    std::process::exit(1);
                }
            };
            info!("firodata listening on http://{listen}/");

            let mut stop_rx = shutdown_rx.clone();
            let server_fut = std::future::IntoFuture::into_future(
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    while !*stop_rx.borrow_and_update() {
                        if stop_rx.changed().await.is_err() {
                            break;
                        }
                    }
                }),
            );
            let bg_task_failed = supervise_server_and_tasks(
                server_fut,
                bg_tasks,
                &shutdown_tx,
                &shutdown_rx,
                Duration::from_secs(3),
                BG_SHUTDOWN_TIMEOUT,
            )
            .await;

            let drop_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while (Arc::strong_count(&store) > 1 || Arc::strong_count(&crawler_store) > 1)
                && tokio::time::Instant::now() < drop_deadline
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let clean_close =
                Arc::strong_count(&store) == 1 && Arc::strong_count(&crawler_store) == 1;
            drop(crawler_store);
            drop(store);
            if clean_close {
                info!("databases flushed and closed cleanly");
            } else {
                warn!(
                    "exiting with background database references still active; next startup may run allocator repair"
                );
            }
            if bg_task_failed {
                std::process::exit(1);
            }
        }
        Command::Status => match ChainStore::read_status_read_only(&cli.data_dir, cli.network) {
            Ok(s) => {
                let crawled_count = CrawlerStore::node_count_read_only(&cli.data_dir).unwrap_or(0);
                println!("network:        {}", cli.network);
                println!(
                    "headers:        {} ({})",
                    s.header_height
                        .map_or_else(|| "none".into(), |h| h.to_string()),
                    BlockHash::from_bytes(s.header_hash)
                );
                println!(
                    "indexed:        {} ({})",
                    s.indexed_height
                        .map_or_else(|| "none".into(), |h| h.to_string()),
                    BlockHash::from_bytes(s.indexed_hash)
                );
                let supply = firodata_db::supply_breakdown(
                    cli.network,
                    s.indexed_height,
                    s.total_issued_sat,
                );
                println!("total_txs:      {}", s.total_txs);
                println!("total_issued:   {}", Amount::from_sat(s.total_issued_sat));
                println!(
                    "circulating:    {}",
                    Amount::from_sat(supply.circulating_supply_sat)
                );
                println!(
                    "spark:          {} mints / {} spends",
                    s.total_spark_mints, s.total_spark_spends
                );
                println!(
                    "masternodes:    {}/{} valid (at height {})",
                    s.mn_valid,
                    s.mn_total,
                    s.mn_list_height
                        .map_or_else(|| "none".into(), |h| h.to_string())
                );
                println!("crawled_nodes:  {crawled_count}");
            }
            Err(e) => {
                error!("failed reading chain summary: {e}");
                std::process::exit(1);
            }
        },
        Command::Rollback { to_height } => {
            let store = open_chain_store(true, false);
            if let Err(e) = store.backfill_supply() {
                error!("failed repairing supply accounting before rollback: {e}");
                std::process::exit(1);
            }
            let before = match store.chain_summary() {
                Ok(s) => s,
                Err(e) => {
                    error!("failed reading chain summary: {e}");
                    std::process::exit(1);
                }
            };
            let Some(current_tip) = before.indexed_height else {
                error!("cannot roll back: chain.redb has no indexed blocks");
                std::process::exit(1);
            };
            if to_height >= current_tip {
                info!(
                    "indexed tip is already at height {current_tip} (<= target {to_height}); nothing to roll back"
                );
                drop(store);
                info!("databases flushed and closed cleanly");
                return;
            }
            match store.rollback_to_height(to_height) {
                Ok(after) => {
                    info!(
                        "rolled back indexed chain from height {current_tip} to {} ({})",
                        after.indexed_height.unwrap_or(0),
                        BlockHash::from_bytes(after.indexed_hash)
                    );
                }
                Err(e) => {
                    error!(
                        "failed rolling back from height {current_tip} to {to_height} (max undo depth is {} blocks): {e}",
                        firodata_db::MAX_UNDO_DEPTH
                    );
                    std::process::exit(1);
                }
            }
            drop(store);
            info!("databases flushed and closed cleanly");
        }
        Command::Sync {
            connect_peers,
            workers,
            chunk_size,
            batch_size,
            max_height,
            headers_only,
            once,
        } => {
            let store = open_chain_store(true, true);
            let mut cfg = SyncConfig::for_network(cli.network);
            cfg.connect_peers = connect_peers;
            cfg.max_height = max_height;
            cfg.headers_only = headers_only;
            cfg.blocks = BlockSyncConfig {
                workers: workers.max(1),
                chunk_size: chunk_size.max(1),
                ibd_batch_size: batch_size.max(1),
                max_buffered_blocks: batch_size.saturating_mul(2).max(512),
                peer_timeout: Duration::from_secs(20),
            };

            let (engine, _status) = SyncEngine::new(store, cfg);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_shutdown_handler(shutdown_tx);

            if once {
                match engine.sync_once(&shutdown_rx).await {
                    Ok(snap) => {
                        info!(
                            "sync finished: headers={} indexed={} mns={}/{}",
                            snap.header_height, snap.indexed_height, snap.mn_valid, snap.mn_total
                        );
                    }
                    Err(firodata_sync::SyncError::Shutdown) => {
                        info!("sync interrupted by shutdown");
                    }
                    Err(e) => {
                        error!("sync failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                engine.run_forever(shutdown_rx).await;
            }
            drop(engine);
            info!("databases flushed and closed cleanly");
        }
        Command::Crawl {
            concurrency,
            max_probes,
            socks5,
            no_tor,
            geoip_city,
            geoip_asn,
            skip_geo,
            once,
        } => {
            let crawler_store = match CrawlerStore::open(&cli.data_dir) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("failed opening CrawlerStore: {e}");
                    std::process::exit(1);
                }
            };
            // Only open `chain.redb` for Masternode cross-referencing if it already exists
            // and is not locked by another `firodata` process, so standalone `crawl` never
            // creates stray chain files or fails when `serve`/`sync` is running.
            let chain_store = if cli.data_dir.join("chain.redb").is_file() {
                match ChainStore::open(
                    &cli.data_dir,
                    cli.network,
                    cache_bytes.min(64 * 1024 * 1024),
                ) {
                    Ok(s) => Some(Arc::new(s)),
                    Err(e) => {
                        warn!(
                            "chain.redb unavailable ({e}); crawling without masternode cross-reference"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let mut cfg = CrawlerConfig::for_network(cli.network);
            cfg.max_concurrent_clearnet = concurrency.max(1);
            cfg.max_probes_per_cycle = max_probes;
            cfg.socks5_proxy = socks5;
            cfg.arti_dir = (!no_tor && socks5.is_none()).then(|| cli.data_dir.join("arti"));
            cfg.geo_city_mmdb = geoip_city;
            cfg.geo_asn_mmdb = geoip_asn;
            cfg.skip_geo = skip_geo;

            let (crawler, _snap) =
                match NetworkCrawler::new(cfg, crawler_store, chain_store.clone()) {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!("failed initializing NetworkCrawler: {e}");
                        std::process::exit(1);
                    }
                };

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_shutdown_handler(shutdown_tx);

            if once {
                let snap = crawler.crawl_once(&shutdown_rx).await;
                println!("reachable:      {}", snap.summary.total_reachable);
                println!("discovered:     {}", snap.summary.total_discovered);
                println!(
                    "networks:       v4={} v6={} onion={} masternodes={}",
                    snap.summary.ipv4_count,
                    snap.summary.ipv6_count,
                    snap.summary.onion_count,
                    snap.summary.masternode_reachable
                );
                if !snap.summary.countries.is_empty() {
                    println!("top_countries:");
                    for c in snap.summary.countries.iter().take(5) {
                        println!("  {:20} {} ({}%)", c.value, c.count, c.abs_percent);
                    }
                }
                if !snap.summary.user_agents.is_empty() {
                    println!("top_versions:");
                    for ua in snap.summary.user_agents.iter().take(5) {
                        println!("  {:28} {} ({}%)", ua.value, ua.count, ua.abs_percent);
                    }
                }
            } else {
                crawler.run_forever(shutdown_rx).await;
            }
            drop(crawler);
            drop(chain_store);
            info!("databases flushed and closed cleanly");
        }
    }
}

#[cfg(unix)]
fn ensure_open_files_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    const TARGET_NOFILE: u64 = 65_535;
    const MIN_RECOMMENDED_NOFILE: u64 = 4_096;

    let rlim = getrlimit(Resource::Nofile);
    let cur = rlim.current.unwrap_or(u64::MAX);
    if cur < TARGET_NOFILE {
        let desired = rlim.maximum.map_or(TARGET_NOFILE, |m| m.min(TARGET_NOFILE));
        if desired > cur {
            let next = Rlimit {
                current: Some(desired),
                maximum: rlim.maximum,
            };
            if setrlimit(Resource::Nofile, next).is_err() && rlim.maximum.is_none() {
                let fallback = Rlimit {
                    current: Some(10_240.max(cur)),
                    maximum: rlim.maximum,
                };
                let _ = setrlimit(Resource::Nofile, fallback);
            }
        }
    }

    let effective = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    if effective < MIN_RECOMMENDED_NOFILE {
        warn!(
            "open file descriptor limit is low (ulimit -n = {effective}); raise LimitNOFILE / `ulimit -n 65535` to avoid 'Too many open files (os error 24)' during sync and crawling"
        );
    }
}

#[cfg(not(unix))]
fn ensure_open_files_limit() {}

/// Supervises the HTTP server and background tasks until shutdown completes, returning `true`
/// if the HTTP server errored, a background task exited unexpectedly prior to shutdown, or
/// any background task panicked.
async fn supervise_server_and_tasks<F>(
    server_fut: F,
    mut bg_tasks: tokio::task::JoinSet<&'static str>,
    shutdown_tx: &watch::Sender<bool>,
    shutdown_rx: &watch::Receiver<bool>,
    http_force_timeout: Duration,
    bg_shutdown_timeout: Duration,
) -> bool
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    let mut force_rx = shutdown_rx.clone();
    let mut server = std::pin::pin!(server_fut);
    let mut force_timer = std::pin::pin!(async move {
        while !*force_rx.borrow_and_update() {
            if force_rx.changed().await.is_err() {
                break;
            }
        }
        tokio::time::sleep(http_force_timeout).await;
    });

    let mut bg_task_failed = false;
    loop {
        let shutdown_requested = *shutdown_rx.borrow();
        tokio::select! {
            res = &mut server => {
                if let Err(e) = res {
                    error!("HTTP server exited with error: {e}");
                    bg_task_failed = true;
                }
                break;
            }
            () = &mut force_timer => {
                warn!(
                    "HTTP graceful shutdown timed out after {}s; forcing exit",
                    http_force_timeout.as_secs()
                );
                break;
            }
            Some(joined) = bg_tasks.join_next(), if !bg_tasks.is_empty() && !shutdown_requested => {
                let is_shutting_down = *shutdown_rx.borrow();
                match joined {
                    Ok(_) if is_shutting_down => {
                        // A background task reacted to shutdown and exited cleanly before
                        // the HTTP server finished draining.
                    }
                    Ok(name) => {
                        bg_task_failed = true;
                        error!("background task `{name}` exited unexpectedly; initiating shutdown");
                        let _ = shutdown_tx.send(true);
                    }
                    Err(e) => {
                        bg_task_failed = true;
                        if is_shutting_down {
                            error!("background task panicked during shutdown: {e}");
                        } else {
                            error!("background task panicked ({e}); initiating shutdown");
                            let _ = shutdown_tx.send(true);
                        }
                    }
                }
            }
        }
    }

    // Ensure background tasks are notified if the HTTP server exited on its own.
    shutdown_tx.send_if_modified(|v| {
        if *v {
            false
        } else {
            *v = true;
            true
        }
    });

    if !bg_tasks.is_empty() {
        info!(
            "HTTP server stopped; waiting up to {}s for background tasks to finish...",
            bg_shutdown_timeout.as_secs()
        );
        let deadline = tokio::time::Instant::now() + bg_shutdown_timeout;
        let mut timed_out = false;
        while !bg_tasks.is_empty() {
            match tokio::time::timeout_at(deadline, bg_tasks.join_next()).await {
                Ok(Some(Err(e))) => {
                    error!("background task panicked during shutdown: {e}");
                    bg_task_failed = true;
                }
                Ok(Some(Ok(_))) => {}
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        if timed_out {
            warn!(
                "one or more background tasks did not finish within {}s shutdown timeout",
                bg_shutdown_timeout.as_secs()
            );
        }
    }

    bg_task_failed
}

fn spawn_shutdown_handler(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("received SIGINT, shutting down gracefully...");
                }
                () = async {
                    if let Some(s) = sigterm.as_mut() {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("received SIGTERM, shutting down gracefully...");
                }
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("received Ctrl-C, shutting down gracefully...");
            }
        }
        let _ = shutdown_tx.send(true);
    });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::watch;

    use super::supervise_server_and_tasks;

    #[cfg(unix)]
    #[test]
    fn ensure_open_files_limit_never_lowers_soft_limit() {
        use rustix::process::{Resource, getrlimit};

        use super::ensure_open_files_limit;

        let before = getrlimit(Resource::Nofile).current;
        ensure_open_files_limit();
        let after = getrlimit(Resource::Nofile).current;
        if let (Some(b), Some(a)) = (before, after) {
            assert!(
                a >= b,
                "soft RLIMIT_NOFILE must not decrease (before={b}, after={a})"
            );
        }
    }

    #[tokio::test]
    async fn supervise_graceful_shutdown_succeeds_when_bg_task_exits_before_server() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_tasks: tokio::task::JoinSet<&'static str> = tokio::task::JoinSet::new();

        let mut crawler_rx = shutdown_rx.clone();
        bg_tasks.spawn(async move {
            while !*crawler_rx.borrow_and_update() {
                if crawler_rx.changed().await.is_err() {
                    break;
                }
            }
            "crawler"
        });

        let mut srv_rx = shutdown_rx.clone();
        let server_fut = async move {
            while !*srv_rx.borrow_and_update() {
                if srv_rx.changed().await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            Ok(())
        };

        let trigger_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = trigger_tx.send(true);
        });

        let failed = supervise_server_and_tasks(
            server_fut,
            bg_tasks,
            &shutdown_tx,
            &shutdown_rx,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await;
        assert!(
            !failed,
            "graceful shutdown must exit 0 when a background task exits cleanly before HTTP stops"
        );
    }

    #[tokio::test]
    async fn supervise_marks_failure_when_bg_task_exits_unexpectedly() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_tasks: tokio::task::JoinSet<&'static str> = tokio::task::JoinSet::new();
        bg_tasks.spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            "crawler"
        });

        let mut srv_rx = shutdown_rx.clone();
        let server_fut = async move {
            while !*srv_rx.borrow_and_update() {
                if srv_rx.changed().await.is_err() {
                    break;
                }
            }
            Ok(())
        };

        let failed = supervise_server_and_tasks(
            server_fut,
            bg_tasks,
            &shutdown_tx,
            &shutdown_rx,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await;
        assert!(failed, "unexpected early background task exit must fail");
        assert!(
            *shutdown_rx.borrow(),
            "unexpected task exit must trigger shutdown"
        );
    }

    #[tokio::test]
    async fn supervise_marks_failure_when_bg_task_panics_during_shutdown() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_tasks: tokio::task::JoinSet<&'static str> = tokio::task::JoinSet::new();

        let mut task_rx = shutdown_rx.clone();
        bg_tasks.spawn(async move {
            while !*task_rx.borrow_and_update() {
                if task_rx.changed().await.is_err() {
                    break;
                }
            }
            panic!("simulated shutdown panic");
        });

        let mut srv_rx = shutdown_rx.clone();
        let server_fut = async move {
            while !*srv_rx.borrow_and_update() {
                if srv_rx.changed().await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            Ok(())
        };

        let trigger_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = trigger_tx.send(true);
        });

        let failed = supervise_server_and_tasks(
            server_fut,
            bg_tasks,
            &shutdown_tx,
            &shutdown_rx,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await;
        assert!(
            failed,
            "background task panic during shutdown must still exit non-zero"
        );
    }

    #[tokio::test]
    async fn supervise_notifies_bg_tasks_when_server_exits_with_error() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_tasks: tokio::task::JoinSet<&'static str> = tokio::task::JoinSet::new();

        let mut task_rx = shutdown_rx.clone();
        bg_tasks.spawn(async move {
            while !*task_rx.borrow_and_update() {
                if task_rx.changed().await.is_err() {
                    break;
                }
            }
            "sync_engine"
        });

        let server_fut = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Err(std::io::Error::other("simulated HTTP accept error"))
        };

        let failed = tokio::time::timeout(
            Duration::from_secs(1),
            supervise_server_and_tasks(
                server_fut,
                bg_tasks,
                &shutdown_tx,
                &shutdown_rx,
                Duration::from_secs(2),
                Duration::from_secs(10),
            ),
        )
        .await
        .expect("server error must signal background tasks promptly instead of timing out");
        assert!(failed, "HTTP server error must exit non-zero");
        assert!(*shutdown_rx.borrow());
    }
}

#[cfg(test)]
mod cli_tests {
    use clap::Parser;

    use super::{Cli, Command, DEFAULT_PRICE_POLL_INTERVAL_SECS};

    #[test]
    fn serve_parses_price_flags_and_rejects_conflict() {
        let cli = Cli::try_parse_from(["firodata", "serve"]).unwrap();
        match cli.command {
            Command::Serve {
                no_price,
                price,
                price_sources,
                price_interval_secs,
                ..
            } => {
                assert!(!no_price);
                assert!(!price);
                assert_eq!(price_sources, Vec::<String>::new());
                assert_eq!(price_interval_secs, DEFAULT_PRICE_POLL_INTERVAL_SECS);
            }
            other => panic!("expected Serve, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "firodata",
            "--network",
            "test",
            "serve",
            "--price",
            "--price-sources",
            "mexc,coingecko",
            "--price-source",
            "kraken",
            "--price-interval-secs",
            "30",
        ])
        .unwrap();
        match cli.command {
            Command::Serve {
                no_price,
                price,
                price_sources,
                price_interval_secs,
                ..
            } => {
                assert!(!no_price);
                assert!(price);
                assert_eq!(price_sources, vec!["mexc", "coingecko", "kraken"]);
                assert_eq!(price_interval_secs, 30);
            }
            other => panic!("expected Serve, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["firodata", "serve", "--price", "--no-price"]).is_err());
    }
}
