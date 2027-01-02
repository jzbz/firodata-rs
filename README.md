# firodata-rs

Pure-Rust **Firo block explorer** and **live P2P network mapper** in a single self-contained binary (`firodata`, live at [data.firo.one](https://data.firo.one)), powered by [`firo-rs`](https://github.com/jzbz/firo-rs) and embedded `redb` — **no `firod`**, **no PostgreSQL**, and **no Node.js / JS bundler**.

## Features

- **Unified Block Explorer & Network Map:**
  - **Explorer:** Dashboard, paginated blocks (`Legacy`, `MTP`, `FiroPoW` era badges + ChainLock status), live mempool with InstantSend (`ISLOCK`), transactions (Transparent, Exchange `EXX…`, Spark Mint/Spend V1 & V2, Spark Names, and Evolution DIP3/LLMQ payloads), Spark Shielded Pool analytics (`/spark`), Rich List & 7-tier Wealth Distribution (`/richlist`), address balances/UTXOs/CSV export, Spark Names directory, verified Deterministic Masternode List & LLMQ quorums, server-rendered inline SVG charts, and Firo protocol tools (raw tx decoder, P2P raw tx broadcaster, signed message verifier).
  - **Network Map:** Live P2P crawler with dotted-continent equirectangular world map (zoom, pan, tooltips, and All / Masternodes / IPv4 / IPv6 layer toggles), Top Countries & ASNs, client user-agent breakdown, filterable node list, and per-node detail pages.
- **100% Pure Rust, Zero External Daemons:**
  - Connects directly to the Firo P2P network via `firo-rs` (checkpoints + cached FiroPoW header verification + merkle verification + DIP4 `mnlistdiff` Masternode/LLMQ BLS12-381 verification).
  - Embedded `redb` (`chain.redb` + `crawler.redb`) plus pure-Rust LZ4-compressed flat block segments (`blocks/blk*.dat`) and a rolling 200-block `undo_log` for sub-millisecond reorg rollbacks.
  - All HTML templates (`askama`), CSS, native ES modules, SVG marks, and self-hosted SIL OFL fonts are compiled directly into the single release binary.
- **API & Real-Time Feeds:**
  - REST JSON API under `/api/v1/*` (including `/api/v1/spark`, `/api/v1/richlist`, and cached multi-source FIRO/USD and FIRO/BTC exchange rates at `/api/v1/price`), CSV downloads under `/download/address/{addr}.csv`, and live WebSocket stream at `/ws`.
  - Tiered per-IP token-bucket rate limiting, CSP, and security headers built in.

## Workspace Layout

```text
firodata-rs/
├── Cargo.toml                  # Root workspace & `firodata` binary
├── src/main.rs                 # CLI (`serve`, `sync`, `crawl`, `status`, `rollback`)
├── crates/
│   ├── firodata-db/            # Embedded `redb` (`chain.redb`, `crawler.redb`) + LZ4 block segments
│   ├── firodata-sync/          # Multi-peer P2P header/block sync, FiroPoW, mempool, clsig/islock, broadcaster
│   ├── firodata-crawler/       # Concurrent P2P network crawler, embedded Arti + SOCKS5 Tor prober, geo
│   └── firodata-web/           # Axum HTTP/WS server, Askama templates, REST API, rate limiter
├── public/                     # Embedded CSS, native ES modules, worldmap.js, fonts, SVG mark
├── deploy.sh                   # Hardened Linux VPS installer (systemd + Caddy)
└── DEPLOY.md                   # Production deployment & operations guide
```

## Quick Start

Requires Rust 1.100+ (edition 2024).

```bash
# Build release binary
cargo build --release

# Run unified explorer + network map server
./target/release/firodata \
  --data-dir ./firodata-state \
  serve --listen 127.0.0.1:7777
```

Open `http://127.0.0.1:7777/` in your browser. The web server starts immediately and serves live sync progress while headers, blocks, and P2P peers populate in the background.

### Individual Subcommands

```bash
# Sync headers and blocks only (add --max-height 1000 --once for bounded tests)
firodata --data-dir /var/lib/firodata sync --workers 6

# Run a single network-map crawl pass
firodata --data-dir /var/lib/firodata crawl --once

# Inspect current chain & index status
firodata --data-dir /var/lib/firodata status

# Roll back indexed blocks offline (up to 200 blocks; stop firodata first)
firodata --data-dir /var/lib/firodata rollback --to-height <height>
```

`firodata` automatically raises its soft open-file limit (`RLIMIT_NOFILE`) toward `65535` on Unix startup; if your shell or container caps the hard limit at `1024`, raise it first (`ulimit -n 65535` / `LimitNOFILE=65535`) to avoid `Too many open files (os error 24)` during sync and crawling.

### Geolocation

By default, the crawler geolocates reachable IPs using the `ip-api.com` batch API cached in `crawler.redb` (7-day TTL, no account or footer attribution required). You can optionally pass local `.mmdb` databases (`--geoip-city` / `--geoip-asn`) for instant offline lookups.

### Exchange Rates

On mainnet (`--network main`), `firodata serve` runs a background price oracle polling public exchange and aggregator endpoints (`mexc`, `biconomy`, `nonkyc`, `coingecko`, `coinpaprika`, `kraken`, `coinbase`, `bitstamp`) every 60 seconds, serving an outlier-filtered median from in-memory cache at `/api/v1/price`, over `/ws` (`price` events), and in the explorer UI. The feed is disabled by default on `test`, `dev`, and `regtest`. Configure it with `--no-price`, `--price`, `--price-sources <csv>`, and `--price-interval-secs <secs>`.

## Development & Verification

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Production Deployment

Install or upgrade a production Debian / Ubuntu VPS in one line (hardened systemd unit + automatic HTTPS via Caddy):

```sh
f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/jzbz/firodata-rs/master/deploy.sh -o "$f" && sudo bash "$f" --domain data.firo.one; rm -f "$f"
```

See [DEPLOY.md](DEPLOY.md) and [deploy.sh](deploy.sh) for flags, Cloudflare setup, and operations.

## License

MIT — see [LICENSE](LICENSE).
