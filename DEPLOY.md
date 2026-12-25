# Deploying `firodata-rs` on a VPS

Turnkey production deployment guide for Debian / Ubuntu Linux VPS hosts (`amd64` or `arm64`). Because `firodata` is a single pure-Rust binary with embedded `redb` storage and built-in P2P sync, **no `firod`, PostgreSQL, or Node.js installation is required**.

**Architecture**

```text
                 (TLS, auto)          (HTTP, loopback)
Internet ──────► Caddy ─────────────► firodata ──┬─► Firo P2P network (:8168)
:443             :443                 :7777      ├─► ip-api.com (cached geo, or local .mmdb)
                                                 ├─► Public exchange APIs (cached FIRO/USD & FIRO/BTC)
                                                 └─► /var/lib/firodata (redb + LZ4 blocks)
```

---

## Hardware Guidelines

| Deployment | Minimum | Recommended |
| --- | --- | --- |
| Full Mainnet Explorer + Network Map | 2 vCPU, 4 GB RAM, 80 GB NVMe/SSD | 4 vCPU, 8 GB RAM, 120 GB NVMe SSD |

---

## Quick Start (Automated)

### Install or upgrade in one line

Point your domain's DNS `A`/`AAAA` records at the VPS, then run:

```sh
f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/jzbz/firodata-rs/master/deploy.sh -o "$f" && sudo bash "$f" --domain data.firo.one; rm -f "$f"
```

One line handles both initial installs and upgrades:
- Downloads the full script before running it, so a dropped connection cannot execute a truncated script.
- Records your deployment choices in `/etc/default/firodata-deploy`, so re-runs inherit your domain, network, and options automatically.
- Installs a SHA-256 verified Rust toolchain under `/opt/rust` and Caddy from its official apt repository.
- Builds from a root-owned checkout (`/opt/firodata-src`) and only swaps `/usr/local/bin/firodata` into place after `cargo build --release` succeeds — a failed build never takes down the running service.
- Detects hand-customized `/etc/caddy/Caddyfile` and `/etc/default/firodata` files (when the `# Managed by firodata-rs deploy.sh` header is removed) and leaves them untouched on upgrade.

> `raw.githubusercontent.com` can cache `deploy.sh` for a few minutes after a push; the Rust source it builds is always fetched fresh from GitHub.

### Alternative: root-owned clone one-liner

If you prefer pulling `deploy.sh` directly over git rather than `raw.githubusercontent.com`:

```sh
sudo sh -c 'd=/root/firodata-rs; { [ -d "$d/.git" ] || git clone https://github.com/jzbz/firodata-rs "$d"; } && git -C "$d" pull --ff-only && "$d/deploy.sh" --domain data.firo.one'
```

### Useful flags

| Flag | Effect |
| --- | --- |
| `--domain <host>` | Domain to serve; Caddy provisions and renews a Let's Encrypt TLS certificate automatically. |
| `--http` | Serve plain HTTP on `:80` (no domain needed) — handy for quick testing. |
| `--testnet` | Index Firo testnet instead of mainnet. |
| `--repo <url>` | Git repository to deploy (default: `https://github.com/jzbz/firodata-rs`). |
| `--branch <name>` | Git branch to deploy (default: `master`). |
| `--listen <ip:port>` | Internal bind address (default: `127.0.0.1:7777`). |
| `--data-dir <path>` | Persistent state directory (default: `/var/lib/firodata`). |
| `--cache-mb <n>` | `redb` cache size in MiB (default: auto-sized from host RAM, `128..8192`). |
| `--extra-args "<args>"` | Extra flags passed to `firodata serve` (e.g. `--no-tor` or `--socks5 127.0.0.1:9050`). |

---

## Cloudflare (Optional DDoS Protection)

To sit your explorer (for example `data.firo.one`) behind Cloudflare:

1. Point your Cloudflare `A`/`AAAA` record at the VPS (**DNS-only** first so Caddy can issue its Let's Encrypt cert, then flip to **Proxied**, or use a Cloudflare Origin Certificate).
2. Set SSL/TLS mode to **Full (strict)**.
3. Restrict inbound ports `:80` and `:443` in your VPS firewall (or cloud security group) to [Cloudflare's published IP ranges](https://www.cloudflare.com/ips/) (and optionally enable **Authenticated Origin Pulls**) so direct-to-origin traffic cannot bypass Cloudflare.
4. Remove the `# Managed by firodata-rs deploy.sh` first line from `/etc/caddy/Caddyfile` (so future upgrades preserve your edit) and forward `Cf-Connecting-Ip` as `X-Real-IP` **only** for connections arriving from Cloudflare IP ranges (non-Cloudflare peers fall back to `{remote_host}` so client-supplied `Cf-Connecting-Ip` headers cannot spoof rate-limit buckets):

```caddyfile
data.firo.one {
	encode zstd gzip

	# Only trust Cf-Connecting-Ip from Cloudflare's published IPv4/IPv6 ranges.
	@cloudflare remote_ip 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32

	handle @cloudflare {
		reverse_proxy 127.0.0.1:7777 {
			header_up -True-Client-IP
			header_up -X-Forwarded-For
			header_up X-Real-IP {http.request.header.Cf-Connecting-Ip}
		}
	}

	handle {
		reverse_proxy 127.0.0.1:7777 {
			header_up -Cf-Connecting-Ip
			header_up -True-Client-IP
			header_up -X-Forwarded-For
			header_up X-Real-IP {remote_host}
		}
	}

	@assets path /public/*
	header @assets Cache-Control "public, max-age=604800"

	header {
		-Server
	}
}
```

Then validate and reload Caddy:

```sh
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

---

## Common Operations

```sh
# Follow live logs
sudo journalctl -u firodata -f

# Check sync status directly from chain.redb (only when firodata.service is stopped; redb holds an exclusive lock while running)
sudo -u firodata /usr/local/bin/firodata --data-dir /var/lib/firodata status

# Roll back indexed blocks in chain.redb offline (up to 200 blocks; only when firodata.service is stopped)
sudo -u firodata /usr/local/bin/firodata --data-dir /var/lib/firodata rollback --to-height <height>

# Check HTTP health endpoint
curl -sS http://127.0.0.1:7777/api/v1/status

# Restart service cleanly (flushes redb & closes P2P sockets gracefully on SIGINT)
sudo systemctl restart firodata
```

## Running Outside `deploy.sh` (File Descriptor Limit)

`deploy.sh` configures `LimitNOFILE=65535` in `firodata.service`, and `firodata` best-effort raises its own soft `RLIMIT_NOFILE` up to `65535` on Unix startup. If you run `firodata` via a custom systemd unit, container, or shell whose **hard** `nofile` limit is capped at `1024`, concurrent P2P block syncing, embedded Arti Tor circuits, and 256-way clearnet crawling can hit `Too many open files (os error 24)`. Raise the limit explicitly:

- **systemd:** set `LimitNOFILE=65535` under `[Service]`
- **Shell / supervisor:** run `ulimit -n 65535` before starting `firodata`
- **Docker / Podman:** pass `--ulimit nofile=65535:65535`

## Optional Runtime Flags

Pass via `--extra-args` on `deploy.sh` or edit `/etc/default/firodata` and restart `firodata.service`:
- `FIRODATA_CACHE_MB=1024` — increase `redb` cache during Initial Block Download (IBD) for faster indexing.
- Tor v3 `.onion` probing is **enabled by default** via the embedded pure-Rust Arti client (state/cache under `/var/lib/firodata/arti`). Pass `--no-tor` (or `FIRODATA_NO_TOR=true`) to disable Tor probing, or `--socks5 127.0.0.1:9050` to use an external Tor daemon instead.
- `--geoip-city /path/to/City.mmdb --geoip-asn /path/to/ASN.mmdb` — switch from cached `ip-api.com` batch lookups to local offline `.mmdb` databases. (The free `ip-api.com` batch endpoint requires plaintext HTTP and responses are sanitized with redirects disabled; use local `.mmdb` files if you do not want outbound plaintext GeoIP queries.)
- `--trust-proxy` (`FIRODATA_TRUST_PROXY=true`) — trusts reverse-proxy-overwritten `X-Real-IP` headers for per-IP rate limiting and WebSocket connection caps (`X-Forwarded-For` is ignored to prevent client spoofing).
- Price oracle (`GET /api/v1/price`, `/ws` `price` events, and UI USD/BTC displays) is **enabled by default on `main` only** (disabled on `test`, `dev`, and `regtest`). Pass `--no-price` (`FIRODATA_NO_PRICE=true`) to disable outbound exchange polling completely, `--price` (`FIRODATA_PRICE=true`) to force-enable on non-mainnet, `--price-sources mexc,biconomy,nonkyc,coingecko,coinpaprika,kraken,coinbase,bitstamp` (`FIRODATA_PRICE_SOURCES`) to choose specific sources, or `--price-interval-secs 60` (`FIRODATA_PRICE_INTERVAL_SECS`, minimum 15s) to tune the refresh cadence.
