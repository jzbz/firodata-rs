#!/usr/bin/env bash
#
# deploy.sh — provision or upgrade firodata-rs on a Debian / Ubuntu VPS
#             (amd64 or arm64).
#
# Installs Rust (pinned, SHA-256 verified rustup-init under /opt/rust) and Caddy
# (automatic HTTPS), builds the single pure-Rust `firodata` binary from a
# root-owned checkout, and runs it as a hardened systemd service behind Caddy.
# No firod, PostgreSQL, or Node.js required.
#
# Safe to re-run: every step is idempotent, so this doubles as an updater.
# The first run records its options in /etc/default/firodata-deploy; re-runs
# inherit them, so a bare `sudo ./deploy.sh` or re-running the one-liner
# upgrades in place and only swaps the binary if the new build succeeds.
#
# Install or upgrade firodata-rs (downloads the full script before running so
# a dropped connection cannot execute a truncated script):
#   f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/jzbz/firodata-rs/master/deploy.sh -o "$f" && sudo bash "$f" --domain data.firo.one; rm -f "$f"
#
# Usage (run as root or with sudo):
#   sudo ./deploy.sh --domain data.firo.one
#   sudo ./deploy.sh --http                       # no domain: serve plain HTTP on :80
#   sudo ./deploy.sh --domain test.example.com --testnet
#   sudo ./deploy.sh                              # re-run: upgrade with recorded options
#
# Options:
#   --domain <host>       Domain to serve (Caddy provisions a TLS cert for it).
#   --http                Serve plain HTTP on :80 instead of HTTPS (for testing).
#   --repo <url>          Git repository to deploy (default: https://github.com/jzbz/firodata-rs).
#   --branch <name>       Git branch to deploy     (default: master).
#   --testnet             Index Firo testnet instead of mainnet.
#   --network <net>       Firo network: main|test|dev|regtest (default: main).
#   --listen <ip:port>    Internal bind address    (default: 127.0.0.1:7777).
#   --data-dir <path>     Persistent state dir     (default: /var/lib/firodata).
#   --cache-mb <n>        redb cache size in MiB   (default: auto from RAM, 128..8192).
#   --extra-args "<args>" Extra flags passed to `firodata serve`.
#   -h, --help            Show this help.
#
set -euo pipefail

# ---- Configuration --------------------------------------------------------

REPO_URL="https://github.com/jzbz/firodata-rs"
BRANCH="master"
DOMAIN=""
HTTP_ONLY=0
NETWORK="main"
LISTEN="127.0.0.1:7777"
DATA_DIR="/var/lib/firodata"
CACHE_MB="1024"
EXTRA_ARGS=""

# Track which options were passed explicitly on this invocation so re-runs can
# inherit recorded state while allowing deliberate overrides.
DOMAIN_SET=0; HTTP_SET=0; REPO_SET=0; BRANCH_SET=0; NETWORK_SET=0
LISTEN_SET=0; DATA_DIR_SET=0; CACHE_MB_SET=0; EXTRA_ARGS_SET=0
LEGACY_STATE_UPGRADE=0

STATE_FILE="/etc/default/firodata-deploy"
SERVICE_USER="firodata"
SRC_DIR="/opt/firodata-src"
RUST_HOME="/opt/rust"
BIN="/usr/local/bin/firodata"
CADDY_MARKER="# Managed by firodata-rs deploy.sh"
LEGACY_CADDY_MARKER="# Managed by data.firo.one deploy.sh"

# Pinned rustup-init release and SHA-256 sums from:
# https://static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256
# Only a fresh install downloads rustup-init; existing toolchains update via rustup.
RUSTUP_VERSION="1.29.3"
RUSTUP_SHA256_AMD64="b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55"
RUSTUP_SHA256_ARM64="9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282"

# Pinned official Caddy Cloudsmith APT signing key primary OpenPGP fingerprint:
# https://caddyserver.com/docs/install#debian-ubuntu-raspbian
CADDY_GPG_FINGERPRINT="65760C51EDEA2017CEA2CA15155B6D79CA56EA34"
CADDY_APT_REPO_URL="https://dl.cloudsmith.io/public/caddy/stable/deb/debian"

# ---- Logging --------------------------------------------------------------

if [[ -t 1 ]]; then
  C_BLUE=$'\e[34m'; C_GREEN=$'\e[32m'; C_RED=$'\e[31m'; C_OFF=$'\e[0m'
else
  C_BLUE=""; C_GREEN=""; C_RED=""; C_OFF=""
fi
log()  { printf '%s==>%s %s\n' "$C_BLUE" "$C_OFF" "$*"; }
ok()   { printf '%s  ✓%s %s\n' "$C_GREEN" "$C_OFF" "$*"; }
warn() { printf '%s  !%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }

usage() {
  local line
  if [[ -r "${BASH_SOURCE[0]}" ]]; then
    while IFS= read -r line; do
      case "$line" in
        '#!'*) continue ;;
        '# '*) printf '%s\n' "${line#'# '}" ;;
        '#')   printf '\n' ;;
        '#'*)  printf '%s\n' "${line#'#'}" ;;
        *)     break ;;
      esac
    done < "${BASH_SOURCE[0]}"
  else
    cat <<'EOF'
Usage: sudo bash deploy.sh --domain <host> [options]
       sudo bash deploy.sh --http [options]
       sudo bash deploy.sh              # upgrade with recorded options
EOF
  fi
  exit "${1:-0}"
}

default_cache_mb_for_mem_kb() {
  local mem_kb="${1:-0}"
  if [[ ! "$mem_kb" =~ ^[0-9]+$ ]] || [[ "$mem_kb" -le 0 ]]; then
    printf '1024\n'
    return 0
  fi
  local mem_mb target_mb
  mem_mb=$(( mem_kb / 1024 ))
  # Target ~12.5% of RAM in logical redb page bytes (~16% actual RSS once
  # mimalloc 5120-byte binning for 4112-byte Arc<[u8; 4096]> pages and
  # LRUCache metadata are counted), leaving generous RAM for IBD buffers,
  # Arti Tor, OS/Caddy, and evictable Linux kernel file page cache on
  # zero-swap hosts.
  target_mb=$(( mem_mb / 8 ))
  if (( target_mb < 128 )); then
    target_mb=128
  elif (( target_mb > 8192 )); then
    target_mb=8192
  fi
  printf '%d\n' "$target_mb"
}

validate_option_syntax() {
  local val
  for val in "$DOMAIN" "$REPO_URL" "$BRANCH" "$NETWORK" "$LISTEN" "$DATA_DIR" "$CACHE_MB" "$EXTRA_ARGS"; do
    if [[ "$val" == *[[:cntrl:]]* ]]; then
      die "option values must not contain control characters or newlines"
    fi
  done
  if [[ -n "$DOMAIN" && ! "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]]; then
    die "invalid domain name: ${DOMAIN}"
  fi
  if [[ ! "$REPO_URL" =~ ^https://[^[:space:]]+$ ]]; then
    die "invalid --repo URL '${REPO_URL}' (expected https:// URL without whitespace)"
  fi
  if [[ -z "$BRANCH" || "$BRANCH" == -* || "$BRANCH" == *".."* || ! "$BRANCH" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    die "invalid --branch '${BRANCH}'"
  fi
  case "$NETWORK" in
    main|test|dev|regtest) ;;
    *) die "invalid --network '${NETWORK}' (expected main, test, dev, or regtest)" ;;
  esac
  if [[ ! "$CACHE_MB" =~ ^[1-9][0-9]*$ ]]; then
    die "invalid --cache-mb '${CACHE_MB}' (expected positive integer MiB)"
  fi
}

has_managed_marker() {
  local target_path="$1"
  grep -qF "$CADDY_MARKER" "$target_path" || grep -qF "$LEGACY_CADDY_MARKER" "$target_path"
}

is_legacy_stock_firodata_env() {
  local target_path="$1"
  [[ $LEGACY_STATE_UPGRADE -eq 1 ]] || return 1
  local expected
  expected="$(cat <<EOF
FIRODATA_NETWORK=${SAVED_NETWORK:-$NETWORK}
FIRODATA_DATA_DIR=${SAVED_DATA_DIR:-$DATA_DIR}
FIRODATA_CACHE_MB=${SAVED_CACHE_MB:-1024}
FIRODATA_LISTEN=${SAVED_LISTEN:-$LISTEN}
FIRODATA_TRUST_PROXY=true
RUST_LOG=info
EOF
)"
  [[ "$(cat "$target_path" 2>/dev/null || true)" == "$expected" ]]
}

is_loopback_listen() {
  [[ "$1" =~ ^(127\.[0-9.]+|\[::1\]|localhost):[0-9]+$ ]]
}

write_firodata_env_file() {
  local target_path="$1"
  local do_chown="${2:-1}"
  if [[ -f "$target_path" ]] \
    && ! has_managed_marker "$target_path" \
    && ! is_legacy_stock_firodata_env "$target_path" \
    && [[ $NETWORK_SET -eq 0 && $DATA_DIR_SET -eq 0 && $CACHE_MB_SET -eq 0 && $LISTEN_SET -eq 0 ]]; then
    warn "${target_path} was customized by hand; leaving it untouched"
    return 0
  fi

  local trust_proxy="false"
  if is_loopback_listen "$LISTEN"; then
    trust_proxy="true"
  else
    warn "--listen ${LISTEN} is non-loopback; setting FIRODATA_TRUST_PROXY=false so X-Real-IP cannot be spoofed directly"
  fi

  cat >"$target_path" <<EOF
${CADDY_MARKER}
FIRODATA_NETWORK=${NETWORK}
FIRODATA_DATA_DIR=${DATA_DIR}
FIRODATA_CACHE_MB=${CACHE_MB}
FIRODATA_LISTEN=${LISTEN}
FIRODATA_TRUST_PROXY=${trust_proxy}
MIMALLOC_ALLOW_THP=0
MIMALLOC_ABANDONED_RECLAIM_ON_FREE=1
MIMALLOC_ARENA_PURGE_MULT=1
MIMALLOC_GENERIC_COLLECT=1000
RUST_LOG=info
EOF
  chmod 0640 "$target_path"
  if [[ "$do_chown" == "1" ]]; then
    chown root:"$SERVICE_USER" "$target_path"
  fi
}

install_caddy_apt_repo_from_key() {
  local key_file="$1"
  local keyring_path="$2"
  local list_path="$3"
  local expected_fpr="${4:-$CADDY_GPG_FINGERPRINT}"
  local tmp_gnupg colons pub_count primary_fpr

  [[ -s "$key_file" ]] || die "Caddy GPG key file is missing or empty"
  tmp_gnupg="$(mktemp -d)"
  chmod 0700 "$tmp_gnupg"
  if ! colons="$(gpg --homedir "$tmp_gnupg" --batch --no-tty --with-colons --show-keys "$key_file" 2>/dev/null)"; then
    rm -rf "$tmp_gnupg"
    die "failed inspecting Caddy GPG key"
  fi
  pub_count="$(printf '%s\n' "$colons" | awk -F: '$1 == "pub" { c++ } END { print c + 0 }')"
  primary_fpr="$(printf '%s\n' "$colons" | awk -F: '$1 == "pub" { want=1; next } want && $1 == "fpr" { print toupper($10); exit }')"
  if [[ "$pub_count" != "1" || "$primary_fpr" != "${expected_fpr^^}" ]]; then
    rm -rf "$tmp_gnupg"
    die "Caddy GPG key verification failed (pub_keys=${pub_count}, fpr='${primary_fpr:-none}', expected '${expected_fpr}')"
  fi
  if ! gpg --homedir "$tmp_gnupg" --batch --no-tty --dearmor --yes -o "$keyring_path" "$key_file" 2>/dev/null; then
    rm -rf "$tmp_gnupg"
    die "failed dearmoring verified Caddy GPG key"
  fi
  rm -rf "$tmp_gnupg"
  chmod 0644 "$keyring_path"
  printf 'deb [signed-by=%s] %s any-version main\n' "$keyring_path" "$CADDY_APT_REPO_URL" >"$list_path"
  chmod 0644 "$list_path"
}

main() {
# ---- Argument parsing -----------------------------------------------------

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)     DOMAIN="${2:?--domain needs a value}"; DOMAIN_SET=1; shift 2 ;;
    --http)       HTTP_ONLY=1; HTTP_SET=1; shift ;;
    --repo)       REPO_URL="${2:?--repo needs a value}"; REPO_SET=1; shift 2 ;;
    --branch)     BRANCH="${2:?--branch needs a value}"; BRANCH_SET=1; shift 2 ;;
    --testnet)    NETWORK="test"; NETWORK_SET=1; shift ;;
    --network)    NETWORK="${2:?--network needs a value}"; NETWORK_SET=1; shift 2 ;;
    --listen)     LISTEN="${2:?--listen needs a value}"; LISTEN_SET=1; shift 2 ;;
    --data-dir)   DATA_DIR="${2:?--data-dir needs a value}"; DATA_DIR_SET=1; shift 2 ;;
    --cache-mb)   CACHE_MB="${2:?--cache-mb needs a value}"; CACHE_MB_SET=1; shift 2 ;;
    --extra-args) EXTRA_ARGS="${2:?--extra-args needs a value}"; EXTRA_ARGS_SET=1; shift 2 ;;
    -h|--help)    usage 0 ;;
    *)            warn "unknown option: $1"; usage 1 ;;
  esac
done

validate_option_syntax

[[ $EUID -eq 0 ]] || die "must run as root (try: sudo $0 --domain ...)"

# ---- Load & reconcile recorded state --------------------------------------

CACHE_MB_EXPLICIT=$CACHE_MB_SET
if [[ -f "$STATE_FILE" ]]; then
  SAVED_DOMAIN=""; SAVED_HTTP_ONLY=0; SAVED_REPO_URL=""; SAVED_BRANCH=""
  SAVED_NETWORK=""; SAVED_LISTEN=""; SAVED_DATA_DIR=""; SAVED_CACHE_MB=""
  SAVED_CACHE_MB_SET=""; SAVED_EXTRA_ARGS=""
  # shellcheck disable=SC1090
  source "$STATE_FILE"

  if [[ -z "${SAVED_CACHE_MB_SET}" ]]; then
    LEGACY_STATE_UPGRADE=1
  fi

  if [[ $NETWORK_SET -eq 1 && -n "${SAVED_NETWORK}" && "${NETWORK}" != "${SAVED_NETWORK}" ]]; then
    die "existing deployment uses network '${SAVED_NETWORK}', refusing to switch to '${NETWORK}'. Wipe ${DATA_DIR} and remove ${STATE_FILE} to start fresh."
  fi

  [[ $DOMAIN_SET -eq 0 && $HTTP_SET -eq 0 && -n "${SAVED_DOMAIN}" ]] && DOMAIN="$SAVED_DOMAIN"
  [[ $HTTP_SET -eq 0 && $DOMAIN_SET -eq 0 && -n "${SAVED_HTTP_ONLY}" ]] && HTTP_ONLY="$SAVED_HTTP_ONLY"
  if [[ $REPO_SET -eq 0 && -n "${SAVED_REPO_URL}" ]]; then
    case "$SAVED_REPO_URL" in
      https://github.com/jzbz/data.firo.one|https://github.com/jzbz/data.firo.one.git)
        REPO_URL="https://github.com/jzbz/firodata-rs"
        ;;
      *)
        REPO_URL="$SAVED_REPO_URL"
        ;;
    esac
  fi
  [[ $BRANCH_SET -eq 0 && -n "${SAVED_BRANCH}" ]] && BRANCH="$SAVED_BRANCH"
  [[ $NETWORK_SET -eq 0 && -n "${SAVED_NETWORK}" ]] && NETWORK="$SAVED_NETWORK"
  [[ $LISTEN_SET -eq 0 && -n "${SAVED_LISTEN}" ]] && LISTEN="$SAVED_LISTEN"
  [[ $DATA_DIR_SET -eq 0 && -n "${SAVED_DATA_DIR}" ]] && DATA_DIR="$SAVED_DATA_DIR"
  if [[ $CACHE_MB_SET -eq 0 && -n "${SAVED_CACHE_MB}" ]]; then
    if [[ "${SAVED_CACHE_MB_SET}" == "1" ]] || [[ -z "${SAVED_CACHE_MB_SET}" && "${SAVED_CACHE_MB}" != "1024" ]]; then
      CACHE_MB="$SAVED_CACHE_MB"
      CACHE_MB_EXPLICIT=1
    fi
  fi
  [[ $EXTRA_ARGS_SET -eq 0 && -n "${SAVED_EXTRA_ARGS}" ]] && EXTRA_ARGS="$SAVED_EXTRA_ARGS"
fi

MEM_KB="$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null || echo 0)"
if [[ $CACHE_MB_EXPLICIT -eq 0 ]]; then
  CACHE_MB="$(default_cache_mb_for_mem_kb "${MEM_KB:-0}")"
fi

if [[ $HTTP_ONLY -eq 1 && $DOMAIN_SET -eq 1 ]]; then
  die "--domain and --http are mutually exclusive"
fi
if [[ $HTTP_ONLY -eq 0 && -z "$DOMAIN" ]]; then
  die "provide --domain <host>, or --http to serve plain HTTP for testing"
fi
validate_option_syntax

# ---- Architecture check ---------------------------------------------------

ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
  amd64)
    RUST_TARGET="x86_64-unknown-linux-gnu"
    RUSTUP_SHA256="$RUSTUP_SHA256_AMD64"
    ;;
  arm64)
    RUST_TARGET="aarch64-unknown-linux-gnu"
    RUSTUP_SHA256="$RUSTUP_SHA256_ARM64"
    ;;
  *)
    die "unsupported architecture: ${ARCH} (expected amd64 or arm64)"
    ;;
esac

# ---- 1. System packages & Caddy -------------------------------------------

log "Installing system dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates git gnupg build-essential pkg-config cmake >/dev/null
ok "base build tools installed"

if ! command -v caddy >/dev/null 2>&1; then
  log "Installing Caddy from official Cloudsmith apt repository"
  install -d -m 0755 /usr/share/keyrings
  caddy_key_tmp="$(mktemp)"
  curl --proto '=https' --tlsv1.2 -fsSL -o "$caddy_key_tmp" \
    'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    || { rm -f "$caddy_key_tmp"; die "failed downloading Caddy GPG key"; }
  (
    install_caddy_apt_repo_from_key \
      "$caddy_key_tmp" \
      "/usr/share/keyrings/caddy-stable-archive-keyring.gpg" \
      "/etc/apt/sources.list.d/caddy-stable.list" \
      "$CADDY_GPG_FINGERPRINT"
  ) || { rm -f "$caddy_key_tmp"; exit 1; }
  rm -f "$caddy_key_tmp"
  apt-get update -qq
  apt-get install -y -qq caddy >/dev/null
  ok "Caddy installed ($(caddy version | awk '{print $1}'))"
else
  ok "Caddy already installed ($(caddy version | awk '{print $1}'))"
fi

# ---- 2. Rust toolchain (root-owned under /opt/rust) -----------------------

export RUSTUP_HOME="${RUST_HOME}/rustup"
export CARGO_HOME="${RUST_HOME}/cargo"
export CARGO_TARGET_DIR="${RUST_HOME}/target"

if [[ ! -x "${CARGO_HOME}/bin/cargo" ]]; then
  log "Installing Rust toolchain (${RUST_TARGET}) via SHA-256 verified rustup-init"
  mkdir -p "$RUST_HOME"
  tmp="$(mktemp -d "${RUST_HOME}/.rustup-init.XXXXXX")"
  curl --proto '=https' --tlsv1.2 -fsSL -o "${tmp}/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${RUST_TARGET}/rustup-init"
  echo "${RUSTUP_SHA256}  ${tmp}/rustup-init" | sha256sum -c --quiet - \
    || { rm -rf "$tmp"; die "rustup-init ${RUSTUP_VERSION} failed SHA-256 verification"; }
  chmod +x "${tmp}/rustup-init"
  "${tmp}/rustup-init" -y --profile minimal --no-modify-path
  rm -rf "$tmp"
else
  log "Updating Rust toolchain"
  "${CARGO_HOME}/bin/rustup" update stable --no-self-update >/dev/null
fi
ok "Rust ready ($(${CARGO_HOME}/bin/rustc --version))"

# ---- 3. Fetch source & build release binary -------------------------------

log "Syncing source repository (${REPO_URL} @ ${BRANCH})"
if [[ -d "${SRC_DIR}/.git" ]]; then
  git -C "$SRC_DIR" remote set-url origin -- "$REPO_URL"
  git -C "$SRC_DIR" fetch --depth 1 origin -- "$BRANCH"
  git -C "$SRC_DIR" checkout -B "$BRANCH" FETCH_HEAD
  git -C "$SRC_DIR" reset --hard FETCH_HEAD
else
  rm -rf "$SRC_DIR"
  git clone --depth 1 --branch "$BRANCH" -- "$REPO_URL" "$SRC_DIR"
fi
REV="$(git -C "$SRC_DIR" rev-parse --short HEAD)"
ok "source at ${REV}"

if [[ "${MEM_KB:-0}" -lt 2097152 ]]; then
  export CARGO_BUILD_JOBS=1
  warn "Under 2 GB RAM: building single-threaded to avoid OOM"
elif [[ "${MEM_KB:-0}" -lt 12582912 ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firodata.service; then
  export CARGO_BUILD_JOBS=2
  log "Limiting Cargo build to 2 parallel jobs while firodata.service is active"
fi

log "Building firodata release binary"
(
  cd "$SRC_DIR"
  "${CARGO_HOME}/bin/cargo" build --release --locked
)

rm -f "${BIN}.new"
install -m 0755 -o root -g root "${CARGO_TARGET_DIR}/release/firodata" "${BIN}.new"
chown root:root "${BIN}.new"
chmod 0755 "${BIN}.new"
mv -f "${BIN}.new" "${BIN}"
ok "installed ${BIN} (commit ${REV})"

# ---- 4. Service user, state dir, and runtime environment ------------------

if id -u "$SERVICE_USER" >/dev/null 2>&1; then
  ok "service user '${SERVICE_USER}' exists"
else
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
  ok "created service user '${SERVICE_USER}'"
fi
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"

write_firodata_env_file "/etc/default/firodata" "1"

# Persist deploy choices for subsequent upgrades.
{
  printf 'SAVED_DOMAIN=%q\n' "$DOMAIN"
  printf 'SAVED_HTTP_ONLY=%q\n' "$HTTP_ONLY"
  printf 'SAVED_REPO_URL=%q\n' "$REPO_URL"
  printf 'SAVED_BRANCH=%q\n' "$BRANCH"
  printf 'SAVED_NETWORK=%q\n' "$NETWORK"
  printf 'SAVED_LISTEN=%q\n' "$LISTEN"
  printf 'SAVED_DATA_DIR=%q\n' "$DATA_DIR"
  printf 'SAVED_CACHE_MB=%q\n' "$CACHE_MB"
  printf 'SAVED_CACHE_MB_SET=%q\n' "$CACHE_MB_EXPLICIT"
  printf 'SAVED_EXTRA_ARGS=%q\n' "$EXTRA_ARGS"
} >"$STATE_FILE"
chmod 0600 "$STATE_FILE"

# ---- 5. Hardened systemd unit ---------------------------------------------

log "Installing systemd unit"
cat >/etc/systemd/system/firodata.service <<EOF
[Unit]
Description=firodata-rs — Pure-Rust Firo Block Explorer & Network Mapper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=/etc/default/firodata
ExecStart=${BIN} serve ${EXTRA_ARGS}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=180s
KillSignal=SIGINT

# Hardening
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable firodata.service >/dev/null 2>&1 || true
systemctl restart firodata.service

READY=0
for _ in $(seq 1 20); do
  HTTP_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://${LISTEN}/api/v1/status" 2>/dev/null || true)"
  if [[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "503" ]]; then
    READY=1
    break
  fi
  if ! systemctl is-active --quiet firodata.service; then
    break
  fi
  sleep 0.5
done

if [[ $READY -eq 1 ]]; then
  ok "firodata.service listening on ${LISTEN}"
elif systemctl is-active --quiet firodata.service; then
  warn "firodata.service is active, but http://${LISTEN}/api/v1/status did not respond within 10s"
else
  journalctl -u firodata.service -n 20 --no-pager >&2 || true
  die "firodata.service failed to start"
fi

# ---- 6. Caddy reverse proxy -----------------------------------------------

is_stock_caddyfile() {
  local pkg_md5 cur_md5
  pkg_md5="$(dpkg-query -W -f='${Conffiles}\n' caddy 2>/dev/null \
    | awk '$1 == "/etc/caddy/Caddyfile" {print $2; exit}')"
  [[ -n "$pkg_md5" ]] || return 1
  cur_md5="$(md5sum /etc/caddy/Caddyfile 2>/dev/null | awk '{print $1}')"
  [[ -n "$cur_md5" && "$cur_md5" == "$pkg_md5" ]]
}

SITE_ADDR="${DOMAIN}"
[[ $HTTP_ONLY -eq 1 ]] && SITE_ADDR=":80"

if [[ -f /etc/caddy/Caddyfile ]] \
  && ! has_managed_marker /etc/caddy/Caddyfile \
  && ! is_stock_caddyfile; then
  warn "/etc/caddy/Caddyfile was customized by hand; leaving it untouched"
else
  log "Configuring Caddy reverse proxy (${SITE_ADDR} -> ${LISTEN})"
  cat >/etc/caddy/Caddyfile <<EOF
${CADDY_MARKER}
${SITE_ADDR} {
	encode zstd gzip
	reverse_proxy ${LISTEN} {
		header_up -True-Client-IP
		header_up -X-Forwarded-For
		header_up X-Real-IP {remote_host}
	}

	header {
		-Server
	}
}
EOF
  caddy validate --config /etc/caddy/Caddyfile >/dev/null
  systemctl enable --now caddy.service >/dev/null 2>&1 || true
  systemctl reload caddy.service
  ok "Caddy serving ${SITE_ADDR}"
fi

echo
log "Deployment complete (${REV})"
echo "    Status: sudo systemctl status firodata"
echo "    Logs:   sudo journalctl -u firodata -f"
echo "    Health: curl -sS http://${LISTEN}/api/v1/status"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
