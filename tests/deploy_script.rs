use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "firodata-deploy-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deploy_sh_validates_cache_mb_upgrades_legacy_env_and_preserves_hand_edited_env() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("deploy.sh");

    // 1. Non-numeric `--cache-mb` must be rejected by option validation.
    let bad_cache = Command::new("bash")
        .arg(&script)
        .args(["--http", "--cache-mb", "2G"])
        .output()
        .unwrap();
    assert!(!bad_cache.status.success());
    let stderr = String::from_utf8_lossy(&bad_cache.stderr);
    assert!(
        stderr.contains("invalid --cache-mb"),
        "expected invalid --cache-mb validation failure, got: {stderr}"
    );

    // 2. Embedded newlines in `--extra-args` must be rejected before writing unit files.
    let bad_newline = Command::new("bash")
        .arg(&script)
        .args(["--http", "--extra-args", "--no-tor\nExecStart=/bin/false"])
        .output()
        .unwrap();
    assert!(!bad_newline.status.success());
    let nl_err = String::from_utf8_lossy(&bad_newline.stderr);
    assert!(
        nl_err.contains("newline") || nl_err.contains("control"),
        "expected newline/control validation error, got: {nl_err}"
    );

    // 2b. Non-HTTPS `--repo` schemes/options and unsafe `--branch` names must be rejected.
    for bad_repo in [
        "ext::sh -c id",
        "file:///tmp/repo",
        "--upload-pack=sh -c id",
    ] {
        let out = Command::new("bash")
            .arg(&script)
            .args(["--http", "--repo", bad_repo])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "deploy.sh must reject unsafe --repo '{bad_repo}'"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("invalid --repo"),
            "expected invalid --repo error for '{bad_repo}', got: {err}"
        );
    }
    for bad_branch in ["-evil", "main..other", "bad branch"] {
        let out = Command::new("bash")
            .arg(&script)
            .args(["--http", "--branch", bad_branch])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "deploy.sh must reject unsafe --branch '{bad_branch}'"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("invalid --branch"),
            "expected invalid --branch error for '{bad_branch}', got: {err}"
        );
    }

    // 3. `write_firodata_env_file` writes managed marker + mimalloc tuning on fresh install,
    //    upgrades pre-marker stock `/etc/default/firodata` cleanly, updates managed files,
    //    and preserves hand-edited files whose marker was removed.
    let guard = TempDirGuard::new("env");
    let env_file = guard.0.join("firodata.env");
    let harness = format!(
        r#"set -euo pipefail
source "{script}"
NETWORK="main"
DATA_DIR="/var/lib/firodata"
CACHE_MB="1024"
LISTEN="127.0.0.1:7777"
NETWORK_SET=0; DATA_DIR_SET=0; CACHE_MB_SET=0; LISTEN_SET=0
LEGACY_STATE_UPGRADE=0
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^FIRODATA_TRUST_PROXY=true$' "{env}"
grep -q '^MIMALLOC_ALLOW_THP=0$' "{env}"

# Non-loopback --listen disables FIRODATA_TRUST_PROXY automatically; IPv6 loopback keeps it true
LISTEN="0.0.0.0:7777"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_TRUST_PROXY=false$' "{env}"
LISTEN="[::1]:7777"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_TRUST_PROXY=true$' "{env}"
LISTEN="127.0.0.1:7777"

# Managed file updates cleanly on upgrade
CACHE_MB="2048"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_CACHE_MB=2048$' "{env}"

# Pre-rename managed marker (`# Managed by data.firo.one deploy.sh`) upgrades cleanly
cat >"{env}" <<'PRE_RENAME'
# Managed by data.firo.one deploy.sh
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=1024
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
RUST_LOG=info
PRE_RENAME
CACHE_MB="1536"
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^FIRODATA_CACHE_MB=1536$' "{env}"

# Legacy pre-marker stock /etc/default/firodata upgrades cleanly when LEGACY_STATE_UPGRADE=1
cat >"{env}" <<'LEGACY_STOCK'
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=1024
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
RUST_LOG=info
LEGACY_STOCK
SAVED_NETWORK="main"
SAVED_DATA_DIR="/var/lib/firodata"
SAVED_CACHE_MB="1024"
SAVED_LISTEN="127.0.0.1:7777"
LEGACY_STATE_UPGRADE=1
CACHE_MB="991"
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^FIRODATA_CACHE_MB=991$' "{env}"
grep -q '^MIMALLOC_ALLOW_THP=0$' "{env}"

# Operator removes managed marker and adds FIRODATA_NO_TOR=true -> preserved untouched
LEGACY_STATE_UPGRADE=0
cat >"{env}" <<'CUSTOM'
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=2048
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
FIRODATA_NO_TOR=true
RUST_LOG=info
CUSTOM

CACHE_MB="1024"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_NO_TOR=true$' "{env}"
grep -q '^FIRODATA_CACHE_MB=2048$' "{env}"
"#,
        script = script.display(),
        env = env_file.display(),
    );
    let out = Command::new("bash")
        .args(["-c", &harness])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "env preservation harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Systemd unit must allow enough stop timeout for an in-flight redb batch commit.
    let script_body = fs::read_to_string(&script).unwrap();
    assert!(
        script_body.contains("TimeoutStopSec=180s"),
        "deploy.sh must configure TimeoutStopSec=180s"
    );
    assert!(
        !script_body.contains("TimeoutStopSec=30s"),
        "deploy.sh must not keep the legacy 30s TimeoutStopSec"
    );
    assert!(
        !script_body.contains("header @assets Cache-Control"),
        "deploy.sh Caddyfile must not override firodata-web Cache-Control on /public/*"
    );
}

#[test]
fn deploy_sh_auto_sizes_default_cache_mb_from_ram() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("deploy.sh");

    let harness = format!(
        r#"set -euo pipefail
source "{}"
assert_eq() {{
  local got="$1" expected="$2"
  if [[ "$got" != "$expected" ]]; then
    printf 'expected %s, got %s\n' "$expected" "$got" >&2
    exit 1
  fi
}}
assert_eq "$(default_cache_mb_for_mem_kb "")" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 0)" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 262144)" "128"
assert_eq "$(default_cache_mb_for_mem_kb 1048576)" "128"
assert_eq "$(default_cache_mb_for_mem_kb 2097152)" "256"
assert_eq "$(default_cache_mb_for_mem_kb 4194304)" "512"
assert_eq "$(default_cache_mb_for_mem_kb 8118272)" "991"
assert_eq "$(default_cache_mb_for_mem_kb 8388608)" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 16777216)" "2048"
assert_eq "$(default_cache_mb_for_mem_kb 33554432)" "4096"
assert_eq "$(default_cache_mb_for_mem_kb 67108864)" "8192"
"#,
        script.display()
    );
    let out = Command::new("bash")
        .args(["-c", &harness])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "auto-size cache_mb harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_synthetic_v4_ed25519_pubkey(seed_byte: u8) -> Vec<u8> {
    let oid = [0x09u8, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
    let mut body = Vec::with_capacity(51);
    body.extend_from_slice(&[0x04, 0x65, 0x00, 0x00, 0x00, 22]);
    body.extend_from_slice(&oid);
    body.extend_from_slice(&[0x01, 0x07, 0x40]);
    body.extend_from_slice(&[seed_byte; 32]);

    let uid = b"Test Key <test@example.org>";
    let mut pkt = Vec::with_capacity(2 + body.len() + 2 + uid.len());
    pkt.push(0x98);
    pkt.push(body.len() as u8);
    pkt.extend_from_slice(&body);
    pkt.push(0xb4);
    pkt.push(uid.len() as u8);
    pkt.extend_from_slice(uid);
    pkt
}

#[test]
fn deploy_sh_verifies_caddy_gpg_fingerprint_and_writes_static_apt_source() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("deploy.sh");
    let script_body = fs::read_to_string(&script).unwrap();

    // 1. `deploy.sh` must pin Caddy's official Cloudsmith APT GPG fingerprint and must not curl
    //    unauthenticated remote `debian.deb.txt` directly into `/etc/apt/sources.list.d/`.
    assert!(
        script_body.contains("65760C51EDEA2017CEA2CA15155B6D79CA56EA34"),
        "deploy.sh must pin Caddy official Cloudsmith APT GPG fingerprint"
    );
    assert!(
        !script_body.contains("debian.deb.txt"),
        "deploy.sh must write static signed-by APT source locally instead of curling debian.deb.txt"
    );

    // 2. Exercise `install_caddy_apt_repo_from_key` against a rogue key, a matching key, and a
    //    two-key smuggle bundle (`matching + rogue`) in an isolated temp directory.
    let guard = TempDirGuard::new("caddy-gpg");
    let key_a_path = guard.0.join("key-a.gpg");
    let key_b_path = guard.0.join("key-b.gpg");
    let bundle_path = guard.0.join("bundle.gpg");
    let key_a = build_synthetic_v4_ed25519_pubkey(0x22);
    // SHA-1(0x99 || 0x0033 || body(seed=0x22)) per RFC 4880 section 12.2:
    let key_a_fpr = "D2319C28AEEFBEC272C47C2955FBB7C1B672B877";
    let key_b = build_synthetic_v4_ed25519_pubkey(0x77);
    let mut bundle = key_a.clone();
    bundle.extend_from_slice(&key_b);
    fs::write(&key_a_path, &key_a).unwrap();
    fs::write(&key_b_path, &key_b).unwrap();
    fs::write(&bundle_path, &bundle).unwrap();

    let keyring_out = guard.0.join("caddy-keyring.gpg");
    let list_out = guard.0.join("caddy-stable.list");

    let harness = format!(
        r#"set -euo pipefail
source "{script}"

# Rogue key (key_b != CADDY_GPG_FINGERPRINT) must fail without writing keyring or list.
if ( install_caddy_apt_repo_from_key "{key_b}" "{keyring}" "{list}" ); then
  echo "expected rogue GPG key to fail fingerprint verification" >&2
  exit 1
fi
[[ ! -e "{keyring}" ]]
[[ ! -e "{list}" ]]

# Multi-key bundle (matching key_a + appended rogue key_b) must also fail.
if ( install_caddy_apt_repo_from_key "{bundle}" "{keyring}" "{list}" "{key_a_fpr}" ); then
  echo "expected multi-key bundle to fail single-key verification" >&2
  exit 1
fi
[[ ! -e "{keyring}" ]]
[[ ! -e "{list}" ]]

# Matching single key succeeds and writes keyring + static signed-by APT source line.
install_caddy_apt_repo_from_key "{key_a}" "{keyring}" "{list}" "{key_a_fpr}"
[[ -s "{keyring}" ]]
grep -qxF "deb [signed-by={keyring}] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" "{list}"
"#,
        script = script.display(),
        key_a = key_a_path.display(),
        key_b = key_b_path.display(),
        bundle = bundle_path.display(),
        keyring = keyring_out.display(),
        list = list_out.display(),
        key_a_fpr = key_a_fpr,
    );

    let out = Command::new("bash")
        .args(["-c", &harness])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "Caddy GPG fingerprint verification harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
