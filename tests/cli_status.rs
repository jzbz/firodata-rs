use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use firo_rs::{Block, Network};
use firodata_db::ChainStore;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "firodata-cli-test-{tag}-{}-{nanos}",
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
fn status_subcommand_does_not_create_databases_on_missing_or_sync_only_dir() {
    let bin = env!("CARGO_BIN_EXE_firodata");
    let guard = TempDirGuard::new("status");

    // 1. Missing directory: `firodata status` must fail and create zero directories or `.redb` files.
    let missing = guard.0.join("nonexistent-data-dir");
    let out_missing = Command::new(bin)
        .args(["--data-dir", missing.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(
        !out_missing.status.success(),
        "status on missing --data-dir must exit non-zero"
    );
    assert!(
        !missing.exists(),
        "status on missing --data-dir must not create {}",
        missing.display()
    );

    // 2. Sync-only directory (`chain.redb` exists, `crawler.redb` absent): `status` must succeed
    //    without creating an empty `crawler.redb` file as a side effect.
    let sync_only = guard.0.join("sync-only");
    {
        let store = ChainStore::open(&sync_only, Network::Regtest, 8 * 1024 * 1024).unwrap();
        let genesis = Block::genesis(Network::Regtest);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
    }
    assert!(!sync_only.join("crawler.redb").exists());
    let orphan_seg = sync_only.join("blocks").join("blk00001.dat");
    fs::write(&orphan_seg, b"orphan-segment-must-stay-untouched").unwrap();

    let out_sync = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            sync_only.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        out_sync.status.success(),
        "status on initialized sync-only dir failed: {}",
        String::from_utf8_lossy(&out_sync.stderr)
    );
    assert!(
        !sync_only.join("crawler.redb").exists(),
        "status must not create crawler.redb when absent"
    );
    assert!(
        orphan_seg.exists(),
        "read-only status must not truncate or remove orphan block segments"
    );
}

#[test]
fn rollback_subcommand_handles_missing_dir_noop_and_valid_rollback() {
    let bin = env!("CARGO_BIN_EXE_firodata");
    let guard = TempDirGuard::new("rollback");

    // 1. Missing directory: `firodata rollback` must fail without creating directories or `.redb`.
    let missing = guard.0.join("nonexistent-rollback-dir");
    let out_missing = Command::new(bin)
        .args([
            "--data-dir",
            missing.to_str().unwrap(),
            "rollback",
            "--to-height",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        !out_missing.status.success(),
        "rollback on missing --data-dir must exit non-zero"
    );
    assert!(
        !missing.exists(),
        "rollback on missing --data-dir must not create {}",
        missing.display()
    );

    // 2. Initialized Regtest store with genesis + height 1 -> roll back to height 0.
    let db_dir = guard.0.join("regtest-rollback");
    {
        let store = ChainStore::open(&db_dir, Network::Regtest, 8 * 1024 * 1024).unwrap();
        let genesis = Block::genesis(Network::Regtest);
        let mut blk1 = genesis.clone();
        blk1.header.prev_blockhash = genesis.block_hash();
        blk1.header.time = genesis.header.time + 60;
        blk1.transactions.clear();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
    }

    let out_rb = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "rollback",
            "--to-height",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        out_rb.status.success(),
        "rollback to height 0 failed: {}",
        String::from_utf8_lossy(&out_rb.stderr)
    );
    assert!(
        !db_dir.join("crawler.redb").exists(),
        "rollback must not create crawler.redb"
    );

    let out_status = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(out_status.status.success());
    let stdout = String::from_utf8_lossy(&out_status.stdout);
    assert!(
        stdout.contains("indexed:        0 ("),
        "expected indexed height 0 after rollback, got:\n{stdout}"
    );

    // 3. Target height >= current tip is a clean no-op.
    let out_noop = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            db_dir.to_str().unwrap(),
            "rollback",
            "--to-height",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out_noop.status.success(),
        "no-op rollback failed: {}",
        String::from_utf8_lossy(&out_noop.stderr)
    );
}

#[test]
fn crawl_subcommand_does_not_create_chain_db_and_tolerates_locked_chain_db() {
    let bin = env!("CARGO_BIN_EXE_firodata");
    let guard = TempDirGuard::new("crawl");

    // 1. Standalone crawl-only directory: `firodata crawl --once` must not create `chain.redb`
    //    or `blocks/`.
    let crawl_only = guard.0.join("crawl-only");
    let out_crawl = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            crawl_only.to_str().unwrap(),
            "crawl",
            "--once",
            "--no-tor",
            "--skip-geo",
        ])
        .output()
        .unwrap();
    assert!(
        out_crawl.status.success(),
        "standalone crawl failed: {}",
        String::from_utf8_lossy(&out_crawl.stderr)
    );
    assert!(
        crawl_only.join("crawler.redb").is_file(),
        "crawl must initialize crawler.redb"
    );
    assert!(
        !crawl_only.join("chain.redb").exists(),
        "crawl must not create chain.redb in a crawl-only directory"
    );
    assert!(
        !crawl_only.join("blocks").exists(),
        "crawl must not create blocks/ in a crawl-only directory"
    );

    // 2. When `chain.redb` is already exclusively locked by another process, `firodata crawl`
    //    must warn and still succeed without masternode cross-referencing.
    let locked_dir = guard.0.join("locked-chain");
    let _held_store = ChainStore::open(&locked_dir, Network::Regtest, 8 * 1024 * 1024).unwrap();
    let out_locked = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            locked_dir.to_str().unwrap(),
            "crawl",
            "--once",
            "--no-tor",
            "--skip-geo",
        ])
        .output()
        .unwrap();
    assert!(
        out_locked.status.success(),
        "crawl must succeed even when chain.redb is locked: {}",
        String::from_utf8_lossy(&out_locked.stderr)
    );
}

#[cfg(unix)]
#[test]
fn serve_exits_zero_on_sigint_with_active_crawler_and_keepalive_http() {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use rustix::process::{Pid, Signal, kill_process};

    let bin = env!("CARGO_BIN_EXE_firodata");
    let guard = TempDirGuard::new("serve-sigint");
    let data_dir = guard.0.join("state");

    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listen_addr = format!("127.0.0.1:{port}");

    let child = Command::new(bin)
        .args([
            "--network",
            "regtest",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "serve",
            "--listen",
            &listen_addr,
            "--no-sync",
            "--no-tor",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut keepalive = loop {
        if let Ok(stream) = TcpStream::connect(&listen_addr) {
            break stream;
        }
        assert!(
            Instant::now() < deadline,
            "firodata serve failed to start listening on {listen_addr}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    keepalive
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    keepalive
        .write_all(
            b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        )
        .unwrap();
    let mut resp_buf = [0u8; 512];
    let n = keepalive.read(&mut resp_buf).unwrap();
    assert!(n > 0, "expected HTTP response from /api/v1/status");

    std::thread::sleep(Duration::from_millis(100));

    let pid = Pid::from_raw(child.id() as i32).expect("valid child pid");
    kill_process(pid, Signal::INT).unwrap();

    std::thread::sleep(Duration::from_millis(150));
    drop(keepalive);

    let out = child.wait_with_output().unwrap();
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "firodata serve must exit 0 on SIGINT (got {:?}):\n{combined}",
        out.status.code()
    );
    assert!(
        !combined.contains("exited unexpectedly"),
        "clean SIGINT shutdown must not log unexpected background task exit:\n{combined}"
    );
    assert!(
        combined.contains("databases flushed and closed cleanly"),
        "expected clean database close log:\n{combined}"
    );
}
