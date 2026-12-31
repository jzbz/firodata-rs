//! Embedded pure-Rust Tor client (`arti-client`) for probing `.onion` peers
//! without an external `tor` daemon.

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arti_client::TorClient;
use arti_client::config::TorClientConfigBuilder;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tor_rtcompat::PreferredRuntime;
use tracing::{info, warn};

#[derive(Clone)]
enum ArtiState {
    Idle,
    Bootstrapping,
    Ready(Arc<TorClient<PreferredRuntime>>),
    Failed(String),
}

struct ArtiInner {
    base_dir: PathBuf,
    config: arti_client::TorClientConfig,
    state_tx: watch::Sender<ArtiState>,
    state_rx: watch::Receiver<ArtiState>,
}

/// Asynchronous, lazily-bootstrapped embedded Arti Tor client.
///
/// Bootstrapping runs in the background so HTTP serving and clearnet crawling
/// start immediately. If bootstrap fails transiently, the next crawl cycle
/// retries automatically.
#[derive(Clone)]
pub struct ArtiDialer {
    inner: Arc<ArtiInner>,
}

impl ArtiDialer {
    /// Prepares private state/cache directories under `base_dir` and validates
    /// the Arti client configuration without blocking on network bootstrap.
    pub fn new(base_dir: PathBuf) -> Result<Self, String> {
        // Ensure a default rustls CryptoProvider is installed so tor-rtcompat
        // does not warn or fall back when creating its TLS runtime.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let state_dir = base_dir.join("state");
        let cache_dir = base_dir.join("cache");
        create_private_dir(&base_dir)?;
        create_private_dir(&state_dir)?;
        create_private_dir(&cache_dir)?;

        let config = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir)
            .build()
            .map_err(|e| format!("failed building Arti TorClientConfig: {e}"))?;

        let (state_tx, state_rx) = watch::channel(ArtiState::Idle);
        Ok(Self {
            inner: Arc::new(ArtiInner {
                base_dir,
                config,
                state_tx,
                state_rx,
            }),
        })
    }

    /// Triggers background Tor bootstrap if not already running or ready.
    ///
    /// Must be called from within a Tokio runtime.
    pub fn ensure_bootstrapping(&self) {
        let should_spawn = self.inner.state_tx.send_if_modified(|state| {
            if matches!(state, ArtiState::Idle | ArtiState::Failed(_)) {
                *state = ArtiState::Bootstrapping;
                true
            } else {
                false
            }
        });
        if !should_spawn {
            return;
        }

        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            info!(
                "bootstrapping embedded Arti Tor client in {}",
                inner.base_dir.display()
            );
            match TorClient::create_bootstrapped(inner.config.clone()).await {
                Ok(client) => {
                    info!("embedded Arti Tor client ready for .onion probing");
                    let _ = inner.state_tx.send(ArtiState::Ready(client));
                }
                Err(e) => {
                    warn!("embedded Arti Tor bootstrap failed (will retry next crawl cycle): {e}");
                    let _ = inner.state_tx.send(ArtiState::Failed(e.to_string()));
                }
            }
        });
    }

    /// Connects to `(host, port)` over Tor and bridges the stream to a local
    /// loopback [`TcpStream`] compatible with `firo_rs::p2p::PeerConnection`.
    pub async fn connect(&self, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
        self.ensure_bootstrapping();
        tokio::time::timeout(timeout, async move {
            let mut rx = self.inner.state_rx.clone();
            let state = rx
                .wait_for(|s| !matches!(s, ArtiState::Idle | ArtiState::Bootstrapping))
                .await
                .map_err(|_| io::Error::other("Arti state channel closed"))?
                .clone();

            let client = match state {
                ArtiState::Ready(c) => c,
                ArtiState::Failed(msg) => {
                    return Err(io::Error::other(format!("Arti bootstrap failed: {msg}")));
                }
                ArtiState::Idle | ArtiState::Bootstrapping => {
                    return Err(io::Error::other("Arti client not ready"));
                }
            };

            let tor_stream = client
                .connect((host, port))
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;

            bridge_to_tcp_stream(tor_stream).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Arti Tor connect timed out"))?
    }
}

/// Creates `path` (and missing parents) and restricts `path` to `0700` on Unix
/// so Arti's `fs-mistrust` permission checks pass cleanly.
fn create_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("failed creating Arti directory {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed setting 0700 permissions on Arti directory {}: {e}",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// Bridges any Tokio `AsyncRead + AsyncWrite` stream onto an ephemeral loopback
/// TCP connection so callers expecting a concrete [`TcpStream`] can drive it.
async fn bridge_to_tcp_stream<S>(mut stream: S) -> io::Result<TcpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (client_res, server_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = client_res?;
    let (mut server, peer_addr) = server_res?;
    if peer_addr != client.local_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected loopback bridge peer",
        ));
    }
    drop(listener);

    tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut server, &mut stream).await;
    });
    Ok(client)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn dialer_new_creates_private_state_and_cache_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("arti");
        let _dialer = ArtiDialer::new(base.clone()).expect("ArtiDialer::new should succeed");
        assert!(base.join("state").is_dir());
        assert!(base.join("cache").is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&base, &base.join("state"), &base.join("cache")] {
                let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700, "expected 0700 on {}", dir.display());
            }
        }
    }

    #[tokio::test]
    async fn bridge_forwards_bidirectional_bytes() {
        let (remote, mut local) = tokio::io::duplex(256);
        let mut bridged = bridge_to_tcp_stream(remote).await.unwrap();

        bridged.write_all(b"hello-tor").await.unwrap();
        let mut buf = [0u8; 9];
        local.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-tor");

        local.write_all(b"pong-firo").await.unwrap();
        bridged.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong-firo");
    }
}
