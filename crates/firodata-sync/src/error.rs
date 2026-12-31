//! Error types for `firodata-sync`.

use thiserror::Error;

/// Errors returned by the P2P sync engine.
#[derive(Debug, Error)]
pub enum SyncError {
    /// Embedded database error.
    #[error("database error: {0}")]
    Db(#[from] firodata_db::DbError),
    /// Host I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Firo P2P wire or socket error.
    #[error("P2P error: {0}")]
    P2p(#[from] firo_rs::p2p::P2pError),
    /// FiroPoW proof-of-work verification failure.
    #[error("FiroPoW error: {0}")]
    Pow(#[from] firo_rs::pow::PowError),
    /// Firo Evolution / LLMQ verification failure.
    #[error("Evo error: {0}")]
    Evo(#[from] firo_rs::evo::EvoError),
    /// Checkpoint mismatch on a received header.
    #[error("checkpoint mismatch at height {height}: expected {expected}, got {got}")]
    CheckpointMismatch {
        /// Checkpoint block height.
        height: u32,
        /// Expected canonical block hash.
        expected: firo_rs::BlockHash,
        /// Received block hash.
        got: firo_rs::BlockHash,
    },
    /// Invalid block merkle root or CVE-2012-2459 mutation detected.
    #[error("invalid merkle root at height {height}")]
    InvalidMerkleRoot {
        /// Offending block height.
        height: u32,
    },
    /// No reachable synced P2P peers available.
    #[error("no reachable P2P peers available")]
    NoPeers,
    /// Protocol or sync invariant failure.
    #[error("sync protocol error: {0}")]
    Protocol(String),
    /// Sync cancelled by graceful shutdown signal.
    #[error("sync interrupted by shutdown")]
    Shutdown,
}

/// Convenience result alias for `firodata-sync`.
pub type Result<T> = std::result::Result<T, SyncError>;
