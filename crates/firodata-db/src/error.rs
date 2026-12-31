//! Error types for `firodata-db`.

use thiserror::Error;

/// Errors returned by embedded `redb` and block-blob storage operations.
#[derive(Debug, Error)]
pub enum DbError {
    /// Underlying `redb` database error.
    #[error("redb database error: {0}")]
    Redb(#[from] Box<redb::Error>),
    /// `redb` storage error.
    #[error("redb storage error: {0}")]
    Storage(#[from] redb::StorageError),
    /// `redb` table error.
    #[error("redb table error: {0}")]
    Table(#[from] redb::TableError),
    /// `redb` transaction error.
    #[error("redb transaction error: {0}")]
    Transaction(#[from] Box<redb::TransactionError>),
    /// `redb` commit error.
    #[error("redb commit error: {0}")]
    Commit(#[from] Box<redb::CommitError>),
    /// `redb` compaction error.
    #[error("redb compaction error: {0}")]
    Compaction(#[from] redb::CompactionError),
    /// Filesystem I/O error (block segment files or directories).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Binary codec serialization/deserialization failure (`postcard`).
    #[error("codec error: {0}")]
    Codec(#[from] postcard::Error),
    /// LZ4 decompression failure on a block blob.
    #[error("LZ4 decompression error: {0}")]
    Lz4(#[from] lz4_flex::block::DecompressError),
    /// Firo consensus decoding error.
    #[error("Firo consensus decode error: {0}")]
    FiroEncode(#[from] firo_rs::primitives::EncodeError),
    /// Structural/invariant violation (e.g. non-contiguous height or missing undo record).
    #[error("database invariant violation: {0}")]
    Invariant(String),
}

impl From<redb::DatabaseError> for DbError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Redb(Box::new(err.into()))
    }
}

impl From<redb::TransactionError> for DbError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Transaction(Box::new(err))
    }
}

impl From<redb::CommitError> for DbError {
    fn from(err: redb::CommitError) -> Self {
        Self::Commit(Box::new(err))
    }
}

impl From<redb::SetDurabilityError> for DbError {
    fn from(err: redb::SetDurabilityError) -> Self {
        Self::Redb(Box::new(err.into()))
    }
}

/// Convenience result alias for `firodata-db`.
pub type Result<T> = std::result::Result<T, DbError>;
