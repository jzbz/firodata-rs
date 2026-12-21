//! `crawler.redb` store: persisted P2P nodes and IP geolocation cache.
//!
//! Kept in a separate `redb` file from `chain.redb` so network-map crawl cycles
//! never contend with the block indexer's write lock.

use std::fs;
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::error::Result;
use crate::types::{CrawledNode, GeoRecord};

const NODES: TableDefinition<&str, &[u8]> = TableDefinition::new("nodes");
const GEO_CACHE: TableDefinition<&str, &[u8]> = TableDefinition::new("geo_cache");

/// Cap `crawler.redb`'s page cache at 8 MiB instead of `redb`'s 1 GiB default so
/// network-map persistence stays lightweight alongside `chain.redb`.
const CRAWLER_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Embedded `redb` store for the P2P network crawler and geolocation cache.
pub struct CrawlerStore {
    db: Database,
}

impl CrawlerStore {
    /// Opens or creates `crawler.redb` inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let db_path = dir.join("crawler.redb");
        let (db, _) =
            crate::open_redb_with_repair_log(&db_path, "crawler.redb", CRAWLER_CACHE_BYTES, false)?;

        let txn = db.begin_write()?;
        {
            let _ = txn.open_table(NODES)?;
            let _ = txn.open_table(GEO_CACHE)?;
        }
        txn.commit()?;

        Ok(Self { db })
    }

    /// Loads all persisted [`CrawledNode`] records on startup.
    pub fn load_nodes(&self) -> Result<Vec<CrawledNode>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(NODES)?;
        let mut out = Vec::new();
        for item in tbl.iter()? {
            let (_, v) = item?;
            out.push(postcard::from_bytes(v.value())?);
        }
        Ok(out)
    }

    /// Replaces the persisted node table with `nodes` in a single atomic transaction.
    pub fn save_nodes(&self, nodes: &[CrawledNode]) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(NODES)?;
            while tbl.pop_first()?.is_some() {}
            let mut scratch = Vec::with_capacity(256);
            for node in nodes {
                scratch.clear();
                scratch = postcard::to_extend(node, scratch)?;
                tbl.insert(node.key.as_str(), scratch.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Looks up a cached [`GeoRecord`] by IP string.
    pub fn get_geo(&self, ip: &str) -> Result<Option<GeoRecord>> {
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(GEO_CACHE)?;
        tbl.get(ip)?
            .map(|v| Ok(postcard::from_bytes(v.value())?))
            .transpose()
    }

    /// Upserts a batch of `(ip, GeoRecord)` entries into `geo_cache`.
    pub fn put_geo_batch(&self, entries: &[(String, GeoRecord)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(GEO_CACHE)?;
            let mut scratch = Vec::with_capacity(128);
            for (ip, rec) in entries {
                scratch.clear();
                scratch = postcard::to_extend(rec, scratch)?;
                tbl.insert(ip.as_str(), scratch.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }
}
