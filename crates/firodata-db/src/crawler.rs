//! `crawler.redb` store: persisted P2P nodes and IP geolocation cache.
//!
//! Kept in a separate `redb` file from `chain.redb` so network-map crawl cycles
//! never contend with the block indexer's write lock.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use redb::{
    Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    TableDefinition,
};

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

    /// Returns the number of persisted nodes in `data_dir/crawler.redb` strictly read-only
    /// without creating files or acquiring write locks. Returns `Ok(0)` if absent.
    pub fn node_count_read_only(data_dir: impl AsRef<Path>) -> Result<usize> {
        let db_path = data_dir.as_ref().join("crawler.redb");
        if !db_path.is_file() {
            return Ok(0);
        }
        let db = ReadOnlyDatabase::open(&db_path)?;
        let txn = db.begin_read()?;
        let Ok(tbl) = txn.open_table(NODES) else {
            return Ok(0);
        };
        Ok(usize::try_from(tbl.len()?).unwrap_or(usize::MAX))
    }

    /// Reconciles the persisted node table with `nodes` in a single atomic transaction,
    /// removing only absent keys and skipping writes for unchanged records.
    pub fn save_nodes(&self, nodes: &[CrawledNode]) -> Result<()> {
        let incoming_keys: HashSet<&str> = nodes.iter().map(|n| n.key.as_str()).collect();
        let txn = self.db.begin_write()?;
        {
            let mut tbl = txn.open_table(NODES)?;
            let mut stale = Vec::new();
            for item in tbl.iter()? {
                let (k, _) = item?;
                let key = k.value();
                if !incoming_keys.contains(key) {
                    stale.push(key.to_owned());
                }
            }
            for key in &stale {
                let _ = tbl.remove(key.as_str())?;
            }
            let mut scratch = Vec::with_capacity(256);
            for node in nodes {
                scratch.clear();
                scratch = postcard::to_extend(node, scratch)?;
                let unchanged = tbl
                    .get(node.key.as_str())?
                    .is_some_and(|existing| existing.value() == scratch.as_slice());
                if !unchanged {
                    tbl.insert(node.key.as_str(), scratch.as_slice())?;
                }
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

    /// Looks up cached [`GeoRecord`] entries for `ips` within a single read transaction.
    pub fn get_geo_batch(&self, ips: &[&str]) -> Result<HashMap<String, GeoRecord>> {
        if ips.is_empty() {
            return Ok(HashMap::new());
        }
        let txn = self.db.begin_read()?;
        let tbl = txn.open_table(GEO_CACHE)?;
        let mut out = HashMap::with_capacity(ips.len().min(4_096));
        for &ip in ips {
            if out.contains_key(ip) {
                continue;
            }
            if let Some(v) = tbl.get(ip)? {
                out.insert(ip.to_owned(), postcard::from_bytes(v.value())?);
            }
        }
        Ok(out)
    }

    /// Prunes `geo_cache` entries with `fetched_at < cutoff_ts` and, if still above
    /// `max_entries`, evicts the oldest remaining entries by `fetched_at`.
    pub fn prune_geo_older_than(&self, cutoff_ts: u64, max_entries: usize) -> Result<usize> {
        let mut expired = Vec::new();
        let mut surviving = Vec::new();
        {
            let txn = self.db.begin_read()?;
            let tbl = txn.open_table(GEO_CACHE)?;
            for item in tbl.iter()? {
                let (k, v) = item?;
                match postcard::from_bytes::<GeoRecord>(v.value()) {
                    Ok(rec) if rec.fetched_at >= cutoff_ts => {
                        surviving.push((rec.fetched_at, k.value().to_owned()));
                    }
                    _ => expired.push(k.value().to_owned()),
                }
            }
        }

        if surviving.len() > max_entries {
            let overflow = surviving.len() - max_entries;
            surviving.select_nth_unstable_by_key(overflow, |&(ts, _)| ts);
            for (_, key) in surviving.drain(..overflow) {
                expired.push(key);
            }
        }
        if expired.is_empty() {
            return Ok(0);
        }

        let txn = self.db.begin_write()?;
        let mut removed = 0usize;
        {
            let mut tbl = txn.open_table(GEO_CACHE)?;
            for key in &expired {
                if tbl.remove(key.as_str())?.is_some() {
                    removed += 1;
                }
            }
        }
        txn.commit()?;
        Ok(removed)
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
