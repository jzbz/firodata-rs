//! Append-only LZ4-compressed flat block segment store (`blocks/blkNNNNN.dat`).
//!
//! Keeping raw serialized blocks outside `chain.redb` avoids copy-on-write page
//! bloat during IBD and keeps the indexed B-trees hot in RAM while still
//! providing sub-millisecond random access to any historical block or tx.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
#[cfg(not(unix))]
use std::io::Read;
use std::io::{Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use firo_rs::primitives::encoding::Encodable;
use firo_rs::{Block, Network};

use crate::error::{DbError, Result};
use crate::types::BlockBlobPtr;

/// Target maximum byte size per segment file (128 MiB).
const MAX_SEGMENT_BYTES: u64 = 128 * 1024 * 1024;

/// Framing codec tag for uncompressed bytes.
const CODEC_RAW: u8 = 0;

/// Framing codec tag for LZ4 block compression.
const CODEC_LZ4: u8 = 1;

/// 5-byte on-disk record header: `[codec: u8, payload_len: u32 LE]`.
const RECORD_HEADER_BYTES: usize = 5;

/// Returns the exact byte offset immediately following the stored record at `ptr`.
#[inline]
pub(crate) fn record_end_offset(ptr: BlockBlobPtr) -> u64 {
    ptr.offset
        .saturating_add(RECORD_HEADER_BYTES as u64)
        .saturating_add(u64::from(ptr.compressed_len))
}

/// Upper bound on retained per-writer scratch capacity (8 MiB) so an anomalous
/// huge block does not pin excessive heap permanently.
const MAX_RETAINED_SCRATCH_BYTES: usize = 8 * 1024 * 1024;

/// Target capacity to shrink oversized scratch buffers back down to (256 KiB).
const SHRINK_SCRATCH_TARGET_BYTES: usize = 256 * 1024;

/// Maximum cached read-only segment file descriptors held by [`BlockBlobStore`].
const MAX_CACHED_READ_FDS: usize = 16;

/// Pre-serialized and pre-compressed block blob ready for batched append to [`BlockBlobStore`].
///
/// Building `PreparedBlob` values on worker threads moves consensus serialization and LZ4
/// compression off the sequential `redb` indexer thread.
#[derive(Debug, Clone)]
pub struct PreparedBlob {
    codec: u8,
    payload: Vec<u8>,
    raw_len: u32,
}

impl PreparedBlob {
    /// Serializes `block` and compresses it with LZ4 whenever compression shrinks the payload.
    pub fn from_block(block: &Block) -> Result<Self> {
        let mut raw = Vec::new();
        block.consensus_encode(&mut raw)?;
        Self::from_raw_vec(raw)
    }

    /// Compresses `raw` block bytes with LZ4 whenever compression shrinks the payload.
    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self> {
        Self::from_raw_cow(Cow::Borrowed(raw))
    }

    fn from_raw_vec(raw: Vec<u8>) -> Result<Self> {
        Self::from_raw_cow(Cow::Owned(raw))
    }

    fn from_raw_cow(raw: Cow<'_, [u8]>) -> Result<Self> {
        let raw_len = u32::try_from(raw.len())
            .map_err(|_| DbError::Invariant("raw block exceeds 4 GiB".into()))?;
        let max_out = lz4_flex::block::get_maximum_output_size(raw.len());
        let mut comp = vec![0u8; max_out];
        let comp_len = lz4_flex::block::compress_into(&raw, &mut comp)
            .map_err(|e| DbError::Invariant(format!("lz4 compress_into failed: {e}")))?;
        let (codec, payload) = if comp_len < raw.len() {
            comp.truncate(comp_len);
            if comp.capacity().saturating_sub(comp_len) > 4096 {
                comp.shrink_to_fit();
            }
            (CODEC_LZ4, comp)
        } else {
            (CODEC_RAW, raw.into_owned())
        };
        let _ = u32::try_from(payload.len())
            .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
        Ok(Self {
            codec,
            payload,
            raw_len,
        })
    }

    /// Returns the uncompressed consensus-serialized block size in bytes.
    #[inline]
    pub const fn raw_len(&self) -> u32 {
        self.raw_len
    }
}

struct WriterState {
    file_id: u32,
    file: File,
    offset: u64,
    raw_scratch: Vec<u8>,
    comp_scratch: Vec<u8>,
}

/// Append-only LZ4-compressed raw block storage directory.
pub struct BlockBlobStore {
    dir: PathBuf,
    writer: Mutex<WriterState>,
    read_fds: Mutex<VecDeque<(u32, Arc<File>)>>,
    sync_calls: AtomicU64,
}

impl BlockBlobStore {
    /// Opens or creates the block segment store under `dir`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        // Scan existing `blkNNNNN.dat` files and resume writing at the highest segment.
        let mut max_id: Option<u32> = None;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && let Some(num) = s.strip_prefix("blk").and_then(|r| r.strip_suffix(".dat"))
                && let Ok(id) = num.parse::<u32>()
            {
                max_id = Some(max_id.map_or(id, |cur| cur.max(id)));
            }
        }

        let file_id = max_id.unwrap_or(0);
        let path = segment_path(&dir, file_id);
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        let offset = file.seek(SeekFrom::End(0))?;

        Ok(Self {
            dir,
            writer: Mutex::new(WriterState {
                file_id,
                file,
                offset,
                raw_scratch: Vec::new(),
                comp_scratch: Vec::new(),
            }),
            read_fds: Mutex::new(VecDeque::with_capacity(MAX_CACHED_READ_FDS)),
            sync_calls: AtomicU64::new(0),
        })
    }

    /// Appends a serialized [`Block`] to the active segment file, compressing with
    /// pure-Rust LZ4 whenever compression shrinks the payload, and returns its [`BlockBlobPtr`].
    pub fn append_block(&self, block: &Block) -> Result<BlockBlobPtr> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        let WriterState {
            file_id,
            file,
            offset,
            raw_scratch,
            comp_scratch,
        } = &mut *guard;

        raw_scratch.clear();
        block.consensus_encode(raw_scratch)?;
        let res = write_raw_locked(&self.dir, file_id, file, offset, comp_scratch, raw_scratch);
        if raw_scratch.capacity() > MAX_RETAINED_SCRATCH_BYTES {
            raw_scratch.clear();
            raw_scratch.shrink_to(SHRINK_SCRATCH_TARGET_BYTES);
        }
        res
    }

    /// Appends raw block bytes and returns the resulting [`BlockBlobPtr`].
    pub fn append_raw_bytes(&self, raw: &[u8]) -> Result<BlockBlobPtr> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        let WriterState {
            file_id,
            file,
            offset,
            comp_scratch,
            ..
        } = &mut *guard;
        write_raw_locked(&self.dir, file_id, file, offset, comp_scratch, raw)
    }

    /// Appends a slice of pre-compressed [`PreparedBlob`] records to the active segment file
    /// using one contiguous write per segment.
    pub fn append_prepared_batch(&self, blobs: &[PreparedBlob]) -> Result<Vec<BlockBlobPtr>> {
        self.append_prepared_iter(blobs.len(), blobs.iter())
    }

    /// Appends pre-compressed [`PreparedBlob`] references to the active segment file using
    /// one contiguous write per segment.
    pub fn append_prepared_refs(&self, blobs: &[&PreparedBlob]) -> Result<Vec<BlockBlobPtr>> {
        self.append_prepared_iter(blobs.len(), blobs.iter().copied())
    }

    fn append_prepared_iter<'a, I>(&self, len: usize, blobs: I) -> Result<Vec<BlockBlobPtr>>
    where
        I: IntoIterator<Item = &'a PreparedBlob>,
    {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        let WriterState {
            file_id,
            file,
            offset,
            raw_scratch,
            ..
        } = &mut *guard;

        raw_scratch.clear();
        let res = (|| -> Result<Vec<BlockBlobPtr>> {
            let mut ptrs = Vec::with_capacity(len);
            for blob in blobs {
                let payload_len = u32::try_from(blob.payload.len())
                    .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
                let record_total = (RECORD_HEADER_BYTES as u64) + u64::from(payload_len);
                let buffered_len = raw_scratch.len() as u64;
                let projected_offset = offset.saturating_add(buffered_len);

                if projected_offset > 0 && projected_offset + record_total > MAX_SEGMENT_BYTES {
                    if !raw_scratch.is_empty() {
                        flush_batch_buf_locked(file, offset, raw_scratch)?;
                    }
                    file.sync_data()?;
                    let next_id = *file_id + 1;
                    let next_path = segment_path(&self.dir, next_id);
                    let next_file = OpenOptions::new()
                        .create(true)
                        .read(true)
                        .write(true)
                        .truncate(false)
                        .open(&next_path)?;
                    *file_id = next_id;
                    *file = next_file;
                    *offset = 0;
                }

                let write_offset = offset.saturating_add(raw_scratch.len() as u64);
                let write_file_id = *file_id;
                raw_scratch.push(blob.codec);
                raw_scratch.extend_from_slice(&payload_len.to_le_bytes());
                raw_scratch.extend_from_slice(&blob.payload);

                ptrs.push(BlockBlobPtr {
                    file_id: write_file_id,
                    offset: write_offset,
                    compressed_len: payload_len,
                    raw_len: blob.raw_len,
                });
            }

            if !raw_scratch.is_empty() {
                flush_batch_buf_locked(file, offset, raw_scratch)?;
            }
            Ok(ptrs)
        })();

        raw_scratch.clear();
        if raw_scratch.capacity() > MAX_RETAINED_SCRATCH_BYTES {
            raw_scratch.shrink_to(SHRINK_SCRATCH_TARGET_BYTES);
        }
        res
    }

    /// Flushes and fsyncs the active segment file to disk (called before committing a `redb` batch).
    pub fn sync(&self) -> Result<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        guard.file.flush()?;
        guard.file.sync_data()?;
        self.sync_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the number of `sync()` calls completed since this store was opened.
    #[cfg(test)]
    pub(crate) fn sync_count(&self) -> u64 {
        self.sync_calls.load(Ordering::Relaxed)
    }

    fn invalidate_readers_from(&self, min_file_id: u32) {
        if let Ok(mut cache) = self.read_fds.lock() {
            cache.retain(|(id, _)| *id < min_file_id);
        }
    }

    #[cfg(unix)]
    fn reader_for(&self, file_id: u32) -> Result<Arc<File>> {
        if let Ok(mut cache) = self.read_fds.lock()
            && let Some(pos) = cache.iter().position(|(id, _)| *id == file_id)
        {
            let entry = cache.remove(pos).expect("position verified");
            let handle = Arc::clone(&entry.1);
            cache.push_back(entry);
            return Ok(handle);
        }
        let path = segment_path(&self.dir, file_id);
        let handle = Arc::new(File::open(&path)?);
        if let Ok(mut cache) = self.read_fds.lock() {
            if let Some(pos) = cache.iter().position(|(id, _)| *id == file_id) {
                let entry = cache.remove(pos).expect("position verified");
                let existing = Arc::clone(&entry.1);
                cache.push_back(entry);
                return Ok(existing);
            }
            if cache.len() >= MAX_CACHED_READ_FDS {
                cache.pop_front();
            }
            cache.push_back((file_id, Arc::clone(&handle)));
        }
        Ok(handle)
    }

    /// Returns the active writer cursor `(file_id, byte_offset)`.
    pub(crate) fn cursor(&self) -> Result<(u32, u64)> {
        let guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;
        Ok((guard.file_id, guard.offset))
    }

    /// Rewinds the segment store to `(target_file_id, target_offset)`, removing any
    /// higher-numbered segment files and truncating `target_file_id` back to `target_offset`.
    ///
    /// Returns the total number of orphaned bytes reclaimed. Never extends a file if the
    /// on-disk target segment is shorter than `target_offset`.
    pub(crate) fn truncate_to(&self, target_file_id: u32, target_offset: u64) -> Result<u64> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| DbError::Invariant("block blob writer mutex poisoned".into()))?;

        let mut higher_segments: Vec<(u32, PathBuf, u64)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && let Some(num) = s.strip_prefix("blk").and_then(|r| r.strip_suffix(".dat"))
                && let Ok(id) = num.parse::<u32>()
                && id > target_file_id
            {
                let len = entry.metadata().map_or(0, |m| m.len());
                higher_segments.push((id, entry.path(), len));
            }
        }

        let (mut target_file, switched) = if guard.file_id == target_file_id {
            (None, false)
        } else {
            let target_path = segment_path(&self.dir, target_file_id);
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&target_path)?;
            (Some(file), true)
        };

        let current_len = if let Some(ref file) = target_file {
            file.metadata()?.len()
        } else {
            guard.file.metadata()?.len()
        };

        if current_len < target_offset {
            return Ok(0);
        }

        if switched && let Some(file) = target_file.take() {
            guard.file_id = target_file_id;
            guard.file = file;
        }

        let mut reclaimed = 0u64;
        self.invalidate_readers_from(target_file_id);
        for (_, path, len) in higher_segments {
            fs::remove_file(&path)?;
            reclaimed = reclaimed.saturating_add(len);
        }

        if current_len > target_offset {
            guard.file.set_len(target_offset)?;
            guard.file.seek(SeekFrom::Start(target_offset))?;
            guard.file.sync_data()?;
            self.sync_calls.fetch_add(1, Ordering::Relaxed);
            reclaimed = reclaimed.saturating_add(current_len - target_offset);
        } else if switched {
            guard.file.seek(SeekFrom::Start(target_offset))?;
        }
        guard.offset = target_offset;
        self.invalidate_readers_from(target_file_id);

        Ok(reclaimed)
    }

    /// Reads and decompresses the raw block bytes at `ptr`.
    pub fn read_raw_bytes(&self, ptr: BlockBlobPtr) -> Result<Vec<u8>> {
        let total_len = RECORD_HEADER_BYTES
            .checked_add(ptr.compressed_len as usize)
            .ok_or_else(|| DbError::Invariant("blob record size overflow".into()))?;
        let mut buf = vec![0u8; total_len];

        #[cfg(unix)]
        {
            let file = self.reader_for(ptr.file_id)?;
            file.read_exact_at(&mut buf, ptr.offset)?;
        }
        #[cfg(not(unix))]
        {
            let path = segment_path(&self.dir, ptr.file_id);
            let mut file = File::open(&path)?;
            file.seek(SeekFrom::Start(ptr.offset))?;
            file.read_exact(&mut buf)?;
        }

        let codec = buf[0];
        let stored_len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if stored_len != ptr.compressed_len {
            return Err(DbError::Invariant(format!(
                "blob length mismatch at file {} offset {}: expected {}, got {}",
                ptr.file_id, ptr.offset, ptr.compressed_len, stored_len
            )));
        }

        match codec {
            CODEC_RAW => {
                buf.copy_within(RECORD_HEADER_BYTES.., 0);
                buf.truncate(stored_len as usize);
                Ok(buf)
            }
            CODEC_LZ4 => Ok(lz4_flex::block::decompress(
                &buf[RECORD_HEADER_BYTES..],
                ptr.raw_len as usize,
            )?),
            other => Err(DbError::Invariant(format!("unknown blob codec {other}"))),
        }
    }

    /// Reads and decodes a full consensus [`Block`] at `ptr` for `network`.
    pub fn read_block(&self, ptr: BlockBlobPtr, network: Network) -> Result<Block> {
        let raw = self.read_raw_bytes(ptr)?;
        let mut cursor = raw.as_slice();
        let block = Block::decode_for_network(&mut cursor, network)?;
        Ok(block)
    }
}

fn write_raw_locked(
    dir: &Path,
    file_id: &mut u32,
    file: &mut File,
    offset: &mut u64,
    comp_scratch: &mut Vec<u8>,
    raw: &[u8],
) -> Result<BlockBlobPtr> {
    let max_out = lz4_flex::block::get_maximum_output_size(raw.len());
    if comp_scratch.len() < max_out {
        comp_scratch.resize(max_out, 0);
    }
    let comp_len = lz4_flex::block::compress_into(raw, &mut comp_scratch[..max_out])
        .map_err(|e| DbError::Invariant(format!("lz4 compress_into failed: {e}")))?;

    let (codec, payload): (u8, &[u8]) = if comp_len < raw.len() {
        (CODEC_LZ4, &comp_scratch[..comp_len])
    } else {
        (CODEC_RAW, raw)
    };

    let payload_len = u32::try_from(payload.len())
        .map_err(|_| DbError::Invariant("block payload exceeds 4 GiB".into()))?;
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| DbError::Invariant("raw block exceeds 4 GiB".into()))?;

    let record_total = (RECORD_HEADER_BYTES as u64) + u64::from(payload_len);
    if *offset > 0 && *offset + record_total > MAX_SEGMENT_BYTES {
        file.sync_data()?;
        let next_id = *file_id + 1;
        let next_path = segment_path(dir, next_id);
        let next_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&next_path)?;
        *file_id = next_id;
        *file = next_file;
        *offset = 0;
    }

    let write_offset = *offset;
    let write_file_id = *file_id;
    let mut header = [0u8; RECORD_HEADER_BYTES];
    header[0] = codec;
    header[1..5].copy_from_slice(&payload_len.to_le_bytes());

    file.seek(SeekFrom::Start(write_offset))?;
    let write_res = file
        .write_all(&header)
        .and_then(|()| file.write_all(payload));

    if comp_scratch.capacity() > MAX_RETAINED_SCRATCH_BYTES {
        comp_scratch.clear();
        comp_scratch.shrink_to(SHRINK_SCRATCH_TARGET_BYTES);
    }

    if let Err(e) = write_res {
        let _ = file.seek(SeekFrom::Start(write_offset));
        let _ = file.set_len(write_offset);
        return Err(e.into());
    }
    *offset += record_total;

    Ok(BlockBlobPtr {
        file_id: write_file_id,
        offset: write_offset,
        compressed_len: payload_len,
        raw_len,
    })
}

fn flush_batch_buf_locked(file: &mut File, offset: &mut u64, buf: &mut Vec<u8>) -> Result<()> {
    let write_offset = *offset;
    file.seek(SeekFrom::Start(write_offset))?;
    if let Err(e) = file.write_all(buf) {
        let _ = file.seek(SeekFrom::Start(write_offset));
        let _ = file.set_len(write_offset);
        return Err(e.into());
    }
    *offset = offset.saturating_add(buf.len() as u64);
    buf.clear();
    Ok(())
}

fn segment_path(dir: &Path, file_id: u32) -> PathBuf {
    dir.join(format!("blk{file_id:05}.dat"))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn append_raw_bytes_recovers_after_partial_write_cursor_desync() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        let first = b"first committed block payload";
        let ptr1 = store.append_raw_bytes(first).unwrap();
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);

        // Simulate a partial write failure (e.g. transient ENOSPC during payload write):
        // header + partial payload bytes were written and the OS file cursor advanced,
        // while `guard.offset` remained at the end of `first`.
        {
            let mut guard = store.writer.lock().unwrap();
            let partial = [CODEC_RAW, 0xff, 0x00, 0x00, 0x00, b'b', b'a', b'd'];
            guard.file.write_all(&partial).unwrap();
        }

        let second = b"second block payload written after disk space recovered";
        let ptr2 = store.append_raw_bytes(second).unwrap();
        assert_eq!(
            store.read_raw_bytes(ptr2).unwrap(),
            second,
            "append_raw_bytes must write at guard.offset rather than a desynchronized OS cursor"
        );
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);
    }

    #[test]
    fn scratch_compress_into_matches_lz4_compress_for_raw_and_lz4_records() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        // Small incompressible payload -> CODEC_RAW.
        let small = b"abcdef012345";
        let ptr_small = store.append_raw_bytes(small).unwrap();
        assert_eq!(ptr_small.compressed_len as usize, small.len());
        assert_eq!(store.read_raw_bytes(ptr_small).unwrap(), small);

        // Compressible payload -> CODEC_LZ4 matching `lz4_flex::block::compress` byte-for-byte.
        let repetitive = vec![0x42u8; 16 * 1024];
        let expected_lz4 = lz4_flex::block::compress(&repetitive);
        let ptr_lz4 = store.append_raw_bytes(&repetitive).unwrap();
        assert_eq!(ptr_lz4.compressed_len as usize, expected_lz4.len());
        assert_eq!(store.read_raw_bytes(ptr_lz4).unwrap(), repetitive);

        // Full consensus block round-trip via `append_block`.
        let genesis = Block::genesis(Network::Mainnet);
        let ptr_blk = store.append_block(&genesis).unwrap();
        assert_eq!(
            store.read_block(ptr_blk, Network::Mainnet).unwrap(),
            genesis
        );
    }

    #[test]
    fn truncate_to_reclaims_trailing_bytes_and_higher_segments() {
        let dir = tempdir().unwrap();
        let store = BlockBlobStore::open(dir.path()).unwrap();

        let first = b"committed block payload one";
        let ptr1 = store.append_raw_bytes(first).unwrap();
        let (file_id1, offset1) = store.cursor().unwrap();
        assert_eq!(file_id1, 0);
        assert_eq!(offset1, record_end_offset(ptr1));

        let second = b"uncommitted block payload two that will be rolled back";
        let ptr2 = store.append_raw_bytes(second).unwrap();
        let (_, offset2) = store.cursor().unwrap();
        assert!(offset2 > offset1);

        // Warm the reader FD cache and verify sync counter before truncation.
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);
        assert_eq!(store.read_raw_bytes(ptr2).unwrap(), second);
        let syncs_before = store.sync_count();
        store.sync().unwrap();
        assert_eq!(store.sync_count(), syncs_before + 1);

        let orphan_seg = segment_path(dir.path(), 1);
        fs::write(&orphan_seg, b"orphaned segment bytes").unwrap();

        let reclaimed = store.truncate_to(file_id1, offset1).unwrap();
        assert_eq!(
            reclaimed,
            (offset2 - offset1) + b"orphaned segment bytes".len() as u64
        );
        assert!(!orphan_seg.exists(), "higher segment must be removed");
        assert_eq!(
            fs::metadata(segment_path(dir.path(), 0)).unwrap().len(),
            offset1
        );
        assert_eq!(store.cursor().unwrap(), (file_id1, offset1));
        assert_eq!(store.read_raw_bytes(ptr1).unwrap(), first);
        assert!(
            store.read_raw_bytes(ptr2).is_err(),
            "truncated payload must no longer be readable"
        );
    }

    #[test]
    fn append_prepared_batch_matches_append_block_byte_for_byte() {
        let dir_single = tempdir().unwrap();
        let dir_batch = tempdir().unwrap();
        let single_store = BlockBlobStore::open(dir_single.path()).unwrap();
        let batch_store = BlockBlobStore::open(dir_batch.path()).unwrap();

        let genesis = Block::genesis(Network::Mainnet);
        let raw_small = b"short-incompressible";
        let raw_large = vec![0xABu8; 32 * 1024];

        let p0 = single_store.append_block(&genesis).unwrap();
        let p1 = single_store.append_raw_bytes(raw_small).unwrap();
        let p2 = single_store.append_raw_bytes(&raw_large).unwrap();

        let prepared = vec![
            PreparedBlob::from_block(&genesis).unwrap(),
            PreparedBlob::from_raw_bytes(raw_small).unwrap(),
            PreparedBlob::from_raw_bytes(&raw_large).unwrap(),
        ];
        let ptrs = batch_store.append_prepared_batch(&prepared).unwrap();
        assert_eq!(ptrs, vec![p0, p1, p2]);
        assert_eq!(
            single_store.cursor().unwrap(),
            batch_store.cursor().unwrap()
        );
        assert_eq!(
            fs::read(segment_path(dir_single.path(), 0)).unwrap(),
            fs::read(segment_path(dir_batch.path(), 0)).unwrap(),
            "prepared batch segment bytes must match single-record appends identically"
        );
        assert_eq!(
            batch_store.read_block(ptrs[0], Network::Mainnet).unwrap(),
            genesis
        );
        assert_eq!(batch_store.read_raw_bytes(ptrs[1]).unwrap(), raw_small);
        assert_eq!(batch_store.read_raw_bytes(ptrs[2]).unwrap(), raw_large);
    }
}
