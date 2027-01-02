//! Embedded `redb` + LZ4 block storage and blockchain index for `firodata-rs`.

pub mod blobs;
pub mod chain;
pub mod crawler;
pub mod error;
pub mod types;

pub use blobs::{BlockBlobStore, PreparedBlob};
pub use chain::{
    ChainStore, MAINNET_BURN_ADJUSTMENT_SAT, MAINNET_BURN_HEIGHT, MAINNET_CVE_17144_ADJUSTMENT_SAT,
    MAINNET_CVE_17144_HEIGHT, MAINNET_ZEROCOIN_CLOSE_HEIGHT, MAINNET_ZEROCOIN_FORGE_ADJUSTMENT_SAT,
    MAX_UNDO_DEPTH, PreparedBlock, block_minted_sat, decode_spark_spend_payload,
    extract_spark_name_data, is_spark_name_active, spark_names_start_block, supply_breakdown,
};
pub use crawler::CrawlerStore;
pub use error::{DbError, Result};
pub use types::{
    AddrKey, AddrTotals, BlockBlobPtr, BlockMeta, BlockUndo, ChainSummary, CrawledNode, DailyStats,
    GeoRecord, HeaderMeta, MnRecord, PowEra, QuorumRecord, ScriptKind, SparkEvent, SparkEventKind,
    SparkNameRecord, SupplyBreakdown, TxLoc, UtxoEntry, WealthBracket,
};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use redb::Database;

/// Returns `true` if `ip` is globally routable on the public Internet (rejecting loopback,
/// RFC1918 private ranges, link-local, CGNAT, documentation, ULA, and multicast addresses).
pub fn is_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_routable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_routable_v4(mapped);
            }
            is_routable_v6(v6)
        }
    }
}

/// Collapses IPv6 addresses to their `/64` prefix and unwraps IPv4-mapped IPv6
/// addresses so callers apply consistent per-host/per-subnet limits.
#[inline]
pub fn normalize_ip_subnet(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let prefix = u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
                IpAddr::V6(Ipv6Addr::from(prefix))
            }
        }
    }
}

/// Strips control characters, trims surrounding whitespace, and bounds `s` to at most
/// `max_chars` Unicode scalar values for untrusted P2P or geolocation strings.
pub fn sanitize_peer_str(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect()
}

fn is_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 198.18.0.0/15 (benchmarking)
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 198 && (o[1] & 0xfe) == 18) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_routable_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    // Unique local (fc00::/7) and link-local (fe80::/10)
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated IPv4-compatible (::/96)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return false;
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && (seg[2] == 0x0001 || (seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0))
    {
        return false;
    }
    // Discard-only (100::/64)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return false;
    }
    // Teredo (2001::/32), benchmarking (2001:2::/48), ORCHID/ORCHIDv2 (2001:10::/28, 2001:20::/28),
    // and documentation (2001:db8::/32)
    if seg[0] == 0x2001
        && (seg[1] == 0x0000
            || (seg[1] == 0x0002 && seg[2] == 0)
            || (seg[1] & 0xfff0) == 0x0010
            || (seg[1] & 0xfff0) == 0x0020
            || seg[1] == 0x0db8)
    {
        return false;
    }
    // 6to4 (2002::/16), RFC 9637 documentation (3fff::/20), and SRv6 (5f00::/16)
    if seg[0] == 0x2002 || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0) || seg[0] == 0x5f00 {
        return false;
    }
    true
}

/// Opens or creates a `redb` database with `cache_bytes` and logs allocator-repair progress
/// whenever the file was not shut down cleanly (or `check_integrity` is enabled).
pub(crate) fn open_redb_with_repair_log(
    db_path: &Path,
    label: &'static str,
    cache_bytes: usize,
    check_integrity: bool,
) -> std::result::Result<(Database, bool), redb::DatabaseError> {
    let started = Instant::now();
    let repaired = Arc::new(AtomicBool::new(false));
    let repaired_cb = Arc::clone(&repaired);
    let state = Mutex::new((None::<u8>, Instant::now()));

    let mut builder = Database::builder();
    builder
        .set_cache_size(cache_bytes)
        .set_check_integrity_on_open(check_integrity)
        .set_repair_callback(move |session| {
            let progress_pct = session.progress().clamp(0.0, 1.0) * 100.0;
            let pct = progress_pct.floor() as u8;
            let step = (pct / 5) * 5;
            if !repaired_cb.swap(true, Ordering::Relaxed) {
                if let Ok(mut guard) = state.lock() {
                    *guard = (Some(step), Instant::now());
                }
                tracing::warn!(
                    "{label} was not shut down cleanly; repairing redb allocator metadata ({pct}%)"
                );
                return;
            }
            if let Ok(mut guard) = state.lock() {
                let (last_step, last_log) = *guard;
                let advanced_step = last_step.is_none_or(|prev| step >= prev.saturating_add(5));
                let elapsed_tick = last_log.elapsed() >= Duration::from_secs(10);
                if advanced_step || elapsed_tick {
                    *guard = (Some(step), Instant::now());
                    tracing::info!(
                        "{label} repair progress: {progress_pct:.1}% ({:.1}s elapsed)",
                        started.elapsed().as_secs_f64()
                    );
                }
            }
        });

    let db = builder.create(db_path)?;
    let did_repair = repaired.load(Ordering::Relaxed);
    if did_repair {
        tracing::info!(
            "{label} repair complete in {:.1}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok((db, did_repair))
}

#[cfg(test)]
mod tests {
    use firo_rs::primitives::block::compute_merkle_root;
    use firo_rs::primitives::transaction::{OutPoint, TxIn, TxOut};
    use firo_rs::{
        Amount, Block, BlockHeader, HeaderPow, Network, PubkeyHash, ScriptBuf, Transaction,
        TransparentAddress, TxType,
    };
    use tempfile::tempdir;

    use super::*;

    fn make_coinbase(height: u32, payout: ScriptBuf, amount_sat: u64) -> Transaction {
        let mut sig = ScriptBuf::new();
        sig.push_int(i64::from(height));
        Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, sig)],
            outputs: vec![TxOut::new(Amount::from_sat(amount_sat), payout)],
            lock_time: 0,
            extra_payload: Vec::new(),
        }
    }

    fn make_block(prev: &Block, time: u32, txs: Vec<Transaction>) -> Block {
        let txids: Vec<_> = txs.iter().map(Transaction::txid).collect();
        let (merkle_root, _) = compute_merkle_root(&txids);
        Block {
            header: BlockHeader {
                version: 2,
                prev_blockhash: prev.block_hash(),
                merkle_root,
                time,
                bits: 0x207f_ffff,
                pow: HeaderPow::Legacy { nonce: time },
            },
            transactions: txs,
        }
    }

    #[test]
    fn connect_blocks_index_utxos_addresses_and_rollback_reorg() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob =
            TransparentAddress::exchange(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let alice_key = AddrKey::from_address(&alice);
        let bob_key = AddrKey::from_address(&bob);

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let spend_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(20_0000_0000), bob.script_pubkey()),
                TxOut::new(Amount::from_sat(29_9999_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend_txid = spend_tx.txid();
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, spend_tx]);

        // Connect blocks 0..=2 in one batch.
        let summary = store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert_eq!(summary.indexed_height, Some(2));
        assert_eq!(summary.total_txs, 4);

        // Verify fee, spent_by, active UTXOs, and address balances.
        let (loc, decoded_tx) = store.read_tx(&spend_txid).unwrap().unwrap();
        assert_eq!(loc.fee_sat, 10_000);
        assert_eq!(decoded_tx.txid(), spend_txid);
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_none());
        assert_eq!(
            store.get_spent_by(&cb1_txid, 0).unwrap(),
            Some((spend_txid, 0))
        );

        let alice_tot = store.get_addr_summary(&alice_key).unwrap().unwrap();
        assert_eq!(alice_tot.balance_sat, 79_9999_0000);
        assert_eq!(alice_tot.utxo_count, 2);
        assert_eq!(alice_tot.tx_count, 3);

        let bob_tot = store.get_addr_summary(&bob_key).unwrap().unwrap();
        assert_eq!(bob_tot.balance_sat, 20_0000_0000);
        assert_eq!(bob_tot.utxo_count, 1);
        assert_eq!(bob_tot.tx_count, 1);

        // Reverse cursor pagination for Alice (verifying stored txids too).
        let page1 = store.list_addr_txs(&alice_key, None, 2).unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].0, 2);
        assert_eq!(page1[0].3, spend_txid);
        let page2 = store
            .list_addr_txs(&alice_key, Some((page1[1].0, page1[1].1)), 2)
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].0, 1);
        assert_eq!(page2[0].3, cb1_txid);

        // Roll back block 2 (simulating a 1-block reorg) and verify exact pre-fork state!
        let rolled = store.rollback_to_height(1).unwrap();
        assert_eq!(rolled.indexed_height, Some(1));
        assert_eq!(rolled.indexed_hash, *blk1.block_hash().as_bytes());
        assert!(store.get_tx_loc(&spend_txid).unwrap().is_none());
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_some());
        assert!(store.get_spent_by(&cb1_txid, 0).unwrap().is_none());
        assert!(store.get_addr_summary(&bob_key).unwrap().is_none());

        let alice_after = store.get_addr_summary(&alice_key).unwrap().unwrap();
        assert_eq!(alice_after.balance_sat, 50_0000_0000);
        assert_eq!(alice_after.utxo_count, 1);
        assert_eq!(alice_after.tx_count, 1);
    }

    #[test]
    fn spark_spend_trailing_spark_name_indexed_and_rolled_back() {
        use std::collections::BTreeMap;

        use firo_rs::Uint256;
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{
            BpPlusProof, ChaumProofV1, ChaumProofV2, SchnorrProof, SparkNameOperation,
            SparkNameTxData, SpendTransaction, SpendTransactionVersion,
        };

        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        let base_spend = SpendTransaction {
            version: SpendTransactionVersion::V1,
            expected_output_count: 0,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash: BTreeMap::new(),
            cover_set_ids: Vec::new(),
            fee: 10_000,
            vout: 0,
            extension_commitment: Uint256::ZERO,
            s1: Vec::new(),
            c1: Vec::new(),
            tags: Vec::new(),
            grootle_proofs: Vec::new(),
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: ChaumProofV2::default(),
            balance_proof: SchnorrProof::default(),
            range_proof: BpPlusProof::default(),
        };

        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xaa; 32]),
            name: "FiroOne".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 105_120,
            additional_info: b"https://data.firo.one".to_vec(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };

        let mut payload = Vec::new();
        base_spend.encode_payload(&mut payload).unwrap();
        reg.consensus_encode(&mut payload).unwrap();

        let spark_name_tx = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(100_000_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: payload,
        };
        let spark_txid = spark_name_tx.txid();
        assert_eq!(extract_spark_name_data(&spark_name_tx), Some(reg));

        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1, spark_name_tx]);

        // Firo Core unconditionally rejects SparkNameOperation::Unregister.
        let unreg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xbb; 32]),
            name: "firoone".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![4, 5, 6],
            validity_blocks: 1,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Unregister,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut unreg_payload = Vec::new();
        base_spend.encode_payload(&mut unreg_payload).unwrap();
        unreg.consensus_encode(&mut unreg_payload).unwrap();
        let unreg_tx = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: unreg_payload,
        };
        assert_eq!(extract_spark_name_data(&unreg_tx), None);

        // Transfer in block 2.
        let transfer = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xcc; 32]),
            name: "firoone".to_string(),
            spark_address: "sm1newowneraddress".to_string(),
            address_ownership_proof: vec![4, 5, 6],
            validity_blocks: 1_000,
            additional_info: b"transferred".to_vec(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Transfer,
            old_spark_address: "sm1exampleaddress".to_string(),
            transfer_ownership_proof: vec![7, 8, 9],
        };
        let mut payload2 = Vec::new();
        base_spend.encode_payload(&mut payload2).unwrap();
        transfer.consensus_encode(&mut payload2).unwrap();
        let transfer_tx = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: payload2,
        };
        let transfer_txid = transfer_tx.txid();
        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, transfer_tx]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        let names = store.list_spark_names(10).unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].name, "firoone");
        assert_eq!(names[0].spark_address, "sm1exampleaddress");
        assert_eq!(names[0].txid, spark_txid.to_bytes());
        assert!(names[0].active);
        assert_eq!(names[0].updated_height, 1);
        assert_eq!(names[0].expires_height, 105_121);

        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();
        let after_transfer = store.list_spark_names(10).unwrap();
        assert_eq!(after_transfer.len(), 1);
        assert!(after_transfer[0].active);
        assert_eq!(after_transfer[0].spark_address, "sm1newowneraddress");
        assert_eq!(after_transfer[0].txid, transfer_txid.to_bytes());
        assert_eq!(after_transfer[0].updated_height, 2);
        assert_eq!(after_transfer[0].expires_height, 106_121);

        // Rolling back block 2 restores the original registration from block 1.
        store.rollback_to_height(1).unwrap();
        let after_reorg = store.list_spark_names(10).unwrap();
        assert_eq!(after_reorg.len(), 1);
        assert!(after_reorg[0].active);
        assert_eq!(after_reorg[0].spark_address, "sm1exampleaddress");
        assert_eq!(after_reorg[0].txid, spark_txid.to_bytes());
        assert_eq!(after_reorg[0].updated_height, 1);
        assert_eq!(after_reorg[0].expires_height, 105_121);
    }

    #[test]
    fn rollback_intra_block_spend_leaves_no_phantom_utxos() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let carol = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let alice_key = AddrKey::from_address(&alice);
        let bob_key = AddrKey::from_address(&bob);
        let carol_key = AddrKey::from_address(&carol);

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let tx1 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(20_0000_0000), bob.script_pubkey()),
                TxOut::new(Amount::from_sat(29_9999_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx1_txid = tx1.txid();
        let tx2 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(tx1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(19_9999_0000),
                carol.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, tx1, tx2]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();
        assert!(store.get_utxo(&tx1_txid, 0).unwrap().is_none());
        assert_eq!(store.list_addr_utxos(&carol_key, 10).unwrap().len(), 1);

        store.rollback_to_height(1).unwrap();

        assert!(
            store.get_utxo(&tx1_txid, 0).unwrap().is_none(),
            "intra-block UTXO created in rolled-back block must not reappear as a phantom UTXO"
        );
        assert!(
            store.list_addr_utxos(&bob_key, 10).unwrap().is_empty(),
            "Bob must have no phantom UTXOs after rolling back block 2"
        );
        assert!(store.get_spent_by(&tx1_txid, 0).unwrap().is_none());
        assert_eq!(store.list_addr_utxos(&carol_key, 10).unwrap(), Vec::new());
        assert!(store.get_utxo(&cb1_txid, 0).unwrap().is_some());
        assert_eq!(
            store
                .get_addr_summary(&alice_key)
                .unwrap()
                .unwrap()
                .balance_sat,
            50_0000_0000
        );
    }

    #[test]
    fn multi_address_block_connect_and_rollback_preserves_exact_addr_totals() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let miner = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x01; 20]), Network::Mainnet);
        let miner_key = AddrKey::from_address(&miner);
        let recipients: Vec<(TransparentAddress, AddrKey)> = (0u8..32)
            .map(|i| {
                let mut hash = [0u8; 20];
                hash[0] = i + 0x10;
                hash[19] = i + 0x40;
                let addr =
                    TransparentAddress::p2pkh(PubkeyHash::from_bytes(hash), Network::Mainnet);
                let key = AddrKey::from_address(&addr);
                (addr, key)
            })
            .collect();

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, miner.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, miner.script_pubkey(), 50_0000_0000);
        let mut payout_outputs: Vec<TxOut> = recipients
            .iter()
            .enumerate()
            .map(|(idx, (addr, _))| {
                TxOut::new(
                    Amount::from_sat(1_0000_0000 + idx as u64 * 1000),
                    addr.script_pubkey(),
                )
            })
            .collect();
        // Give recipient 0 a second output in the same transaction plus an OP_RETURN output.
        payout_outputs.push(TxOut::new(
            Amount::from_sat(5000_0000),
            recipients[0].0.script_pubkey(),
        ));
        payout_outputs.push(TxOut::new(
            Amount::from_sat(0),
            ScriptBuf::from_bytes(vec![0x6a, 0x04, b'f', b'i', b'r', b'o']),
        ));
        let payout_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: payout_outputs,
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let payout_txid = payout_tx.txid();

        // Recipient 1 spends its output back to recipient 0 in the same block.
        let spend_back = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(payout_txid, 1), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(9000_0000),
                recipients[0].0.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, payout_tx, spend_back]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let miner_after = store.get_addr_summary(&miner_key).unwrap().unwrap();
        assert_eq!(miner_after.received_sat, 100_0000_0000);
        assert_eq!(miner_after.spent_sat, 50_0000_0000);
        assert_eq!(miner_after.balance_sat, 50_0000_0000);
        assert_eq!(miner_after.tx_count, 3);
        assert_eq!(miner_after.utxo_count, 1);

        let r0 = store.get_addr_summary(&recipients[0].1).unwrap().unwrap();
        assert_eq!(r0.received_sat, 1_0000_0000 + 5000_0000 + 9000_0000);
        assert_eq!(r0.spent_sat, 0);
        assert_eq!(r0.balance_sat, r0.received_sat);
        assert_eq!(r0.tx_count, 2);
        assert_eq!(r0.utxo_count, 3);

        let r1 = store.get_addr_summary(&recipients[1].1).unwrap().unwrap();
        assert_eq!(r1.received_sat, 1_0000_1000);
        assert_eq!(r1.spent_sat, 1_0000_1000);
        assert_eq!(r1.balance_sat, 0);
        assert_eq!(r1.tx_count, 2);
        assert_eq!(r1.utxo_count, 0);

        for (idx, (_, key)) in recipients.iter().enumerate().skip(2) {
            let s = store.get_addr_summary(key).unwrap().unwrap();
            assert_eq!(s.received_sat, 1_0000_0000 + idx as u64 * 1000);
            assert_eq!(s.spent_sat, 0);
            assert_eq!(s.balance_sat, s.received_sat);
            assert_eq!(s.tx_count, 1);
            assert_eq!(s.utxo_count, 1);
        }

        // Roll back block 2 and verify every address returns to its exact block-1 totals.
        store.rollback_to_height(1).unwrap();

        let miner_rb = store.get_addr_summary(&miner_key).unwrap().unwrap();
        assert_eq!(miner_rb.received_sat, 50_0000_0000);
        assert_eq!(miner_rb.spent_sat, 0);
        assert_eq!(miner_rb.balance_sat, 50_0000_0000);
        assert_eq!(miner_rb.tx_count, 1);
        assert_eq!(miner_rb.utxo_count, 1);

        for (_, key) in &recipients {
            assert!(store.get_addr_summary(key).unwrap().is_none());
        }
    }

    #[test]
    fn list_block_metas_desc_and_header_hashes_range_scans() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let miner = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x09; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let blk1 = make_block(
            &genesis,
            1_420_000_000,
            vec![make_coinbase(1, miner.script_pubkey(), 50_0000_0000)],
        );
        let blk2 = make_block(
            &blk1,
            1_420_000_150,
            vec![make_coinbase(2, miner.script_pubkey(), 50_0000_0000)],
        );
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let desc = store.list_block_metas_desc(0, 2).unwrap();
        let heights: Vec<u32> = desc.iter().map(|m| m.height).collect();
        assert_eq!(heights, vec![2, 1, 0]);
        assert_eq!(store.list_block_metas_desc(2, 1).unwrap().len(), 0);

        let headers: Vec<(u32, HeaderMeta)> = [(&genesis, 0u32), (&blk1, 1), (&blk2, 2)]
            .into_iter()
            .map(|(b, h)| {
                (
                    h,
                    HeaderMeta {
                        hash: *b.block_hash().as_bytes(),
                        prev_hash: *b.header.prev_blockhash.as_bytes(),
                        merkle_root: *b.header.merkle_root.as_bytes(),
                        version: b.header.version,
                        time: b.header.time,
                        bits: b.header.bits,
                        pow_era: PowEra::from_header(&b.header),
                        chain_work: [0u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();
        store.put_headers_batch(&headers).unwrap();

        let hashes = store.list_header_hashes(1, 2).unwrap();
        assert_eq!(hashes, vec![(1, blk1.block_hash()), (2, blk2.block_hash())]);
        assert_eq!(store.list_header_hashes(2, 1).unwrap(), Vec::new());
    }

    #[test]
    fn open_redb_with_repair_log_fires_callback_on_repair_and_stays_quiet_when_clean() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("repair.redb");

        // 1. Fresh database open + clean close: repair callback must NOT fire.
        let (db, did_repair_fresh) =
            open_redb_with_repair_log(&db_path, "repair.redb", 8 * 1024 * 1024, false).unwrap();
        assert!(!did_repair_fresh);
        drop(db);

        let (db, did_repair_clean) =
            open_redb_with_repair_log(&db_path, "repair.redb", 8 * 1024 * 1024, false).unwrap();
        assert!(
            !did_repair_clean,
            "cleanly closed redb must not trigger repair"
        );
        drop(db);

        // 2. Forced integrity check invokes `redb`'s repair session callback cleanly.
        let (_db, did_repair_forced) =
            open_redb_with_repair_log(&db_path, "repair.redb", 8 * 1024 * 1024, true).unwrap();
        assert!(
            did_repair_forced,
            "check_integrity_on_open must exercise the repair callback"
        );
    }

    #[test]
    fn opening_store_with_mismatched_network_is_rejected() {
        let dir = tempdir().unwrap();
        {
            let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
            assert_eq!(store.network(), Network::Mainnet);
        }
        let Err(err) = ChainStore::open(dir.path(), Network::Testnet, 8 * 1024 * 1024) else {
            panic!("opening a mainnet chain.redb as testnet must fail");
        };
        assert!(
            err.to_string().contains("initialized for network 'main'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn batch_connect_and_rollback_match_single_block_indexing_byte_for_byte() {
        use std::collections::BTreeMap;

        use firo_rs::Uint256;
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::primitives::script::Opcode;
        use firo_rs::spark::{
            BpPlusProof, ChaumProofV1, ChaumProofV2, SchnorrProof, SparkNameOperation,
            SparkNameTxData, SpendTransaction, SpendTransactionVersion,
        };

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob =
            TransparentAddress::exchange(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let carol = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);

        let genesis = Block::genesis(Network::Mainnet);

        // Block 1: coinbase to Alice.
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1]);

        // Block 2: Alice splits cb1 to Bob, Carol, an OP_SPARKMINT output, and registers Spark Name "Alpha".
        let mut spark_mint_script = vec![Opcode::OP_SPARKMINT.to_u8()];
        spark_mint_script.extend_from_slice(&[0x42; 33]);
        let tx2_a = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(15_0000_0000), bob.script_pubkey()),
                TxOut::new(Amount::from_sat(10_0000_0000), carol.script_pubkey()),
                TxOut::new(
                    Amount::from_sat(5_0000_0000),
                    ScriptBuf::from_bytes(spark_mint_script),
                ),
                TxOut::new(Amount::from_sat(19_9999_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx2_a_txid = tx2_a.txid();

        // Intra-block spend: Bob immediately forwards part of output 0 to Carol in the same block!
        let tx2_b = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(tx2_a_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(6_0000_0000), carol.script_pubkey()),
                TxOut::new(Amount::from_sat(8_9999_5000), bob.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx2_b_txid = tx2_b.txid();

        let base_spend = SpendTransaction {
            version: SpendTransactionVersion::V1,
            expected_output_count: 0,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash: BTreeMap::new(),
            cover_set_ids: Vec::new(),
            fee: 10_000,
            vout: 0,
            extension_commitment: Uint256::ZERO,
            s1: Vec::new(),
            c1: Vec::new(),
            tags: Vec::new(),
            grootle_proofs: Vec::new(),
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: ChaumProofV2::default(),
            balance_proof: SchnorrProof::default(),
            range_proof: BpPlusProof::default(),
        };

        let make_spark_name_tx =
            |name: &str, op: SparkNameOperation, validity: u32, info: &str, out_sat: u64| {
                let nd = SparkNameTxData {
                    version: SparkNameTxData::CURRENT_VERSION,
                    inputs_hash: Uint256::from_bytes([validity as u8; 32]),
                    name: name.to_string(),
                    spark_address: "sm1exampleaddress".to_string(),
                    address_ownership_proof: vec![1, 2, 3],
                    validity_blocks: validity,
                    additional_info: info.as_bytes().to_vec(),
                    hash_failsafe: 0,
                    operation: op,
                    old_spark_address: String::new(),
                    transfer_ownership_proof: Vec::new(),
                };
                let mut payload = Vec::new();
                base_spend.encode_payload(&mut payload).unwrap();
                nd.consensus_encode(&mut payload).unwrap();
                Transaction {
                    version: 3,
                    tx_type: TxType::Spark,
                    inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
                    outputs: if out_sat > 0 {
                        vec![TxOut::new(Amount::from_sat(out_sat), alice.script_pubkey())]
                    } else {
                        Vec::new()
                    },
                    lock_time: 0,
                    extra_payload: payload,
                }
            };

        let sn_reg = make_spark_name_tx(
            "Alpha",
            SparkNameOperation::Register,
            5_000,
            "v1",
            1_0000_0000,
        );
        let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, tx2_a, tx2_b, sn_reg]);

        // Block 3 (same UTC day): cross-block spend of tx2_b output 1 + extend Spark Name "alpha".
        let tx3_a = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![
                TxIn::new(OutPoint::new(tx2_b_txid, 1), ScriptBuf::new()),
                TxIn::new(OutPoint::new(tx2_a_txid, 1), ScriptBuf::new()),
            ],
            outputs: vec![
                TxOut::new(Amount::from_sat(18_9999_0000), alice.script_pubkey()),
                TxOut::new(
                    Amount::from_sat(0),
                    ScriptBuf::from_bytes(vec![0x6a, 0x03, b'x', b'y', b'z']),
                ),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let tx3_a_txid = tx3_a.txid();
        let sn_ext = make_spark_name_tx("alpha", SparkNameOperation::Register, 2_500, "v2", 0);
        let cb3 = make_coinbase(3, bob.script_pubkey(), 50_0000_0000);
        let blk3 = make_block(&blk2, 1_750_000_300, vec![cb3, tx3_a, sn_ext]);

        // Block 4 (next UTC day): spend tx3_a + unregister Spark Name "alpha" + register "beta".
        let tx4_a = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(tx3_a_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(18_9998_0000),
                carol.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let sn_unreg = make_spark_name_tx("alpha", SparkNameOperation::Unregister, 1, "", 0);
        let sn_beta = make_spark_name_tx("Beta", SparkNameOperation::Register, 1_000, "b", 0);
        let cb4 = make_coinbase(4, carol.script_pubkey(), 50_0000_0000);
        let blk4 = make_block(
            &blk3,
            1_750_000_000 + 90_000,
            vec![cb4, tx4_a, sn_unreg, sn_beta],
        );

        let chain = [
            (0u32, &genesis),
            (1, &blk1),
            (2, &blk2),
            (3, &blk3),
            (4, &blk4),
        ];

        let single_dir = tempdir().unwrap();
        let batch_dir = tempdir().unwrap();
        let single_store =
            ChainStore::open(single_dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();
        let batch_store =
            ChainStore::open(batch_dir.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        for item in &chain {
            single_store
                .connect_blocks_batch(std::slice::from_ref(item))
                .unwrap();
        }
        let batch_sum = batch_store.connect_blocks_batch(&chain).unwrap();
        assert_eq!(batch_sum, single_store.chain_summary().unwrap());
        assert_eq!(
            batch_store.debug_dump_all_tables().unwrap(),
            single_store.debug_dump_all_tables().unwrap(),
            "batched connect_blocks_batch diverged from single-block connect"
        );

        // Multi-block rollback (4 -> 1) in one call vs single-block rollbacks (4 -> 3 -> 2 -> 1).
        single_store.rollback_to_height(3).unwrap();
        single_store.rollback_to_height(2).unwrap();
        let single_rb = single_store.rollback_to_height(1).unwrap();
        let batch_rb = batch_store.rollback_to_height(1).unwrap();
        assert_eq!(batch_rb, single_rb);
        assert_eq!(
            batch_store.debug_dump_all_tables().unwrap(),
            single_store.debug_dump_all_tables().unwrap(),
            "batched rollback_to_height diverged from step-by-step rollback"
        );
    }

    #[test]
    fn connect_blocks_rejects_excessive_output_values_without_panicking() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();

        let bad_tx = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::from_bytes(vec![1, 1]))],
            outputs: vec![
                TxOut::new(Amount::from_sat(1u64 << 63), alice.script_pubkey()),
                TxOut::new(Amount::from_sat(1u64 << 63), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let bad_blk = make_block(&genesis, 1_420_000_150, vec![bad_tx]);
        let res = store.connect_blocks_batch(&[(1, &bad_blk)]);
        assert!(res.is_err(), "outputs exceeding MAX_MONEY must be rejected");
        assert_eq!(store.chain_summary().unwrap().indexed_height, Some(0));
    }

    #[test]
    fn batch_utxos_spark_name_point_lookup_quorum_cache_and_mn_hash_invalidation() {
        use firo_rs::evo::{DynBitSet, FinalCommitment, LlmqType, SimplifiedMnList};
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};
        use firo_rs::{BlockHash, Uint256};

        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x55; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();

        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0xab; 32]),
            name: "MixedCase.Name".to_string(),
            spark_address: "sm1exampleaddress".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 1000,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut payload = Vec::new();
        reg.consensus_encode(&mut payload).unwrap();
        let alias_tx = Transaction {
            version: 3,
            tx_type: TxType::Alias,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: payload,
        };
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1, alias_tx]);

        let gen0 = store.write_generation();
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();
        assert!(store.write_generation() > gen0);

        // Batch UTXO lookup.
        let missing_txid = firo_rs::Txid::from_bytes([0xfe; 32]);
        let utxos = store
            .get_utxos_batch(&[(cb1_txid, 0), (missing_txid, 0)])
            .unwrap();
        assert_eq!(utxos.len(), 2);
        assert_eq!(utxos[0].as_ref().unwrap().value_sat, 50_0000_0000);
        assert!(utxos[1].is_none());

        // Case-insensitive Spark Name point lookup.
        let found = store.get_spark_name("MIXEDCASE.name").unwrap().unwrap();
        assert_eq!(found.name, "mixedcase.name");
        assert!(store.get_spark_name("does-not-exist").unwrap().is_none());

        // Quorum cache & mn_list_block_hash persistence + rollback invalidation.
        let q1 = FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type: LlmqType::Llmq5_60,
            quorum_hash: BlockHash::from_bytes([0x11; 32]),
            signers: DynBitSet::new(vec![true; 5]),
            valid_members: DynBitSet::new(vec![true; 5]),
            quorum_public_key: [0x22; 48],
            quorum_vvec_hash: Uint256::from_bytes([0x33; 32]),
            quorum_sig: [0x44; 96],
            members_sig: [0x55; 96],
        };
        let qg0 = store.quorum_generation();
        store
            .update_masternodes(1, &SimplifiedMnList::new(blk1.block_hash()), &[q1])
            .unwrap();
        assert!(store.quorum_generation() > qg0);
        assert_eq!(store.cached_quorums().unwrap().len(), 1);
        assert_eq!(
            store.mn_list_block_hash().unwrap(),
            Some(*blk1.block_hash().as_bytes())
        );

        store.rollback_to_height(0).unwrap();
        assert!(store.chain_summary().unwrap().mn_list_height.is_none());
        assert!(store.mn_list_block_hash().unwrap().is_none());
    }

    #[test]
    fn failed_batch_rewinds_blob_store_and_reopen_reclaims_orphaned_tail() {
        use std::fs::{self, OpenOptions};
        use std::io::Write;

        let dir = tempdir().unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);

        let committed_len = {
            let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
            store
                .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
                .unwrap();

            let seg0 = dir.path().join("blocks").join("blk00000.dat");
            let len_before = fs::metadata(&seg0).unwrap().len();

            // A block with a mismatched prev_blockhash fails inside the redb transaction after
            // `append_block` + `blobs.sync()` and must rewind `blk00000.dat` back to `len_before`.
            let cb2 = make_coinbase(2, alice.script_pubkey(), 50_0000_0000);
            let bad_blk2 = make_block(&genesis, 1_420_000_150, vec![cb2]);
            let err = store.connect_blocks_batch(&[(2, &bad_blk2)]).unwrap_err();
            assert!(matches!(err, DbError::Invariant(_)));
            assert_eq!(
                fs::metadata(&seg0).unwrap().len(),
                len_before,
                "failed connect_blocks_batch must rewind BlockBlobStore to pre-batch length"
            );
            len_before
        };

        let seg0 = dir.path().join("blocks").join("blk00000.dat");
        let seg1 = dir.path().join("blocks").join("blk00001.dat");
        {
            let mut f = OpenOptions::new().append(true).open(&seg0).unwrap();
            f.write_all(b"orphaned retry tail bytes").unwrap();
        }
        fs::write(&seg1, b"orphaned retry segment file").unwrap();

        let reopened = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        assert!(
            !seg1.exists(),
            "ChainStore::open must remove unreferenced higher block segments"
        );
        assert_eq!(
            fs::metadata(&seg0).unwrap().len(),
            committed_len,
            "ChainStore::open must truncate orphaned trailing bytes in active block segment"
        );
        assert_eq!(
            reopened.read_block(1).unwrap().unwrap().block_hash(),
            blk1.block_hash()
        );
    }

    #[test]
    fn non_durable_headers_and_prepared_blocks_persist_after_flush_and_match_connect_blocks() {
        let dir_prepared = tempdir().unwrap();
        let dir_direct = tempdir().unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x44; 20]), Network::Mainnet);

        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_000, vec![cb1]);
        let cb2 = make_coinbase(2, bob.script_pubkey(), 50_0000_0000);
        let spend1 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(49_9990_0000),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend1_txid = spend1.txid();
        let cb2_txid = cb2.txid();
        let blk2 = make_block(&blk1, 1_420_000_150, vec![cb2, spend1]);

        let expected_headers: Vec<(u32, HeaderMeta)> = [(0u32, &genesis), (1, &blk1), (2, &blk2)]
            .into_iter()
            .map(|(h, blk)| {
                (
                    h,
                    HeaderMeta {
                        hash: *blk.block_hash().as_bytes(),
                        prev_hash: *blk.header.prev_blockhash.as_bytes(),
                        merkle_root: *blk.header.merkle_root.as_bytes(),
                        version: blk.header.version,
                        time: blk.header.time,
                        bits: blk.header.bits,
                        pow_era: PowEra::from_header(&blk.header),
                        chain_work: [h as u8; 32],
                        pow_verified: true,
                    },
                )
            })
            .collect();

        let direct_store =
            ChainStore::open(dir_direct.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        direct_store.put_headers_batch(&expected_headers).unwrap();
        let direct_summary = direct_store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let confirmed_txids = {
            let store =
                ChainStore::open(dir_prepared.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
            store
                .put_headers_batch_with_durability(&expected_headers, false)
                .unwrap();
            store.flush_durable().unwrap();

            let prepared = vec![
                PreparedBlock::from_block(0, genesis.clone()).unwrap(),
                PreparedBlock::from_block(1, blk1.clone()).unwrap(),
                PreparedBlock::from_block(2, blk2.clone()).unwrap(),
            ];
            let (prep_summary, txids) = store
                .connect_prepared_blocks_batch(&prepared, true, false)
                .unwrap();
            assert_eq!(prep_summary, direct_summary);
            store.flush_durable_with_blobs().unwrap();
            txids
        };

        assert_eq!(
            confirmed_txids,
            vec![
                genesis.transactions[0].txid(),
                cb1_txid,
                cb2_txid,
                spend1_txid
            ]
        );

        let reopened =
            ChainStore::open(dir_prepared.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        assert_eq!(reopened.chain_summary().unwrap(), direct_summary);
        for (h, hdr) in &expected_headers {
            assert_eq!(
                reopened
                    .get_header_height_by_hash(&firo_rs::BlockHash::from_bytes(hdr.hash))
                    .unwrap(),
                Some(*h)
            );
        }
        assert_eq!(
            reopened.read_block(2).unwrap().unwrap().block_hash(),
            blk2.block_hash()
        );
        let bob_key = AddrKey::from_script(&bob.script_pubkey(), Network::Mainnet).unwrap();
        assert_eq!(
            reopened.get_addr_summary(&bob_key).unwrap(),
            direct_store.get_addr_summary(&bob_key).unwrap()
        );
    }

    #[test]
    fn rollback_refreshes_chart_daily_last_bits_on_surviving_days() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x55; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        // Day A (height 1 & 2) with distinct bits, then Day B (height 3), then a non-monotonic
        // timestamp back on Day A (height 4) so rolling back to height 2 exercises both tip-day
        // and earlier-day refresh paths.
        let day_a = 1_750_000_000u32;
        let day_b = day_a + 86_400;

        let mut blk1 = make_block(
            &genesis,
            day_a,
            vec![make_coinbase(1, alice.script_pubkey(), 50_0000_0000)],
        );
        blk1.header.bits = 0x1d00_ffff;

        let mut blk2 = make_block(
            &blk1,
            day_a + 300,
            vec![make_coinbase(2, alice.script_pubkey(), 50_0000_0000)],
        );
        blk2.header.bits = 0x1c00_abcd;

        let mut blk3 = make_block(
            &blk2,
            day_b,
            vec![make_coinbase(3, alice.script_pubkey(), 50_0000_0000)],
        );
        blk3.header.bits = 0x1b00_1234;

        let mut blk4 = make_block(
            &blk3,
            day_a + 600,
            vec![make_coinbase(4, alice.script_pubkey(), 50_0000_0000)],
        );
        blk4.header.bits = 0x1a00_9999;

        store
            .connect_blocks_batch(&[
                (0, &genesis),
                (1, &blk1),
                (2, &blk2),
                (3, &blk3),
                (4, &blk4),
            ])
            .unwrap();

        let day_a_key = day_a / 86_400;
        let day_b_key = day_b / 86_400;
        let before = store.list_daily_stats().unwrap();
        assert_eq!(
            before
                .iter()
                .find(|(d, _)| *d == day_a_key)
                .unwrap()
                .1
                .last_bits,
            0x1a00_9999
        );

        // Roll back block 4 -> tip is height 3 (Day B), while Day A survives with block 2 as latest.
        store.rollback_to_height(3).unwrap();
        let after_3 = store.list_daily_stats().unwrap();
        assert_eq!(
            after_3
                .iter()
                .find(|(d, _)| *d == day_a_key)
                .unwrap()
                .1
                .last_bits,
            0x1c00_abcd,
            "surviving earlier UTC day must refresh last_bits on non-monotonic rollback"
        );
        assert_eq!(
            after_3
                .iter()
                .find(|(d, _)| *d == day_b_key)
                .unwrap()
                .1
                .last_bits,
            0x1b00_1234
        );

        // Roll back to height 1 -> Day B is deleted and Day A reverts to block 1's bits.
        store.rollback_to_height(1).unwrap();
        let after_1 = store.list_daily_stats().unwrap();
        assert!(
            after_1.iter().all(|(d, _)| *d != day_b_key),
            "empty rolled-back UTC day must be removed"
        );
        assert_eq!(
            after_1
                .iter()
                .find(|(d, _)| *d == day_a_key)
                .unwrap()
                .1
                .last_bits,
            0x1d00_ffff,
            "surviving tip UTC day must refresh last_bits to new tip's bits"
        );
    }

    #[test]
    fn normalize_ip_subnet_and_sanitize_peer_str_behave_consistently() {
        let mapped = IpAddr::V6("::ffff:95.179.153.189".parse().unwrap());
        assert_eq!(
            normalize_ip_subnet(mapped),
            IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189))
        );
        let v6_a = IpAddr::V6("2001:db8:1111:2222::1".parse().unwrap());
        let v6_b = IpAddr::V6("2001:db8:1111:2222:abcd::99".parse().unwrap());
        assert_eq!(normalize_ip_subnet(v6_a), normalize_ip_subnet(v6_b));
        assert_eq!(
            sanitize_peer_str("  \x00Hello\r\nWorld\x1f  ", 8),
            "HelloWor"
        );
    }

    #[test]
    fn crawler_store_save_nodes_replaces_existing_rows() {
        let dir = tempdir().unwrap();
        let cs = CrawlerStore::open(dir.path()).unwrap();
        let make_node = |key: &str, host: &str| CrawledNode {
            key: key.into(),
            host: host.into(),
            port: 8168,
            net_type: "ipv4".into(),
            user_agent: "/Firo:0.14.14/".into(),
            protocol_version: 90032,
            services: 1,
            start_height: 1_000_000,
            latency_ms: 25,
            is_masternode: false,
            first_seen: 100,
            last_seen: 100,
            last_success: 100,
        };
        cs.save_nodes(&[
            make_node("1.1.1.1:8168", "1.1.1.1"),
            make_node("2.2.2.2:8168", "2.2.2.2"),
        ])
        .unwrap();
        assert_eq!(cs.load_nodes().unwrap().len(), 2);

        cs.save_nodes(&[make_node("3.3.3.3:8168", "3.3.3.3")])
            .unwrap();
        let loaded = cs.load_nodes().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].key, "3.3.3.3:8168");

        // Saving identical node again leaves it intact (diff/upsert no-op path).
        cs.save_nodes(&[make_node("3.3.3.3:8168", "3.3.3.3")])
            .unwrap();
        assert_eq!(cs.load_nodes().unwrap().len(), 1);

        // Batched geo lookups and age/count pruning.
        let mk_geo = |ts: u64| GeoRecord {
            country_code: "US".into(),
            country_name: "United States".into(),
            city: "NYC".into(),
            lat: 40.7,
            lon: -74.0,
            asn: "AS15169".into(),
            fetched_at: ts,
        };
        cs.put_geo_batch(&[
            ("1.1.1.1".into(), mk_geo(100)),
            ("2.2.2.2".into(), mk_geo(200)),
            ("3.3.3.3".into(), mk_geo(300)),
            ("4.4.4.4".into(), mk_geo(400)),
        ])
        .unwrap();
        let batch = cs
            .get_geo_batch(&["1.1.1.1", "3.3.3.3", "9.9.9.9"])
            .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch["1.1.1.1"].fetched_at, 100);
        assert_eq!(batch["3.3.3.3"].fetched_at, 300);

        // Cutoff removes 1.1.1.1 (< 150), then max_entries=2 evicts oldest remaining (2.2.2.2).
        let removed = cs.prune_geo_older_than(150, 2).unwrap();
        assert_eq!(removed, 2);
        assert!(cs.get_geo("1.1.1.1").unwrap().is_none());
        assert!(cs.get_geo("2.2.2.2").unwrap().is_none());
        assert!(cs.get_geo("3.3.3.3").unwrap().is_some());
        assert!(cs.get_geo("4.4.4.4").unwrap().is_some());

        drop(cs);
        assert_eq!(CrawlerStore::node_count_read_only(dir.path()).unwrap(), 1);
    }

    #[test]
    fn is_routable_ip_rejects_special_purpose_and_embedded_ipv6_ranges() {
        for bad in [
            "::1.2.3.4",
            "::ffff:127.0.0.1",
            "64:ff9b::1.2.3.4",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:0102:0304::1",
            "3fff::1",
            "5f00::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_routable_ip(ip), "{bad} must not be routable");
        }
        for good in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a01:4f8::1",
        ] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(is_routable_ip(ip), "{good} must be routable");
        }
    }

    #[test]
    fn read_status_read_only_leaves_orphan_segments_untouched() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Regtest, 8 * 1024 * 1024).unwrap();
        let genesis = Block::genesis(Network::Regtest);
        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
        drop(store);

        let orphan = dir.path().join("blocks").join("blk00001.dat");
        std::fs::write(&orphan, b"uncommitted-orphan").unwrap();

        let summary = ChainStore::read_status_read_only(dir.path(), Network::Regtest).unwrap();
        assert_eq!(summary.indexed_height, Some(0));
        assert!(
            orphan.exists(),
            "read_status_read_only must not mutate or delete orphan block segments"
        );
        assert!(
            ChainStore::read_status_read_only(dir.path(), Network::Mainnet).is_err(),
            "read_status_read_only must enforce network mismatch"
        );
    }

    #[test]
    fn durable_metadata_commits_flush_dirty_blobs_and_skip_noops() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x66; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_420_000_150, vec![cb1]);

        let prepared = vec![
            PreparedBlock::from_block(0, genesis).unwrap(),
            PreparedBlock::from_block(1, blk1.clone()).unwrap(),
        ];
        // Non-durable connect writes blobs without fsyncing them yet.
        store
            .connect_prepared_blocks_batch(&prepared, false, false)
            .unwrap();
        assert_eq!(store.blob_sync_count(), 0);

        // No-op misses must not open durable commits or sync blobs.
        let gen0 = store.write_generation();
        assert!(
            !store
                .mark_chainlocked(999, &firo_rs::BlockHash::ZERO)
                .unwrap()
        );
        assert!(
            !store
                .mark_tx_islocked(&firo_rs::Txid::from_bytes([0xee; 32]))
                .unwrap()
        );
        assert_eq!(store.blob_sync_count(), 0);
        assert_eq!(store.write_generation(), gen0);

        // First real durable metadata commit must fsync dirty block blobs before redb commits.
        assert!(store.mark_chainlocked(1, &blk1.block_hash()).unwrap());
        assert_eq!(store.blob_sync_count(), 1);
        let gen1 = store.write_generation();
        assert!(gen1 > gen0);

        // Duplicate ChainLock returns Ok(true) via read-only pre-check (no extra write_generation bump or sync).
        assert!(store.mark_chainlocked(1, &blk1.block_hash()).unwrap());
        assert_eq!(store.blob_sync_count(), 1);
        assert_eq!(store.write_generation(), gen1);

        // First real InstantSend lock writes once; duplicate returns Ok(true) via read-only pre-check.
        assert!(store.mark_tx_islocked(&cb1_txid).unwrap());
        let gen2 = store.write_generation();
        assert!(gen2 > gen1);
        assert!(store.mark_tx_islocked(&cb1_txid).unwrap());
        assert_eq!(store.write_generation(), gen2);
    }

    #[test]
    fn spark_name_expiry_boundary_is_strict() {
        use firo_rs::Uint256;
        use firo_rs::primitives::encoding::Encodable;
        use firo_rs::spark::{SparkNameOperation, SparkNameTxData};

        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x77; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);
        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let reg = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0x12; 32]),
            name: "alice".to_string(),
            spark_address: "sm1alice".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 100,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        let mut payload = Vec::new();
        reg.consensus_encode(&mut payload).unwrap();
        let alias_tx = Transaction {
            version: 3,
            tx_type: TxType::Alias,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::from_sat(0), ScriptBuf::new())],
            lock_time: 0,
            extra_payload: payload,
        };
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1, alias_tx]);
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1)])
            .unwrap();

        let rec = store.get_spark_name("alice").unwrap().unwrap();
        assert_eq!(rec.expires_height, 101);
        assert!(is_spark_name_active(&rec, 100));
        assert!(
            !is_spark_name_active(&rec, 101),
            "Spark Name expires at height == expires_height per Firo Core"
        );
    }

    #[test]
    fn rollback_clears_masternodes_quorums_and_batch_lookups_match_single() {
        use firo_rs::evo::{
            DynBitSet, FinalCommitment, LlmqType, ServiceAddr, SimplifiedMnList,
            SimplifiedMnListEntry,
        };
        use firo_rs::{BlockHash, Txid, Uint256};

        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x88; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x99; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        let cb1 = make_coinbase(1, alice.script_pubkey(), 50_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1]);

        let cb2 = make_coinbase(2, bob.script_pubkey(), 50_0000_0000);
        let spend = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(49_9990_0000),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend_txid = spend.txid();
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, spend]);
        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        // Batch tx_loc lookup matches single lookups.
        let missing = firo_rs::Txid::from_bytes([0xfe; 32]);
        let locs = store
            .get_tx_locs_batch(&[cb1_txid, spend_txid, missing])
            .unwrap();
        assert_eq!(locs[0], store.get_tx_loc(&cb1_txid).unwrap());
        assert_eq!(locs[1], store.get_tx_loc(&spend_txid).unwrap());
        assert!(locs[2].is_none());

        // Single-transaction spent-by lookup returns exact spenders per vout.
        assert_eq!(
            store.get_spent_by_tx(&cb1_txid, 1).unwrap(),
            vec![Some((spend_txid, 0))]
        );
        assert_eq!(store.get_spent_by_tx(&spend_txid, 1).unwrap(), vec![None]);

        // Populate masternodes & quorums at height 2, then roll back to height 1.
        let mut mn_list = SimplifiedMnList::new(blk2.block_hash());
        mn_list.upsert(SimplifiedMnListEntry {
            pro_reg_tx_hash: Txid::from_bytes([0x11; 32]),
            confirmed_hash: BlockHash::from_bytes([0x22; 32]),
            service: ServiceAddr {
                ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 95, 179, 153, 189],
                port: 8168,
            },
            pub_key_operator: [0x33; 48],
            key_id_voting: PubkeyHash::from_bytes([0x44; 20]),
            is_valid: true,
        });
        let q = FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type: LlmqType::Llmq5_60,
            quorum_hash: BlockHash::from_bytes([0x55; 32]),
            signers: DynBitSet::new(vec![true; 5]),
            valid_members: DynBitSet::new(vec![true; 5]),
            quorum_public_key: [0x66; 48],
            quorum_vvec_hash: Uint256::from_bytes([0x77; 32]),
            quorum_sig: [0x88; 96],
            members_sig: [0x99; 96],
        };
        store.update_masternodes(2, &mn_list, &[q]).unwrap();
        assert_eq!(store.list_masternodes(10).unwrap().len(), 1);
        assert_eq!(store.cached_quorums().unwrap().len(), 1);
        let qgen_before = store.quorum_generation();

        let rb_sum = store.rollback_to_height(1).unwrap();
        assert!(rb_sum.mn_list_height.is_none());
        assert_eq!(rb_sum.mn_total, 0);
        assert_eq!(rb_sum.mn_valid, 0);
        assert_eq!(store.list_masternodes(10).unwrap().len(), 0);
        assert_eq!(store.list_quorums().unwrap().len(), 0);
        assert_eq!(store.cached_quorums().unwrap().len(), 0);
        assert!(store.quorum_generation() > qgen_before);
    }

    #[test]
    fn rejects_legacy_schema_versions_on_open_and_read_only_status() {
        for legacy_ver in [1u32, 2u32] {
            let dir = tempdir().unwrap();
            {
                let store =
                    ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
                store.debug_set_schema_version(legacy_ver).unwrap();
            }

            let open_err = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024)
                .err()
                .expect("legacy schema must fail fast on open");
            assert!(
                open_err.to_string().contains(&format!(
                    "unsupported chain.redb schema version {legacy_ver} (expected 3)"
                )),
                "unexpected open error: {open_err}"
            );

            let ro_err = ChainStore::read_status_read_only(dir.path(), Network::Mainnet)
                .expect_err("legacy schema must fail fast on read-only status");
            assert!(
                ro_err.to_string().contains(&format!(
                    "unsupported chain.redb schema version {legacy_ver} (expected 3)"
                )),
                "unexpected read-only error: {ro_err}"
            );
        }
    }

    #[test]
    fn supply_excludes_tx_fees_handles_underminted_and_rolls_back_symmetrically() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);

        let genesis = Block::genesis(Network::Mainnet);

        // Block 1: 50 FIRO subsidy, no fees.
        let cb1 = make_coinbase(1, alice.script_pubkey(), 5_000_000_000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1]);

        // Block 2: 50 FIRO subsidy + 0.001 FIRO claimed fee (coinbase = 50.001 FIRO).
        let spend1 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(4_999_900_000),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let spend1_txid = spend1.txid();
        let cb2 = make_coinbase(2, bob.script_pubkey(), 5_000_100_000);
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, spend1]);

        // Block 3 (next UTC day): miner under-mints 40 FIRO and fails to claim 0.01 FIRO fee
        // -> net minted = 40.00 - 0.01 = 39.99 FIRO.
        let spend2 = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(spend1_txid, 0), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(4_998_900_000),
                alice.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb3 = make_coinbase(3, alice.script_pubkey(), 4_000_000_000);
        let blk3 = make_block(&blk2, 1_750_086_400, vec![cb3, spend2]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();

        let summary = store.chain_summary().unwrap();
        // 0 + 50.00 + 50.00 + 39.99 = 139.99 FIRO (NOT 140.001 FIRO).
        assert_eq!(summary.total_issued_sat, 13_999_000_000);

        let daily = store.list_daily_stats().unwrap();
        let day1 = 1_750_000_000 / 86_400;
        let day2 = 1_750_086_400 / 86_400;
        assert_eq!(
            daily.iter().find(|(d, _)| *d == day1).unwrap().1.issued_sat,
            10_000_000_000
        );
        assert_eq!(
            daily.iter().find(|(d, _)| *d == day2).unwrap().1.issued_sat,
            3_999_000_000
        );

        // Raw BlockMeta still records full coinbase_value_sat and total_fees_sat separately.
        let m2 = store.get_block_meta(2).unwrap().unwrap();
        assert_eq!(m2.coinbase_value_sat, 5_000_100_000);
        assert_eq!(m2.total_fees_sat, 100_000);

        // Roll back block 3, then block 2 — exact inverse.
        let rb2 = store.rollback_to_height(2).unwrap();
        assert_eq!(rb2.total_issued_sat, 10_000_000_000);
        let rb1 = store.rollback_to_height(1).unwrap();
        assert_eq!(rb1.total_issued_sat, 5_000_000_000);
        let daily_after = store.list_daily_stats().unwrap();
        assert_eq!(
            daily_after
                .iter()
                .find(|(d, _)| *d == day1)
                .unwrap()
                .1
                .issued_sat,
            5_000_000_000
        );
        assert!(daily_after.iter().all(|(d, _)| *d != day2));
    }

    #[test]
    fn supply_breakdown_applies_mainnet_historical_adjustments_at_exact_heights() {
        let mined = 1_875_478_515_172_169u64;

        // Before genesis / before Zerocoin disable: zero adjustments.
        let pre = supply_breakdown(
            Network::Mainnet,
            Some(MAINNET_ZEROCOIN_CLOSE_HEIGHT - 1),
            mined,
        );
        assert_eq!(pre.net_adjustment_sat, 0);
        assert_eq!(pre.circulating_supply_sat, mined);

        // At Zerocoin disable (157,000): +498,397 FIRO.
        let at_zc = supply_breakdown(Network::Mainnet, Some(MAINNET_ZEROCOIN_CLOSE_HEIGHT), mined);
        assert_eq!(at_zc.zerocoin_forge_sat, 49_839_700_000_000);
        assert_eq!(at_zc.cve_2018_17144_sat, 0);
        assert_eq!(at_zc.unrecoverable_burn_sat, 0);
        assert_eq!(at_zc.net_adjustment_sat, 49_839_700_000_000);
        assert_eq!(at_zc.circulating_supply_sat, mined + 49_839_700_000_000);

        // At CVE-2018-17144 (293,526): +498,397 + 320,841.99803185 FIRO.
        let at_cve = supply_breakdown(Network::Mainnet, Some(MAINNET_CVE_17144_HEIGHT), mined);
        assert_eq!(at_cve.cve_2018_17144_sat, 32_084_199_803_185);
        assert_eq!(at_cve.unrecoverable_burn_sat, 0);
        assert_eq!(at_cve.net_adjustment_sat, 81_923_899_803_185);

        // At/after burn tx (343,318): net +651,137.31765720 FIRO.
        let at_tip = supply_breakdown(Network::Mainnet, Some(1_440_079), mined);
        assert_eq!(at_tip.unrecoverable_burn_sat, -16_810_168_037_465);
        assert_eq!(at_tip.net_adjustment_sat, 65_113_731_765_720);
        assert_eq!(at_tip.circulating_supply_sat, 1_940_592_246_937_889);

        // Non-mainnet networks never apply mainnet historical adjustments.
        for net in [Network::Testnet, Network::Devnet, Network::Regtest] {
            let b = supply_breakdown(net, Some(1_500_000), mined);
            assert_eq!(b.net_adjustment_sat, 0);
            assert_eq!(b.circulating_supply_sat, mined);
        }
    }

    #[test]
    fn duplicate_input_tx_computes_exact_fee_without_double_spending_utxo() {
        let dir = tempdir().unwrap();
        let store = ChainStore::open(dir.path(), Network::Mainnet, 8 * 1024 * 1024).unwrap();
        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x51; 20]), Network::Mainnet);
        let bob = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x52; 20]), Network::Mainnet);
        let genesis = Block::genesis(Network::Mainnet);

        let cb1 = make_coinbase(1, alice.script_pubkey(), 5_000_000_000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, 1_750_000_000, vec![cb1]);

        // CVE-2018-17144 style tx: spends cb1:0 twice (total_in = 100 FIRO), outputs 99.99999033 FIRO
        // leaving 967 sat fee claimed in cb2 (25.00000967 FIRO).
        let dup_tx = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![
                TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new()),
                TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new()),
            ],
            outputs: vec![TxOut::new(
                Amount::from_sat(9_999_999_033),
                bob.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb2 = make_coinbase(2, bob.script_pubkey(), 2_500_000_967);
        let blk2 = make_block(&blk1, 1_750_000_150, vec![cb2, dup_tx]);

        store
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2)])
            .unwrap();

        let m2 = store.get_block_meta(2).unwrap().unwrap();
        assert_eq!(m2.total_fees_sat, 967);
        assert_eq!(m2.coinbase_value_sat, 2_500_000_967);
        // Net minted: 50 FIRO (block 1) + 25 FIRO (block 2) = 75 FIRO exact.
        assert_eq!(
            store.chain_summary().unwrap().total_issued_sat,
            7_500_000_000
        );
        // Rollback cleanly restores block 1 state.
        let rb = store.rollback_to_height(1).unwrap();
        assert_eq!(rb.total_issued_sat, 5_000_000_000);
    }

    #[test]
    fn spark_pool_rich_list_wealth_distribution_and_block_txids_survive_rollback() {
        use std::collections::BTreeMap;

        use firo_rs::Uint256;
        use firo_rs::primitives::script::Opcode;
        use firo_rs::spark::{
            BpPlusProof, ChaumProofV1, ChaumProofV2, GrootleProof, SchnorrProof, SparkPoint,
            SpendTransaction, SpendTransactionVersion,
        };

        let alice = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x11; 20]), Network::Mainnet);
        let bob =
            TransparentAddress::exchange(PubkeyHash::from_bytes([0x22; 20]), Network::Mainnet);
        let carol = TransparentAddress::p2pkh(PubkeyHash::from_bytes([0x33; 20]), Network::Mainnet);
        let ak_alice = AddrKey::from_address(&alice);
        let ak_bob = AddrKey::from_address(&bob);
        let ak_carol = AddrKey::from_address(&carol);

        let dir_single = tempdir().unwrap();
        let dir_batch = tempdir().unwrap();
        let store =
            ChainStore::open(dir_single.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();
        let store_batch =
            ChainStore::open(dir_batch.path(), Network::Mainnet, 16 * 1024 * 1024).unwrap();

        let genesis = Block::genesis(Network::Mainnet);
        let t1 = 1_750_000_000u32;
        let t2 = t1 + 150;
        let t3 = t1 + 86_400; // Day 2

        // Block 1 (Day 1): Alice receives 500 FIRO coinbase.
        let cb1 = make_coinbase(1, alice.script_pubkey(), 500_0000_0000);
        let cb1_txid = cb1.txid();
        let blk1 = make_block(&genesis, t1, vec![cb1]);

        // Block 2 (Day 1): Alice mints 100 FIRO into Spark (2 OP_SPARKMINT outputs of 60 + 40),
        // sends 50 FIRO to Bob, 5 FIRO to Carol, and keeps 344.99 FIRO change (0.01 FIRO tx fee).
        let mut mint_script = vec![Opcode::OP_SPARKMINT.to_u8()];
        mint_script.extend_from_slice(&[0x42; 33]);
        let mint_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(cb1_txid, 0), ScriptBuf::new())],
            outputs: vec![
                TxOut::new(
                    Amount::from_sat(60_0000_0000),
                    ScriptBuf::from_bytes(mint_script.clone()),
                ),
                TxOut::new(
                    Amount::from_sat(40_0000_0000),
                    ScriptBuf::from_bytes(mint_script),
                ),
                TxOut::new(Amount::from_sat(50_0000_0000), bob.script_pubkey()),
                TxOut::new(Amount::from_sat(5_0000_0000), carol.script_pubkey()),
                TxOut::new(Amount::from_sat(344_9900_0000), alice.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let mint_txid = mint_tx.txid();
        let cb2 = make_coinbase(2, alice.script_pubkey(), 10_0000_0000);
        let cb2_txid = cb2.txid();
        let blk2 = make_block(&blk1, t2, vec![cb2, mint_tx]);

        // Block 3 (Day 2):
        //  - Spark V2 spend unshields 30 FIRO to Carol, pays 0.01 FIRO Spark fee, creates 1 SMint coin
        //    and reveals 2 tags (net Spark pool drops from 100 FIRO to 69.99 FIRO).
        //  - Bob drains his entire 50 FIRO to Carol (Bob balance -> 0, removed from addr_by_balance!).
        let spend_payload_obj = SpendTransaction {
            version: SpendTransactionVersion::V1,
            expected_output_count: 1,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash: BTreeMap::new(),
            cover_set_ids: vec![0, 0],
            fee: 1_000_000, // 0.01 FIRO
            vout: 0,
            extension_commitment: Uint256::ZERO,
            s1: vec![SparkPoint::GENERATOR, SparkPoint::GENERATOR],
            c1: vec![SparkPoint::GENERATOR, SparkPoint::GENERATOR],
            tags: vec![SparkPoint::GENERATOR, SparkPoint::GENERATOR],
            grootle_proofs: vec![GrootleProof::default(), GrootleProof::default()],
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: ChaumProofV2::default(),
            balance_proof: SchnorrProof::default(),
            range_proof: BpPlusProof::default(),
        };
        let mut spend_payload = Vec::new();
        spend_payload_obj
            .encode_payload(&mut spend_payload)
            .unwrap();
        let mut smint_script = vec![Opcode::OP_SPARKSMINT.to_u8()];
        smint_script.extend_from_slice(&[0x55; 33]);
        let spark_spend = Transaction {
            version: 3,
            tx_type: TxType::Spark,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![
                TxOut::new(Amount::from_sat(0), ScriptBuf::from_bytes(smint_script)),
                TxOut::new(Amount::from_sat(30_0000_0000), carol.script_pubkey()),
            ],
            lock_time: 0,
            extra_payload: spend_payload,
        };
        let spark_spend_txid = spark_spend.txid();
        let bob_drain = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::new(mint_txid, 2), ScriptBuf::new())],
            outputs: vec![TxOut::new(
                Amount::from_sat(49_9900_0000),
                carol.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let cb3 = make_coinbase(3, alice.script_pubkey(), 10_0000_0000);
        let blk3 = make_block(&blk2, t3, vec![cb3, spark_spend, bob_drain]);

        store.connect_blocks_batch(&[(0, &genesis)]).unwrap();
        store.connect_blocks_batch(&[(1, &blk1)]).unwrap();
        store.connect_blocks_batch(&[(2, &blk2)]).unwrap();

        // Check block_txids O(1) lookup (no block blob decode).
        assert_eq!(
            store.get_block_txids(2).unwrap(),
            Some(vec![cb2_txid, mint_txid])
        );

        let s2 = store.chain_summary().unwrap();
        assert_eq!(s2.total_spark_mints, 2);
        assert_eq!(s2.total_spark_spends, 0);
        assert_eq!(s2.total_spark_minted_sat, 100_0000_0000);
        assert_eq!(s2.total_spark_unshielded_sat, 0);
        assert_eq!(s2.total_spark_fees_sat, 0);
        assert_eq!(s2.spark_pool_sat, 100_0000_0000);
        assert_eq!(s2.total_spark_coins, 2);
        assert_eq!(s2.total_spark_tags, 0);
        assert_eq!(s2.funded_address_count, 3);

        let rich2 = store.list_rich_addresses(10).unwrap();
        assert_eq!(rich2.len(), 3);
        assert_eq!(rich2[0].0, ak_alice);
        assert_eq!(rich2[0].1.balance_sat, 354_9900_0000); // 344.99 change + 10 cb2
        assert_eq!(rich2[1].0, ak_bob);
        assert_eq!(rich2[1].1.balance_sat, 50_0000_0000);
        assert_eq!(rich2[2].0, ak_carol);
        assert_eq!(rich2[2].1.balance_sat, 5_0000_0000);

        let dist2 = store.wealth_distribution().unwrap();
        // Carol (5 FIRO) -> tier 1 ("1 – 10 FIRO"); Bob (50 FIRO) -> tier 2 ("10 – 100 FIRO");
        // Alice (354.99 FIRO) -> tier 3 ("100 – 1,000 FIRO").
        assert_eq!(dist2[1].address_count, 1);
        assert_eq!(dist2[1].balance_sat, 5_0000_0000);
        assert_eq!(dist2[2].address_count, 1);
        assert_eq!(dist2[2].balance_sat, 50_0000_0000);
        assert_eq!(dist2[3].address_count, 1);
        assert_eq!(dist2[3].balance_sat, 354_9900_0000);

        let day1 = t1 / 86_400;
        let day2 = t3 / 86_400;
        let daily2 = store.list_daily_stats().unwrap();
        let d1_at_2 = daily2.iter().find(|(d, _)| *d == day1).unwrap().1;
        assert_eq!(d1_at_2.spark_minted_sat, 100_0000_0000);
        assert_eq!(d1_at_2.spark_unshielded_sat, 0);
        assert_eq!(d1_at_2.spark_fees_sat, 0);
        assert_eq!(d1_at_2.end_spark_pool_sat, 100_0000_0000);

        // Connect Block 3: Spark spend reduces pool to 69.99 FIRO; Bob drains to 0!
        store.connect_blocks_batch(&[(3, &blk3)]).unwrap();
        let s3 = store.chain_summary().unwrap();
        assert_eq!(s3.total_spark_mints, 2);
        assert_eq!(s3.total_spark_spends, 1);
        assert_eq!(s3.total_spark_minted_sat, 100_0000_0000);
        assert_eq!(s3.total_spark_unshielded_sat, 30_0000_0000);
        assert_eq!(s3.total_spark_fees_sat, 1_000_000);
        assert_eq!(s3.spark_pool_sat, 69_9900_0000);
        assert_eq!(s3.total_spark_coins, 3); // 2 mints + 1 smint
        assert_eq!(s3.total_spark_tags, 2);
        assert_eq!(s3.funded_address_count, 2); // Alice + Carol (Bob drained to 0)

        let rich3 = store.list_rich_addresses(10).unwrap();
        assert_eq!(rich3.len(), 2);
        assert_eq!(rich3[0].0, ak_alice);
        assert_eq!(rich3[0].1.balance_sat, 364_9900_0000);
        assert_eq!(rich3[1].0, ak_carol);
        assert_eq!(rich3[1].1.balance_sat, 84_9900_0000); // 5 + 30 spark + 49.99 bob

        // Spark events reverse cursor pagination.
        let evs1 = store.list_spark_events(None, 1).unwrap();
        assert_eq!(evs1.len(), 1);
        assert_eq!(evs1[0].0, 3);
        assert_eq!(evs1[0].2.txid, spark_spend_txid.to_bytes());
        assert_eq!(evs1[0].2.transparent_out_sat, 30_0000_0000);
        assert_eq!(evs1[0].2.fee_sat, 1_000_000);
        let evs2 = store
            .list_spark_events(Some((evs1[0].0, evs1[0].1)), 5)
            .unwrap();
        assert_eq!(evs2.len(), 1);
        assert_eq!(evs2[0].0, 2);
        assert_eq!(evs2[0].2.txid, mint_txid.to_bytes());
        assert_eq!(evs2[0].2.minted_sat, 100_0000_0000);

        let daily3 = store.list_daily_stats().unwrap();
        let d2_at_3 = daily3.iter().find(|(d, _)| *d == day2).unwrap().1;
        assert_eq!(d2_at_3.spark_minted_sat, 0);
        assert_eq!(d2_at_3.spark_unshielded_sat, 30_0000_0000);
        assert_eq!(d2_at_3.spark_fees_sat, 1_000_000);
        assert_eq!(d2_at_3.end_spark_pool_sat, 69_9900_0000);

        // Batch-connect parity across every table (including block_txids, addr_txs, addr_by_balance).
        store_batch
            .connect_blocks_batch(&[(0, &genesis), (1, &blk1), (2, &blk2), (3, &blk3)])
            .unwrap();
        assert_eq!(
            store_batch.debug_dump_all_tables().unwrap(),
            store.debug_dump_all_tables().unwrap()
        );

        // Rollback to Block 2 restores exact Spark pool, Bob's funded entry, rich list, block_txids & daily stats.
        store.rollback_to_height(2).unwrap();
        assert_eq!(store.chain_summary().unwrap(), s2);
        assert_eq!(store.list_rich_addresses(10).unwrap(), rich2);
        assert_eq!(store.wealth_distribution().unwrap(), dist2);
        assert_eq!(store.list_daily_stats().unwrap(), daily2);
        assert!(store.get_block_txids(3).unwrap().is_none());
    }
}
