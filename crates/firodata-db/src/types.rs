//! Compact binary records persisted in `chain.redb` and `crawler.redb`.

use firo_rs::primitives::script::Opcode;
use firo_rs::{
    BlockHeader, HeaderPow, Network, PubkeyHash, ScriptBuf, ScriptHash, TransparentAddress,
    TransparentAddressKind,
};
use serde::{Deserialize, Serialize};

/// Firo proof-of-work era discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PowEra {
    /// Pre-MTP legacy blocks (Scrypt / Lyra2z).
    Legacy = 0,
    /// Merkle Tree Proof era.
    Mtp = 1,
    /// FiroPoW (ProgPoW 0.9.4) era.
    FiroPow = 2,
}

impl PowEra {
    /// Derives the PoW era from a decoded [`BlockHeader`].
    #[inline]
    pub const fn from_header(header: &BlockHeader) -> Self {
        match header.pow {
            HeaderPow::Legacy { .. } => Self::Legacy,
            HeaderPow::Mtp { .. } => Self::Mtp,
            HeaderPow::ProgPow { .. } => Self::FiroPow,
        }
    }

    /// Human-readable label for explorer badges.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Legacy => "Legacy",
            Self::Mtp => "MTP",
            Self::FiroPow => "FiroPoW",
        }
    }
}

/// Stored block header metadata (persisted during header-first sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderMeta {
    /// Block hash (internal little-endian bytes).
    pub hash: [u8; 32],
    /// Previous block hash.
    pub prev_hash: [u8; 32],
    /// Transaction merkle root.
    pub merkle_root: [u8; 32],
    /// Block version (`nVersion`).
    pub version: i32,
    /// Block Unix timestamp (`nTime`).
    pub time: u32,
    /// Compact difficulty target (`nBits`).
    pub bits: u32,
    /// PoW era of this header.
    pub pow_era: PowEra,
    /// Cumulative chain work up to and including this header (big-endian u256 bytes).
    pub chain_work: [u8; 32],
    /// Whether this header's FiroPoW was cryptographically verified.
    pub pow_verified: bool,
}

/// Pointer into an append-only compressed block segment file (`blocks/blkNNNNN.dat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlockBlobPtr {
    /// Segment file number (`blk{file_id:05}.dat`).
    pub file_id: u32,
    /// Byte offset inside the segment file.
    pub offset: u64,
    /// Compressed payload length in bytes (excluding the 5-byte record framing).
    pub compressed_len: u32,
    /// Uncompressed serialized block length in bytes.
    pub raw_len: u32,
}

/// Indexed block summary stored in `blocks_by_height`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMeta {
    /// Block height.
    pub height: u32,
    /// Block hash (internal bytes).
    pub hash: [u8; 32],
    /// Previous block hash.
    pub prev_hash: [u8; 32],
    /// Transaction merkle root.
    pub merkle_root: [u8; 32],
    /// Block version.
    pub version: i32,
    /// Unix timestamp.
    pub time: u32,
    /// Compact target bits (`nBits`).
    pub bits: u32,
    /// PoW era.
    pub pow_era: PowEra,
    /// Mining nonce (`nNonce` or `nNonce64`).
    pub nonce: u64,
    /// Optional FiroPoW mix hash.
    pub mix_hash: Option<[u8; 32]>,
    /// Uncompressed block byte size.
    pub size: u32,
    /// Total number of transactions in the block.
    pub tx_count: u32,
    /// Sum of transparent output values in satoshis (excluding coinbase).
    pub total_out_sat: u64,
    /// Total transaction fees in satoshis.
    pub total_fees_sat: u64,
    /// Coinbase block reward + fees paid out in satoshis.
    pub coinbase_value_sat: u64,
    /// Number of Spark mint outputs in this block.
    pub spark_mints: u32,
    /// Number of Spark spend transactions (V1/V2) in this block.
    pub spark_spends: u32,
    /// Whether this block has a verified LLMQ ChainLock signature.
    pub chainlocked: bool,
    /// Pointer to compressed raw block bytes in the segment store.
    pub blob: BlockBlobPtr,
}

/// Transaction location and summary stored in `tx_loc` (keyed by `txid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLoc {
    /// Block height containing this transaction.
    pub height: u32,
    /// Zero-based index inside the block's transaction list.
    pub tx_index: u32,
    /// Special transaction type discriminant (`TxType::to_i16()`).
    pub tx_type: i16,
    /// Total input value in satoshis (transparent inputs).
    pub total_in_sat: u64,
    /// Total output value in satoshis (transparent outputs).
    pub total_out_sat: u64,
    /// Transaction fee in satoshis (`0` for coinbase).
    pub fee_sat: u64,
    /// Whether this transaction received a verified InstantSend lock (`ISLOCK`).
    pub is_locked: bool,
}

/// High-level output script classification for explorer display and indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ScriptKind {
    /// Standard Pay-to-PubKey-Hash.
    P2pkh = 0,
    /// Standard Pay-to-Script-Hash.
    P2sh = 1,
    /// Firo transparent-only Exchange address (`OP_EXCHANGEADDR` + P2PKH).
    Exchange = 2,
    /// Pay-to-PubKey (`<pubkey> OP_CHECKSIG`).
    P2pk = 3,
    /// Provably unspendable `OP_RETURN` data carrier.
    OpReturn = 4,
    /// Spark transparent-to-shielded mint (`OP_SPARKMINT`).
    SparkMint = 5,
    /// Spark shielded-to-shielded spend output (`OP_SPARKSMINT`).
    SparkSMint = 6,
    /// Legacy Zerocoin mint (`OP_ZEROCOINMINT`).
    ZerocoinMint = 7,
    /// Legacy Sigma mint (`OP_SIGMAMINT`).
    SigmaMint = 8,
    /// Legacy Lelantus mint (`OP_LELANTUSMINT` / `OP_LELANTUSJMINT`).
    LelantusMint = 9,
    /// Non-standard or unrecognized locking script.
    NonStandard = 255,
}

impl ScriptKind {
    /// Classifies a locking script (`scriptPubKey`).
    pub fn classify(script: &ScriptBuf) -> Self {
        let b = script.as_bytes();
        if b.is_empty() {
            return Self::NonStandard;
        }
        if script.is_p2pkh() {
            return Self::P2pkh;
        }
        if script.is_p2sh() {
            return Self::P2sh;
        }
        if script.is_exchange_p2pkh() {
            return Self::Exchange;
        }
        if (b.len() == 35 && b[0] == 33 && b[34] == Opcode::OP_CHECKSIG.to_u8())
            || (b.len() == 67 && b[0] == 65 && b[66] == Opcode::OP_CHECKSIG.to_u8())
        {
            return Self::P2pk;
        }
        match b[0] {
            x if x == Opcode::OP_RETURN.to_u8() => Self::OpReturn,
            x if x == Opcode::OP_SPARKMINT.to_u8() => Self::SparkMint,
            x if x == Opcode::OP_SPARKSMINT.to_u8() => Self::SparkSMint,
            x if x == Opcode::OP_ZEROCOINMINT.to_u8() => Self::ZerocoinMint,
            x if x == Opcode::OP_SIGMAMINT.to_u8() => Self::SigmaMint,
            x if x == Opcode::OP_LELANTUSMINT.to_u8() || x == Opcode::OP_LELANTUSJMINT.to_u8() => {
                Self::LelantusMint
            }
            _ => Self::NonStandard,
        }
    }
}

/// Compact 21-byte canonical address key for `redb` B-tree indexing:
/// `byte[0]` = address kind (`0 = P2PKH`, `1 = P2SH`, `2 = Exchange`),
/// `byte[1..21]` = 20-byte hash160.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddrKey(pub [u8; 21]);

impl AddrKey {
    /// Kind discriminant for P2PKH.
    pub const KIND_P2PKH: u8 = 0;
    /// Kind discriminant for P2SH.
    pub const KIND_P2SH: u8 = 1;
    /// Kind discriminant for Exchange (`EXX` / `EXT` / `EXD` / `EXR`).
    pub const KIND_EXCHANGE: u8 = 2;

    /// Builds an [`AddrKey`] from a [`TransparentAddress`].
    pub fn from_address(addr: &TransparentAddress) -> Self {
        let mut raw = [0u8; 21];
        match addr.kind() {
            TransparentAddressKind::P2pkh(h) => {
                raw[0] = Self::KIND_P2PKH;
                raw[1..].copy_from_slice(h.as_bytes());
            }
            TransparentAddressKind::P2sh(h) => {
                raw[0] = Self::KIND_P2SH;
                raw[1..].copy_from_slice(h.as_bytes());
            }
            TransparentAddressKind::Exchange(h) => {
                raw[0] = Self::KIND_EXCHANGE;
                raw[1..].copy_from_slice(h.as_bytes());
            }
        }
        Self(raw)
    }

    /// Extracts an [`AddrKey`] from a `scriptPubKey` if it encodes a known transparent address
    /// (P2PKH, P2SH, Exchange, or bare P2PK mapped to its P2PKH hash160).
    pub fn from_script(script: &ScriptBuf, network: Network) -> Option<Self> {
        if let Some(addr) = TransparentAddress::from_script(script, network) {
            return Some(Self::from_address(&addr));
        }
        // Map legacy P2PK outputs to their corresponding P2PKH address for explorer balances.
        let b = script.as_bytes();
        let pubkey = if b.len() == 35 && b[0] == 33 && b[34] == Opcode::OP_CHECKSIG.to_u8() {
            Some(&b[1..34])
        } else if b.len() == 67 && b[0] == 65 && b[66] == Opcode::OP_CHECKSIG.to_u8() {
            Some(&b[1..66])
        } else {
            None
        };
        pubkey.map(|pk| {
            let h = firo_rs::Hash160::hash(pk);
            let mut raw = [0u8; 21];
            raw[0] = Self::KIND_P2PKH;
            raw[1..].copy_from_slice(h.as_bytes());
            Self(raw)
        })
    }

    /// Converts this compact key back into a formatted [`TransparentAddress`] for `network`.
    pub fn to_address(self, network: Network) -> Option<TransparentAddress> {
        let mut h = [0u8; 20];
        h.copy_from_slice(&self.0[1..]);
        match self.0[0] {
            Self::KIND_P2PKH => Some(TransparentAddress::p2pkh(
                PubkeyHash::from_bytes(h),
                network,
            )),
            Self::KIND_P2SH => Some(TransparentAddress::p2sh(ScriptHash::from_bytes(h), network)),
            Self::KIND_EXCHANGE => Some(TransparentAddress::exchange(
                PubkeyHash::from_bytes(h),
                network,
            )),
            _ => None,
        }
    }

    /// Returns the raw 21-byte slice for `redb` table keys.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 21] {
        &self.0
    }
}

/// Active unspent transaction output stored in `utxos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    /// Output value in satoshis.
    pub value_sat: u64,
    /// Block height that created this UTXO.
    pub height: u32,
    /// Whether this UTXO was created by a coinbase transaction.
    pub is_coinbase: bool,
    /// Script classification.
    pub script_kind: ScriptKind,
    /// Optional 21-byte indexed address key.
    pub addr_key: Option<AddrKey>,
}

/// Running O(1) summary for a transparent/Exchange address in `addr_summary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AddrTotals {
    /// Current unspent balance in satoshis.
    pub balance_sat: u64,
    /// Cumulative satoshis received.
    pub received_sat: u64,
    /// Cumulative satoshis spent.
    pub spent_sat: u64,
    /// Number of transactions touching this address.
    pub tx_count: u64,
    /// Current number of unspent outputs.
    pub utxo_count: u64,
}

/// Aggregated wealth-distribution bucket over funded transparent addresses (`balance > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct WealthBracket {
    /// Human-readable tier label (e.g. `"100 – 1,000 FIRO"`).
    pub label: &'static str,
    /// Inclusive lower bound in satoshis.
    pub min_sat: u64,
    /// Exclusive upper bound in satoshis (`None` for the top tier).
    pub max_sat_excl: Option<u64>,
    /// Number of funded addresses in this tier.
    pub address_count: u64,
    /// Sum of unspent balances across addresses in this tier (satoshis).
    pub balance_sat: u64,
}

/// Kind of Spark privacy transaction event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SparkEventKind {
    /// Transparent-to-Spark mint (`OP_SPARKMINT`).
    Mint = 0,
    /// Spark V1 spend (`TxType::Spark`).
    SpendV1 = 1,
    /// Spark V2 spend (`TxType::SparkV2`).
    SpendV2 = 2,
}

/// Indexed Spark mint/spend summary stored in `spark_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkEvent {
    /// Transaction ID.
    pub txid: [u8; 32],
    /// Event kind.
    pub kind: SparkEventKind,
    /// Number of Spark output coins created.
    pub coin_count: u16,
    /// Number of Spark spend tags (0 for plain mints).
    pub tag_count: u16,
    /// Transparent value entering Spark (satoshis).
    pub minted_sat: u64,
    /// Transparent value exiting Spark (satoshis).
    pub transparent_out_sat: u64,
    /// Fee in satoshis.
    pub fee_sat: u64,
}

/// Live Firo Spark Name directory record stored in `spark_names`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkNameRecord {
    /// Canonical lowercase alias name.
    pub name: String,
    /// Destination Bech32m Spark address.
    pub spark_address: String,
    /// Latest transaction ID registering/updating this alias.
    pub txid: [u8; 32],
    /// Block height of the latest registration/transfer.
    pub updated_height: u32,
    /// Block height when the alias expires.
    pub expires_height: u32,
    /// Optional metadata string (`additional_info`).
    pub additional_info: String,
    /// Whether the alias is currently active (false if explicitly unregistered).
    pub active: bool,
}

/// Verified Deterministic Masternode List entry persisted in `masternodes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MnRecord {
    /// `ProRegTx` hash.
    pub pro_reg_tx_hash: [u8; 32],
    /// Block hash where the masternode was confirmed.
    pub confirmed_hash: [u8; 32],
    /// 16-byte IPv6 / IPv4-mapped service address.
    pub service_ip: [u8; 16],
    /// Service TCP port.
    pub service_port: u16,
    /// 48-byte BLS12-381 operator public key.
    pub operator_pubkey: Vec<u8>,
    /// 20-byte voting key hash.
    pub voting_key_hash: [u8; 20],
    /// `true` if active (not PoSe-banned).
    pub is_valid: bool,
}

/// Active LLMQ quorum commitment persisted in `llmq_quorums`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRecord {
    /// LLMQ type wire byte (`LlmqType::to_u8()`).
    pub llmq_type: u8,
    /// Quorum base DKG block hash.
    pub quorum_hash: [u8; 32],
    /// Number of valid members in the quorum.
    pub valid_members: u32,
    /// Number of signers in the final commitment.
    pub signers: u32,
    /// 48-byte BLS12-381 threshold quorum public key.
    pub quorum_pubkey: Vec<u8>,
}

/// Pre-aggregated daily metrics stored in `chart_daily` (keyed by Unix day `time / 86400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DailyStats {
    /// Blocks mined on this UTC day.
    pub block_count: u32,
    /// Transactions confirmed on this UTC day.
    pub tx_count: u64,
    /// Sum of uncompressed block sizes in bytes.
    pub total_size_bytes: u64,
    /// Sum of fees in satoshis.
    pub total_fees_sat: u64,
    /// Sum of net newly issued block subsidy in satoshis (`coinbase_value - fees`).
    pub issued_sat: u64,
    /// Number of Spark mint outputs on this day.
    pub spark_mints: u64,
    /// Number of Spark spend transactions on this day.
    pub spark_spends: u64,
    /// Total transparent satoshis minted into the Spark shielded pool on this day (`OP_SPARKMINT`).
    pub spark_minted_sat: u64,
    /// Total satoshis unshielded from the Spark pool to transparent outputs on this day.
    pub spark_unshielded_sat: u64,
    /// Total Spark spend fees paid out of the Spark shielded pool on this day.
    pub spark_fees_sat: u64,
    /// Net Spark shielded pool balance in satoshis as of the latest block on this day.
    pub end_spark_pool_sat: u64,
    /// Last block's compact target bits (`nBits`) for difficulty charts.
    pub last_bits: u32,
}

/// Per-block undo entry stored in `undo_log` (rolling last 200 blocks) for sub-ms reorgs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUndo {
    /// Block hash being undone.
    pub block_hash: [u8; 32],
    /// UTC day key (`time / 86400`) to reverse `chart_daily`.
    pub day: u32,
    /// Block byte size to subtract from `chart_daily`.
    pub size: u32,
    /// Block tx count to subtract from `chart_daily`.
    pub tx_count: u32,
    /// Block fees to subtract from `chart_daily` and compute net block subsidy on rollback.
    pub total_fees_sat: u64,
    /// Raw block coinbase output value (subsidy + claimed fees); rollback subtracts
    /// `coinbase_value_sat.saturating_sub(total_fees_sat)` from `chart_daily` and `total_issued_sat`.
    pub coinbase_value_sat: u64,
    /// Spark mints to subtract.
    pub spark_mints: u32,
    /// Spark spends to subtract.
    pub spark_spends: u32,
    /// Transparent satoshis minted into Spark in this block (`OP_SPARKMINT`).
    pub spark_minted_sat: u64,
    /// Satoshis unshielded from Spark to transparent outputs in this block.
    pub spark_unshielded_sat: u64,
    /// Spark spend fees exiting the Spark pool in this block.
    pub spark_fees_sat: u64,
    /// Total Spark output coins (`OP_SPARKMINT` + `OP_SPARKSMINT`) created in this block.
    pub spark_coins: u32,
    /// Total Spark spend tags revealed in this block.
    pub spark_tags: u32,
    /// Previous `end_spark_pool_sat` on `day` before this block was applied.
    pub prev_day_end_spark_pool_sat: u64,
    /// Txids created in this block (to remove from `tx_loc`).
    pub created_txids: Vec<[u8; 32]>,
    /// Outpoints created in this block (to remove from `utxos` and `addr_utxos`).
    pub created_utxos: Vec<([u8; 32], u32, Option<AddrKey>)>,
    /// UTXOs spent in this block (to restore into `utxos`, `addr_utxos`, and remove from `spent_by`).
    pub spent_utxos: Vec<([u8; 32], u32, UtxoEntry)>,
    /// Address deltas applied by this block (`(addr_key, received_sat, spent_sat, tx_entries_added)`).
    pub addr_deltas: Vec<(AddrKey, u64, u64, Vec<u32>)>,
    /// Previous `SparkNameRecord` states before this block (`(name, previous_state)`).
    pub prev_spark_names: Vec<(String, Option<SparkNameRecord>)>,
    /// Spark event tx indices created in this block.
    pub spark_event_indices: Vec<u32>,
}

/// High-level chain sync status snapshot stored in `meta`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChainSummary {
    /// Highest synced header height (`None` before genesis is initialized).
    pub header_height: Option<u32>,
    /// Hash of the highest synced header.
    pub header_hash: [u8; 32],
    /// Highest fully indexed block height.
    pub indexed_height: Option<u32>,
    /// Hash of the highest indexed block.
    pub indexed_hash: [u8; 32],
    /// Cumulative net mined block subsidy in satoshis across indexed blocks
    /// (`sum(coinbase_value - fees)`, excluding transaction fees).
    pub total_issued_sat: u64,
    /// Total indexed transactions.
    pub total_txs: u64,
    /// Total Spark mint outputs indexed.
    pub total_spark_mints: u64,
    /// Total Spark spend transactions indexed.
    pub total_spark_spends: u64,
    /// Net Spark shielded pool balance in satoshis
    /// (`total_spark_minted_sat - total_spark_unshielded_sat - total_spark_fees_sat`).
    pub spark_pool_sat: u64,
    /// Cumulative transparent satoshis minted into Spark (`OP_SPARKMINT`).
    pub total_spark_minted_sat: u64,
    /// Cumulative satoshis unshielded from Spark to transparent outputs.
    pub total_spark_unshielded_sat: u64,
    /// Cumulative Spark spend fees paid out of the Spark shielded pool.
    pub total_spark_fees_sat: u64,
    /// Cumulative Spark output coins created (`OP_SPARKMINT` + `OP_SPARKSMINT`).
    pub total_spark_coins: u64,
    /// Cumulative Spark spend tags revealed across Spark V1/V2 spends.
    pub total_spark_tags: u64,
    /// Active unspent transaction outputs in `utxos`.
    pub live_utxo_count: u64,
    /// Transparent/Exchange addresses currently holding a positive balance (`balance_sat > 0`).
    pub funded_address_count: u64,
    /// Block height at which the stored masternode list was verified.
    pub mn_list_height: Option<u32>,
    /// Total masternodes in the verified list.
    pub mn_total: u32,
    /// Active (non-PoSe-banned) masternodes in the verified list.
    pub mn_valid: u32,
}

impl ChainSummary {
    /// Percentage of `circulating_supply_sat` currently held inside the Spark shielded pool
    /// (`0.0` if `circulating_supply_sat == 0`).
    #[inline]
    #[allow(clippy::cast_precision_loss)]
    pub fn spark_pool_percent(&self, circulating_supply_sat: u64) -> f64 {
        if circulating_supply_sat == 0 {
            0.0
        } else {
            (self.spark_pool_sat as f64) * 100.0 / (circulating_supply_sat as f64)
        }
    }
}

/// Complete Firo coin supply breakdown combining mined block subsidy with Firo Core's
/// `gettotalsupply` mainnet historical adjustments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SupplyBreakdown {
    /// Highest indexed block height used to compute this snapshot (`None` before genesis).
    pub indexed_height: Option<u32>,
    /// Cumulative mined block subsidy in satoshis (`sum(coinbase_value - fees)`).
    pub mined_issued_sat: u64,
    /// Zerocoin forge imbalance adjustment (`+498,397 FIRO` on mainnet at/after block 157,000).
    pub zerocoin_forge_sat: i64,
    /// CVE-2018-17144 duplicate-input inflation (`+320,841.99803185 FIRO` on mainnet at/after block 293,526).
    pub cve_2018_17144_sat: i64,
    /// Provably unrecoverable burn (`-168,101.68037465 FIRO` on mainnet at/after block 343,318).
    pub unrecoverable_burn_sat: i64,
    /// Net historical adjustment in satoshis (`zerocoin_forge_sat + cve_2018_17144_sat + unrecoverable_burn_sat`).
    pub net_adjustment_sat: i64,
    /// Effective circulating supply in satoshis matching Firo Core's `gettotalsupply` RPC.
    pub circulating_supply_sat: u64,
}

/// Persisted P2P node record stored in `crawler.redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawledNode {
    /// Canonical node address key (e.g. `1.2.3.4:8168` or `[2001:db8::1]:8168` or `xxx.onion:8168`).
    pub key: String,
    /// Host / IP string without brackets or port.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Network class (`ipv4`, `ipv6`, `onion`, `i2p`).
    pub net_type: String,
    /// Last advertised user-agent string.
    pub user_agent: String,
    /// Last advertised protocol version.
    pub protocol_version: i32,
    /// Last advertised service flags bitmask.
    pub services: u64,
    /// Last advertised chain height.
    pub start_height: i32,
    /// Last measured handshake RTT in milliseconds.
    pub latency_ms: u32,
    /// Whether this endpoint matches an entry in the verified Deterministic Masternode List.
    pub is_masternode: bool,
    /// First seen Unix timestamp (seconds).
    pub first_seen: u64,
    /// Last advertised/seen Unix timestamp (seconds).
    pub last_seen: u64,
    /// Last successful P2P handshake Unix timestamp (seconds; `0` if never reachable).
    pub last_success: u64,
}

/// Cached IP geolocation entry stored in `crawler.redb` (`geo_cache`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoRecord {
    /// ISO 3166-1 alpha-2 country code (e.g. `"US"`, `"DE"`).
    pub country_code: String,
    /// Full country name.
    pub country_name: String,
    /// City name (may be empty).
    pub city: String,
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Autonomous system string (e.g. `"AS24940 Hetzner Online GmbH"`).
    pub asn: String,
    /// Unix timestamp (seconds) when this record was fetched.
    pub fetched_at: u64,
}
