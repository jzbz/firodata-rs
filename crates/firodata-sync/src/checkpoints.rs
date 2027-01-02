//! Consensus checkpoints and 256-bit cumulative chainwork arithmetic.

use firo_rs::pow::compact_bits_to_boundary;
use firo_rs::{BlockHash, Network};

use crate::error::{Result, SyncError};

/// A hardcoded canonical `(height, block_hash)` checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Block height.
    pub height: u32,
    /// Canonical block hash.
    pub hash: BlockHash,
}

const fn hex_be_to_le_32(hex: &[u8; 64]) -> [u8; 32] {
    const fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex nibble"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = nibble(hex[i * 2]);
        let lo = nibble(hex[i * 2 + 1]);
        out[31 - i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

const fn cp(height: u32, hex: &[u8; 64]) -> Checkpoint {
    Checkpoint {
        height,
        hash: BlockHash::from_bytes(hex_be_to_le_32(hex)),
    }
}

/// Verified Firo Mainnet checkpoints spanning Legacy, MTP, and FiroPoW eras.
///
/// Historical checkpoints (`14_000..=341_100`) match `src/chainparams.cpp` in
/// `firoorg/firo`; `0`, `1`, `120_000`, `1_426_174`, and `1_430_000` are
/// additionally pinned against live ChainLocked mainnet blocks.
pub const MAINNET_CHECKPOINTS: &[Checkpoint] = &[
    cp(
        0,
        b"4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233",
    ),
    cp(
        1,
        b"c0c53331e3d96dbe4a20976196c0a214124bef9a7829df574f00f4e5a1b7ae52",
    ),
    cp(
        14_000,
        b"eab9b7e451284cb75ada7609e0220bee2b4f289fed9d9cf2a9e3aa548b2d38eb",
    ),
    cp(
        14_271,
        b"f15088099a30f98e85a09789880f74cadca42f725c0cc1666484865539d2f335",
    ),
    cp(
        20_580,
        b"591b00ac1ba7d30b9f440efc467072400805a900e92f04f272e6f70cb55ab026",
    ),
    cp(
        120_000,
        b"df2e25d3e3b845e619e1b831dbd0af3f0fecdd902e67e783cfb0351760029bdb",
    ),
    cp(
        121_378,
        b"a7d9a56dd2986442b5c10ad036eb4e6555eaa8d9f6645c7b9620597792a153ac",
    ),
    cp(
        341_100,
        b"1ca6cbd9f6e13db8e0e1db0b77f8b1a037b01c69558214bc1ae2ce1f81da4890",
    ),
    cp(
        419_264,
        b"81d2676456a9c563ca0bed363a0f8513c6c7fed14028b2466395f7a643416d35",
    ),
    cp(
        1_426_174,
        b"4a2cf0335cde331f22fc3790abe9d489ec7d7f6e0f4d9102c0c8acadc7bf4c8f",
    ),
    cp(
        1_430_000,
        b"6b3aad79d777528bdca0d0992f94f3f5aa6f269193ab52a37d027ea1faf16c3c",
    ),
];

/// Verified Firo Testnet checkpoints spanning genesis through FiroPoW activation (`37_305`)
/// and Spark Names activation (`174_000`), preventing pre-FiroPoW header poisoning on `--testnet`.
pub const TESTNET_CHECKPOINTS: &[Checkpoint] = &[
    cp(
        0,
        b"aa22adcc12becaf436027ffe62a8fb21b234c58c23865291e5dc52cf53f64fca",
    ),
    cp(
        1,
        b"8820beb78395056127843d3fc6cc94279f16fcd13f5b64c4c3054f0926009f34",
    ),
    cp(
        37_305,
        b"6a8209e3e67a15f9cde304b5e199506c80dc0ec6db0a38e39ecb86d87657e7b9",
    ),
    cp(
        50_000,
        b"4fc9d498144192b80496c74a2bc08b2d012df12e985d37ac4cedc35f92e88149",
    ),
    cp(
        174_000,
        b"bd18b74e14cb0ccc2f51390f9f9f1c598d982b30a9ccddb38bade6bb92435473",
    ),
    cp(
        240_000,
        b"dd05b72b306b5bb35168454abe69db7077375d540b6649d91ed3a12b6a1860d2",
    ),
];

/// Returns the checkpoint list for `network`.
pub const fn checkpoints_for(network: Network) -> &'static [Checkpoint] {
    match network {
        Network::Mainnet => MAINNET_CHECKPOINTS,
        Network::Testnet => TESTNET_CHECKPOINTS,
        Network::Devnet | Network::Regtest => &[],
    }
}

/// Returns the highest hardcoded checkpoint height for `network` (or `0` if none).
pub fn last_checkpoint_height(network: Network) -> u32 {
    checkpoints_for(network).last().map_or(0, |c| c.height)
}

/// Returns the highest hardcoded checkpoint height `<= tip_height` for `network`, if any.
pub fn highest_checkpoint_at_or_below(network: Network, tip_height: u32) -> Option<u32> {
    checkpoints_for(network)
        .iter()
        .filter(|c| c.height <= tip_height)
        .map(|c| c.height)
        .max()
}

/// Returns `true` if `height` is an exact hardcoded checkpoint height for `network`.
pub fn is_checkpoint_height(network: Network, height: u32) -> bool {
    checkpoints_for(network).iter().any(|c| c.height == height)
}

/// Returns the lowest hardcoded checkpoint strictly above `height` for `network`, if any.
pub fn next_checkpoint_above(network: Network, height: u32) -> Option<Checkpoint> {
    checkpoints_for(network)
        .iter()
        .copied()
        .find(|c| c.height > height)
}

/// Verifies that `(height, hash)` matches any checkpoint registered at `height`.
pub fn verify_checkpoint(network: Network, height: u32, hash: BlockHash) -> Result<()> {
    for cp in checkpoints_for(network) {
        if cp.height == height && cp.hash != hash {
            return Err(SyncError::CheckpointMismatch {
                height,
                expected: cp.hash,
                got: hash,
            });
        }
    }
    Ok(())
}

/// Computes the Bitcoin/Firo proof-of-work contribution `floor(2^256 / (target + 1))`
/// from compact `nBits`, returned as a big-endian 256-bit unsigned integer.
pub fn block_work_from_bits(bits: u32) -> [u8; 32] {
    let Some(target) = compact_bits_to_boundary(bits) else {
        return [0u8; 32];
    };
    // `target` is big-endian 32 bytes. Compute (~target / (target + 1)) + 1.
    let mut denom = target;
    if add_one_be(&mut denom) {
        // target was 2^256 - 1, so 2^256 / 2^256 = 1.
        let mut one = [0u8; 32];
        one[31] = 1;
        return one;
    }
    let mut num = [0u8; 32];
    for i in 0..32 {
        num[i] = !target[i];
    }
    let mut q = div_u256_be(num, denom);
    let _ = add_one_be(&mut q);
    q
}

/// Adds two big-endian 256-bit unsigned integers (saturating on overflow).
pub fn add_u256_be(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry != 0 { [0xff; 32] } else { out }
}

fn add_one_be(x: &mut [u8; 32]) -> bool {
    for b in x.iter_mut().rev() {
        let (v, overflow) = b.overflowing_add(1);
        *b = v;
        if !overflow {
            return false;
        }
    }
    true
}

/// Exact binary long division `num / denom` on big-endian 256-bit unsigned integers.
fn div_u256_be(num: [u8; 32], denom: [u8; 32]) -> [u8; 32] {
    if denom == [0u8; 32] {
        return [0u8; 32];
    }
    let mut q = [0u8; 32];
    let mut r = [0u8; 32];
    for bit in 0..256 {
        // r = (r << 1) | bit_of(num, bit)
        let mut carry = (num[bit / 8] >> (7 - (bit % 8))) & 1;
        for b in r.iter_mut().rev() {
            let next_carry = *b >> 7;
            *b = (*b << 1) | carry;
            carry = next_carry;
        }
        if r >= denom {
            // r -= denom
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let diff = i16::from(r[i]) - i16::from(denom[i]) - borrow;
                if diff < 0 {
                    r[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    r[i] = diff as u8;
                    borrow = 0;
                }
            }
            q[bit / 8] |= 1 << (7 - (bit % 8));
        }
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_checkpoint_matches_chainparams() {
        let genesis = Network::Mainnet.params().genesis_hash;
        verify_checkpoint(Network::Mainnet, 0, genesis).unwrap();
        assert!(verify_checkpoint(Network::Mainnet, 0, BlockHash::ZERO).is_err());
        assert!(
            MAINNET_CHECKPOINTS
                .windows(2)
                .all(|w| w[0].height < w[1].height),
            "MAINNET_CHECKPOINTS must be strictly sorted by ascending height"
        );
        assert!(is_checkpoint_height(Network::Mainnet, 419_264));
        assert!(is_checkpoint_height(Network::Mainnet, 1_430_000));
        assert_eq!(last_checkpoint_height(Network::Mainnet), 1_430_000);
        assert_eq!(
            MAINNET_CHECKPOINTS.last().unwrap().hash.to_string(),
            "6b3aad79d777528bdca0d0992f94f3f5aa6f269193ab52a37d027ea1faf16c3c"
        );
        assert_eq!(
            next_checkpoint_above(Network::Mainnet, 341_100).map(|c| c.height),
            Some(419_264)
        );

        let testnet_genesis = Network::Testnet.params().genesis_hash;
        verify_checkpoint(Network::Testnet, 0, testnet_genesis).unwrap();
        assert!(verify_checkpoint(Network::Testnet, 0, BlockHash::ZERO).is_err());
        assert!(
            TESTNET_CHECKPOINTS
                .windows(2)
                .all(|w| w[0].height < w[1].height),
            "TESTNET_CHECKPOINTS must be strictly sorted by ascending height"
        );
        assert!(is_checkpoint_height(Network::Testnet, 37_305));
        assert_eq!(
            next_checkpoint_above(Network::Testnet, 1).map(|c| c.height),
            Some(37_305)
        );
    }

    #[test]
    fn harder_target_produces_more_work() {
        let easy = block_work_from_bits(0x1e0f_fff0);
        let hard = block_work_from_bits(0x1c00_9e77);
        assert!(hard > easy);
        let sum = add_u256_be(easy, hard);
        assert!(sum > hard);
    }
}
