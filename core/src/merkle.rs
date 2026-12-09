// SPDX-License-Identifier: Apache-2.0
//! Merkle chunk tree for attachments, rendered layers and backup bundles.
//!
//! - leaf  = H(0x00 || chunk)
//! - node  = H(0x01 || left || right); an odd node is promoted unchanged (never duplicated,
//!   which would let two different chunk lists share a root)
//! - root  = H(0x02 || chunk_count as u64 big-endian || top)
//!
//! The signed envelope carries only the root; the per-chunk hashes let a receiver ask again
//! for exactly the chunks that arrived corrupted.

use serde::{Deserialize, Serialize};

use crate::digest::{Digest, HashAlgorithm};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const ROOT_PREFIX: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    algorithm: HashAlgorithm,
    /// `levels[0]` holds the leaf hashes; the last level holds the single top node.
    levels: Vec<Vec<Digest>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingSide {
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub chunk_index: u64,
    pub chunk_count: u64,
    pub siblings: Vec<(SiblingSide, Digest)>,
}

impl MerkleTree {
    pub fn build(algorithm: HashAlgorithm, chunks: &[&[u8]]) -> Self {
        let leaves = chunks
            .iter()
            .map(|chunk| leaf_hash(algorithm, chunk))
            .collect();
        Self::from_leaf_hashes(algorithm, leaves)
    }

    pub fn from_leaf_hashes(algorithm: HashAlgorithm, leaves: Vec<Digest>) -> Self {
        let mut levels = vec![leaves];
        while levels.last().is_some_and(|level| level.len() > 1) {
            let below = levels.last().expect("checked above");
            let above = below
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => node_hash(algorithm, left, right),
                    [single] => single.clone(),
                    _ => unreachable!("chunks(2) yields one or two items"),
                })
                .collect();
            levels.push(above);
        }
        Self { algorithm, levels }
    }

    pub fn chunk_count(&self) -> u64 {
        self.levels[0].len() as u64
    }

    pub fn leaf_hashes(&self) -> &[Digest] {
        &self.levels[0]
    }

    pub fn root(&self) -> Digest {
        let top = self.levels.last().and_then(|level| level.first());
        root_hash(self.algorithm, self.chunk_count(), top)
    }

    pub fn proof(&self, chunk_index: usize) -> Option<MerkleProof> {
        if chunk_index >= self.levels[0].len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut index = chunk_index;
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling = if index.is_multiple_of(2) {
                level
                    .get(index + 1)
                    .map(|hash| (SiblingSide::Right, hash.clone()))
            } else {
                Some((SiblingSide::Left, level[index - 1].clone()))
            };
            siblings.extend(sibling);
            index /= 2;
        }
        Some(MerkleProof {
            chunk_index: chunk_index as u64,
            chunk_count: self.chunk_count(),
            siblings,
        })
    }

    /// Verifies one chunk against a signed root without the other chunks.
    pub fn verify_chunk(root: &Digest, chunk: &[u8], proof: &MerkleProof) -> bool {
        let algorithm = root.algorithm;
        if proof.chunk_index >= proof.chunk_count || !proof_shape_matches(proof) {
            return false;
        }
        let top =
            proof
                .siblings
                .iter()
                .fold(
                    leaf_hash(algorithm, chunk),
                    |hash, (side, sibling)| match side {
                        SiblingSide::Left => node_hash(algorithm, sibling, &hash),
                        SiblingSide::Right => node_hash(algorithm, &hash, sibling),
                    },
                );
        &root_hash(algorithm, proof.chunk_count, Some(&top)) == root
    }
}

/// Indices of the received chunks whose hash differs from the expected leaf hashes, plus the
/// indices that are missing. These are the only chunks that need to be sent again.
pub fn chunks_to_retransmit(
    algorithm: HashAlgorithm,
    expected_leaves: &[Digest],
    received: &[&[u8]],
) -> Vec<usize> {
    (0..expected_leaves.len())
        .filter(|&index| {
            received
                .get(index)
                .is_none_or(|chunk| leaf_hash(algorithm, chunk) != expected_leaves[index])
        })
        .collect()
}

/// The sibling sides are fully determined by the index and the count; checking them stops a
/// proof for one position from being replayed for another.
fn proof_shape_matches(proof: &MerkleProof) -> bool {
    let mut index = proof.chunk_index;
    let mut width = proof.chunk_count;
    let mut expected_sides = Vec::new();
    while width > 1 {
        if !index.is_multiple_of(2) {
            expected_sides.push(SiblingSide::Left);
        } else if index + 1 < width {
            expected_sides.push(SiblingSide::Right);
        }
        index /= 2;
        width = width.div_ceil(2);
    }
    expected_sides.len() == proof.siblings.len()
        && expected_sides
            .iter()
            .zip(&proof.siblings)
            .all(|(expected, (actual, _))| expected == actual)
}

fn leaf_hash(algorithm: HashAlgorithm, chunk: &[u8]) -> Digest {
    algorithm.digest(&[&[LEAF_PREFIX], chunk])
}

fn node_hash(algorithm: HashAlgorithm, left: &Digest, right: &Digest) -> Digest {
    algorithm.digest(&[&[NODE_PREFIX], &left.bytes, &right.bytes])
}

fn root_hash(algorithm: HashAlgorithm, chunk_count: u64, top: Option<&Digest>) -> Digest {
    let top_bytes = top
        .map(|digest| digest.bytes.as_slice())
        .unwrap_or_default();
    algorithm.digest(&[&[ROOT_PREFIX], &chunk_count.to_be_bytes(), top_bytes])
}
