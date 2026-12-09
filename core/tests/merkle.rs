// SPDX-License-Identifier: Apache-2.0
use unio_core::merkle::{chunks_to_retransmit, MerkleTree};
use unio_core::HashAlgorithm;

fn chunks(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| format!("chunk-{index}").into_bytes())
        .collect()
}

fn as_slices(chunks: &[Vec<u8>]) -> Vec<&[u8]> {
    chunks.iter().map(Vec::as_slice).collect()
}

#[test]
fn every_chunk_verifies_against_the_root_for_any_tree_shape() {
    for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha384] {
        for count in 1..=9 {
            let data = chunks(count);
            let tree = MerkleTree::build(algorithm, &as_slices(&data));
            let root = tree.root();
            for (index, chunk) in data.iter().enumerate() {
                let proof = tree.proof(index).unwrap();
                assert!(
                    MerkleTree::verify_chunk(&root, chunk, &proof),
                    "count {count}, index {index}"
                );
                assert!(!MerkleTree::verify_chunk(&root, b"corrupted", &proof));
            }
            assert!(tree.proof(count).is_none());
        }
    }
}

#[test]
fn a_proof_cannot_be_reused_for_another_position() {
    let data = chunks(4);
    let tree = MerkleTree::build(HashAlgorithm::Blake3, &as_slices(&data));
    let mut proof = tree.proof(0).unwrap();
    proof.chunk_index = 1;
    assert!(!MerkleTree::verify_chunk(&tree.root(), &data[0], &proof));
}

#[test]
fn root_changes_with_content_order_and_count() {
    let data = chunks(3);
    let root = MerkleTree::build(HashAlgorithm::Blake3, &as_slices(&data)).root();

    let mut reordered = data.clone();
    reordered.swap(0, 1);
    assert_ne!(
        MerkleTree::build(HashAlgorithm::Blake3, &as_slices(&reordered)).root(),
        root
    );

    let mut duplicated_last = data.clone();
    duplicated_last.push(data[2].clone());
    assert_ne!(
        MerkleTree::build(HashAlgorithm::Blake3, &as_slices(&duplicated_last)).root(),
        root
    );
}

#[test]
fn only_corrupted_or_missing_chunks_are_requested_again() {
    let data = chunks(6);
    let tree = MerkleTree::build(HashAlgorithm::Blake3, &as_slices(&data));

    let mut received = data.clone();
    received[2] = b"bit rot".to_vec();
    received.truncate(5);
    assert_eq!(
        chunks_to_retransmit(
            HashAlgorithm::Blake3,
            tree.leaf_hashes(),
            &as_slices(&received)
        ),
        vec![2, 5]
    );
    assert!(
        chunks_to_retransmit(HashAlgorithm::Blake3, tree.leaf_hashes(), &as_slices(&data))
            .is_empty()
    );
}

#[test]
fn leaf_hashes_rebuild_the_same_root() {
    let data = chunks(5);
    let tree = MerkleTree::build(HashAlgorithm::Sha384, &as_slices(&data));
    let rebuilt = MerkleTree::from_leaf_hashes(HashAlgorithm::Sha384, tree.leaf_hashes().to_vec());
    assert_eq!(rebuilt.root(), tree.root());
}
