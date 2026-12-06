#ifndef MTGUARD_MERKLE_H
#define MTGUARD_MERKLE_H

#include <stddef.h>

#include "sha256.h"

/* Opaque Merkle tree; layout is private to merkle.c. */
typedef struct MerkleTree MerkleTree;

/* Proof structures (used by merkle_proof / merkle_verify). */
typedef struct { Hash sibling; int sibling_is_left; } ProofStep;
typedef struct { size_t len; ProofStep *steps; } MerkleProof;

/* Hash rules (see CONTRACT.md):
 *   leaf hash     = SHA-256(0x00 || data)
 *   internal hash = SHA-256(0x01 || left || right)
 *   an unmatched last node at an odd-width level is promoted unchanged
 *   empty tree root = SHA-256 of the empty string
 *
 * Level 0 holds the leaves; the parent of node i at level L is node
 * floor(i/2) at level L+1. Level (level_count - 1) holds the root.
 */

/* Build a tree over n leaves. leaves[i] points to len[i] bytes of leaf data.
 * Returns NULL on allocation failure or invalid arguments. */
MerkleTree *merkle_build(const uint8_t *const *leaves, const size_t *lens, size_t n);

int    merkle_root(const MerkleTree *tree, Hash *out);

/* Recompute the path from leaf idx to the root for new data.
 * Returns 0 on success, nonzero on failure. */
int merkle_update(MerkleTree *tree, size_t idx, const uint8_t *data, size_t len);

/* Inclusion proof for leaf idx (steps leaf to root; promoted levels add
 * no step). Returns NULL on failure or invalid index. */
MerkleProof *merkle_proof(const MerkleTree *tree, size_t idx);

/* Returns 1 if the proof proves that SHA-256(0x00 || data) is in the tree
 * with the given root, 0 otherwise (or on invalid arguments). */
int merkle_verify(const Hash *root, const uint8_t *data, size_t len,
                  const MerkleProof *proof);

/* Compare two trees leaf by leaf, descending only into subtrees whose
 * hashes differ. Writes up to cap differing leaf indices (ascending) to
 * out_idx and returns the total count of differing leaves, or -1 if the
 * leaf counts differ or an argument is invalid. */
long merkle_diff(const MerkleTree *a, const MerkleTree *b, size_t *out_idx, size_t cap);

size_t merkle_leaf_count(const MerkleTree *tree);
size_t merkle_level_count(const MerkleTree *tree);
size_t merkle_level_size(const MerkleTree *tree, size_t level);

/* Node hash at (level, idx), or NULL if out of range. */
const Hash *merkle_node(const MerkleTree *tree, size_t level, size_t idx);

/* 1 if the node was promoted unchanged, 0 if computed from children,
 * -1 on invalid arguments. */
int merkle_node_promoted(const MerkleTree *tree, size_t level, size_t idx);

void merkle_proof_free(MerkleProof *proof);
void merkle_free(MerkleTree *tree);

#endif /* MTGUARD_MERKLE_H */
