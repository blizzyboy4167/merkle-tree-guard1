#ifndef MERKLE_H
#define MERKLE_H

#include <stddef.h>
#include <stdint.h>
#include "sha256.h"

typedef struct { uint8_t b[32]; } Hash;

typedef struct MerkleTree MerkleTree;

typedef struct { Hash sibling; int sibling_is_left; } ProofStep;
typedef struct { size_t len; ProofStep *steps; } MerkleProof;

MerkleTree *merkle_build(const uint8_t *const *leaves, const size_t *lens, size_t n);
int merkle_root(const MerkleTree *tree, Hash *out);
int merkle_update(MerkleTree *tree, size_t idx, const uint8_t *data, size_t len);
MerkleProof *merkle_proof(const MerkleTree *tree, size_t idx);
int merkle_verify(const Hash *root, const uint8_t *data, size_t len, const MerkleProof *proof);
long merkle_diff(const MerkleTree *a, const MerkleTree *b, size_t *out_idx, size_t cap);
size_t merkle_leaf_count(const MerkleTree *tree);
size_t merkle_level_count(const MerkleTree *tree);
size_t merkle_level_size(const MerkleTree *tree, size_t level);
const Hash *merkle_node(const MerkleTree *tree, size_t level, size_t idx);
int merkle_node_promoted(const MerkleTree *tree, size_t level, size_t idx);
void merkle_proof_free(MerkleProof *proof);
void merkle_free(MerkleTree *tree);

#endif /* MERKLE_H */