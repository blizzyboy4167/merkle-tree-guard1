#include "merkle.h"
#include <stdlib.h>
#include <string.h>

struct MerkleTree {
    size_t leaf_count;
    size_t level_count;
    Hash **levels;          /* levels[level][idx] */
    uint8_t **promoted;     /* promoted[level][idx] = 1 if promoted */
    size_t *level_sizes;    /* level_sizes[level] = number of nodes at this level */
};

/* Helper: compute leaf hash = SHA-256(0x00 || data) */
static void compute_leaf_hash(const uint8_t *data, size_t len, Hash *out) {
    Sha256Ctx ctx;
    uint8_t prefix = 0x00;
    sha256_init(&ctx);
    sha256_update(&ctx, &prefix, 1);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out->b);
}

/* Helper: compute internal hash = SHA-256(0x01 || left || right) */
static void compute_internal_hash(const Hash *left, const Hash *right, Hash *out) {
    Sha256Ctx ctx;
    uint8_t prefix = 0x01;
    sha256_init(&ctx);
    sha256_update(&ctx, &prefix, 1);
    sha256_update(&ctx, left->b, 32);
    sha256_update(&ctx, right->b, 32);
    sha256_final(&ctx, out->b);
}

/* Helper: compute empty tree root = SHA-256("") */
static void compute_empty_root(Hash *out) {
    sha256(NULL, 0, out->b);
}

MerkleTree *merkle_build(const uint8_t *const *leaves, const size_t *lens, size_t n) {
    if (n == 0) {
        MerkleTree *tree = calloc(1, sizeof(MerkleTree));
        if (!tree) return NULL;
        tree->leaf_count = 0;
        tree->level_count = 1;
        tree->levels = calloc(1, sizeof(Hash *));
        tree->promoted = calloc(1, sizeof(uint8_t *));
        tree->level_sizes = calloc(1, sizeof(size_t));
        if (!tree->levels || !tree->promoted || !tree->level_sizes) {
            merkle_free(tree);
            return NULL;
        }
        tree->levels[0] = calloc(1, sizeof(Hash));
        tree->promoted[0] = calloc(1, sizeof(uint8_t));
        if (!tree->levels[0] || !tree->promoted[0]) {
            merkle_free(tree);
            return NULL;
        }
        tree->level_sizes[0] = 1;
        compute_empty_root(&tree->levels[0][0]);
        tree->promoted[0][0] = 0;
        return tree;
    }

    MerkleTree *tree = calloc(1, sizeof(MerkleTree));
    if (!tree) return NULL;

    tree->leaf_count = n;

    /* First, compute leaf level (level 0) */
    size_t max_levels = 64; /* enough for 2^64 leaves */
    tree->levels = calloc(max_levels, sizeof(Hash *));
    tree->promoted = calloc(max_levels, sizeof(uint8_t *));
    tree->level_sizes = calloc(max_levels, sizeof(size_t));
    if (!tree->levels || !tree->promoted || !tree->level_sizes) {
        merkle_free(tree);
        return NULL;
    }

    /* Level 0: leaves */
    tree->levels[0] = calloc(n, sizeof(Hash));
    tree->promoted[0] = calloc(n, sizeof(uint8_t));
    if (!tree->levels[0] || !tree->promoted[0]) {
        merkle_free(tree);
        return NULL;
    }
    tree->level_sizes[0] = n;
    for (size_t i = 0; i < n; i++) {
        compute_leaf_hash(leaves[i], lens[i], &tree->levels[0][i]);
        tree->promoted[0][i] = 0;
    }

    /* Build upper levels */
    size_t level = 0;
    size_t cur_size = n;
    while (cur_size > 1) {
        size_t next_size = (cur_size + 1) / 2; /* ceil(cur_size / 2) */
        tree->levels[level + 1] = calloc(next_size, sizeof(Hash));
        tree->promoted[level + 1] = calloc(next_size, sizeof(uint8_t));
        if (!tree->levels[level + 1] || !tree->promoted[level + 1]) {
            merkle_free(tree);
            return NULL;
        }
        tree->level_sizes[level + 1] = next_size;

        for (size_t i = 0; i < next_size; i++) {
            size_t left_idx = i * 2;
            size_t right_idx = i * 2 + 1;
            if (right_idx < cur_size) {
                /* Normal pair */
                compute_internal_hash(&tree->levels[level][left_idx], &tree->levels[level][right_idx], &tree->levels[level + 1][i]);
                tree->promoted[level + 1][i] = 0;
            } else {
                /* Odd node promoted */
                tree->levels[level + 1][i] = tree->levels[level][left_idx];
                tree->promoted[level + 1][i] = 1;
            }
        }

        cur_size = next_size;
        level++;
    }

    tree->level_count = level + 1;
    return tree;
}

int merkle_root(const MerkleTree *tree, Hash *out) {
    if (!tree || !out || tree->level_count == 0) return -1;
    *out = tree->levels[tree->level_count - 1][0];
    return 0;
}

void merkle_free(MerkleTree *tree) {
    if (!tree) return;
    if (tree->levels) {
        for (size_t i = 0; i < tree->level_count; i++) {
            free(tree->levels[i]);
        }
        free(tree->levels);
    }
    if (tree->promoted) {
        for (size_t i = 0; i < tree->level_count; i++) {
            free(tree->promoted[i]);
        }
        free(tree->promoted);
    }
    free(tree->level_sizes);
    free(tree);
}

size_t merkle_leaf_count(const MerkleTree *tree) {
    return tree ? tree->leaf_count : 0;
}

size_t merkle_level_count(const MerkleTree *tree) {
    return tree ? tree->level_count : 0;
}

size_t merkle_level_size(const MerkleTree *tree, size_t level) {
    if (!tree || level >= tree->level_count) return 0;
    return tree->level_sizes[level];
}

const Hash *merkle_node(const MerkleTree *tree, size_t level, size_t idx) {
    if (!tree || level >= tree->level_count || idx >= tree->level_sizes[level]) return NULL;
    return &tree->levels[level][idx];
}

int merkle_node_promoted(const MerkleTree *tree, size_t level, size_t idx) {
    if (!tree || level >= tree->level_count || idx >= tree->level_sizes[level]) return -1;
    return tree->promoted[level][idx];
}

/* Update: recompute path from leaf idx to root. O(log n) */
int merkle_update(MerkleTree *tree, size_t idx, const uint8_t *data, size_t len) {
    if (!tree || idx >= tree->leaf_count) return -1;

    /* Update leaf */
    compute_leaf_hash(data, len, &tree->levels[0][idx]);
    tree->promoted[0][idx] = 0;

    /* Recompute path to root */
    size_t cur_idx = idx;
    for (size_t level = 0; level + 1 < tree->level_count; level++) {
        size_t parent_idx = cur_idx / 2;
        size_t left_idx = parent_idx * 2;
        size_t right_idx = left_idx + 1;
        size_t cur_size = tree->level_sizes[level];

        if (right_idx < cur_size) {
            /* Normal pair */
            compute_internal_hash(&tree->levels[level][left_idx], &tree->levels[level][right_idx], &tree->levels[level + 1][parent_idx]);
            tree->promoted[level + 1][parent_idx] = 0;
        } else {
            /* Odd node promoted */
            tree->levels[level + 1][parent_idx] = tree->levels[level][left_idx];
            tree->promoted[level + 1][parent_idx] = 1;
        }
        cur_idx = parent_idx;
    }
    return 0;
}

/* Proof: collect siblings from leaf to root, skipping promoted levels. */
MerkleProof *merkle_proof(const MerkleTree *tree, size_t idx) {
    if (!tree || idx >= tree->leaf_count) return NULL;

    /* Count steps (non-promoted levels on the path) */
    size_t steps_cap = tree->level_count;
    ProofStep *steps = calloc(steps_cap, sizeof(ProofStep));
    if (!steps) return NULL;

    size_t step_count = 0;
    size_t cur_idx = idx;

    for (size_t level = 0; level + 1 < tree->level_count; level++) {
        if (tree->promoted[level + 1][cur_idx / 2]) {
            /* This level's parent was promoted, no sibling step */
            cur_idx = cur_idx / 2;
            continue;
        }

        size_t sibling_idx = (cur_idx % 2 == 0) ? cur_idx + 1 : cur_idx - 1;
        steps[step_count].sibling = tree->levels[level][sibling_idx];
        steps[step_count].sibling_is_left = (cur_idx % 2 == 1); /* sibling is left if we're right child */
        step_count++;
        cur_idx = cur_idx / 2;
    }

    MerkleProof *proof = malloc(sizeof(MerkleProof));
    if (!proof) {
        free(steps);
        return NULL;
    }
    proof->len = step_count;
    proof->steps = steps;
    return proof;
}

void merkle_proof_free(MerkleProof *proof) {
    if (!proof) return;
    free(proof->steps);
    free(proof);
}

/* Verify: reconstruct root from leaf and proof steps. Returns 1 if valid, 0 if invalid. */
int merkle_verify(const Hash *root, const uint8_t *data, size_t len, const MerkleProof *proof) {
    if (!root || !proof) return 0;

    Hash current;
    compute_leaf_hash(data, len, &current);

    for (size_t i = 0; i < proof->len; i++) {
        const ProofStep *step = &proof->steps[i];
        Hash next;
        if (step->sibling_is_left) {
            compute_internal_hash(&step->sibling, &current, &next);
        } else {
            compute_internal_hash(&current, &step->sibling, &next);
        }
        current = next;
    }

    return (memcmp(current.b, root->b, 32) == 0) ? 1 : 0;
}

/* Diff: tree-descent comparison. Returns count of differing leaf indices, or -1 on error. */
long merkle_diff(const MerkleTree *a, const MerkleTree *b, size_t *out_idx, size_t cap) {
    if (!a || !b || !out_idx || cap == 0) return -1;
    if (a->leaf_count != b->leaf_count) return -1;

    long count = 0;

    /* Recursive helper using explicit stack to avoid recursion depth issues */
    typedef struct { size_t level; size_t idx; } StackEntry;
    StackEntry *stack = malloc(a->level_count * sizeof(StackEntry));
    if (!stack) return -1;

    size_t stack_top = 0;
    stack[stack_top++] = (StackEntry){a->level_count - 1, 0}; /* Start at root */

    while (stack_top > 0) {
        StackEntry e = stack[--stack_top];
        size_t level = e.level;
        size_t idx = e.idx;

        if (level >= a->level_count || level >= b->level_count) continue;
        if (idx >= a->level_sizes[level] || idx >= b->level_sizes[level]) continue;

        if (memcmp(a->levels[level][idx].b, b->levels[level][idx].b, 32) == 0) {
            continue; /* Subtrees are identical */
        }

        if (level == 0) {
            /* Leaf level - record difference */
            if (count < (long)cap) {
                out_idx[count] = idx;
            }
            count++;
        } else {
            /* Internal node - descend to children */
            size_t left = idx * 2;
            size_t right = left + 1;
            size_t cur_size = a->level_sizes[level - 1];

            /* Push right first so left is processed first (stack is LIFO) */
            if (right < cur_size) {
                stack[stack_top++] = (StackEntry){level - 1, right};
            }
            if (left < cur_size) {
                stack[stack_top++] = (StackEntry){level - 1, left};
            } else if (a->promoted[level][idx]) {
                /* If promoted, the single child is at left_idx */
                stack[stack_top++] = (StackEntry){level - 1, left};
            }
        }
    }

    free(stack);
    return count;
}