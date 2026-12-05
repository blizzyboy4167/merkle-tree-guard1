/* Merkle tree: build, root, accessors.
 *
 * Hash rules (CONTRACT.md):
 *   leaf hash     = SHA-256(0x00 || data)
 *   internal hash = SHA-256(0x01 || left || right)
 *   an unmatched last node at an odd-width level is promoted unchanged
 *   empty tree: root = SHA-256 of the empty string (stored as one level)
 *
 * Level 0 holds the leaves; the root is the single node of the top level.
 * Parent of node i at level L is node floor(i/2) at level L+1.
 *
 * Time complexity: build is O(n) hashes over n leaves (each level halves
 * the node count, and promoted nodes cost no hash); root and accessors
 * are O(1); free is O(total nodes).
 */

#include "merkle.h"

#include <stdlib.h>
#include <string.h>

struct MerkleTree {
    size_t leaf_count;
    size_t level_count;
    size_t *level_sizes;   /* level_sizes[l] = number of nodes at level l */
    Hash **levels;         /* levels[l] = array of level_sizes[l] hashes  */
    unsigned char *flags;  /* flat array mirroring levels: 1 = promoted   */
};

/* Number of levels for n leaves: 1 level while n <= 1, then repeatedly
 * ceil(k/2) until reaching 1. */
static size_t count_levels(size_t n)
{
    size_t count = 1;
    size_t s = n;
    while (s > 1) {
        s = (s + 1) / 2;
        count++;
    }
    return count;
}

/* Offset of level l in the flat flags array. */
static size_t level_offset(const MerkleTree *t, size_t level)
{
    size_t off = 0;
    size_t l;
    for (l = 0; l < level; l++) {
        off += t->level_sizes[l];
    }
    return off;
}

/* Hash one leaf: SHA-256(0x00 || data). */
static void leaf_hash(const uint8_t *data, size_t len, Hash *out)
{
    Sha256Ctx ctx;
    uint8_t prefix = 0x00;
    sha256_init(&ctx);
    sha256_update(&ctx, &prefix, 1);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out->b);
}

/* Hash two children: SHA-256(0x01 || left || right). */
static void internal_hash(const Hash *left, const Hash *right, Hash *out)
{
    uint8_t buf[65];
    buf[0] = 0x01;
    memcpy(buf + 1, left->b, 32);
    memcpy(buf + 33, right->b, 32);
    sha256(buf, sizeof(buf), out->b);
}

MerkleTree *merkle_build(const uint8_t *const *leaves, const size_t *lens, size_t n)
{
    MerkleTree *t;
    size_t l, i;

    if (n > 0 && (leaves == NULL || lens == NULL)) {
        return NULL;
    }

    t = calloc(1, sizeof(*t));
    if (t == NULL) {
        return NULL;
    }
    t->leaf_count = n;
    t->level_count = count_levels(n);
    if (n == 0) {
        /* Empty tree: a single level holding SHA-256 of the empty string. */
        t->level_count = 1;
    }

    t->level_sizes = calloc(t->level_count, sizeof(size_t));
    t->levels = calloc(t->level_count, sizeof(Hash *));
    if (t->level_sizes == NULL || t->levels == NULL) {
        merkle_free(t);
        return NULL;
    }

    t->level_sizes[0] = (n == 0) ? 1 : n;
    for (l = 1; l < t->level_count; l++) {
        t->level_sizes[l] = (t->level_sizes[l - 1] + 1) / 2;
    }

    {
        size_t total = 0;
        for (l = 0; l < t->level_count; l++) {
            total += t->level_sizes[l];
        }
        t->flags = calloc(total, sizeof(unsigned char));
        if (t->flags == NULL) {
            merkle_free(t);
            return NULL;
        }
    }

    /* Allocate one array per level. */
    for (l = 0; l < t->level_count; l++) {
        t->levels[l] = calloc(t->level_sizes[l], sizeof(Hash));
        if (t->levels[l] == NULL) {
            merkle_free(t);
            return NULL;
        }
    }

    /* Level 0: leaf hashes. For n == 0 the single node is SHA-256(""). */
    if (n == 0) {
        sha256(NULL, 0, t->levels[0][0].b);
        t->flags[0] = 0;
    } else {
        for (i = 0; i < n; i++) {
            if (leaves[i] == NULL && lens[i] > 0) {
                merkle_free(t);
                return NULL;
            }
            leaf_hash(leaves[i], lens[i], &t->levels[0][i]);
        }
    }

    /* Levels 1..top: pair children; promote an unmatched last node. */
    for (l = 1; l < t->level_count; l++) {
        size_t below = t->level_sizes[l - 1];
        size_t above = t->level_sizes[l];
        size_t off = level_offset(t, l);
        for (i = 0; i < above; i++) {
            size_t left = 2 * i;
            size_t right = 2 * i + 1;
            if (right < below) {
                internal_hash(&t->levels[l - 1][left], &t->levels[l - 1][right],
                              &t->levels[l][i]);
                t->flags[off + i] = 0;
            } else {
                /* Unmatched last node: promote unchanged, no hash. */
                t->levels[l][i] = t->levels[l - 1][left];
                t->flags[off + i] = 1;
            }
        }
    }

    return t;
}

int merkle_root(const MerkleTree *tree, Hash *out)
{
    if (tree == NULL || out == NULL || tree->level_count == 0 ||
        tree->levels[tree->level_count - 1] == NULL) {
        return -1;
    }
    *out = tree->levels[tree->level_count - 1][0];
    return 0;
}

size_t merkle_leaf_count(const MerkleTree *tree)
{
    return (tree != NULL) ? tree->leaf_count : 0;
}

size_t merkle_level_count(const MerkleTree *tree)
{
    return (tree != NULL) ? tree->level_count : 0;
}

size_t merkle_level_size(const MerkleTree *tree, size_t level)
{
    if (tree == NULL || level >= tree->level_count) {
        return 0;
    }
    return tree->level_sizes[level];
}

const Hash *merkle_node(const MerkleTree *tree, size_t level, size_t idx)
{
    if (tree == NULL || level >= tree->level_count || idx >= tree->level_sizes[level]) {
        return NULL;
    }
    return &tree->levels[level][idx];
}

int merkle_node_promoted(const MerkleTree *tree, size_t level, size_t idx)
{
    if (tree == NULL || level >= tree->level_count || idx >= tree->level_sizes[level]) {
        return -1;
    }
    return tree->flags[level_offset(tree, level) + idx];
}

void merkle_free(MerkleTree *tree)
{
    size_t l;
    if (tree == NULL) {
        return;
    }
    if (tree->levels != NULL) {
        for (l = 0; l < tree->level_count; l++) {
            free(tree->levels[l]);
        }
        free(tree->levels);
    }
    free(tree->level_sizes);
    free(tree->flags);
    free(tree);
}

/* Recompute only the nodes on the path from leaf idx up to the root:
 * one leaf hash plus one internal hash per level, O(log n) hashes total.
 * Promoted nodes on the path are copied, not hashed. */
int merkle_update(MerkleTree *tree, size_t idx, const uint8_t *data, size_t len)
{
    size_t level = 0;

    if (tree == NULL || (data == NULL && len > 0) || idx >= tree->leaf_count) {
        return -1;
    }

    leaf_hash(data, len, &tree->levels[0][idx]);
    tree->flags[idx] = 0;

    while (level + 1 < tree->level_count) {
        size_t s = tree->level_sizes[level];
        size_t p = idx / 2;
        size_t off_next = level_offset(tree, level + 1);

        if (idx == s - 1 && s % 2 == 1) {
            /* Unmatched last node: promoted unchanged, no hash. */
            tree->levels[level + 1][p] = tree->levels[level][idx];
            tree->flags[off_next + p] = 1;
        } else if (idx % 2 == 0) {
            internal_hash(&tree->levels[level][idx], &tree->levels[level][idx + 1],
                          &tree->levels[level + 1][p]);
            tree->flags[off_next + p] = 0;
        } else {
            internal_hash(&tree->levels[level][idx - 1], &tree->levels[level][idx],
                          &tree->levels[level + 1][p]);
            tree->flags[off_next + p] = 0;
        }
        idx = p;
        level++;
    }
    return 0;
}

/* Inclusion proof for leaf idx: one step per level where the node had a
 * sibling, leaf to root. Promoted levels add no step. O(log n) steps. */
MerkleProof *merkle_proof(const MerkleTree *tree, size_t idx)
{
    MerkleProof *p;
    size_t level = 0;
    size_t i;

    if (tree == NULL || idx >= tree->leaf_count || tree->level_count == 0) {
        return NULL;
    }

    p = malloc(sizeof(*p));
    if (p == NULL) {
        return NULL;
    }
    p->len = 0;
    p->steps = NULL;

    if (tree->level_count > 1) {
        /* At most one step per level below the root. */
        p->steps = calloc(tree->level_count - 1, sizeof(ProofStep));
        if (p->steps == NULL) {
            free(p);
            return NULL;
        }
    }

    i = idx;
    while (level + 1 < tree->level_count) {
        size_t s = tree->level_sizes[level];
        if (i == s - 1 && s % 2 == 1) {
            /* Node was promoted at this level: no step. */
        } else if (i % 2 == 0) {
            p->steps[p->len].sibling = tree->levels[level][i + 1];
            p->steps[p->len].sibling_is_left = 0; /* h || sibling */
            p->len++;
        } else {
            p->steps[p->len].sibling = tree->levels[level][i - 1];
            p->steps[p->len].sibling_is_left = 1; /* sibling || h */
            p->len++;
        }
        i /= 2;
        level++;
    }
    return p;
}

/* Collect differing leaf indices by descending only into subtrees whose
 * node hashes differ. Both trees have identical shape (equal leaf counts),
 * so equal hashes prove equal subtrees. Preorder (left to right) keeps the
 * written indices ascending; *count accumulates the true total while at
 * most cap indices are written. Costs O(k log n) hash comparisons for k
 * differing leaves; no hashing at all. */
static void diff_descend(const MerkleTree *a, const MerkleTree *b,
                         size_t level, size_t idx,
                         size_t *out_idx, size_t cap, size_t *count)
{
    const Hash *ha = &a->levels[level][idx];
    const Hash *hb = &b->levels[level][idx];

    if (memcmp(ha->b, hb->b, 32) == 0) {
        return; /* identical subtree: prune */
    }
    if (level == 0) {
        if (*count < cap) {
            out_idx[*count] = idx;
        }
        (*count)++;
        return;
    }
    /* Children live at level-1: left = 2*idx, right = 2*idx+1. For a
     * promoted node the right child is past the end of level-1, so the
     * "right < size" test skips it automatically. */
    diff_descend(a, b, level - 1, 2 * idx, out_idx, cap, count);
    if (2 * idx + 1 < a->level_sizes[level - 1]) {
        diff_descend(a, b, level - 1, 2 * idx + 1, out_idx, cap, count);
    }
}

long merkle_diff(const MerkleTree *a, const MerkleTree *b, size_t *out_idx, size_t cap)
{
    size_t count = 0;

    if (a == NULL || b == NULL || (out_idx == NULL && cap > 0)) {
        return -1;
    }
    if (a->leaf_count != b->leaf_count) {
        return -1;
    }
    if (a->leaf_count == 0) {
        return 0; /* both roots are SHA-256("") */
    }
    diff_descend(a, b, a->level_count - 1, 0, out_idx, cap, &count);
    return (long)count;
}

void merkle_proof_free(MerkleProof *proof)
{
    if (proof == NULL) {
        return;
    }
    free(proof->steps);
    free(proof);
}

/* Verify an inclusion proof against a root. Replays the steps leaf to
 * root: O(len) hashes. Returns 1 valid, 0 invalid (or bad arguments). */
int merkle_verify(const Hash *root, const uint8_t *data, size_t len,
                  const MerkleProof *proof)
{
    Hash h;
    size_t i;

    if (root == NULL || proof == NULL || (data == NULL && len > 0)) {
        return 0;
    }
    if (proof->len > 0 && proof->steps == NULL) {
        return 0;
    }

    leaf_hash(data, len, &h);
    for (i = 0; i < proof->len; i++) {
        Hash next;
        if (proof->steps[i].sibling_is_left) {
            internal_hash(&proof->steps[i].sibling, &h, &next);
        } else {
            internal_hash(&h, &proof->steps[i].sibling, &next);
        }
        h = next;
    }
    return memcmp(h.b, root->b, 32) == 0;
}
