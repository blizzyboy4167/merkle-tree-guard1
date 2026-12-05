/* Tests for src/merkle.c: build, root, accessors, promoted flags.
 *
 * Expected values are derived here straight from the CONTRACT.md rules,
 * independently of merkle.c's internal code paths:
 *   leaf hash     = SHA-256(0x00 || data)
 *   internal hash = SHA-256(0x01 || left || right)
 *   odd-width level: last unmatched node promoted unchanged
 *   empty tree root = SHA-256("")
 *
 * n = 5 by hand:
 *   level 0: L0 L1 L2 L3 L4              (5 nodes)
 *   level 1: H01 H23 L4'                 (3 nodes; L4' = promoted leaf 4)
 *   level 2: H(H01,H23) L4''             (2 nodes; L4'' = promoted L4')
 *   level 3: H(H(H01,H23), L4'')         (1 node = root)
 *   sizes 5,3,2,1; promoted = {level1 idx2, level2 idx1}.
 */

#include "merkle.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name)
{
    if (cond) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int hash_eq(const Hash *a, const Hash *b)
{
    return a != NULL && b != NULL && memcmp(a->b, b->b, 32) == 0;
}

/* The contract's hash rules, computed locally in the test. */
static void leaf_hash_of(const uint8_t *data, size_t len, Hash *out)
{
    uint8_t buf[256];
    buf[0] = 0x00;
    memcpy(buf + 1, data, len);
    sha256(buf, len + 1, out->b);
}

static void internal_of(const Hash *l, const Hash *r, Hash *out)
{
    uint8_t buf[65];
    buf[0] = 0x01;
    memcpy(buf + 1, l->b, 32);
    memcpy(buf + 33, r->b, 32);
    sha256(buf, 65, out->b);
}

int main(void)
{
    /* Leaf data "L0".."L4", 2 bytes each. */
    uint8_t leafdata[5][2] = { { 'L', '0' }, { 'L', '1' }, { 'L', '2' },
                               { 'L', '3' }, { 'L', '4' } };
    const uint8_t *ptrs[5] = { leafdata[0], leafdata[1], leafdata[2],
                               leafdata[3], leafdata[4] };
    size_t lens[5] = { 2, 2, 2, 2, 2 };
    Hash leaves[5];
    size_t i;

    for (i = 0; i < 5; i++) {
        leaf_hash_of(ptrs[i], lens[i], &leaves[i]);
    }

    /* --- n = 0: empty tree, root = SHA-256("") --- */
    {
        Hash expect_root;
        MerkleTree *t = merkle_build(NULL, NULL, 0);
        Hash root;

        sha256(NULL, 0, expect_root.b);
        check(t != NULL, "n=0 build");
        if (t != NULL) {
            check(merkle_root(t, &root) == 0 && hash_eq(&root, &expect_root),
                  "n=0 root == SHA-256(\"\")");
            check(merkle_leaf_count(t) == 0, "n=0 leaf count");
            check(merkle_level_count(t) == 1, "n=0 level count == 1");
            check(merkle_level_size(t, 0) == 1, "n=0 level 0 size == 1");
            merkle_free(t);
        }
    }

    /* --- n = 1: single leaf, root == leaf hash, one level --- */
    {
        MerkleTree *t = merkle_build(ptrs, lens, 1);
        Hash root;
        check(t != NULL, "n=1 build");
        if (t != NULL) {
            check(merkle_root(t, &root) == 0 && hash_eq(&root, &leaves[0]),
                  "n=1 root == leaf hash");
            check(merkle_level_count(t) == 1, "n=1 level count == 1");
            check(merkle_node_promoted(t, 0, 0) == 0, "n=1 node not promoted");
            merkle_free(t);
        }
    }

    /* --- n = 2: root = H(L0,L1), sizes 2,1 --- */
    {
        Hash expect;
        MerkleTree *t = merkle_build(ptrs, lens, 2);
        Hash root;
        internal_of(&leaves[0], &leaves[1], &expect);
        check(t != NULL, "n=2 build");
        if (t != NULL) {
            check(merkle_root(t, &root) == 0 && hash_eq(&root, &expect),
                  "n=2 root == H(L0,L1)");
            check(merkle_level_count(t) == 2, "n=2 level count == 2");
            check(merkle_level_size(t, 0) == 2 && merkle_level_size(t, 1) == 1,
                  "n=2 level sizes 2,1");
            check(merkle_node_promoted(t, 1, 0) == 0, "n=2 root not promoted");
            merkle_free(t);
        }
    }

    /* --- n = 3: level 1 = {H(L0,L1), L2'}; root = H(H01, L2') --- */
    {
        Hash h01, l2p, expect;
        MerkleTree *t = merkle_build(ptrs, lens, 3);
        Hash root;
        internal_of(&leaves[0], &leaves[1], &h01);
        l2p = leaves[2]; /* promoted unchanged */
        internal_of(&h01, &l2p, &expect);
        check(t != NULL, "n=3 build");
        if (t != NULL) {
            check(merkle_root(t, &root) == 0 && hash_eq(&root, &expect),
                  "n=3 root == H(H01, L2')");
            check(merkle_level_size(t, 0) == 3 && merkle_level_size(t, 1) == 2 &&
                      merkle_level_size(t, 2) == 1,
                  "n=3 level sizes 3,2,1");
            check(merkle_node_promoted(t, 1, 0) == 0, "n=3 level1 idx0 not promoted");
            check(merkle_node_promoted(t, 1, 1) == 1, "n=3 level1 idx1 promoted");
            check(merkle_node_promoted(t, 2, 0) == 0, "n=3 root not promoted");
            check(hash_eq(merkle_node(t, 1, 1), &leaves[2]),
                  "n=3 promoted node == leaf 2 unchanged");
            merkle_free(t);
        }
    }

    /* --- n = 5: sizes 5,3,2,1; promoted {L1 idx2, L2 idx1} --- */
    {
        Hash h01, h23, l4p, l4pp, expect;
        MerkleTree *t = merkle_build(ptrs, lens, 5);
        Hash root;
        internal_of(&leaves[0], &leaves[1], &h01);
        internal_of(&leaves[2], &leaves[3], &h23);
        l4p = leaves[4];          /* level 1, idx 2: promoted leaf 4 */
        l4pp = l4p;               /* level 2, idx 1: promoted again  */
        {
            Hash mid;
            internal_of(&h01, &h23, &mid);
            internal_of(&mid, &l4pp, &expect); /* root = H(H(H01,H23), L4'') */
        }
        check(t != NULL, "n=5 build");
        if (t != NULL) {
            check(merkle_root(t, &root) == 0 && hash_eq(&root, &expect),
                  "n=5 root == H(H(H01,H23), L4'')");
            check(merkle_level_size(t, 0) == 5 && merkle_level_size(t, 1) == 3 &&
                      merkle_level_size(t, 2) == 2 && merkle_level_size(t, 3) == 1,
                  "n=5 level sizes 5,3,2,1");
            check(merkle_node_promoted(t, 1, 2) == 1, "n=5 level1 idx2 promoted");
            check(merkle_node_promoted(t, 1, 0) == 0 && merkle_node_promoted(t, 1, 1) == 0,
                  "n=5 level1 idx0,idx1 not promoted");
            check(merkle_node_promoted(t, 2, 1) == 1, "n=5 level2 idx1 promoted");
            check(merkle_node_promoted(t, 2, 0) == 0, "n=5 level2 idx0 not promoted");
            check(hash_eq(merkle_node(t, 1, 2), &leaves[4]) &&
                      hash_eq(merkle_node(t, 2, 1), &leaves[4]),
                  "n=5 promoted nodes carry leaf 4 unchanged");
            merkle_free(t);
        }
    }

    /* --- accessors: out-of-range and NULL handling --- */
    {
        MerkleTree *t = merkle_build(ptrs, lens, 2);
        check(t != NULL, "accessors build");
        if (t != NULL) {
            check(merkle_node(t, 2, 0) == NULL, "node() rejects bad level");
            check(merkle_node(t, 0, 2) == NULL, "node() rejects bad idx");
            check(merkle_node(NULL, 0, 0) == NULL, "node() rejects NULL tree");
            check(merkle_node_promoted(t, 5, 0) == -1, "promoted() rejects bad level");
            check(merkle_level_size(t, 9) == 0, "level_size() rejects bad level");
            check(merkle_root(NULL, &(Hash){0}) != 0, "root() rejects NULL tree");
            merkle_free(t);
        }
        merkle_free(NULL); /* must not crash */
        check(1, "free(NULL) is safe");
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All merkle build/root tests passed\n");
    return 0;
}
