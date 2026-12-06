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

/* xorshift32: small deterministic PRNG, seeded once with a fixed value so
 * every run of the randomised tests exercises the same sequence. */
static uint32_t rng_state;

static uint32_t rnd32(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static size_t rnd_below(size_t bound)
{
    return (bound == 0) ? 0 : (size_t)(rnd32() % (uint32_t)bound);
}

/* True if both trees have identical levels, node hashes and promoted flags. */
static int trees_equal(const MerkleTree *a, const MerkleTree *b)
{
    size_t l, j;
    if (a == NULL || b == NULL) {
        return 0;
    }
    if (merkle_level_count(a) != merkle_level_count(b)) {
        return 0;
    }
    for (l = 0; l < merkle_level_count(a); l++) {
        if (merkle_level_size(a, l) != merkle_level_size(b, l)) {
            return 0;
        }
        for (j = 0; j < merkle_level_size(a, l); j++) {
            if (!hash_eq(merkle_node(a, l, j), merkle_node(b, l, j)) ||
                merkle_node_promoted(a, l, j) != merkle_node_promoted(b, l, j)) {
                return 0;
            }
        }
    }
    return 1;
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

    /* --- merkle_update: result equals a full rebuild --- */
    {
        enum { N = 6 };
        uint8_t data6[N][2];
        const uint8_t *ptrs6[N];
        size_t lens6[N];
        size_t idx;
        for (idx = 0; idx < N; idx++) {
            data6[idx][0] = (uint8_t)('M');
            data6[idx][1] = (uint8_t)('0' + idx);
            ptrs6[idx] = data6[idx];
            lens6[idx] = 2;
        }

        /* Try updating each leaf; every update must match a rebuild. */
        for (idx = 0; idx < N; idx++) {
            char name[64];
            MerkleTree *t = merkle_build(ptrs6, lens6, N);
            MerkleTree *r;
            int same;
            snprintf(name, sizeof(name), "update leaf %zu equals rebuild", idx);
            if (t == NULL) {
                check(0, name);
                continue;
            }
            data6[idx][0] = (uint8_t)('X');
            same = (merkle_update(t, idx, data6[idx], 2) == 0);
            r = merkle_build(ptrs6, lens6, N);
            same = same && trees_equal(t, r);
            check(same, name);
            merkle_free(r);
            merkle_free(t);
        }
    }

    /* --- proofs: every leaf verifies for n = 1..9; tampered data and
     *     wrong index fail --- */
    {
        size_t n;
        for (n = 1; n <= 9; n++) {
            uint8_t data[9][2];
            const uint8_t *ptrs[9];
            size_t lens[9];
            size_t i;
            MerkleTree *t;
            Hash root;
            char name[64];
            for (i = 0; i < n; i++) {
                data[i][0] = (uint8_t)('P');
                data[i][1] = (uint8_t)('0' + i);
                ptrs[i] = data[i];
                lens[i] = 2;
            }
            t = merkle_build(ptrs, lens, n);
            snprintf(name, sizeof(name), "n=%zu build for proofs", n);
            check(t != NULL && merkle_root(t, &root) == 0, name);
            if (t == NULL) {
                continue;
            }

            for (i = 0; i < n; i++) {
                MerkleProof *p = merkle_proof(t, i);
                snprintf(name, sizeof(name), "n=%zu proof for leaf %zu", n, i);
                if (p == NULL) {
                    check(0, name);
                    continue;
                }
                snprintf(name, sizeof(name), "n=%zu leaf %zu proof valid", n, i);
                check(merkle_verify(&root, data[i], 2, p) == 1, name);

                /* Wrong index: verify leaf i's proof against another leaf's
                 * data (all leaf data distinct, so it must fail). */
                if (n > 1) {
                    size_t j = (i + 1) % n;
                    snprintf(name, sizeof(name), "n=%zu leaf %zu proof fails for leaf %zu data",
                             n, i, j);
                    check(merkle_verify(&root, data[j], 2, p) == 0, name);
                }

                /* Tampered data: one flipped byte must fail. */
                {
                    uint8_t bad[2];
                    bad[0] = data[i][0];
                    bad[1] = (uint8_t)(data[i][1] ^ 0x01);
                    snprintf(name, sizeof(name), "n=%zu leaf %zu proof fails for tampered data",
                             n, i);
                    check(merkle_verify(&root, bad, 2, p) == 0, name);
                }

                merkle_proof_free(p);
            }

            /* Promoted-path step counts, n = 9 (sizes 9,5,3,2,1):
             * leaf 0 pairs at every level below the root -> 4 steps. */
            if (n == 9) {
                MerkleProof *p = merkle_proof(t, 0);
                snprintf(name, sizeof(name), "n=9 leaf 0 proof has 4 steps");
                check(p != NULL && p->len == 4, name);
                merkle_proof_free(p);
            }
            /* leaf 8 is the unmatched last node at levels 0,1,2 (promoted,
             * no step) and pairs only at level 3 -> 1 step. */
            if (n == 9) {
                MerkleProof *p = merkle_proof(t, 8);
                snprintf(name, sizeof(name), "n=9 leaf 8 proof has 1 step (promotions skipped)");
                check(p != NULL && p->len == 1, name);
                merkle_proof_free(p);
            }

            /* Proof for an out-of-range index fails. */
            snprintf(name, sizeof(name), "n=%zu proof rejects bad index", n);
            check(merkle_proof(t, n) == NULL, name);

            merkle_free(t);
        }
    }

    /* --- verify: bad arguments --- */
    {
        uint8_t d = 'q';
        check(merkle_verify(NULL, &d, 1, NULL) == 0, "verify rejects NULL root");
    }

    /* --- merkle_diff: trees of 1, 5, 8 and 100 leaves --- */
    {
        /* Builds a tree over n leaves with data derived from the index. */
        #define DIFF_MAX 100
        uint8_t base[DIFF_MAX][2];
        const uint8_t *dptrs[DIFF_MAX];
        size_t dlens[DIFF_MAX];
        size_t k;
        for (k = 0; k < DIFF_MAX; k++) {
            base[k][0] = (uint8_t)k;
            base[k][1] = (uint8_t)(k * 7 + 3);
            dptrs[k] = base[k];
            dlens[k] = 2;
        }

        {
            size_t sizes[] = { 1, 5, 8, 100 };
            size_t s;
            char name[96];
            for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
                size_t n = sizes[s];
                MerkleTree *t = merkle_build(dptrs, dlens, n);

                /* 0 changed leaves. */
                {
                    MerkleTree *u = merkle_build(dptrs, dlens, n);
                    size_t idx[8] = { 99, 99, 99 };
                    snprintf(name, sizeof(name), "n=%zu diff 0 changed -> 0", n);
                    check(t != NULL && u != NULL && merkle_diff(t, u, idx, 8) == 0,
                          name);
                    merkle_free(u);
                }

                /* 1 changed leaf: the middle one. */
                {
                    uint8_t mod[2];
                    const uint8_t *mptrs[DIFF_MAX];
                    MerkleTree *u;
                    size_t idx[8] = { 99, 99, 99 };
                    long r;
                    memcpy(mptrs, dptrs, n * sizeof(mptrs[0]));
                    mod[0] = base[n / 2][0];
                    mod[1] = (uint8_t)(base[n / 2][1] ^ 0x55);
                    mptrs[n / 2] = mod;
                    u = merkle_build(mptrs, dlens, n);
                    snprintf(name, sizeof(name), "n=%zu diff 1 changed (idx %zu)", n, n / 2);
                    r = (t != NULL && u != NULL) ? merkle_diff(t, u, idx, 8) : -1;
                    check(r == 1 && idx[0] == n / 2, name);
                    merkle_free(u);
                }

                /* Several changed leaves: first, middle, last. */
                if (n >= 3) {
                    size_t changed[3] = { 0, n / 2, n - 1 };
                    uint8_t mod[3][2];
                    const uint8_t *mptrs[DIFF_MAX];
                    MerkleTree *u;
                    size_t idx[8];
                    long r;
                    size_t c;
                    memcpy(mptrs, dptrs, n * sizeof(mptrs[0]));
                    for (c = 0; c < 3; c++) {
                        mod[c][0] = base[changed[c]][0];
                        mod[c][1] = (uint8_t)(base[changed[c]][1] ^ 0x55);
                        mptrs[changed[c]] = mod[c];
                    }
                    u = merkle_build(mptrs, dlens, n);
                    snprintf(name, sizeof(name), "n=%zu diff 3 changed", n);
                    r = (t != NULL && u != NULL) ? merkle_diff(t, u, idx, 8) : -1;
                    check(r == 3 && idx[0] == 0 && idx[1] == n / 2 && idx[2] == n - 1,
                          name);

                    /* Cap respected: full count returned, only cap written.
                     * Pre-checked idx[1] and idx[2] sentinel values. */
                    if (u != NULL && t != NULL) {
                        size_t idx2[8];
                        long r2;
                        idx2[0] = 99;
                        idx2[1] = 99;
                        r2 = merkle_diff(t, u, idx2, 1);
                        snprintf(name, sizeof(name), "n=%zu diff cap=1 keeps count, writes 1", n);
                        check(r2 == 3 && idx2[0] == 0 && idx2[1] == 99, name);
                    }
                    merkle_free(u);
                }

                /* cap = 0: count only, never writes. */
                if (t != NULL && n >= 3) {
                    uint8_t mod[2];
                    const uint8_t *mptrs[DIFF_MAX];
                    MerkleTree *u;
                    long r;
                    memcpy(mptrs, dptrs, n * sizeof(mptrs[0]));
                    mod[0] = base[0][0];
                    mod[1] = (uint8_t)(base[0][1] ^ 0x55);
                    mptrs[0] = mod;
                    u = merkle_build(mptrs, dlens, n);
                    snprintf(name, sizeof(name), "n=%zu diff cap=0 with NULL out", n);
                    r = (u != NULL) ? merkle_diff(t, u, NULL, 0) : -1;
                    check(r == 1, name);
                    merkle_free(u);
                }

                /* Same tree against itself: 0. */
                snprintf(name, sizeof(name), "n=%zu diff against itself -> 0", n);
                check(t != NULL && merkle_diff(t, t, NULL, 0) == 0, name);

                merkle_free(t);
            }
        }

        /* Mismatched leaf counts. */
        {
            MerkleTree *t3 = merkle_build(dptrs, dlens, 3);
            MerkleTree *t4 = merkle_build(dptrs, dlens, 4);
            size_t idx[4];
            check(t3 != NULL && t4 != NULL && merkle_diff(t3, t4, idx, 4) == -1,
                  "diff mismatched leaf counts -> -1");
            merkle_free(t3);
            merkle_free(t4);
        }

        /* Invalid arguments. */
        {
            MerkleTree *t = merkle_build(dptrs, dlens, 5);
            size_t idx[4];
            check(merkle_diff(NULL, t, idx, 4) == -1, "diff NULL a -> -1");
            check(merkle_diff(t, NULL, idx, 4) == -1, "diff NULL b -> -1");
            check(t != NULL && merkle_diff(t, t, NULL, 4) == -1,
                  "diff NULL out with cap > 0 -> -1");
            merkle_free(t);
        }
    }

    /* --- randomised tests, fixed seed --- */
    {
        enum { ITER = 200, MAXN = 64, MAX_CHANGED = 3 };
        size_t iter;
        int rand_failures = 0;
        char name[96];

        rng_state = 0x12345678u; /* fixed seed: same sequence every run */

        for (iter = 0; iter < ITER && rand_failures == 0; iter++) {
            size_t n = 1 + rnd_below(MAXN);
            uint8_t data[MAXN][2];
            uint8_t data2[MAXN][2];
            const uint8_t *ptrs[MAXN];
            const uint8_t *ptrs2[MAXN];
            size_t lens[MAXN];
            size_t i;
            MerkleTree *t;
            Hash root;

            for (i = 0; i < n; i++) {
                data[i][0] = (uint8_t)rnd32();
                data[i][1] = (uint8_t)rnd32();
                ptrs[i] = data[i];
                lens[i] = 2;
            }
            t = merkle_build(ptrs, lens, n);
            if (t == NULL) {
                printf("FAIL randomised iter %zu: build\n", iter);
                rand_failures++;
                break;
            }

            /* 0..4 random updates, each must match a full rebuild. */
            {
                size_t m = rnd_below(5);
                size_t u;
                for (u = 0; u < m && rand_failures == 0; u++) {
                    size_t idx = rnd_below(n);
                    MerkleTree *r;
                    data[idx][0] = (uint8_t)rnd32();
                    data[idx][1] = (uint8_t)rnd32();
                    if (merkle_update(t, idx, data[idx], 2) != 0) {
                        printf("FAIL randomised iter %zu: update idx %zu\n", iter, idx);
                        rand_failures++;
                        break;
                    }
                    r = merkle_build(ptrs, lens, n);
                    if (!trees_equal(t, r)) {
                        printf("FAIL randomised iter %zu: update idx %zu != rebuild\n",
                               iter, idx);
                        rand_failures++;
                    }
                    merkle_free(r);
                }
            }

            /* Every leaf's proof must verify against the (current) root,
             * and fail for a different leaf's data. */
            if (rand_failures == 0 && merkle_root(t, &root) != 0) {
                printf("FAIL randomised iter %zu: merkle_root\n", iter);
                rand_failures++;
            }
            for (i = 0; i < n && rand_failures == 0; i++) {
                MerkleProof *p = merkle_proof(t, i);
                if (p == NULL) {
                    printf("FAIL randomised iter %zu: proof NULL for leaf %zu\n", iter, i);
                    rand_failures++;
                    break;
                }
                if (merkle_verify(&root, data[i], 2, p) != 1) {
                    printf("FAIL randomised iter %zu: proof of leaf %zu does not verify\n",
                           iter, i);
                    rand_failures++;
                }
                if (n > 1) {
                    size_t j = (i + 1) % n;
                    if (merkle_verify(&root, data[j], 2, p) != 0) {
                        printf("FAIL randomised iter %zu: proof of leaf %zu verifies leaf %zu data\n",
                               iter, i, j);
                        rand_failures++;
                    }
                }
                merkle_proof_free(p);
            }

            /* diff between the updated tree and a rebuild of the same
             * data must be exactly empty. */
            if (rand_failures == 0) {
                MerkleTree *r = merkle_build(ptrs, lens, n);
                if (!trees_equal(t, r) || merkle_diff(t, r, NULL, 0) != 0) {
                    printf("FAIL randomised iter %zu: diff(t, rebuild) != 0\n", iter);
                    rand_failures++;
                }
                merkle_free(r);
            }

            /* diff returns exactly the changed leaves: copy the data,
             * change 1..3 random distinct leaves, rebuild, compare. */
            if (rand_failures == 0) {
                size_t changed[MAX_CHANGED] = { 0, 0, 0 };
                size_t k = 1 + rnd_below(MAX_CHANGED);
                size_t c, found;
                size_t idx[8];
                long r;
                MerkleTree *u;
                if (k > n) {
                    k = n; /* cannot pick more distinct leaves than exist */
                }
                memcpy(data2, data, n * 2);
                for (c = 0; c < n; c++) {
                    ptrs2[c] = data2[c];
                }
                for (c = 0; c < k; c++) {
                    size_t pick;
                    int dup;
                    do {
                        pick = rnd_below(n);
                        dup = 0;
                        for (found = 0; found < c; found++) {
                            if (changed[found] == pick) {
                                dup = 1;
                                break;
                            }
                        }
                    } while (dup);
                    changed[c] = pick;
                    data2[pick][0] = (uint8_t)rnd32();
                    data2[pick][1] = (uint8_t)rnd32();
                }
                /* changed[] is not sorted; diff output must be ascending. */
                for (c = 0; c < k; c++) {
                    size_t a2, b2;
                    for (a2 = c + 1; a2 < k; a2++) {
                        if (changed[a2] < changed[c]) {
                            b2 = changed[c];
                            changed[c] = changed[a2];
                            changed[a2] = b2;
                        }
                    }
                }
                u = merkle_build(ptrs2, lens, n);
                r = (u != NULL) ? merkle_diff(t, u, idx, 8) : -1;
                if (r != (long)k) {
                    printf("FAIL randomised iter %zu: diff returned %ld, expected %zu\n",
                           iter, r, k);
                    rand_failures++;
                } else {
                    for (c = 0; c < k; c++) {
                        if (idx[c] != changed[c]) {
                            printf("FAIL randomised iter %zu: diff idx[%zu]=%zu, expected %zu\n",
                                   iter, c, idx[c], changed[c]);
                            rand_failures++;
                        }
                    }
                }
                merkle_free(u);
            }

            merkle_free(t);
        }

        snprintf(name, sizeof(name), "randomised: %d iterations of update/proof/diff (seed fixed)",
                 ITER);
        check(rand_failures == 0, name);
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All merkle build/root tests passed\n");
    return 0;
}
