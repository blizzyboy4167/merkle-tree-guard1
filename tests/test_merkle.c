#include "merkle.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int hash_eq(const Hash *a, const Hash *b) {
    return memcmp(a->b, b->b, 32) == 0;
}

static void test_case(const char *name, int condition) {
    if (condition) {
        printf("PASS: %s\n", name);
    } else {
        printf("FAIL: %s\n", name);
    }
}

/* Compute leaf hash = SHA-256(0x00 || data) - mirrors merkle.c */
static void compute_leaf_hash(const uint8_t *data, size_t len, Hash *out) {
    Sha256Ctx ctx;
    uint8_t prefix = 0x00;
    sha256_init(&ctx);
    sha256_update(&ctx, &prefix, 1);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out->b);
}

/* Test empty tree */
static int test_empty_tree(void) {
    MerkleTree *tree = merkle_build(NULL, NULL, 0);
    test_case("empty tree build", tree != NULL);

    if (!tree) return 0;

    Hash root;
    int ok = (merkle_root(tree, &root) == 0);
    test_case("empty tree root", ok);

    /* Empty tree root should be SHA-256 of empty string */
    Hash expected;
    sha256(NULL, 0, expected.b);
    test_case("empty tree root value", hash_eq(&root, &expected));

    test_case("empty tree leaf_count", merkle_leaf_count(tree) == 0);
    test_case("empty tree level_count", merkle_level_count(tree) == 1);
    test_case("empty tree level_size(0)", merkle_level_size(tree, 0) == 1);

    const Hash *node = merkle_node(tree, 0, 0);
    test_case("empty tree node(0,0)", node && hash_eq(node, &expected));
    test_case("empty tree node_promoted(0,0)", merkle_node_promoted(tree, 0, 0) == 0);

    merkle_free(tree);
    return 1;
}

/* Test single leaf */
static int test_single_leaf(void) {
    const uint8_t *leaves[1] = { (const uint8_t *)"hello" };
    const size_t lens[1] = { 5 };
    MerkleTree *tree = merkle_build(leaves, lens, 1);
    test_case("single leaf build", tree != NULL);
    if (!tree) return 0;

    test_case("single leaf leaf_count", merkle_leaf_count(tree) == 1);
    test_case("single leaf level_count", merkle_level_count(tree) == 1);
    test_case("single leaf level_size(0)", merkle_level_size(tree, 0) == 1);

    Hash root;
    merkle_root(tree, &root);

    /* Root should equal leaf hash for single leaf */
    Hash leaf_hash;
    compute_leaf_hash(leaves[0], lens[0], &leaf_hash);
    test_case("single leaf root == leaf hash", hash_eq(&root, &leaf_hash));

    merkle_free(tree);
    return 1;
}

/* Helper to build tree from string array */
static MerkleTree *build_from_strings(const char **strs, size_t n) {
    const uint8_t **leaves = malloc(n * sizeof(uint8_t *));
    size_t *lens = malloc(n * sizeof(size_t));
    for (size_t i = 0; i < n; i++) {
        leaves[i] = (const uint8_t *)strs[i];
        lens[i] = strlen(strs[i]);
    }
    MerkleTree *tree = merkle_build(leaves, lens, n);
    free(leaves);
    free(lens);
    return tree;
}

static int test_two_leaves(void) {
    const char *strs[2] = { "a", "b" };
    MerkleTree *tree = build_from_strings(strs, 2);
    test_case("two leaves build", tree != NULL);
    if (!tree) return 0;

    test_case("two leaves leaf_count", merkle_leaf_count(tree) == 2);
    test_case("two leaves level_count", merkle_level_count(tree) == 2);
    test_case("two leaves level_size(0)", merkle_level_size(tree, 0) == 2);
    test_case("two leaves level_size(1)", merkle_level_size(tree, 1) == 1);

    Hash root;
    merkle_root(tree, &root);

    /* Verify structure: level 0 has 2 leaves, level 1 has 1 internal node */
    const Hash *leaf0 = merkle_node(tree, 0, 0);
    const Hash *leaf1 = merkle_node(tree, 0, 1);
    const Hash *internal = merkle_node(tree, 1, 0);
    test_case("two leaves node(0,0)", leaf0 != NULL);
    test_case("two leaves node(0,1)", leaf1 != NULL);
    test_case("two leaves node(1,0)", internal != NULL);
    test_case("two leaves promoted(1,0) == 0", merkle_node_promoted(tree, 1, 0) == 0);

    /* Root should equal internal node */
    test_case("two leaves root == internal", hash_eq(&root, internal));

    merkle_free(tree);
    return 1;
}

static int test_three_leaves(void) {
    const char *strs[3] = { "a", "b", "c" };
    MerkleTree *tree = build_from_strings(strs, 3);
    test_case("three leaves build", tree != NULL);
    if (!tree) return 0;

    test_case("three leaves leaf_count", merkle_leaf_count(tree) == 3);
    test_case("three leaves level_count", merkle_level_count(tree) == 3);
    test_case("three leaves level_size(0)", merkle_level_size(tree, 0) == 3);
    test_case("three leaves level_size(1)", merkle_level_size(tree, 1) == 2);
    test_case("three leaves level_size(2)", merkle_level_size(tree, 2) == 1);

    /* Level 1: node 0 = hash(a,b), node 1 = promoted c */
    const Hash *n1_1 = merkle_node(tree, 1, 1);
    test_case("three leaves n1_0 not promoted", merkle_node_promoted(tree, 1, 0) == 0);
    test_case("three leaves n1_1 promoted", merkle_node_promoted(tree, 1, 1) == 1);
    test_case("three leaves n1_1 == leaf2", n1_1 && merkle_node(tree, 0, 2) && hash_eq(n1_1, merkle_node(tree, 0, 2)));

    /* Level 2: root = hash(L1[0], L1[1]) */
    test_case("three leaves L2[0] not promoted", merkle_node_promoted(tree, 2, 0) == 0);

    merkle_free(tree);
    return 1;
}

static int test_five_leaves(void) {
    const char *strs[5] = { "a", "b", "c", "d", "e" };
    MerkleTree *tree = build_from_strings(strs, 5);
    test_case("five leaves build", tree != NULL);
    if (!tree) return 0;

    test_case("five leaves leaf_count", merkle_leaf_count(tree) == 5);
    test_case("five leaves level_count", merkle_level_count(tree) == 4);
    test_case("five leaves level_size(0)", merkle_level_size(tree, 0) == 5);
    test_case("five leaves level_size(1)", merkle_level_size(tree, 1) == 3);
    test_case("five leaves level_size(2)", merkle_level_size(tree, 2) == 2);
    test_case("five leaves level_size(3)", merkle_level_size(tree, 3) == 1);

    /* Level 1: [hash(a,b), hash(c,d), promoted e] */
    test_case("five leaves L1[0] not promoted", merkle_node_promoted(tree, 1, 0) == 0);
    test_case("five leaves L1[1] not promoted", merkle_node_promoted(tree, 1, 1) == 0);
    test_case("five leaves L1[2] promoted", merkle_node_promoted(tree, 1, 2) == 1);
    test_case("five leaves L1[2] == leaf4", hash_eq(merkle_node(tree, 1, 2), merkle_node(tree, 0, 4)));

    /* Level 2: [hash(L1[0], L1[1]), promoted L1[2]] */
    test_case("five leaves L2[0] not promoted", merkle_node_promoted(tree, 2, 0) == 0);
    test_case("five leaves L2[1] promoted", merkle_node_promoted(tree, 2, 1) == 1);
    test_case("five leaves L2[1] == L1[2]", hash_eq(merkle_node(tree, 2, 1), merkle_node(tree, 1, 2)));

    /* Level 3: root = hash(L2[0], L2[1]) */
    test_case("five leaves L3[0] not promoted", merkle_node_promoted(tree, 3, 0) == 0);

    merkle_free(tree);
    return 1;
}

static int test_root_changes_on_leaf_change(void) {
    const char *strs[4] = { "a", "b", "c", "d" };
    MerkleTree *tree = build_from_strings(strs, 4);
    if (!tree) return 0;

    Hash root1, root2;
    merkle_root(tree, &root1);

    /* Change leaf 1 */
    merkle_update(tree, 1, (const uint8_t *)"x", 1);
    merkle_root(tree, &root2);

    test_case("root changes on leaf update", !hash_eq(&root1, &root2));

    /* Update back to original */
    merkle_update(tree, 1, (const uint8_t *)"b", 1);
    Hash root3;
    merkle_root(tree, &root3);
    test_case("root restores on revert", hash_eq(&root1, &root3));

    merkle_free(tree);
    return 1;
}

static int test_update_equals_rebuild(void) {
    const char *strs[7] = { "a", "b", "c", "d", "e", "f", "g" };
    MerkleTree *tree1 = build_from_strings(strs, 7);
    if (!tree1) return 0;

    /* Update leaf 3 */
    merkle_update(tree1, 3, (const uint8_t *)"z", 1);

    /* Rebuild from scratch with same data */
    const char *strs2[7] = { "a", "b", "c", "z", "e", "f", "g" };
    MerkleTree *tree2 = build_from_strings(strs2, 7);
    if (!tree2) {
        merkle_free(tree1);
        return 0;
    }

    Hash root1, root2;
    merkle_root(tree1, &root1);
    merkle_root(tree2, &root2);
    test_case("update equals rebuild", hash_eq(&root1, &root2));

    /* Also verify all levels match using accessors */
    int levels_match = 1;
    size_t lc1 = merkle_level_count(tree1);
    size_t lc2 = merkle_level_count(tree2);
    for (size_t l = 0; l < lc1 && l < lc2; l++) {
        size_t sz1 = merkle_level_size(tree1, l);
        size_t sz2 = merkle_level_size(tree2, l);
        if (sz1 != sz2) { levels_match = 0; break; }
        for (size_t i = 0; i < sz1; i++) {
            const Hash *h1 = merkle_node(tree1, l, i);
            const Hash *h2 = merkle_node(tree2, l, i);
            if (!h1 || !h2 || !hash_eq(h1, h2)) { levels_match = 0; break; }
        }
    }
    test_case("update equals rebuild (all levels)", levels_match);

    merkle_free(tree1);
    merkle_free(tree2);
    return 1;
}

static int test_proofs_verify(void) {
    const char *strs[8] = { "a", "b", "c", "d", "e", "f", "g", "h" };
    MerkleTree *tree = build_from_strings(strs, 8);
    if (!tree) return 0;

    Hash root;
    merkle_root(tree, &root);

    int all_pass = 1;
    for (size_t i = 0; i < 8; i++) {
        MerkleProof *proof = merkle_proof(tree, i);
        if (!proof) { all_pass = 0; continue; }
        int valid = merkle_verify(&root, (const uint8_t *)strs[i], strlen(strs[i]), proof);
        char name[64];
        snprintf(name, sizeof(name), "proof verify leaf %zu", i);
        test_case(name, valid == 1);
        if (!valid) all_pass = 0;
        merkle_proof_free(proof);
    }

    merkle_free(tree);
    return all_pass;
}

static int test_proof_tamper_fails(void) {
    const char *strs[4] = { "a", "b", "c", "d" };
    MerkleTree *tree = build_from_strings(strs, 4);
    if (!tree) return 0;

    Hash root;
    merkle_root(tree, &root);

    MerkleProof *proof = merkle_proof(tree, 1);
    int pass = 1;
    if (proof) {
        /* Tamper with data */
        int valid = merkle_verify(&root, (const uint8_t *)"x", 1, proof);
        test_case("proof fails on tampered data", valid == 0);
        if (valid != 0) pass = 0;
        merkle_proof_free(proof);
    }

    /* Wrong index */
    proof = merkle_proof(tree, 1);
    if (proof) {
        int valid = merkle_verify(&root, (const uint8_t *)"b", 1, proof); /* correct data but... */
        /* Actually this should pass since data matches. Test with different index's proof. */
        MerkleProof *proof2 = merkle_proof(tree, 2);
        if (proof2) {
            valid = merkle_verify(&root, (const uint8_t *)"b", 1, proof2);
            test_case("proof fails on wrong index", valid == 0);
            if (valid != 0) pass = 0;
            merkle_proof_free(proof2);
        }
        merkle_proof_free(proof);
    }

    merkle_free(tree);
    return pass;
}

static int test_diff(void) {
    /* Test 1: identical trees */
    const char *strs1[5] = { "a", "b", "c", "d", "e" };
    const char *strs2[5] = { "a", "b", "c", "d", "e" };
    MerkleTree *t1 = build_from_strings(strs1, 5);
    MerkleTree *t2 = build_from_strings(strs2, 5);
    size_t out[10];
    long count = merkle_diff(t1, t2, out, 10);
    test_case("diff identical trees", count == 0);
    merkle_free(t1); merkle_free(t2);

    /* Test 2: one leaf changed */
    const char *strs3[5] = { "a", "b", "x", "d", "e" };
    t1 = build_from_strings(strs1, 5);
    t2 = build_from_strings(strs3, 5);
    count = merkle_diff(t1, t2, out, 10);
    test_case("diff one change count", count == 1);
    test_case("diff one change index", count == 1 && out[0] == 2);
    merkle_free(t1); merkle_free(t2);

    /* Test 3: multiple changes */
    const char *strs4[5] = { "x", "b", "y", "d", "z" };
    t1 = build_from_strings(strs1, 5);
    t2 = build_from_strings(strs4, 5);
    count = merkle_diff(t1, t2, out, 10);
    test_case("diff three changes count", count == 3);
    test_case("diff three changes indices", count == 3 && out[0] == 0 && out[1] == 2 && out[2] == 4);
    merkle_free(t1); merkle_free(t2);

    /* Test 4: different leaf counts -> -1 */
    const char *strs5[4] = { "a", "b", "c", "d" };
    t1 = build_from_strings(strs1, 5);
    t2 = build_from_strings(strs5, 4);
    count = merkle_diff(t1, t2, out, 10);
    test_case("diff different leaf counts", count == -1);
    merkle_free(t1); merkle_free(t2);

    /* Test 5: cap limiting */
    const char *strs6[5] = { "x", "y", "z", "w", "v" };
    t1 = build_from_strings(strs1, 5);
    t2 = build_from_strings(strs6, 5);
    count = merkle_diff(t1, t2, out, 2); /* cap at 2 */
    test_case("diff cap limiting", count == 5 && out[0] == 0 && out[1] == 1);
    merkle_free(t1); merkle_free(t2);

    return 1;
}

static int test_accessors(void) {
    /* Test the 5-leaf tree accessors by hand */
    const char *strs[5] = { "a", "b", "c", "d", "e" };
    MerkleTree *tree = build_from_strings(strs, 5);
    if (!tree) return 0;

    test_case("accessor leaf_count", merkle_leaf_count(tree) == 5);
    test_case("accessor level_count", merkle_level_count(tree) == 4);
    test_case("accessor level_size(0)", merkle_level_size(tree, 0) == 5);
    test_case("accessor level_size(1)", merkle_level_size(tree, 1) == 3);
    test_case("accessor level_size(2)", merkle_level_size(tree, 2) == 2);
    test_case("accessor level_size(3)", merkle_level_size(tree, 3) == 1);

    /* Promoted flags for 5-leaf tree:
       Level 0: 5 leaves, none promoted
       Level 1: nodes 0,1 from pairs; node 2 promoted from leaf 4
       Level 2: node 0 from pair (0,1); node 1 promoted from L1[2]
       Level 3: root from pair (0,1)
    */
    test_case("accessor L0 promoted all 0",
        merkle_node_promoted(tree, 0, 0) == 0 &&
        merkle_node_promoted(tree, 0, 1) == 0 &&
        merkle_node_promoted(tree, 0, 2) == 0 &&
        merkle_node_promoted(tree, 0, 3) == 0 &&
        merkle_node_promoted(tree, 0, 4) == 0);

    test_case("accessor L1 promoted",
        merkle_node_promoted(tree, 1, 0) == 0 &&
        merkle_node_promoted(tree, 1, 1) == 0 &&
        merkle_node_promoted(tree, 1, 2) == 1);

    test_case("accessor L2 promoted",
        merkle_node_promoted(tree, 2, 0) == 0 &&
        merkle_node_promoted(tree, 2, 1) == 1);

    test_case("accessor L3 promoted",
        merkle_node_promoted(tree, 3, 0) == 0);

    /* Node values */
    test_case("accessor L1[2] == L0[4]",
        hash_eq(merkle_node(tree, 1, 2), merkle_node(tree, 0, 4)));
    test_case("accessor L2[1] == L1[2]",
        hash_eq(merkle_node(tree, 2, 1), merkle_node(tree, 1, 2)));

    merkle_free(tree);
    return 1;
}

static int test_randomized_update_vs_rebuild(void) {
    const size_t n = 100;
    const size_t iterations = 1000;

    /* Fixed seed for reproducibility */
    srand(42);

    /* Generate initial random data */
    char **data = malloc(n * sizeof(char *));
    size_t *lens = malloc(n * sizeof(size_t));
    for (size_t i = 0; i < n; i++) {
        lens[i] = 8;
        data[i] = malloc(9);
        for (size_t j = 0; j < 8; j++) {
            data[i][j] = 'a' + (rand() % 26);
        }
        data[i][8] = '\0';
    }

    const uint8_t **leaves = malloc(n * sizeof(uint8_t *));
    for (size_t i = 0; i < n; i++) leaves[i] = (const uint8_t *)data[i];

    MerkleTree *tree = merkle_build(leaves, lens, n);
    if (!tree) {
        for (size_t i = 0; i < n; i++) free(data[i]);
        free(data); free(lens); free(leaves);
        return 0;
    }

    int pass = 1;
    for (size_t iter = 0; iter < iterations; iter++) {
        size_t idx = rand() % n;
        /* Generate new random data for this leaf */
        for (size_t j = 0; j < 8; j++) {
            data[idx][j] = 'a' + (rand() % 26);
        }

        merkle_update(tree, idx, leaves[idx], lens[idx]);

        /* Rebuild and compare every 100 iterations */
        if (iter % 100 == 0) {
            MerkleTree *tree2 = merkle_build(leaves, lens, n);
            if (!tree2) { pass = 0; break; }
            Hash r1, r2;
            merkle_root(tree, &r1);
            merkle_root(tree2, &r2);
            if (!hash_eq(&r1, &r2)) {
                printf("Mismatch at iteration %zu, idx %zu\n", iter, idx);
                pass = 0;
            }
            merkle_free(tree2);
            if (!pass) break;
        }
    }

    merkle_free(tree);
    for (size_t i = 0; i < n; i++) free(data[i]);
    free(data); free(lens); free(leaves);
    test_case("randomized update vs rebuild", pass);
    return pass;
}

int main(void) {
    int passed = 0, total = 0;

#define RUN_TEST(fn) do { total++; if (fn()) passed++; } while(0)

    RUN_TEST(test_empty_tree);
    RUN_TEST(test_single_leaf);
    RUN_TEST(test_two_leaves);
    RUN_TEST(test_three_leaves);
    RUN_TEST(test_five_leaves);
    RUN_TEST(test_root_changes_on_leaf_change);
    RUN_TEST(test_update_equals_rebuild);
    RUN_TEST(test_proofs_verify);
    RUN_TEST(test_proof_tamper_fails);
    RUN_TEST(test_diff);
    RUN_TEST(test_accessors);
    RUN_TEST(test_randomized_update_vs_rebuild);

    printf("\n%d/%d tests passed\n", passed, total);
    return (passed == total) ? 0 : 1;
}