#include "sha256.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int test_vector(const char *name, const uint8_t *data, size_t len, const char *expected_hex) {
    uint8_t out[32];
    char hex[65];

    sha256(data, len, out);

    for (int i = 0; i < 32; i++) {
        sprintf(hex + i * 2, "%02x", out[i]);
    }
    hex[64] = '\0';

    if (strcmp(hex, expected_hex) == 0) {
        printf("PASS: %s\n", name);
        return 1;
    } else {
        printf("FAIL: %s\n", name);
        printf("  Expected: %s\n", expected_hex);
        printf("  Got:      %s\n", hex);
        return 0;
    }
}

static int test_streaming(const char *name, const uint8_t *data, size_t len, const char *expected_hex, size_t chunk_size) {
    uint8_t out[32];
    char hex[65];
    Sha256Ctx ctx;

    sha256_init(&ctx);
    for (size_t i = 0; i < len; i += chunk_size) {
        size_t chunk = (i + chunk_size < len) ? chunk_size : len - i;
        sha256_update(&ctx, data + i, chunk);
    }
    sha256_final(&ctx, out);

    for (int i = 0; i < 32; i++) {
        sprintf(hex + i * 2, "%02x", out[i]);
    }
    hex[64] = '\0';

    if (strcmp(hex, expected_hex) == 0) {
        printf("PASS: %s (streaming, chunk=%zu)\n", name, chunk_size);
        return 1;
    } else {
        printf("FAIL: %s (streaming, chunk=%zu)\n", name, chunk_size);
        printf("  Expected: %s\n", expected_hex);
        printf("  Got:      %s\n", hex);
        return 0;
    }
}

int main(void) {
    int passed = 0;
    int total = 0;

    /* Test vector 1: Empty string */
    total++;
    if (test_vector("empty string", (const uint8_t *)"", 0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) passed++;

    /* Test vector 2: "abc" */
    total++;
    if (test_vector("\"abc\"", (const uint8_t *)"abc", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) passed++;

    /* Test vector 3: 448-bit string "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" */
    total++;
    if (test_vector("448-bit string",
        (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) passed++;

    /* Test vector 4: One million 'a' characters */
    {
        total++;
        uint8_t *million_a = malloc(1000000);
        if (million_a) {
            memset(million_a, 'a', 1000000);
            if (test_vector("1M 'a'", million_a, 1000000,
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")) passed++;
            free(million_a);
        } else {
            printf("FAIL: 1M 'a' (allocation failed)\n");
        }
    }

    /* Streaming tests with various chunk sizes */
    const uint8_t *test_data[] = {
        (const uint8_t *)"",
        (const uint8_t *)"abc",
        (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    };
    size_t test_lens[] = {0, 3, 56};
    const char *test_names[] = {"empty string", "\"abc\"", "448-bit string"};
    const char *test_expected[] = {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    };
    size_t chunk_sizes[] = {1, 2, 3, 4, 5, 7, 8, 16, 31, 32, 33, 63, 64, 65, 128, 256};

    for (size_t t = 0; t < 3; t++) {
        for (size_t c = 0; c < sizeof(chunk_sizes)/sizeof(chunk_sizes[0]); c++) {
            total++;
            if (test_streaming(test_names[t], test_data[t], test_lens[t], test_expected[t], chunk_sizes[c])) {
                passed++;
            }
        }
    }

    /* Streaming test for 1M 'a' with a few chunk sizes */
    {
        uint8_t *million_a = malloc(1000000);
        if (million_a) {
            memset(million_a, 'a', 1000000);
            size_t streaming_chunks[] = {1, 64, 100, 1000, 10000, 100000};
            for (size_t c = 0; c < sizeof(streaming_chunks)/sizeof(streaming_chunks[0]); c++) {
                total++;
                if (test_streaming("1M 'a'", million_a, 1000000,
                    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                    streaming_chunks[c])) passed++;
            }
            free(million_a);
        }
    }

    printf("\n%d/%d tests passed\n", passed, total);
    return (passed == total) ? 0 : 1;
}