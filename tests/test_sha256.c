/* Tests for src/sha256.c: NIST standard vectors + streaming chunking.
 *
 * Vectors from FIPS 180-4 / NIST examples:
 *   ""              -> e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
 *   "abc"           -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
 *   448-bit message -> 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
 *   1,000,000 'a'   -> cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0
 */

#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void hexstr(const uint8_t hash[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hex[hash[i] >> 4];
        out[i * 2 + 1] = hex[hash[i] & 0x0f];
    }
    out[64] = '\0';
}

static void check(const char *name, const uint8_t hash[32], const char *expected)
{
    char hex[65];
    hexstr(hash, hex);
    if (strcmp(hex, expected) == 0) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n  expected %s\n  got      %s\n", name, expected, hex);
        failures++;
    }
}

/* Feed data through update() in chunks of the given size, hash, and check. */
static void check_stream(const char *name, const uint8_t *data, size_t len,
                         size_t chunk, const char *expected)
{
    Sha256Ctx ctx;
    uint8_t hash[32];
    size_t off = 0;
    sha256_init(&ctx);
    while (off < len) {
        size_t n = (len - off < chunk) ? (len - off) : chunk;
        sha256_update(&ctx, data + off, n);
        off += n;
    }
    sha256_final(&ctx, hash);
    check(name, hash, expected);
}

int main(void)
{
    /* 1. Empty string. */
    {
        uint8_t h[32];
        sha256((const uint8_t *)"", 0, h);
        check("empty string", h,
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    /* 2. "abc" (one-shot). */
    {
        uint8_t h[32];
        sha256((const uint8_t *)"abc", 3, h);
        check("\"abc\" one-shot", h,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /* 3. The 448-bit (56-byte) message: two full blocks with exact padding. */
    {
        const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        uint8_t h[32];
        sha256((const uint8_t *)msg, 56, h);
        check("448-bit message one-shot", h,
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    /* 4. One million 'a'. */
    {
        size_t n = 1000000;
        uint8_t *buf = malloc(n);
        uint8_t h[32];
        size_t i;
        if (buf == NULL) {
            printf("FAIL one million 'a' (malloc)\n");
            return 1;
        }
        for (i = 0; i < n; i++) {
            buf[i] = (uint8_t)'a';
        }
        sha256(buf, n, h);
        check("one million 'a' one-shot", h,
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        free(buf);
    }

    /* 5. Streaming: uneven chunks must match the one-shot hash. */
    {
        const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        size_t len = 56;
        size_t chunks[] = { 1, 3, 7, 13, 56, 57, 64, 100 };
        size_t c;
        char name[64];
        for (c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
            snprintf(name, sizeof(name), "stream chunk %zu over 56-byte msg", chunks[c]);
            check_stream(name, (const uint8_t *)msg, len, chunks[c],
                         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        }
        /* Chunked over the million-'a' input too (crosses many block boundaries). */
        {
            size_t n = 1000000;
            uint8_t *buf = malloc(n);
            size_t i;
            if (buf == NULL) {
                printf("FAIL stream chunk 997 over 1M 'a' (malloc)\n");
                return 1;
            }
            for (i = 0; i < n; i++) {
                buf[i] = (uint8_t)'a';
            }
            check_stream("stream chunk 997 over 1M 'a'", buf, n, 997,
                         "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
            free(buf);
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All sha256 tests passed\n");
    return 0;
}
