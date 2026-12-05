/* SHA-256 (FIPS 180-4). C99, no external libraries.
 *
 * Streaming API: sha256_init / sha256_update (any number of times, any
 * chunk sizes) / sha256_final. One-shot sha256() wraps them.
 *
 * Time complexity: O(n) over the total message length; each 64-byte block
 * costs 64 rounds of fixed work.
 */

#include "sha256.h"

#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

/* Process one full 64-byte block, big-endian. O(1) per block. */
static void sha256_block(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void sha256_init(Sha256Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->blocklen = 0;
}

void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || (data == NULL && len > 0)) {
        return;
    }
    ctx->bitlen += (uint64_t)len * 8u;

    /* Fast path: if a partial block is pending, try to complete it. */
    if (ctx->blocklen > 0) {
        size_t need = 64 - ctx->blocklen;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->block + ctx->blocklen, data, take);
        ctx->blocklen += take;
        data += take;
        len -= take;
        if (ctx->blocklen == 64) {
            sha256_block(ctx->state, ctx->block);
            ctx->blocklen = 0;
        }
    }

    /* Consume whole blocks directly from the input. */
    while (len >= 64) {
        sha256_block(ctx->state, data);
        data += 64;
        len -= 64;
    }

    /* Keep the remainder (< 64 bytes) for the next update or final. */
    if (len > 0) {
        memcpy(ctx->block, data, len);
        ctx->blocklen = len;
    }
}

void sha256_final(Sha256Ctx *ctx, uint8_t out[32])
{
    uint64_t bitlen;
    uint8_t pad;
    int i;

    if (ctx == NULL || out == NULL) {
        return;
    }
    bitlen = ctx->bitlen;

    /* Padding: 0x80, then zeros, then the 64-bit big-endian bit length. */
    pad = 0x80u;
    sha256_update(ctx, &pad, 1);
    pad = 0x00u;
    while (ctx->blocklen != 56) {
        sha256_update(ctx, &pad, 1);
    }
    /* Length block: append 8 bytes of bit length (big-endian). */
    {
        uint8_t lenbuf[8];
        int j;
        for (j = 0; j < 8; j++) {
            lenbuf[j] = (uint8_t)(bitlen >> (56 - 8 * j));
        }
        /* Bypass update() so bitlen is not modified by the padding bytes. */
        if (ctx->blocklen == 56) {
            memcpy(ctx->block + 56, lenbuf, 8);
            ctx->blocklen = 64;
            sha256_block(ctx->state, ctx->block);
            ctx->blocklen = 0;
        }
    }

    for (i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

void sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}
