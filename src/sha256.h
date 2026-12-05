#ifndef MTGUARD_SHA256_H
#define MTGUARD_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* A 256-bit digest. */
typedef struct { uint8_t b[32]; } Hash;

/* Incremental SHA-256 context (FIPS 180-4). */
typedef struct {
    uint32_t state[8];      /* intermediate hash (working registers) */
    uint64_t bitlen;        /* total message length in bits */
    uint8_t  block[64];     /* pending partial block */
    size_t   blocklen;      /* bytes currently in block (0..63) */
} Sha256Ctx;

void sha256_init(Sha256Ctx *ctx);
void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(Sha256Ctx *ctx, uint8_t out[32]);
void sha256(const uint8_t *data, size_t len, uint8_t out[32]);

#endif /* MTGUARD_SHA256_H */
