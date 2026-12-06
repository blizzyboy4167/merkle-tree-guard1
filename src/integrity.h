#ifndef MTGUARD_INTEGRITY_H
#define MTGUARD_INTEGRITY_H

#include "sha256.h"

/* One tracked file: path is relative to the manifest root, using '/'
 * separators on every platform. */
typedef struct { char *path; Hash hash; } FileEntry;

/* A directory snapshot: files sorted by strcmp on path, root per the
 * Merkle rules in CONTRACT.md (leaf data = path, 0x00, file hash). */
typedef struct {
    size_t count;
    FileEntry *files;
    Hash root;
} Manifest;

/* Stream a file in 64 KB chunks through SHA-256. Returns 0 on success,
 * nonzero if the file cannot be opened or read. */
int hash_file(const char *path, Hash *out);

/* Recursively walk dir, skip .git folders, sort by strcmp on path and
 * build the manifest root with merkle_build. Returns 0 on success,
 * nonzero on failure. An empty directory yields count 0, files NULL and
 * the empty-tree root SHA-256(""). */
int manifest_build(const char *dir, Manifest *out);

void manifest_free(Manifest *manifest);

#endif /* MTGUARD_INTEGRITY_H */
