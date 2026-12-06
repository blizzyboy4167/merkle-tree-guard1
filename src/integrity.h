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

/* Result of verify_dir. modified/missing/added are heap path strings;
 * changed_leaves holds indices into manifest order for modified files
 * only, ascending. */
typedef struct {
    int ok;
    Hash root_expected, root_actual;
    size_t n_modified, n_missing, n_added;
    char **modified, **missing, **added;
    size_t n_changed_leaves;
    size_t *changed_leaves;
} VerifyReport;

/* Stream a file in 64 KB chunks through SHA-256. Returns 0 on success,
 * nonzero if the file cannot be opened or read. */
int hash_file(const char *path, Hash *out);

/* Recursively walk dir, skip .git folders, sort by strcmp on path and
 * build the manifest root with merkle_build. Returns 0 on success,
 * nonzero on failure. An empty directory yields count 0, files NULL and
 * the empty-tree root SHA-256(""). */
int manifest_build(const char *dir, Manifest *out);

/* Write the manifest as manifest.json per CONTRACT.md (algorithm, root,
 * files with path and hash as 64-char lowercase hex, paths JSON-escaped).
 * Returns 0 on success, nonzero on failure. */
int manifest_save(const Manifest *manifest, const char *file);

/* Read and parse a manifest.json file. Requires "algorithm" == "sha256"
 * and 64-char lowercase hex hashes; rejects malformed, truncated or empty
 * input. On failure the manifest is left untouched. Returns 0 on
 * success, nonzero on failure. */
int manifest_load(const char *file, Manifest *out);

/* Compare the current state of dir against the manifest: rebuild the
 * manifest from disk and fill the report (ok = 1 only when no file is
 * modified, missing or added and the roots match). When the leaf counts
 * match the result is cross-checked with merkle_diff. Returns 0 with the
 * report filled, -1 on error (dir unreadable, out of memory). */
int verify_dir(const Manifest *manifest, const char *dir, VerifyReport *out);

/* Free everything inside the report and zero it. */
void report_free(VerifyReport *report);

void manifest_free(Manifest *manifest);

#endif /* MTGUARD_INTEGRITY_H */
