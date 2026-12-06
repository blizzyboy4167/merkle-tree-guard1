/* File and directory hashing.
 *
 * hash_file streams any file in 64 KB chunks (O(n) time, O(1) memory).
 * manifest_build walks a directory recursively (O(entries) stat calls),
 * hashes every regular file, sorts by strcmp on the relative path
 * (O(f log f) comparisons for f files) and feeds
 *   leaf data = path bytes || 0x00 || 32-byte file hash
 * to merkle_build, whose leaf rule SHA-256(0x00 || leaf data) gives the
 * contract's leaf hashes and whose root becomes the manifest root.
 */

#include "integrity.h"
#include "merkle.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define HASH_CHUNK_SIZE 65536u /* 64 KB */

/* Strict C99 has no strdup: private helper. Returns NULL on OOM. */
static char *dupstr(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p != NULL) {
        memcpy(p, s, n);
    }
    return p;
}

/* Join a directory and a name with '/'. Returns NULL on OOM. */
static char *path_join(const char *dir, const char *name)
{
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    /* +1 for '/', +1 for NUL. Trim a trailing '/' of dir, if any. */
    size_t base = (dl > 0 && dir[dl - 1] == '/' || dl > 0 && dir[dl - 1] == '\\') ? dl - 1 : dl;
    char *p;

    if (base == 0) {
        /* dir empty: relative name only */
        p = malloc(nl + 1);
        if (p != NULL) {
            memcpy(p, name, nl + 1);
        }
        return p;
    }
    p = malloc(base + 1 + nl + 1);
    if (p != NULL) {
        memcpy(p, dir, base);
        p[base] = '/';
        memcpy(p + base + 1, name, nl + 1);
    }
    return p;
}

/* Prepend prefix to a relative child name: prefix/name, or name alone
 * when prefix is empty (top-level entries). */
static char *path_prefix(const char *prefix, const char *name)
{
    if (prefix[0] == '\0') {
        return dupstr(name);
    }
    return path_join(prefix, name);
}

int hash_file(const char *path, Hash *out)
{
    FILE *f;
    uint8_t buf[HASH_CHUNK_SIZE];
    Sha256Ctx ctx;
    size_t n;

    if (path == NULL || out == NULL) {
        return -1;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        sha256_update(&ctx, buf, n);
        if (ferror(f)) {
            fclose(f);
            return -1;
        }
    }
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    sha256_final(&ctx, out->b);
    fclose(f);
    return 0;
}

/* Growable list of manifest entries, collected during the walk. */
typedef struct {
    FileEntry *files;
    size_t count;
    size_t cap;
} EntryList;

static int entry_list_push(EntryList *list, char *path, const Hash *hash)
{
    if (list->count == list->cap) {
        size_t ncap = (list->cap == 0) ? 16 : list->cap * 2;
        FileEntry *nf = realloc(list->files, ncap * sizeof(FileEntry));
        if (nf == NULL) {
            return -1;
        }
        list->files = nf;
        list->cap = ncap;
    }
    list->files[list->count].path = path;
    list->files[list->count].hash = *hash;
    list->count++;
    return 0;
}

static int entry_cmp(const void *a, const void *b)
{
    const FileEntry *ea = (const FileEntry *)a;
    const FileEntry *eb = (const FileEntry *)b;
    return strcmp(ea->path, eb->path);
}

/* Recursively collect relative paths of regular files under abs, hashed.
 * rel is the path relative to the walk root ("" at the top). The .git
 * folder is skipped at every level. Returns 0 or -1; on -1 anything
 * already added to list stays owned by list (caller frees). */
static int walk_dir(const char *abs, const char *rel, EntryList *list)
{
    DIR *d = opendir(abs);
    struct dirent *e;

    if (d == NULL) {
        return -1;
    }
    while ((e = readdir(d)) != NULL) {
        char *child_abs, *child_rel;
        struct stat st;
        int rc;

        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) {
            continue;
        }
        if (strcmp(e->d_name, ".git") == 0) {
            continue; /* skip the .git folder */
        }
        child_abs = path_join(abs, e->d_name);
        child_rel = path_prefix(rel, e->d_name);
        if (child_abs == NULL || child_rel == NULL) {
            free(child_abs);
            free(child_rel);
            closedir(d);
            return -1;
        }
        if (stat(child_abs, &st) != 0) {
            free(child_abs);
            free(child_rel);
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            rc = walk_dir(child_abs, child_rel, list);
            free(child_abs);
            free(child_rel);
            if (rc != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            Hash h;
            if (hash_file(child_abs, &h) != 0) {
                free(child_abs);
                free(child_rel);
                closedir(d);
                return -1;
            }
            free(child_abs);
            /* list takes ownership of child_rel on success only; on
             * failure we free it here. */
            if (entry_list_push(list, child_rel, &h) != 0) {
                free(child_rel);
                closedir(d);
                return -1;
            }
        } else {
            free(child_abs);
            free(child_rel);
        }
    }
    closedir(d);
    return 0;
}

int manifest_build(const char *dir, Manifest *out)
{
    EntryList list = { NULL, 0, 0 };
    MerkleTree *tree = NULL;
    uint8_t **leafdata = NULL;
    size_t *leaflen = NULL;
    size_t i;
    size_t n_leaves = 0; /* number of allocated leafdata entries */
    int rc = -1;

    if (dir == NULL || out == NULL) {
        return -1;
    }
    out->count = 0;
    out->files = NULL;
    memset(&out->root, 0, sizeof(out->root));

    if (walk_dir(dir, "", &list) != 0) {
        goto done;
    }

    qsort(list.files, list.count, sizeof(FileEntry), entry_cmp);

    if (list.count == 0) {
        /* Empty directory: empty manifest with the empty-tree root. */
        tree = merkle_build(NULL, NULL, 0);
        if (tree == NULL || merkle_root(tree, &out->root) != 0) {
            goto done;
        }
        rc = 0;
        goto done;
    }

    /* Leaf data per CONTRACT.md: path bytes, 0x00, 32-byte file hash. */
    leafdata = malloc(list.count * sizeof(uint8_t *));
    leaflen = malloc(list.count * sizeof(size_t));
    if (leafdata == NULL || leaflen == NULL) {
        goto done;
    }
    for (i = 0; i < list.count; i++) {
        size_t plen = strlen(list.files[i].path);
        uint8_t *buf = malloc(plen + 1 + 32);
        if (buf == NULL) {
            n_leaves = i;
            goto done;
        }
        memcpy(buf, list.files[i].path, plen);
        buf[plen] = 0x00;
        memcpy(buf + plen + 1, list.files[i].hash.b, 32);
        leafdata[i] = buf;
        leaflen[i] = plen + 1 + 32;
    }
    n_leaves = list.count;

    tree = merkle_build((const uint8_t *const *)leafdata, leaflen, list.count);
    if (tree == NULL || merkle_root(tree, &out->root) != 0) {
        goto done;
    }

    out->count = list.count;
    out->files = list.files;
    list.files = NULL; /* ownership moved to the manifest */
    list.count = 0;
    rc = 0;

done:
    if (tree != NULL) {
        merkle_free(tree);
    }
    for (i = 0; i < n_leaves; i++) {
        free(leafdata[i]);
    }
    free(leafdata);
    free(leaflen);
    for (i = 0; i < list.count; i++) {
        free(list.files[i].path);
    }
    free(list.files);
    return rc;
}

void manifest_free(Manifest *manifest)
{
    size_t i;
    if (manifest == NULL) {
        return;
    }
    for (i = 0; i < manifest->count; i++) {
        free(manifest->files[i].path);
    }
    free(manifest->files);
    manifest->files = NULL;
    manifest->count = 0;
}
