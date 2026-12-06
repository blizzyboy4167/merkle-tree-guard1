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
#include "json.h"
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
    size_t base = ((dl > 0 && dir[dl - 1] == '/') || (dl > 0 && dir[dl - 1] == '\\')) ? dl - 1 : dl;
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

/* ------------------------------------------------------------------ */
/* manifest_save / manifest_load                                       */
/* ------------------------------------------------------------------ */

/* 32 bytes -> 64 lowercase hex chars + NUL. */
static void to_hex(const Hash *h, char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hexd[h->b[i] >> 4];
        out[i * 2 + 1] = hexd[h->b[i] & 0x0f];
    }
    out[64] = '\0';
}

static int hex_val_c(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1; /* uppercase rejected: CONTRACT.md wants lowercase hex */
}

/* Exactly 64 lowercase hex chars -> Hash. Returns 0 on success. */
static int from_hex(const char *s, Hash *out)
{
    int i;
    for (i = 0; i < 32; i++) {
        int hi = hex_val_c(s[i * 2]);
        int lo = hex_val_c(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out->b[i] = (uint8_t)((hi << 4) | lo);
    }
    if (s[64] != '\0') {
        return -1; /* too long */
    }
    return 0;
}

int manifest_save(const Manifest *manifest, const char *file)
{
    JsonWriter w;
    char *json = NULL;
    FILE *f = NULL;
    size_t i;
    int rc = -1;

    if (manifest == NULL || file == NULL) {
        return -1;
    }
    json_writer_init(&w);

    if (json_write_str(&w, "{\"algorithm\":\"sha256\",\"root\":\"") != 0) {
        goto done;
    }
    {
        char hex[65];
        to_hex(&manifest->root, hex);
        if (json_write_str(&w, hex) != 0) {
            goto done;
        }
    }
    if (json_write_str(&w, "\",\"files\":[") != 0) {
        goto done;
    }
    for (i = 0; i < manifest->count; i++) {
        char hex[65];
        if (i > 0 && json_write_str(&w, ",") != 0) {
            goto done;
        }
        if (json_write_str(&w, "{\"path\":") != 0 ||
            json_write_escaped(&w, manifest->files[i].path) != 0 ||
            json_write_str(&w, ",\"hash\":\"") != 0) {
            goto done;
        }
        to_hex(&manifest->files[i].hash, hex);
        if (json_write_str(&w, hex) != 0 ||
            json_write_str(&w, "\"}") != 0) {
            goto done;
        }
    }
    if (json_write_str(&w, "]}") != 0) {
        goto done;
    }

    json = json_writer_finish(&w);
    if (json == NULL) {
        goto done;
    }

    f = fopen(file, "wb");
    if (f == NULL) {
        goto done;
    }
    {
        size_t n = strlen(json);
        if (fwrite(json, 1, n, f) != n || ferror(f)) {
            goto done;
        }
    }
    if (fclose(f) != 0) {
        f = NULL;
        goto done;
    }
    f = NULL;
    rc = 0;

done:
    if (f != NULL) {
        fclose(f);
    }
    free(json);
    json_writer_free(&w);
    return rc;
}

/* Read a whole file into a NUL-terminated heap buffer. O(size). */
static char *read_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long sz;
    char *buf;
    size_t got;

    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    got = fread(buf, 1, (size_t)sz, f);
    if (got != (size_t)sz || ferror(f)) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

/* Growable FileEntry array used while parsing "files". */
typedef struct {
    FileEntry *files;
    size_t count;
    size_t cap;
} FileVec;

static int filevec_push(FileVec *v, char *path, const Hash *hash)
{
    if (v->count == v->cap) {
        size_t ncap = (v->cap == 0) ? 16 : v->cap * 2;
        FileEntry *nf = realloc(v->files, ncap * sizeof(FileEntry));
        if (nf == NULL) {
            return -1;
        }
        v->files = nf;
        v->cap = ncap;
    }
    v->files[v->count].path = path;
    v->files[v->count].hash = *hash;
    v->count++;
    return 0;
}

static void filevec_free(FileVec *v)
{
    size_t i;
    for (i = 0; i < v->count; i++) {
        free(v->files[i].path);
    }
    free(v->files);
    v->files = NULL;
    v->count = 0;
    v->cap = 0;
}

/* Parse one file object: {"path": "...", "hash": "..."} (unknown keys
 * skipped). On success *path_out is heap (owned by caller) and *hash_out
 * is filled. Returns 0 or -1. */
static int parse_file_entry(JsonParser *p, char **path_out, Hash *hash_out)
{
    char *path = NULL;
    char *hashstr = NULL;
    int rc = -1;

    if (json_expect(p, '{') != 0) {
        return -1;
    }
    json_skip_ws(p);
    if (json_expect(p, '}') == 0) {
        *path_out = NULL; /* empty object: missing required keys */
        return -1;
    }
    for (;;) {
        char *key = json_parse_string(p);
        char *val;
        if (key == NULL) {
            goto done;
        }
        if (json_expect(p, ':') != 0) {
            free(key);
            goto done;
        }
        if (strcmp(key, "path") == 0) {
            val = json_parse_string(p);
            if (val == NULL) {
                free(key);
                goto done;
            }
            free(path);
            path = val;
        } else if (strcmp(key, "hash") == 0) {
            val = json_parse_string(p);
            if (val == NULL) {
                free(key);
                goto done;
            }
            free(hashstr);
            hashstr = val;
        } else {
            json_skip_value(p);
            if (p->err) {
                free(key);
                goto done;
            }
        }
        free(key);
        json_skip_ws(p);
        if (json_expect(p, ',') == 0) {
            continue;
        }
        if (json_expect(p, '}') == 0) {
            break;
        }
        goto done; /* malformed object */
    }

    if (path == NULL || hashstr == NULL || from_hex(hashstr, hash_out) != 0) {
        goto done;
    }
    *path_out = path;
    path = NULL; /* ownership moved */
    rc = 0;

done:
    free(path);
    free(hashstr);
    return rc;
}

int manifest_load(const char *file, Manifest *out)
{
    char *data = NULL;
    size_t len = 0;
    JsonParser p;
    FileVec vec = { NULL, 0, 0 };
    int have_algo = 0, have_root = 0, have_files = 0;
    Manifest tmp;
    int rc = -1;

    if (file == NULL || out == NULL) {
        return -1;
    }
    memset(&tmp, 0, sizeof(tmp));

    data = read_all(file, &len);
    if (data == NULL) {
        return -1;
    }
    json_parser_init(&p, data, len);

    if (json_expect(&p, '{') != 0) {
        goto fail;
    }
    json_skip_ws(&p);
    if (json_expect(&p, '}') == 0) {
        goto fail; /* empty object: missing required keys */
    }
    for (;;) {
        char *key = json_parse_string(&p);
        int known = 0;
        if (key == NULL) {
            goto fail;
        }
        if (json_expect(&p, ':') != 0) {
            free(key);
            goto fail;
        }
        if (strcmp(key, "algorithm") == 0) {
            char *v = json_parse_string(&p);
            known = 1;
            if (v == NULL || strcmp(v, "sha256") != 0) {
                free(v);
                free(key);
                goto fail;
            }
            free(v);
            have_algo = 1;
        } else if (strcmp(key, "root") == 0) {
            char *v = json_parse_string(&p);
            known = 1;
            if (v == NULL || from_hex(v, &tmp.root) != 0) {
                free(v);
                free(key);
                goto fail;
            }
            free(v);
            have_root = 1;
        } else if (strcmp(key, "files") == 0) {
            known = 1;
            if (json_expect(&p, '[') != 0) {
                free(key);
                goto fail;
            }
            json_skip_ws(&p);
            if (json_expect(&p, ']') != 0) {
                /* non-empty array */
                for (;;) {
                    char *fpath = NULL;
                    Hash fh;
                    if (parse_file_entry(&p, &fpath, &fh) != 0) {
                        free(key);
                        goto fail;
                    }
                    if (filevec_push(&vec, fpath, &fh) != 0) {
                        free(fpath);
                        free(key);
                        goto fail;
                    }
                    json_skip_ws(&p);
                    if (json_expect(&p, ',') == 0) {
                        continue;
                    }
                    if (json_expect(&p, ']') == 0) {
                        break;
                    }
                    free(key);
                    goto fail;
                }
            }
            have_files = 1;
        }
        if (!known) {
            json_skip_value(&p);
            if (p.err) {
                free(key);
                goto fail;
            }
        }
        free(key);
        json_skip_ws(&p);
        if (json_expect(&p, ',') == 0) {
            continue;
        }
        if (json_expect(&p, '}') == 0) {
            break;
        }
        goto fail;
    }

    json_skip_ws(&p);
    if (p.cur != p.end) {
        goto fail; /* trailing garbage */
    }
    if (!have_algo || !have_root || !have_files) {
        goto fail; /* missing required keys */
    }

    tmp.count = vec.count;
    tmp.files = vec.files;
    vec.files = NULL; /* ownership moved */
    vec.count = 0;
    *out = tmp;
    rc = 0;

fail:
    filevec_free(&vec);
    free(data);
    return rc;
}

/* ------------------------------------------------------------------ */
/* verify_dir                                                          */
/* ------------------------------------------------------------------ */

/* Growable list of heap path strings. */
typedef struct {
    char **items;
    size_t count;
    size_t cap;
} StrList;

static int strlist_push(StrList *l, const char *s)
{
    if (l->count == l->cap) {
        size_t ncap = (l->cap == 0) ? 8 : l->cap * 2;
        char **ni = realloc(l->items, ncap * sizeof(char *));
        if (ni == NULL) {
            return -1;
        }
        l->items = ni;
        l->cap = ncap;
    }
    l->items[l->count] = dupstr(s);
    if (l->items[l->count] == NULL) {
        return -1;
    }
    l->count++;
    return 0;
}

static void strlist_free(StrList *l)
{
    size_t i;
    for (i = 0; i < l->count; i++) {
        free(l->items[i]);
    }
    free(l->items);
    l->items = NULL;
    l->count = 0;
    l->cap = 0;
}

/* Growable size_t list (changed leaf indices). */
typedef struct {
    size_t *items;
    size_t count;
    size_t cap;
} SizeList;

static int sizelist_push(SizeList *l, size_t v)
{
    if (l->count == l->cap) {
        size_t ncap = (l->cap == 0) ? 8 : l->cap * 2;
        size_t *ni = realloc(l->items, ncap * sizeof(size_t));
        if (ni == NULL) {
            return -1;
        }
        l->items = ni;
        l->cap = ncap;
    }
    l->items[l->count++] = v;
    return 0;
}

static void sizelist_free(SizeList *l)
{
    free(l->items);
    l->items = NULL;
    l->count = 0;
    l->cap = 0;
}

/* Indirect index entry: lets us sort manifest paths while remembering
 * the original manifest order for changed_leaves. */
typedef struct {
    const char *path;
    size_t orig;
} IdxEnt;

static int idx_cmp(const void *a, const void *b)
{
    return strcmp(((const IdxEnt *)a)->path, ((const IdxEnt *)b)->path);
}

static int manifest_is_sorted(const Manifest *m)
{
    size_t i;
    for (i = 1; i < m->count; i++) {
        if (strcmp(m->files[i - 1].path, m->files[i].path) > 0) {
            return 0;
        }
    }
    return 1;
}

/* Build a Merkle tree over manifest-style entries: leaf data = path,
 * 0x00, file hash. O(n) hashes. */
static int build_tree_from_entries(const FileEntry *files, size_t count,
                                   MerkleTree **out)
{
    uint8_t **leafdata = NULL;
    size_t *leaflen = NULL;
    MerkleTree *tree;
    size_t i;
    int rc = -1;

    *out = NULL;
    if (count > 0) {
        leafdata = malloc(count * sizeof(uint8_t *));
        leaflen = malloc(count * sizeof(size_t));
        if (leafdata == NULL || leaflen == NULL) {
            goto done;
        }
        for (i = 0; i < count; i++) {
            size_t plen = strlen(files[i].path);
            uint8_t *buf = malloc(plen + 1 + 32);
            if (buf == NULL) {
                count = i; /* only the first i buffers exist */
                goto done;
            }
            memcpy(buf, files[i].path, plen);
            buf[plen] = 0x00;
            memcpy(buf + plen + 1, files[i].hash.b, 32);
            leafdata[i] = buf;
            leaflen[i] = plen + 1 + 32;
        }
    }
    tree = merkle_build((const uint8_t *const *)leafdata, leaflen, count);
    if (tree != NULL) {
        *out = tree;
        rc = 0;
    }

done:
    if (leafdata != NULL) {
        for (i = 0; i < count; i++) {
            free(leafdata[i]);
        }
        free(leafdata);
        free(leaflen);
    }
    return rc;
}

int verify_dir(const Manifest *m, const char *dir, VerifyReport *out)
{
    Manifest cur;
    IdxEnt *sorted = NULL;
    StrList mod = { NULL, 0, 0 };
    StrList miss = { NULL, 0, 0 };
    StrList add = { NULL, 0, 0 };
    SizeList changed = { NULL, 0, 0 };
    size_t i, j;
    int rc = -1;

    if (m == NULL || dir == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (manifest_build(dir, &cur) != 0) {
        return -1;
    }

    out->root_expected = m->root;
    out->root_actual = cur.root;

    /* Sort an index over the manifest's paths; orig remembers manifest
     * order for changed_leaves. Merge with the (sorted) disk manifest. */
    if (m->count > 0) {
        sorted = malloc(m->count * sizeof(IdxEnt));
        if (sorted == NULL) {
            goto done;
        }
        for (i = 0; i < m->count; i++) {
            sorted[i].path = m->files[i].path;
            sorted[i].orig = i;
        }
        qsort(sorted, m->count, sizeof(IdxEnt), idx_cmp);
    }

    i = 0;
    j = 0;
    while (i < m->count && j < cur.count) {
        int c = strcmp(sorted[i].path, cur.files[j].path);
        if (c == 0) {
            if (memcmp(m->files[sorted[i].orig].hash.b, cur.files[j].hash.b, 32) != 0) {
                if (strlist_push(&mod, sorted[i].path) != 0 ||
                    sizelist_push(&changed, sorted[i].orig) != 0) {
                    goto done;
                }
            }
            i++;
            j++;
        } else if (c < 0) {
            if (strlist_push(&miss, sorted[i].path) != 0) {
                goto done;
            }
            i++;
        } else {
            if (strlist_push(&add, cur.files[j].path) != 0) {
                goto done;
            }
            j++;
        }
    }
    for (; i < m->count; i++) {
        if (strlist_push(&miss, sorted[i].path) != 0) {
            goto done;
        }
    }
    for (; j < cur.count; j++) {
        if (strlist_push(&add, cur.files[j].path) != 0) {
            goto done;
        }
    }

    /* Cross-check with merkle_diff when leaf counts match and the
     * manifest is stored in sorted order (diff compares positionally).
     * A modified file always differs at its own position, so every
     * changed index must appear in the diff set; the converse need not
     * hold (renames and delete/add pairs also shift leaf hashes). */
    if (m->count == cur.count && manifest_is_sorted(m)) {
        MerkleTree *ta = NULL, *tb = NULL;
        size_t *diffidx = malloc((m->count > 0 ? m->count : 1) * sizeof(size_t));
        int agree = 0;
        if (diffidx != NULL &&
            build_tree_from_entries(m->files, m->count, &ta) == 0 &&
            build_tree_from_entries(cur.files, cur.count, &tb) == 0) {
            long nd = merkle_diff(ta, tb, diffidx, m->count);
            if (nd >= 0 && (size_t)nd >= changed.count) {
                size_t k, q;
                agree = 1;
                for (k = 0; k < changed.count && agree; k++) {
                    int found = 0;
                    for (q = 0; q < (size_t)nd; q++) {
                        if (diffidx[q] == changed.items[k]) {
                            found = 1;
                            break;
                        }
                    }
                    if (!found) {
                        agree = 0;
                    }
                }
            }
        }
        free(diffidx);
        merkle_free(ta);
        merkle_free(tb);
        if (!agree) {
            goto done; /* internal inconsistency */
        }
    }

    out->n_modified = mod.count;
    out->modified = mod.items;
    mod.items = NULL;
    mod.count = 0;
    out->n_missing = miss.count;
    out->missing = miss.items;
    miss.items = NULL;
    miss.count = 0;
    out->n_added = add.count;
    out->added = add.items;
    add.items = NULL;
    add.count = 0;
    out->n_changed_leaves = changed.count;
    out->changed_leaves = changed.items;
    changed.items = NULL;
    changed.count = 0;

    out->ok = (out->n_modified == 0 && out->n_missing == 0 &&
               out->n_added == 0 &&
               memcmp(out->root_expected.b, out->root_actual.b, 32) == 0)
                  ? 1
                  : 0;
    rc = 0;

done:
    strlist_free(&mod);
    strlist_free(&miss);
    strlist_free(&add);
    sizelist_free(&changed);
    free(sorted);
    manifest_free(&cur);
    return rc;
}

void report_free(VerifyReport *report)
{
    size_t i;
    if (report == NULL) {
        return;
    }
    for (i = 0; i < report->n_modified; i++) {
        free(report->modified[i]);
    }
    free(report->modified);
    for (i = 0; i < report->n_missing; i++) {
        free(report->missing[i]);
    }
    free(report->missing);
    for (i = 0; i < report->n_added; i++) {
        free(report->added[i]);
    }
    free(report->added);
    free(report->changed_leaves);
    memset(report, 0, sizeof(*report));
}
