/* Tests for src/integrity.c: hash_file and manifest_build.
 *
 * Uses a temporary directory under the working directory. Expected roots
 * are recomputed in the test straight from the CONTRACT.md rules:
 *   leaf data = path bytes || 0x00 || 32-byte file hash
 *   leaf hash = SHA-256(0x00 || leaf data)
 *   internal  = SHA-256(0x01 || left || right)
 *   empty tree root = SHA-256("")
 *
 * Note: strcmp sorts "a.txt" before "a/x.txt" ('.' < '/').
 */

#include "integrity.h"
#include "json.h"
#include "merkle.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#define RMDIR(p) _rmdir(p)
#else
#define MKDIR(p) mkdir(p, 0777)
#define RMDIR(p) rmdir(p)
#endif

static int failures = 0;
static const char *TMP = "t_int_tmp";

static void check(int cond, const char *name)
{
    if (cond) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void write_file(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        printf("FAIL setup: cannot create %s\n", path);
        exit(1);
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        printf("FAIL setup: short write %s\n", path);
        exit(1);
    }
    fclose(f);
}

/* Read a whole file into a heap buffer (NUL-terminated). NULL on error. */
static char *read_file_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long sz;
    char *buf;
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
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

/* Contract rules, computed locally. Leaf hash = SHA-256(0x00 || leafdata),
 * where leafdata = path || 0x00 || file hash. */
static void leaf_hash_of_path(const char *path, const Hash *filehash, Hash *out)
{
    uint8_t buf[513];
    size_t plen = strlen(path);
    buf[0] = 0x00; /* leaf-hash prefix */
    memcpy(buf + 1, path, plen);
    buf[1 + plen] = 0x00; /* path/file-hash separator */
    memcpy(buf + plen + 2, filehash->b, 32);
    sha256(buf, plen + 2 + 32, out->b);
}

static void internal_of(const Hash *l, const Hash *r, Hash *out)
{
    uint8_t buf[65];
    buf[0] = 0x01;
    memcpy(buf + 1, l->b, 32);
    memcpy(buf + 33, r->b, 32);
    sha256(buf, 65, out->b);
}

static void hex_of(const Hash *h, char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hexd[h->b[i] >> 4];
        out[i * 2 + 1] = hexd[h->b[i] & 0x0f];
    }
    out[64] = '\0';
}

/* ---- minimal walkers over the mtguard JSON output files, built on the
 *      src/json.* parser primitives ---- */

static int parse_uint_value(JsonParser *p, size_t *out)
{
    size_t v = 0;
    json_skip_ws(p);
    if (p->cur >= p->end || *p->cur < '0' || *p->cur > '9') {
        return -1;
    }
    while (p->cur < p->end && *p->cur >= '0' && *p->cur <= '9') {
        v = v * 10 + (size_t)(*p->cur - '0');
        p->cur++;
    }
    *out = v;
    return 0;
}

static int parse_bool_value(JsonParser *p, int *out)
{
    json_skip_ws(p);
    if (p->end - p->cur >= 4 && strncmp(p->cur, "true", 4) == 0) {
        p->cur += 4;
        *out = 1;
        return 0;
    }
    if (p->end - p->cur >= 5 && strncmp(p->cur, "false", 5) == 0) {
        p->cur += 5;
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_str_array(JsonParser *p, char arr[][128], size_t max, size_t *n)
{
    *n = 0;
    if (json_expect(p, '[') != 0) {
        return -1;
    }
    json_skip_ws(p);
    if (json_expect(p, ']') == 0) {
        return 0;
    }
    for (;;) {
        char *v;
        if (*n >= max) {
            return -1;
        }
        v = json_parse_string(p);
        if (v == NULL) {
            return -1;
        }
        snprintf(arr[*n], 128, "%s", v);
        free(v);
        (*n)++;
        json_skip_ws(p);
        if (json_expect(p, ',') == 0) {
            continue;
        }
        if (json_expect(p, ']') == 0) {
            return 0;
        }
        return -1;
    }
}

static int parse_uint_array(JsonParser *p, size_t arr[], size_t max, size_t *n)
{
    *n = 0;
    if (json_expect(p, '[') != 0) {
        return -1;
    }
    json_skip_ws(p);
    if (json_expect(p, ']') == 0) {
        return 0;
    }
    for (;;) {
        if (*n >= max || parse_uint_value(p, &arr[*n]) != 0) {
            return -1;
        }
        (*n)++;
        json_skip_ws(p);
        if (json_expect(p, ',') == 0) {
            continue;
        }
        if (json_expect(p, ']') == 0) {
            return 0;
        }
        return -1;
    }
}

/* tree.json */
typedef struct {
    char hash[65];
    char label[128];
    int has_label;
    int promoted;
} TNode;

typedef struct {
    TNode nodes[16];
    size_t n;
} TLevel;

typedef struct {
    char alg[16];
    size_t leaf_count;
    char root[65];
    TLevel levels[8];
    size_t nlevels;
} TreeJson;

static int parse_tree_json(const char *data, size_t len, TreeJson *t)
{
    JsonParser p;
    char *key;
    memset(t, 0, sizeof(*t));
    json_parser_init(&p, data, len);
    if (json_expect(&p, '{') != 0) {
        return -1;
    }
    json_skip_ws(&p);
    if (json_expect(&p, '}') == 0) {
        return -1; /* empty object */
    }
    for (;;) {
        key = json_parse_string(&p);
        if (key == NULL) {
            return -1;
        }
        if (json_expect(&p, ':') != 0) {
            free(key);
            return -1;
        }
        if (strcmp(key, "algorithm") == 0) {
            char *v = json_parse_string(&p);
            if (v == NULL) {
                free(key);
                return -1;
            }
            snprintf(t->alg, sizeof(t->alg), "%s", v);
            free(v);
        } else if (strcmp(key, "leaf_count") == 0) {
            if (parse_uint_value(&p, &t->leaf_count) != 0) {
                free(key);
                return -1;
            }
        } else if (strcmp(key, "root") == 0) {
            char *v = json_parse_string(&p);
            if (v == NULL) {
                free(key);
                return -1;
            }
            snprintf(t->root, sizeof(t->root), "%s", v);
            free(v);
        } else if (strcmp(key, "levels") == 0) {
            if (json_expect(&p, '[') != 0) {
                free(key);
                return -1;
            }
            json_skip_ws(&p);
            if (json_expect(&p, ']') != 0) {
                for (;;) {
                    TLevel *lv;
                    if (t->nlevels >= 8) {
                        free(key);
                        return -1;
                    }
                    lv = &t->levels[t->nlevels++];
                    if (json_expect(&p, '[') != 0) {
                        free(key);
                        return -1;
                    }
                    json_skip_ws(&p);
                    if (json_expect(&p, ']') != 0) {
                        for (;;) {
                            TNode *nd;
                            if (lv->n >= 16) {
                                free(key);
                                return -1;
                            }
                            nd = &lv->nodes[lv->n];
                            if (json_expect(&p, '{') != 0) {
                                free(key);
                                return -1;
                            }
                            json_skip_ws(&p);
                            if (json_expect(&p, '}') != 0) {
                                for (;;) {
                                    char *k2 = json_parse_string(&p);
                                    int bad = 0;
                                    if (k2 == NULL) {
                                        free(key);
                                        return -1;
                                    }
                                    if (json_expect(&p, ':') != 0) {
                                        free(k2);
                                        free(key);
                                        return -1;
                                    }
                                    if (strcmp(k2, "hash") == 0) {
                                        char *v = json_parse_string(&p);
                                        if (v == NULL) {
                                            bad = 1;
                                        } else {
                                            snprintf(nd->hash, sizeof(nd->hash),
                                                     "%s", v);
                                            free(v);
                                        }
                                    } else if (strcmp(k2, "label") == 0) {
                                        char *v = json_parse_string(&p);
                                        if (v == NULL) {
                                            bad = 1;
                                        } else {
                                            snprintf(nd->label,
                                                     sizeof(nd->label), "%s", v);
                                            nd->has_label = 1;
                                            free(v);
                                        }
                                    } else if (strcmp(k2, "promoted") == 0) {
                                        bad = (parse_bool_value(&p, &nd->promoted) != 0);
                                    } else {
                                        json_skip_value(&p);
                                        bad = (p.err != 0);
                                    }
                                    free(k2);
                                    if (bad) {
                                        free(key);
                                        return -1;
                                    }
                                    json_skip_ws(&p);
                                    if (json_expect(&p, ',') == 0) {
                                        continue;
                                    }
                                    if (json_expect(&p, '}') == 0) {
                                        break;
                                    }
                                    free(key);
                                    return -1;
                                }
                            }
                            lv->n++;
                            json_skip_ws(&p);
                            if (json_expect(&p, ',') == 0) {
                                continue;
                            }
                            if (json_expect(&p, ']') == 0) {
                                break;
                            }
                            free(key);
                            return -1;
                        }
                    }
                    json_skip_ws(&p);
                    if (json_expect(&p, ',') == 0) {
                        continue;
                    }
                    if (json_expect(&p, ']') == 0) {
                        break;
                    }
                    free(key);
                    return -1;
                }
            }
        } else {
            json_skip_value(&p);
            if (p.err) {
                free(key);
                return -1;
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
        return -1;
    }
    json_skip_ws(&p);
    if (p.cur != p.end) {
        return -1;
    }
    return 0;
}

/* verify.json */
typedef struct {
    int ok;
    char root_expected[65];
    char root_actual[65];
    char modified[8][128];
    size_t n_modified;
    char missing[8][128];
    size_t n_missing;
    char added[8][128];
    size_t n_added;
    size_t changed[8];
    size_t n_changed;
} VerifyJson;

static int parse_verify_json(const char *data, size_t len, VerifyJson *v)
{
    JsonParser p;
    char *key;
    memset(v, 0, sizeof(*v));
    json_parser_init(&p, data, len);
    if (json_expect(&p, '{') != 0) {
        return -1;
    }
    json_skip_ws(&p);
    if (json_expect(&p, '}') == 0) {
        return -1;
    }
    for (;;) {
        int bad = 0;
        key = json_parse_string(&p);
        if (key == NULL) {
            return -1;
        }
        if (json_expect(&p, ':') != 0) {
            free(key);
            return -1;
        }
        if (strcmp(key, "ok") == 0) {
            bad = (parse_bool_value(&p, &v->ok) != 0);
        } else if (strcmp(key, "root_expected") == 0 ||
                   strcmp(key, "root_actual") == 0) {
            char *dst = (strcmp(key, "root_expected") == 0) ? v->root_expected
                                                            : v->root_actual;
            char *val = json_parse_string(&p);
            if (val == NULL) {
                bad = 1;
            } else {
                snprintf(dst, 65, "%s", val);
                free(val);
            }
        } else if (strcmp(key, "modified") == 0) {
            bad = (parse_str_array(&p, v->modified, 8, &v->n_modified) != 0);
        } else if (strcmp(key, "missing") == 0) {
            bad = (parse_str_array(&p, v->missing, 8, &v->n_missing) != 0);
        } else if (strcmp(key, "added") == 0) {
            bad = (parse_str_array(&p, v->added, 8, &v->n_added) != 0);
        } else if (strcmp(key, "changed_leaves") == 0) {
            bad = (parse_uint_array(&p, v->changed, 8, &v->n_changed) != 0);
        } else {
            json_skip_value(&p);
            bad = (p.err != 0);
        }
        free(key);
        if (bad) {
            return -1;
        }
        json_skip_ws(&p);
        if (json_expect(&p, ',') == 0) {
            continue;
        }
        if (json_expect(&p, '}') == 0) {
            break;
        }
        return -1;
    }
    json_skip_ws(&p);
    if (p.cur != p.end) {
        return -1;
    }
    return 0;
}

/* proof.json */
typedef struct {
    char file[128];
    size_t leaf_index;
    int valid;
    char sibling[8][65];
    int left[8];
    size_t nsteps;
} ProofJson;

static int parse_proof_json(const char *data, size_t len, ProofJson *pf)
{
    JsonParser p;
    char *key;
    memset(pf, 0, sizeof(*pf));
    json_parser_init(&p, data, len);
    if (json_expect(&p, '{') != 0) {
        return -1;
    }
    json_skip_ws(&p);
    if (json_expect(&p, '}') == 0) {
        return -1;
    }
    for (;;) {
        int bad = 0;
        key = json_parse_string(&p);
        if (key == NULL) {
            return -1;
        }
        if (json_expect(&p, ':') != 0) {
            free(key);
            return -1;
        }
        if (strcmp(key, "file") == 0) {
            char *val = json_parse_string(&p);
            if (val == NULL) {
                bad = 1;
            } else {
                snprintf(pf->file, sizeof(pf->file), "%s", val);
                free(val);
            }
        } else if (strcmp(key, "leaf_index") == 0) {
            bad = (parse_uint_value(&p, &pf->leaf_index) != 0);
        } else if (strcmp(key, "valid") == 0) {
            bad = (parse_bool_value(&p, &pf->valid) != 0);
        } else if (strcmp(key, "steps") == 0) {
            if (json_expect(&p, '[') != 0) {
                free(key);
                return -1;
            }
            json_skip_ws(&p);
            if (json_expect(&p, ']') != 0) {
                for (;;) {
                    if (pf->nsteps >= 8) {
                        free(key);
                        return -1;
                    }
                    if (json_expect(&p, '{') != 0) {
                        free(key);
                        return -1;
                    }
                    json_skip_ws(&p);
                    if (json_expect(&p, '}') != 0) {
                        for (;;) {
                            char *k2 = json_parse_string(&p);
                            int bad2 = 0;
                            if (k2 == NULL) {
                                free(key);
                                return -1;
                            }
                            if (json_expect(&p, ':') != 0) {
                                free(k2);
                                free(key);
                                return -1;
                            }
                            if (strcmp(k2, "sibling") == 0) {
                                char *val = json_parse_string(&p);
                                if (val == NULL) {
                                    bad2 = 1;
                                } else {
                                    snprintf(pf->sibling[pf->nsteps], 65, "%s", val);
                                    free(val);
                                }
                            } else if (strcmp(k2, "sibling_is_left") == 0) {
                                bad2 = (parse_bool_value(
                                            &p, &pf->left[pf->nsteps]) != 0);
                            } else {
                                json_skip_value(&p);
                                bad2 = (p.err != 0);
                            }
                            free(k2);
                            if (bad2) {
                                free(key);
                                return -1;
                            }
                            json_skip_ws(&p);
                            if (json_expect(&p, ',') == 0) {
                                continue;
                            }
                            if (json_expect(&p, '}') == 0) {
                                break;
                            }
                            free(key);
                            return -1;
                        }
                    }
                    pf->nsteps++;
                    json_skip_ws(&p);
                    if (json_expect(&p, ',') == 0) {
                        continue;
                    }
                    if (json_expect(&p, ']') == 0) {
                        break;
                    }
                    free(key);
                    return -1;
                }
            }
        } else {
            json_skip_value(&p);
            bad = (p.err != 0);
        }
        free(key);
        if (bad) {
            return -1;
        }
        json_skip_ws(&p);
        if (json_expect(&p, ',') == 0) {
            continue;
        }
        if (json_expect(&p, '}') == 0) {
            break;
        }
        return -1;
    }
    json_skip_ws(&p);
    if (p.cur != p.end) {
        return -1;
    }
    return 0;
}

static void cleanup_tmp(void)
{
    /* Best effort; failures ignored. Files first, then dirs. */
    remove("t_int_tmp/a.txt");
    remove("t_int_tmp/big.bin");
    remove("t_int_tmp/z.txt");
    remove("t_int_tmp/a/x.txt");
    remove("t_int_tmp/a/.git/hidden.txt");
    remove("t_int_tmp/b/c/y.txt");
    remove("t_int_tmp/one/a.txt");
    remove("t_int_tmp/one/b.txt");
    remove("t_int_tmp/one/c.txt");
    remove("t_int_tmp/two/c.txt");
    remove("t_int_tmp/two/b.txt");
    remove("t_int_tmp/two/a.txt");
    remove("t_int_tmp/m.json");
    remove("t_int_tmp/m2.json");
    remove("t_int_tmp/empty.json");
    remove("t_int_tmp/trunc.json");
    remove("t_int_tmp/nobrace.json");
    remove("t_int_tmp/trail.json");
    remove("t_int_tmp/alg.json");
    remove("t_int_tmp/badhex.json");
    remove("t_int_tmp/uphex.json");
    remove("t_int_tmp/extra.json");
    RMDIR("t_int_tmp/a/.git");
    RMDIR("t_int_tmp/a");
    RMDIR("t_int_tmp/b/c");
    RMDIR("t_int_tmp/b");
    RMDIR("t_int_tmp/one");
    RMDIR("t_int_tmp/two");
    RMDIR("t_int_tmp/empty");
    RMDIR(TMP);
}

int main(void)
{
    Hash h, expect;
    Hash fh_a, fh_x, fh_y, fh_z; /* file hashes of a.txt, a/x.txt, b/c/y.txt, z.txt */
    Manifest m;

    cleanup_tmp(); /* remove leftovers from earlier runs */
    if (MKDIR(TMP) != 0) {
        printf("FAIL setup: cannot create %s\n", TMP);
        return 1;
    }

    /* --- hash_file: basic + error cases --- */
    {
        write_file("t_int_tmp/a.txt", "hello", 5);
        sha256((const uint8_t *)"hello", 5, expect.b);
        check(hash_file("t_int_tmp/a.txt", &h) == 0 && memcmp(h.b, expect.b, 32) == 0,
              "hash_file matches one-shot sha256");
        check(hash_file("t_int_tmp/no_such_file.bin", &h) != 0,
              "hash_file fails for missing file");
        check(hash_file(NULL, &h) != 0, "hash_file rejects NULL path");

        sha256((const uint8_t *)"hello", 5, fh_a.b);
    }

    /* --- one file: root == leaf hash of (path || 0x00 || file hash) --- */
    {
        check(manifest_build(TMP, &m) == 0, "manifest_build one file");
        check(m.count == 1 && m.files != NULL && strcmp(m.files[0].path, "a.txt") == 0,
              "one-file manifest has a.txt");
        if (m.count == 1) {
            check(memcmp(m.files[0].hash.b, fh_a.b, 32) == 0,
                  "one-file entry hash correct");
        }
        leaf_hash_of_path("a.txt", &fh_a, &expect); /* single leaf = root */
        check(memcmp(m.root.b, expect.b, 32) == 0,
              "one-file root == leaf(path||0x00||hash)");
        manifest_free(&m);
    }

    /* --- nested folders: sorted paths, root by hand, .git skipped --- */
    {
        Hash l_atxt, l_ax, l_bcy, l_z, r1, r2;

        MKDIR("t_int_tmp/a");
        MKDIR("t_int_tmp/b");
        MKDIR("t_int_tmp/b/c");
        write_file("t_int_tmp/z.txt", "zz", 2);
        write_file("t_int_tmp/a/x.txt", "xxx", 3);
        write_file("t_int_tmp/b/c/y.txt", "yyyy", 4);
        /* .git folder inside a subfolder: its contents must be skipped. */
        MKDIR("t_int_tmp/a/.git");
        write_file("t_int_tmp/a/.git/hidden.txt", "nope", 4);

        sha256((const uint8_t *)"xxx", 3, fh_x.b);
        sha256((const uint8_t *)"yyyy", 4, fh_y.b);
        sha256((const uint8_t *)"zz", 2, fh_z.b);

        check(manifest_build(TMP, &m) == 0, "manifest_build nested");
        check(m.count == 4, "nested manifest count 4 (.git skipped)");
        if (m.count == 4) {
            check(strcmp(m.files[0].path, "a.txt") == 0 &&
                      strcmp(m.files[1].path, "a/x.txt") == 0 &&
                      strcmp(m.files[2].path, "b/c/y.txt") == 0 &&
                      strcmp(m.files[3].path, "z.txt") == 0,
                  "nested paths sorted by strcmp (a.txt < a/x.txt)");
            check(memcmp(m.files[1].hash.b, fh_x.b, 32) == 0 &&
                      memcmp(m.files[2].hash.b, fh_y.b, 32) == 0,
                  "nested entry hashes correct");
        }

        leaf_hash_of_path("a.txt", &fh_a, &l_atxt);
        leaf_hash_of_path("a/x.txt", &fh_x, &l_ax);
        leaf_hash_of_path("b/c/y.txt", &fh_y, &l_bcy);
        leaf_hash_of_path("z.txt", &fh_z, &l_z);
        internal_of(&l_atxt, &l_ax, &r1);
        internal_of(&l_bcy, &l_z, &r2);
        internal_of(&r1, &r2, &expect);
        check(memcmp(m.root.b, expect.b, 32) == 0,
              "nested root matches hand computation");
        manifest_free(&m);
    }

    /* --- empty folder --- */
    {
        MKDIR("t_int_tmp/empty");
        check(manifest_build("t_int_tmp/empty", &m) == 0, "manifest_build empty dir");
        check(m.count == 0 && m.files == NULL, "empty manifest has no files");
        sha256(NULL, 0, expect.b);
        check(memcmp(m.root.b, expect.b, 32) == 0, "empty root == SHA-256(\"\")");
        manifest_free(&m);
    }

    /* --- file larger than 64 KB (spans multiple streaming chunks) --- */
    {
        size_t n = 200000; /* 3 full 64 KB chunks + remainder */
        uint8_t *data = malloc(n);
        size_t i;
        if (data == NULL) {
            printf("FAIL setup: malloc\n");
            return 1;
        }
        for (i = 0; i < n; i++) {
            data[i] = (uint8_t)(i * 31 + 7);
        }
        write_file("t_int_tmp/big.bin", (const char *)data, n);
        sha256(data, n, expect.b);
        free(data);

        check(hash_file("t_int_tmp/big.bin", &h) == 0 && memcmp(h.b, expect.b, 32) == 0,
              "hash_file >64 KB matches one-shot");
        check(manifest_build(TMP, &m) == 0, "manifest_build with big file");
        if (m.count == 5) {
            check(strcmp(m.files[3].path, "big.bin") == 0 &&
                      memcmp(m.files[3].hash.b, expect.b, 32) == 0,
                  "big.bin entry hash correct");
        } else {
            check(0, "manifest count 5 with big.bin");
        }
        manifest_free(&m);
    }

    /* --- creation order does not change the root --- */
    {
        Manifest m1, m2;
        /* Same file names and contents, created in opposite orders in
         * two folders; relative paths are identical, so roots must be. */
        MKDIR("t_int_tmp/one");
        write_file("t_int_tmp/one/a.txt", "A", 1);
        write_file("t_int_tmp/one/b.txt", "B", 1);
        write_file("t_int_tmp/one/c.txt", "C", 1);
        MKDIR("t_int_tmp/two");
        write_file("t_int_tmp/two/c.txt", "C", 1);
        write_file("t_int_tmp/two/b.txt", "B", 1);
        write_file("t_int_tmp/two/a.txt", "A", 1);

        check(manifest_build("t_int_tmp/one", &m1) == 0 &&
                  manifest_build("t_int_tmp/two", &m2) == 0,
              "manifest_build order test dirs");
        check(m1.count == 3 && m2.count == 3, "order test counts");
        check(memcmp(m1.root.b, m2.root.b, 32) == 0,
              "creation order does not change the root");
        /* Paths are relative, so the sorted manifests must be identical. */
        check(strcmp(m1.files[0].path, m2.files[0].path) == 0 &&
                  strcmp(m1.files[1].path, m2.files[1].path) == 0 &&
                  strcmp(m1.files[2].path, m2.files[2].path) == 0,
              "relative paths are directory-name independent");
        manifest_free(&m1);
        manifest_free(&m2);
    }

    /* --- invalid arguments --- */
    {
        check(manifest_build(NULL, &m) != 0, "manifest_build rejects NULL dir");
        check(manifest_build("t_int_tmp/no_such_dir", &m) != 0,
              "manifest_build fails for missing dir");
        manifest_free(NULL); /* must not crash */
        check(1, "manifest_free(NULL) is safe");
    }

    /* --- manifest_save / manifest_load round-trip --- */
    {
        /* Hand-built manifest; the quote/backslash/space path cannot
         * exist as a Windows filename, so it lives only in the struct. */
        Manifest hm, lm;
        static const char *paths[3] = {
            "dir/sub file.txt",
            "quo\"te\\back.txt",
            "caf\xc3\xa9 sp ace.txt" /* UTF-8 bytes pass through */
        };
        size_t i, j;
        memset(&hm, 0, sizeof(hm));
        hm.count = 3;
        hm.files = malloc(3 * sizeof(FileEntry));
        if (hm.files == NULL) {
            return 1;
        }
        for (i = 0; i < 3; i++) {
            hm.files[i].path = malloc(strlen(paths[i]) + 1);
            if (hm.files[i].path == NULL) {
                return 1;
            }
            strcpy(hm.files[i].path, paths[i]);
            for (j = 0; j < 32; j++) {
                hm.files[i].hash.b[j] = (uint8_t)(i * 40 + j + 1);
            }
        }
        for (j = 0; j < 32; j++) {
            hm.root.b[j] = (uint8_t)(j * 2 + 1);
        }

        check(manifest_save(&hm, "t_int_tmp/m.json") == 0, "manifest_save round-trip src");
        check(manifest_load("t_int_tmp/m.json", &lm) == 0, "manifest_load round-trip");
        check(lm.count == 3, "round-trip count");
        if (lm.count == 3) {
            int same = 1;
            for (i = 0; i < 3 && same; i++) {
                if (strcmp(lm.files[i].path, hm.files[i].path) != 0 ||
                    memcmp(lm.files[i].hash.b, hm.files[i].hash.b, 32) != 0) {
                    same = 0;
                }
            }
            check(same, "round-trip paths and hashes exact (quote, backslash, space, UTF-8)");
            check(memcmp(lm.root.b, hm.root.b, 32) == 0, "round-trip root exact");
        }
        /* save(load(save)) must be byte-identical to the first file. */
        {
            int identical = 0;
            if (manifest_save(&lm, "t_int_tmp/m2.json") == 0) {
                FILE *fa = fopen("t_int_tmp/m.json", "rb");
                FILE *fb = fopen("t_int_tmp/m2.json", "rb");
                if (fa != NULL && fb != NULL) {
                    char ba[4096], bb[4096];
                    size_t na = fread(ba, 1, sizeof(ba), fa);
                    size_t nb = fread(bb, 1, sizeof(bb), fb);
                    identical = (na == nb && memcmp(ba, bb, na) == 0);
                }
                if (fa) fclose(fa);
                if (fb) fclose(fb);
            }
            check(identical, "save(load(save)) is byte-identical");
        }
        manifest_free(&hm);
        manifest_free(&lm);
    }

    /* --- load rejects corrupted / truncated / empty input --- */
    {
        size_t len = 0;
        char *data = NULL;
        {
            FILE *f = fopen("t_int_tmp/m.json", "rb");
            if (f != NULL) {
                char buf[4096];
                len = fread(buf, 1, sizeof(buf), f);
                fclose(f);
                data = malloc(len);
                if (data == NULL) {
                    return 1;
                }
                memcpy(data, buf, len);
            }
        }
        check(data != NULL && len > 0, "read saved manifest for corruption tests");
        if (data != NULL && len > 0) {
            /* empty file */
            write_file("t_int_tmp/empty.json", "", 0);
            check(manifest_load("t_int_tmp/empty.json", &m) != 0,
                  "load rejects empty file");

            /* truncated at half */
            write_file("t_int_tmp/trunc.json", data, len / 2);
            check(manifest_load("t_int_tmp/trunc.json", &m) != 0,
                  "load rejects truncated file");

            /* missing final brace */
            write_file("t_int_tmp/nobrace.json", data, len - 1);
            check(manifest_load("t_int_tmp/nobrace.json", &m) != 0,
                  "load rejects missing closing brace");

            /* trailing garbage */
            {
                char *bad = malloc(len + 1);
                if (bad != NULL) {
                    memcpy(bad, data, len);
                    bad[len] = 'x';
                    write_file("t_int_tmp/trail.json", bad, len + 1);
                    check(manifest_load("t_int_tmp/trail.json", &m) != 0,
                          "load rejects trailing garbage");
                    free(bad);
                }
            }

            /* wrong algorithm */
            {
                char *bad = malloc(len + 1);
                char *hit;
                if (bad != NULL) {
                    memcpy(bad, data, len + 1);
                    hit = strstr(bad, "\"algorithm\":\"sha256\"");
                    if (hit != NULL) {
                        hit[14] = 'm'; /* "mha256" */
                        write_file("t_int_tmp/alg.json", bad, len);
                        check(manifest_load("t_int_tmp/alg.json", &m) != 0,
                              "load rejects wrong algorithm");
                    }
                    free(bad);
                }
            }

            /* non-hex character in a hash */
            {
                char *bad = malloc(len + 1);
                char *hit;
                if (bad != NULL) {
                    memcpy(bad, data, len + 1);
                    hit = strstr(bad, "\"hash\":\"");
                    if (hit != NULL) {
                        hit[8] = 'g';
                        write_file("t_int_tmp/badhex.json", bad, len);
                        check(manifest_load("t_int_tmp/badhex.json", &m) != 0,
                              "load rejects non-hex hash");
                    }
                    free(bad);
                }
            }

            /* uppercase hex rejected */
            {
                char *bad = malloc(len + 1);
                char *hit;
                if (bad != NULL) {
                    memcpy(bad, data, len + 1);
                    hit = strstr(bad, "\"hash\":\"");
                    if (hit != NULL) {
                        hit[8] = 'A';
                        write_file("t_int_tmp/uphex.json", bad, len);
                        check(manifest_load("t_int_tmp/uphex.json", &m) != 0,
                              "load rejects uppercase hash");
                    }
                    free(bad);
                }
            }

            /* unknown keys are tolerated */
            {
                char *ok;
                size_t klen = strlen("{\"note\":12345,");
                check(manifest_load("t_int_tmp/m.json", &m) == 0,
                      "sanity: base manifest still loads");
                manifest_free(&m);
                ok = malloc(klen + len + 1);
                if (ok != NULL) {
                    memcpy(ok, "{\"note\":12345,", klen);
                    memcpy(ok + klen, data + 1, len - 1); /* skip original '{' */
                    write_file("t_int_tmp/extra.json", ok, klen + len - 1);
                    check(manifest_load("t_int_tmp/extra.json", &m) == 0,
                          "load tolerates unknown keys");
                    manifest_free(&m);
                    free(ok);
                }
            }

            /* missing file */
            check(manifest_load("t_int_tmp/no_such_manifest.json", &m) != 0,
                  "load fails for missing file");
        }
        free(data);
    }

    /* --- verify_dir --- */
    {
        static const char *VER = "t_ver_tmp";
        Manifest vm;

        /* Fresh flat dir: a.txt="A", b.txt="B", c.txt="C", created in
         * scrambled order so manifest order (sorted) is a,b,c -> 0,1,2. */
#define VER_RESET()                                                          \
        do {                                                                 \
            remove("t_ver_tmp/a.txt");                                       \
            remove("t_ver_tmp/b.txt");                                       \
            remove("t_ver_tmp/c.txt");                                       \
            remove("t_ver_tmp/bb.txt");                                      \
            remove("t_ver_tmp/d.txt");                                       \
            MKDIR(VER);                                                      \
            write_file("t_ver_tmp/c.txt", "C", 1);                           \
            write_file("t_ver_tmp/a.txt", "A", 1);                           \
            write_file("t_ver_tmp/b.txt", "B", 1);                           \
        } while (0)

        /* Build the reference manifest once; each scenario resets the
         * directory, rebuilds the manifest, then mutates. */
        VER_RESET();
        check(manifest_build(VER, &vm) == 0 && vm.count == 3 &&
                  strcmp(vm.files[0].path, "a.txt") == 0 &&
                  strcmp(vm.files[1].path, "b.txt") == 0 &&
                  strcmp(vm.files[2].path, "c.txt") == 0,
              "verify setup: manifest order a,b,c");

        /* 1. unchanged folder is ok */
        {
            VerifyReport r;
            VER_RESET();
            check(verify_dir(&vm, VER, &r) == 0, "verify unchanged runs");
            check(r.ok == 1, "unchanged folder is ok");
            check(r.n_modified == 0 && r.n_missing == 0 && r.n_added == 0 &&
                      r.n_changed_leaves == 0,
                  "unchanged report lists empty");
            check(memcmp(r.root_expected.b, vm.root.b, 32) == 0 &&
                      memcmp(r.root_actual.b, vm.root.b, 32) == 0,
                  "unchanged roots match manifest");
            report_free(&r);
        }

        /* 2. one modified file */
        {
            VerifyReport r;
            VER_RESET();
            write_file("t_ver_tmp/b.txt", "B2", 2);
            check(verify_dir(&vm, VER, &r) == 0, "verify modified runs");
            check(r.ok == 0, "modified folder not ok");
            check(r.n_modified == 1 && strcmp(r.modified[0], "b.txt") == 0,
                  "modified reports b.txt");
            check(r.n_changed_leaves == 1 && r.changed_leaves[0] == 1,
                  "changed_leaves == [1] (manifest index of b.txt)");
            check(r.n_missing == 0 && r.n_added == 0, "modified: no missing/added");
            check(memcmp(r.root_expected.b, vm.root.b, 32) == 0,
                  "root_expected from manifest");
            check(memcmp(r.root_actual.b, vm.root.b, 32) != 0,
                  "root_actual differs after modification");
            report_free(&r);
        }

        /* 3. one deleted file */
        {
            VerifyReport r;
            VER_RESET();
            remove("t_ver_tmp/c.txt");
            check(verify_dir(&vm, VER, &r) == 0, "verify deleted runs");
            check(r.ok == 0, "deleted folder not ok");
            check(r.n_missing == 1 && strcmp(r.missing[0], "c.txt") == 0,
                  "missing reports c.txt");
            check(r.n_modified == 0 && r.n_added == 0 && r.n_changed_leaves == 0,
                  "deleted: no modified/added");
            report_free(&r);
        }

        /* 4. one added file */
        {
            VerifyReport r;
            VER_RESET();
            write_file("t_ver_tmp/d.txt", "D", 1);
            check(verify_dir(&vm, VER, &r) == 0, "verify added runs");
            check(r.ok == 0, "added folder not ok");
            check(r.n_added == 1 && strcmp(r.added[0], "d.txt") == 0,
                  "added reports d.txt");
            check(r.n_modified == 0 && r.n_missing == 0 && r.n_changed_leaves == 0,
                  "added: no modified/missing");
            report_free(&r);
        }

        /* 5. modified, deleted and added together */
        {
            VerifyReport r;
            VER_RESET();
            write_file("t_ver_tmp/b.txt", "B2", 2);
            remove("t_ver_tmp/c.txt");
            write_file("t_ver_tmp/d.txt", "D", 1);
            check(verify_dir(&vm, VER, &r) == 0, "verify combined runs");
            check(r.ok == 0, "combined folder not ok");
            check(r.n_modified == 1 && strcmp(r.modified[0], "b.txt") == 0,
                  "combined modified == [b.txt]");
            check(r.n_changed_leaves == 1 && r.changed_leaves[0] == 1,
                  "combined changed_leaves == [1]");
            check(r.n_missing == 1 && strcmp(r.missing[0], "c.txt") == 0,
                  "combined missing == [c.txt]");
            check(r.n_added == 1 && strcmp(r.added[0], "d.txt") == 0,
                  "combined added == [d.txt]");
            report_free(&r);
        }

        /* 6. a rename shows as missing plus added */
        {
            VerifyReport r;
            VER_RESET();
            rename("t_ver_tmp/b.txt", "t_ver_tmp/bb.txt");
            check(verify_dir(&vm, VER, &r) == 0, "verify rename runs");
            check(r.ok == 0, "renamed folder not ok");
            check(r.n_missing == 1 && strcmp(r.missing[0], "b.txt") == 0,
                  "rename missing == [b.txt]");
            check(r.n_added == 1 && strcmp(r.added[0], "bb.txt") == 0,
                  "rename added == [bb.txt]");
            check(r.n_modified == 0 && r.n_changed_leaves == 0,
                  "rename: no modified files");
            report_free(&r);
        }

        /* 7. verify works with a manifest round-tripped through disk
         * (saved outside the verified directory) */
        {
            VerifyReport r;
            Manifest lm;
            check(manifest_save(&vm, "t_int_tmp/vm.json") == 0 &&
                      manifest_load("t_int_tmp/vm.json", &lm) == 0,
                  "verify setup: save/load manifest");
            VER_RESET();
            check(verify_dir(&lm, VER, &r) == 0 && r.ok == 1,
                  "verify ok with loaded manifest");
            report_free(&r);
            manifest_free(&lm);
            remove("t_int_tmp/vm.json");
        }

        /* 8. errors */
        {
            VerifyReport r;
            check(verify_dir(&vm, "t_ver_tmp/no_such_dir", &r) != 0,
                  "verify fails for missing dir");
            check(verify_dir(NULL, VER, &r) != 0, "verify rejects NULL manifest");
            report_free(NULL); /* must not crash */
            check(1, "report_free(NULL) is safe");
        }

        manifest_free(&vm);
        /* remove leftover files so the temp dir can be deleted */
        remove("t_ver_tmp/a.txt");
        remove("t_ver_tmp/b.txt");
        remove("t_ver_tmp/c.txt");
        remove("t_ver_tmp/bb.txt");
        remove("t_ver_tmp/d.txt");
        RMDIR(VER);
    }

    /* --- CLI JSON round-trip: run mtguard, parse its output --- */
    {
#ifdef _WIN32
        const char *MTGUARD = "build\\mtguard.exe";
#else
        const char *MTGUARD = "./build/mtguard";
#endif
        const char *CLI = "t_cli_tmp";
        Manifest cm;
        char roothex[65];
        char cmd[512];
        char *data;
        size_t len;
        int rc;

        MKDIR("t_cli_out");
        MKDIR(CLI);
        MKDIR("t_cli_tmp/sub");
        write_file("t_cli_tmp/a.txt", "alpha", 5);
        write_file("t_cli_tmp/b.txt", "bravo", 5);
        write_file("t_cli_tmp/c.txt", "charlie", 7);
        write_file("t_cli_tmp/d.txt", "delta", 5);
        write_file("t_cli_tmp/sub/e.txt", "echo", 4);

        check(manifest_build(CLI, &cm) == 0 && cm.count == 5,
              "cli setup: manifest of 5 files");
        hex_of(&cm.root, roothex);

        /* build --tree */
        sprintf(cmd, "%s build %s -o t_cli_out/manifest.json --tree t_cli_out/tree.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 0, "mtguard build exits 0");

        /* parse tree.json and hand-check the 5-leaf shape (5,3,2,1;
         * promoted at level1 idx2 and level2 idx1) */
        {
            TreeJson t;
            data = read_file_all("t_cli_out/tree.json", &len);
            check(data != NULL, "read tree.json");
            if (data != NULL) {
                check(parse_tree_json(data, len, &t) == 0, "tree.json parses");
                check(strcmp(t.alg, "sha256") == 0, "tree.json algorithm");
                check(t.leaf_count == 5, "tree.json leaf_count == 5");
                check(strcmp(t.root, roothex) == 0, "tree.json root == manifest root");
                check(t.nlevels == 4, "tree.json has 4 levels");
                if (t.nlevels == 4) {
                    char exphex[65];
                    int ok_sizes = t.levels[0].n == 5 && t.levels[1].n == 3 &&
                                   t.levels[2].n == 2 && t.levels[3].n == 1;
                    int ok_labels = 1, ok_hashes = 1, ok_prom = 1;
                    size_t i2, l2;
                    check(ok_sizes, "tree.json level sizes 5,3,2,1");
                    for (i2 = 0; i2 < 5; i2++) {
                        Hash leafh;
                        if (!t.levels[0].nodes[i2].has_label ||
                            strcmp(t.levels[0].nodes[i2].label, cm.files[i2].path) != 0) {
                            ok_labels = 0;
                        }
                        /* Level-0 nodes are merkle leaf hashes:
                         * SHA-256(0x00 || path || 0x00 || file hash). */
                        leaf_hash_of_path(cm.files[i2].path, &cm.files[i2].hash,
                                          &leafh);
                        hex_of(&leafh, exphex);
                        if (strcmp(t.levels[0].nodes[i2].hash, exphex) != 0) {
                            ok_hashes = 0;
                        }
                    }
                    check(ok_labels, "tree.json leaf labels match manifest paths");
                    check(ok_hashes, "tree.json leaf hashes match contract leaf rule");
                    for (l2 = 0; l2 < t.nlevels; l2++) {
                        for (i2 = 0; i2 < t.levels[l2].n; i2++) {
                            int expect_prom =
                                (l2 == 1 && i2 == 2) || (l2 == 2 && i2 == 1);
                            if (t.levels[l2].nodes[i2].promoted != expect_prom) {
                                ok_prom = 0;
                            }
                            if (l2 != 0 && t.levels[l2].nodes[i2].has_label) {
                                ok_prom = 0; /* labels only on leaves */
                            }
                        }
                    }
                    check(ok_prom, "tree.json promoted flags == {(1,2),(2,1)}, labels only on leaves");
                }
            }
            free(data);
        }

        /* verify clean */
        sprintf(cmd, "%s verify %s t_cli_out/manifest.json --json t_cli_out/verify.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 0, "mtguard verify clean exits 0");
        {
            VerifyJson v;
            data = read_file_all("t_cli_out/verify.json", &len);
            check(data != NULL && parse_verify_json(data, len, &v) == 0,
                  "verify.json (clean) parses");
            if (data != NULL) {
                check(v.ok == 1 && v.n_modified == 0 && v.n_missing == 0 &&
                          v.n_added == 0 && v.n_changed == 0,
                      "verify.json (clean) ok, lists empty");
                check(strcmp(v.root_expected, roothex) == 0 &&
                          strcmp(v.root_actual, roothex) == 0,
                      "verify.json (clean) roots match");
            }
            free(data);
        }

        /* verify after modification */
        write_file("t_cli_tmp/b.txt", "BRAVO", 5);
        sprintf(cmd, "%s verify %s t_cli_out/manifest.json --json t_cli_out/verify.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 1, "mtguard verify after edit exits 1");
        {
            VerifyJson v;
            data = read_file_all("t_cli_out/verify.json", &len);
            check(data != NULL && parse_verify_json(data, len, &v) == 0,
                  "verify.json (tampered) parses");
            if (data != NULL) {
                check(v.ok == 0, "verify.json (tampered) ok == false");
                check(v.n_modified == 1 && strcmp(v.modified[0], "b.txt") == 0,
                      "verify.json (tampered) modified == [b.txt]");
                check(v.n_missing == 0 && v.n_added == 0,
                      "verify.json (tampered) no missing/added");
                check(v.n_changed == 1 && v.changed[0] == 1,
                      "verify.json (tampered) changed_leaves == [1]");
                check(strcmp(v.root_expected, roothex) == 0 &&
                          strcmp(v.root_actual, roothex) != 0,
                      "verify.json (tampered) expected/actual roots differ");
            }
            free(data);
        }

        /* proof for a good file */
        sprintf(cmd, "%s proof %s t_cli_out/manifest.json a.txt --json t_cli_out/proof.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 0, "mtguard proof good file exits 0");
        {
            ProofJson pf;
            data = read_file_all("t_cli_out/proof.json", &len);
            check(data != NULL && parse_proof_json(data, len, &pf) == 0,
                  "proof.json (good) parses");
            if (data != NULL) {
                int hex_ok = 1;
                size_t s;
                check(strcmp(pf.file, "a.txt") == 0, "proof.json file == a.txt");
                check(pf.leaf_index == 0, "proof.json leaf_index == 0");
                check(pf.valid == 1, "proof.json valid == true");
                check(pf.nsteps == 3, "proof.json has 3 steps (5-leaf tree)");
                for (s = 0; s < pf.nsteps; s++) {
                    if (strlen(pf.sibling[s]) != 64 || pf.left[s] != 0) {
                        hex_ok = 0;
                    }
                }
                check(hex_ok, "proof.json steps: 64-hex siblings, sibling_is_left false");
            }
            free(data);
        }

        /* proof for a modified file */
        sprintf(cmd, "%s proof %s t_cli_out/manifest.json b.txt --json t_cli_out/proof.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 1, "mtguard proof modified file exits 1");
        {
            ProofJson pf;
            data = read_file_all("t_cli_out/proof.json", &len);
            check(data != NULL && parse_proof_json(data, len, &pf) == 0,
                  "proof.json (modified) parses");
            if (data != NULL) {
                check(pf.valid == 0 && pf.leaf_index == 1 &&
                          strcmp(pf.file, "b.txt") == 0,
                      "proof.json (modified) valid == false, leaf 1");
            }
            free(data);
        }

        /* proof for a missing file */
        remove("t_cli_tmp/c.txt");
        sprintf(cmd, "%s proof %s t_cli_out/manifest.json c.txt --json t_cli_out/proof.json",
                MTGUARD, CLI);
        rc = system(cmd);
        check(rc == 1, "mtguard proof missing file exits 1");
        {
            ProofJson pf;
            data = read_file_all("t_cli_out/proof.json", &len);
            check(data != NULL && parse_proof_json(data, len, &pf) == 0,
                  "proof.json (missing) parses");
            if (data != NULL) {
                check(pf.valid == 0 && pf.leaf_index == 2,
                      "proof.json (missing) valid == false, leaf 2");
            }
            free(data);
        }

        manifest_free(&cm);
        /* cleanup */
        remove("t_cli_tmp/a.txt");
        remove("t_cli_tmp/b.txt");
        remove("t_cli_tmp/c.txt");
        remove("t_cli_tmp/d.txt");
        remove("t_cli_tmp/sub/e.txt");
        RMDIR("t_cli_tmp/sub");
        RMDIR(CLI);
        remove("t_cli_out/manifest.json");
        remove("t_cli_out/tree.json");
        remove("t_cli_out/verify.json");
        remove("t_cli_out/proof.json");
        RMDIR("t_cli_out");
    }

    cleanup_tmp();

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All integrity tests passed\n");
    return 0;
}
