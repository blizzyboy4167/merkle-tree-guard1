/* mtguard - file integrity CLI (see CONTRACT.md for the CLI section).
 *
 *   mtguard build  <dir> -o manifest.json [--tree tree.json]
 *   mtguard verify <dir> manifest.json [--json verify.json]
 *   mtguard proof  <dir> manifest.json <file> [--json proof.json]
 *
 * Exit codes: 0 = ok, 1 = tampered or proof invalid, 2 = error.
 * Summaries go to stdout, errors to stderr.
 *
 * All commands are O(n) hash operations over the tracked files; JSON
 * export is O(output size).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "integrity.h"
#include "json.h"
#include "merkle.h"

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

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

/* dir/name with '/'. Returns NULL on OOM. */
static char *join_path(const char *dir, const char *name)
{
    size_t dl = strlen(dir);
    size_t nl = strlen(name);
    char *p = malloc(dl + 1 + nl + 1);
    if (p == NULL) {
        return NULL;
    }
    if (dl > 0 && (dir[dl - 1] == '/' || dir[dl - 1] == '\\')) {
        memcpy(p, dir, dl - 1);
        p[dl - 1] = '/';
        memcpy(p + dl, name, nl + 1);
    } else {
        memcpy(p, dir, dl);
        p[dl] = '/';
        memcpy(p + dl + 1, name, nl + 1);
    }
    return p;
}

static int write_text(const char *path, const char *data)
{
    FILE *f = fopen(path, "wb");
    size_t n = strlen(data);
    int rc = -1;
    if (f == NULL) {
        return -1;
    }
    if (fwrite(data, 1, n, f) == n) {
        rc = 0;
    }
    if (fclose(f) != 0) {
        rc = -1;
    }
    return rc;
}

/* Finish the writer and store the document. Returns 0 or -1. */
static int write_json_doc(const char *path, JsonWriter *w)
{
    char *s = json_writer_finish(w);
    int rc;
    if (s == NULL) {
        return -1;
    }
    rc = write_text(path, s);
    free(s);
    return rc;
}

/* Build the Merkle tree over the manifest's leaves: leaf data = path,
 * 0x00, file hash (CONTRACT.md). O(n) hashes. */
static int build_manifest_tree(const Manifest *m, MerkleTree **out)
{
    uint8_t **leafdata = NULL;
    size_t *leaflen = NULL;
    size_t n_alloc = 0; /* number of allocated leafdata entries */
    MerkleTree *tree;
    size_t i;
    int rc = -1;

    *out = NULL;
    if (m->count > 0) {
        leafdata = malloc(m->count * sizeof(uint8_t *));
        leaflen = malloc(m->count * sizeof(size_t));
        if (leafdata == NULL || leaflen == NULL) {
            goto done;
        }
        for (i = 0; i < m->count; i++) {
            size_t plen = strlen(m->files[i].path);
            uint8_t *buf = malloc(plen + 1 + 32);
            if (buf == NULL) {
                n_alloc = i;
                goto done;
            }
            memcpy(buf, m->files[i].path, plen);
            buf[plen] = 0x00;
            memcpy(buf + plen + 1, m->files[i].hash.b, 32);
            leafdata[i] = buf;
            leaflen[i] = plen + 1 + 32;
        }
        n_alloc = m->count;
    }
    tree = merkle_build((const uint8_t *const *)leafdata, leaflen, m->count);
    if (tree != NULL) {
        *out = tree;
        rc = 0;
    }

done:
    for (i = 0; i < n_alloc; i++) {
        free(leafdata[i]);
    }
    free(leafdata);
    free(leaflen);
    return rc;
}

/* ------------------------------------------------------------------ */
/* JSON export                                                         */
/* ------------------------------------------------------------------ */

/* tree.json per CONTRACT.md: levels from the leaves upward, each node
 * with its hash, leaves labelled with their path, promoted nodes
 * flagged. O(total nodes). */
static int export_tree(const Manifest *m, const char *path)
{
    MerkleTree *tree = NULL;
    JsonWriter w;
    char hex[65];
    char cnt[32];
    size_t l, i;
    int rc = -1;

    if (build_manifest_tree(m, &tree) != 0) {
        return -1;
    }
    json_writer_init(&w);
    to_hex(&m->root, hex);
    sprintf(cnt, "%zu", m->count);

    json_write_str(&w, "{\"algorithm\":\"sha256\",\"leaf_count\":");
    json_write_str(&w, cnt);
    json_write_str(&w, ",\"root\":\"");
    json_write_str(&w, hex);
    json_write_str(&w, "\",\"levels\":[");

    for (l = 0; l < merkle_level_count(tree); l++) {
        if (l > 0) {
            json_write_str(&w, ",");
        }
        json_write_str(&w, "[");
        for (i = 0; i < merkle_level_size(tree, l); i++) {
            const Hash *node = merkle_node(tree, l, i);
            if (node == NULL) {
                goto done;
            }
            if (i > 0) {
                json_write_str(&w, ",");
            }
            to_hex(node, hex);
            json_write_str(&w, "{\"hash\":\"");
            json_write_str(&w, hex);
            json_write_str(&w, "\"");
            if (l == 0) {
                json_write_str(&w, ",\"label\":");
                json_write_escaped(&w, m->files[i].path);
            }
            if (merkle_node_promoted(tree, l, i) == 1) {
                json_write_str(&w, ",\"promoted\":true");
            }
            json_write_str(&w, "}");
        }
        json_write_str(&w, "]");
    }
    json_write_str(&w, "]}");
    rc = write_json_doc(path, &w);

done:
    merkle_free(tree);
    if (rc != 0) {
        json_writer_free(&w);
    }
    return rc;
}

/* verify.json per CONTRACT.md. */
static int export_verify(const VerifyReport *r, const char *path)
{
    JsonWriter w;
    char hex[65];
    size_t i;
    int rc;

    json_writer_init(&w);
    json_write_str(&w, "{\"ok\":");
    json_write_str(&w, r->ok ? "true" : "false");
    to_hex(&r->root_expected, hex);
    json_write_str(&w, ",\"root_expected\":\"");
    json_write_str(&w, hex);
    to_hex(&r->root_actual, hex);
    json_write_str(&w, "\",\"root_actual\":\"");
    json_write_str(&w, hex);
    json_write_str(&w, "\"");

    json_write_str(&w, ",\"modified\":[");
    for (i = 0; i < r->n_modified; i++) {
        if (i > 0) {
            json_write_str(&w, ",");
        }
        json_write_escaped(&w, r->modified[i]);
    }
    json_write_str(&w, "],\"missing\":[");
    for (i = 0; i < r->n_missing; i++) {
        if (i > 0) {
            json_write_str(&w, ",");
        }
        json_write_escaped(&w, r->missing[i]);
    }
    json_write_str(&w, "],\"added\":[");
    for (i = 0; i < r->n_added; i++) {
        if (i > 0) {
            json_write_str(&w, ",");
        }
        json_write_escaped(&w, r->added[i]);
    }
    json_write_str(&w, "],\"changed_leaves\":[");
    for (i = 0; i < r->n_changed_leaves; i++) {
        char num[32];
        if (i > 0) {
            json_write_str(&w, ",");
        }
        sprintf(num, "%zu", r->changed_leaves[i]);
        json_write_str(&w, num);
    }
    json_write_str(&w, "]}");
    rc = write_json_doc(path, &w);
    if (rc != 0) {
        json_writer_free(&w);
    }
    return rc;
}

/* proof.json per CONTRACT.md. */
static int export_proof(const char *file, size_t leaf_index, int valid,
                        const MerkleProof *proof, const char *path)
{
    JsonWriter w;
    char num[32];
    size_t i;
    int rc;

    json_writer_init(&w);
    json_write_str(&w, "{\"file\":");
    json_write_escaped(&w, file);
    sprintf(num, "%zu", leaf_index);
    json_write_str(&w, ",\"leaf_index\":");
    json_write_str(&w, num);
    json_write_str(&w, ",\"valid\":");
    json_write_str(&w, valid ? "true" : "false");
    json_write_str(&w, ",\"steps\":[");
    for (i = 0; proof != NULL && i < proof->len; i++) {
        char hex[65];
        if (i > 0) {
            json_write_str(&w, ",");
        }
        to_hex(&proof->steps[i].sibling, hex);
        json_write_str(&w, "{\"sibling\":\"");
        json_write_str(&w, hex);
        json_write_str(&w, "\",\"sibling_is_left\":");
        json_write_str(&w, proof->steps[i].sibling_is_left ? "true" : "false");
        json_write_str(&w, "}");
    }
    json_write_str(&w, "]}");
    rc = write_json_doc(path, &w);
    if (rc != 0) {
        json_writer_free(&w);
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

static int cmd_build(const char *dir, const char *out, const char *treeout)
{
    Manifest m;
    char hex[65];
    int rc = 2;

    if (manifest_build(dir, &m) != 0) {
        fprintf(stderr, "mtguard: cannot read directory %s\n", dir);
        return 2;
    }
    if (manifest_save(&m, out) != 0) {
        fprintf(stderr, "mtguard: cannot write %s\n", out);
        manifest_free(&m);
        return 2;
    }
    to_hex(&m.root, hex);
    printf("build: %zu file(s) under %s\nroot %s\nmanifest written to %s\n",
           m.count, dir, hex, out);
    rc = 0;
    if (treeout != NULL) {
        if (export_tree(&m, treeout) != 0) {
            fprintf(stderr, "mtguard: cannot write %s\n", treeout);
            rc = 2;
        } else {
            printf("tree written to %s\n", treeout);
        }
    }
    manifest_free(&m);
    return rc;
}

static int cmd_verify(const char *dir, const char *mfile, const char *jsonout)
{
    Manifest m;
    VerifyReport r;
    size_t i;
    int rc = 2;

    if (manifest_load(mfile, &m) != 0) {
        fprintf(stderr, "mtguard: cannot load manifest %s\n", mfile);
        return 2;
    }
    if (verify_dir(&m, dir, &r) != 0) {
        fprintf(stderr, "mtguard: cannot verify %s\n", dir);
        manifest_free(&m);
        return 2;
    }

    if (r.ok) {
        printf("verify: OK (%zu file(s) match)\n", m.count);
    } else {
        char hex[65];
        printf("verify: TAMPERED\n");
        for (i = 0; i < r.n_modified; i++) {
            printf("  modified: %s\n", r.modified[i]);
        }
        for (i = 0; i < r.n_missing; i++) {
            printf("  missing:  %s\n", r.missing[i]);
        }
        for (i = 0; i < r.n_added; i++) {
            printf("  added:    %s\n", r.added[i]);
        }
        to_hex(&r.root_expected, hex);
        printf("  root expected %s\n", hex);
        to_hex(&r.root_actual, hex);
        printf("  root actual   %s\n", hex);
    }

    rc = r.ok ? 0 : 1;
    if (jsonout != NULL) {
        if (export_verify(&r, jsonout) != 0) {
            fprintf(stderr, "mtguard: cannot write %s\n", jsonout);
            rc = 2;
        } else {
            printf("verify.json written to %s\n", jsonout);
        }
    }
    report_free(&r);
    manifest_free(&m);
    return rc;
}

static int cmd_proof(const char *dir, const char *mfile, const char *file,
                     const char *jsonout)
{
    Manifest m;
    MerkleTree *tree = NULL;
    MerkleProof *proof = NULL;
    size_t idx, i;
    size_t plen;
    uint8_t *leafdata = NULL;
    char *fullpath = NULL;
    Hash cur;
    int have_cur = 0;
    int valid = 0;
    int rc = 2;

    if (manifest_load(mfile, &m) != 0) {
        fprintf(stderr, "mtguard: cannot load manifest %s\n", mfile);
        return 2;
    }

    /* Locate the file in the manifest (exact relative path). */
    idx = m.count;
    for (i = 0; i < m.count; i++) {
        if (strcmp(m.files[i].path, file) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == m.count) {
        fprintf(stderr, "mtguard: %s is not in the manifest\n", file);
        manifest_free(&m);
        return 2;
    }

    if (build_manifest_tree(&m, &tree) != 0) {
        fprintf(stderr, "mtguard: out of memory\n");
        manifest_free(&m);
        return 2;
    }
    proof = merkle_proof(tree, idx);
    if (proof == NULL) {
        fprintf(stderr, "mtguard: cannot build proof for leaf %zu\n", idx);
        goto done;
    }

    /* Leaf data from the file as it is now on disk:
     * path || 0x00 || SHA-256(current contents). */
    fullpath = join_path(dir, file);
    if (fullpath == NULL) {
        fprintf(stderr, "mtguard: out of memory\n");
        goto done;
    }
    have_cur = (hash_file(fullpath, &cur) == 0);
    if (have_cur) {
        plen = strlen(m.files[idx].path);
        leafdata = malloc(plen + 1 + 32);
        if (leafdata == NULL) {
            fprintf(stderr, "mtguard: out of memory\n");
            goto done;
        }
        memcpy(leafdata, m.files[idx].path, plen);
        leafdata[plen] = 0x00;
        memcpy(leafdata + plen + 1, cur.b, 32);
        valid = merkle_verify(&m.root, leafdata, plen + 1 + 32, proof);
    }

    printf("proof: %s for %s (leaf %zu, %zu step(s))\n",
           valid ? "VALID" : "INVALID", file, idx, proof->len);
    rc = valid ? 0 : 1;

    if (jsonout != NULL) {
        if (export_proof(file, idx, valid, proof, jsonout) != 0) {
            fprintf(stderr, "mtguard: cannot write %s\n", jsonout);
            rc = 2;
        } else {
            printf("proof.json written to %s\n", jsonout);
        }
    }

done:
    free(leafdata);
    free(fullpath);
    merkle_proof_free(proof);
    merkle_free(tree);
    manifest_free(&m);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

static int usage(void)
{
    fprintf(stderr,
            "usage:\n"
            "  mtguard build  <dir> -o manifest.json [--tree tree.json]\n"
            "  mtguard verify <dir> manifest.json [--json verify.json]\n"
            "  mtguard proof  <dir> manifest.json <file> [--json proof.json]\n");
    return 2;
}

int main(int argc, char **argv)
{
    const char *cmd;

    if (argc < 2) {
        return usage();
    }
    cmd = argv[1];

    if (strcmp(cmd, "build") == 0) {
        const char *dir = NULL, *out = NULL, *treeout = NULL;
        int i;
        for (i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
                out = argv[++i];
            } else if (strcmp(argv[i], "--tree") == 0 && i + 1 < argc) {
                treeout = argv[++i];
            } else if (dir == NULL && argv[i][0] != '-') {
                dir = argv[i];
            } else {
                return usage();
            }
        }
        if (dir == NULL || out == NULL) {
            return usage();
        }
        return cmd_build(dir, out, treeout);
    }

    if (strcmp(cmd, "verify") == 0) {
        const char *dir = NULL, *mfile = NULL, *jsonout = NULL;
        int i;
        for (i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
                jsonout = argv[++i];
            } else if (dir == NULL && argv[i][0] != '-') {
                dir = argv[i];
            } else if (mfile == NULL && argv[i][0] != '-') {
                mfile = argv[i];
            } else {
                return usage();
            }
        }
        if (dir == NULL || mfile == NULL) {
            return usage();
        }
        return cmd_verify(dir, mfile, jsonout);
    }

    if (strcmp(cmd, "proof") == 0) {
        const char *dir = NULL, *mfile = NULL, *file = NULL, *jsonout = NULL;
        int i;
        for (i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
                jsonout = argv[++i];
            } else if (dir == NULL && argv[i][0] != '-') {
                dir = argv[i];
            } else if (mfile == NULL && argv[i][0] != '-') {
                mfile = argv[i];
            } else if (file == NULL && argv[i][0] != '-') {
                file = argv[i];
            } else {
                return usage();
            }
        }
        if (dir == NULL || mfile == NULL || file == NULL) {
            return usage();
        }
        return cmd_proof(dir, mfile, file, jsonout);
    }

    return usage();
}
