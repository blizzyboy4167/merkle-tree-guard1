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

    cleanup_tmp();

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All integrity tests passed\n");
    return 0;
}
