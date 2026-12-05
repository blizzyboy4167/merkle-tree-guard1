# Contract

Language: C99. Hash: SHA-256. All three agents code against this file. Do not change it without telling the owner.

## Data structures
```c
typedef struct { uint8_t b[32]; } Hash;
typedef struct MerkleTree MerkleTree;               /* opaque, owned by merkle.c */
typedef struct { Hash sibling; int sibling_is_left; } ProofStep;
typedef struct { size_t len; ProofStep *steps; } MerkleProof;

typedef struct { char *path; Hash hash; } FileEntry; /* path is relative, '/' separators */
typedef struct { size_t count; FileEntry *files; Hash root; } Manifest;
typedef struct {
  int ok; Hash root_expected, root_actual;
  size_t n_modified, n_missing, n_added;
  char **modified, **missing, **added;
  size_t n_changed_leaves; size_t *changed_leaves;  /* indices into manifest order */
} VerifyReport;
```

## C function signatures
```c
/* sha256.h */
void sha256_init(Sha256Ctx*); void sha256_update(Sha256Ctx*, const uint8_t*, size_t);
void sha256_final(Sha256Ctx*, uint8_t out[32]);
void sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* merkle.h */
MerkleTree *merkle_build(const uint8_t *const *leaves, const size_t *lens, size_t n);
int  merkle_root(const MerkleTree*, Hash *out);
int  merkle_update(MerkleTree*, size_t idx, const uint8_t *data, size_t len);
MerkleProof *merkle_proof(const MerkleTree*, size_t idx);
int  merkle_verify(const Hash *root, const uint8_t *data, size_t len, const MerkleProof*);
long merkle_diff(const MerkleTree *a, const MerkleTree *b, size_t *out_idx, size_t cap);
size_t merkle_leaf_count(const MerkleTree*);
size_t merkle_level_count(const MerkleTree*);
size_t merkle_level_size(const MerkleTree*, size_t level);
const Hash *merkle_node(const MerkleTree*, size_t level, size_t idx);
int  merkle_node_promoted(const MerkleTree*, size_t level, size_t idx);
void merkle_proof_free(MerkleProof*); void merkle_free(MerkleTree*);

/* integrity.h */
int  hash_file(const char *path, Hash *out);        /* streaming, chunked */
int  manifest_build(const char *dir, Manifest *out); /* files sorted by strcmp on path */
int  manifest_save(const Manifest*, const char *file);
int  manifest_load(const char *file, Manifest *out);
int  verify_dir(const Manifest*, const char *dir, VerifyReport *out);
void manifest_free(Manifest*); void report_free(VerifyReport*);
```
All functions return 0 or a valid pointer on success, nonzero or NULL on failure (merkle_verify returns 1 valid, 0 invalid; merkle_diff returns a count or -1).

## Hash rules (leaf and internal prefixes, odd-node promotion)
- Leaf data for a file = path bytes, one 0x00 byte, then the 32-byte SHA-256 of the file contents.
- Leaf hash = SHA-256(0x00 || leaf data). Internal hash = SHA-256(0x01 || left || right).
- Parent of node i at level L is node floor(i/2) at level L+1.
- An unmatched last node at an odd-width level is promoted unchanged (no duplication).
- Empty tree: root = SHA-256 of the empty string.

## Proof format
Steps run from leaf level upward. A level where the node was promoted adds no step. `sibling_is_left` tells the verifier the concatenation order.

## JSON schema (tree.json, verify.json, manifest.json)
All hashes are lowercase hex, 64 characters.

manifest.json
{ "algorithm": "sha256", "root": "<hex>", "files": [ {"path": "a.txt", "hash": "<hex>"} ] }

tree.json
{ "algorithm": "sha256", "leaf_count": 5, "root": "<hex>",
  "levels": [ [ {"hash": "<hex>", "label": "a.txt"} ],
              [ {"hash": "<hex>"}, {"hash": "<hex>", "promoted": true} ],
              [ {"hash": "<hex>"} ] ] }

verify.json
{ "ok": false, "root_expected": "<hex>", "root_actual": "<hex>",
  "modified": ["b.txt"], "missing": ["c.txt"], "added": ["d.txt"], "changed_leaves": [1] }

proof.json
{ "file": "b.txt", "leaf_index": 1, "valid": true,
  "steps": [ {"sibling": "<hex>", "sibling_is_left": true} ] }

changed_leaves holds indices into manifest order and covers modified files only.

## CLI usage
```
mtguard build  <dir> -o manifest.json [--tree tree.json]
mtguard verify <dir> manifest.json [--json verify.json]
mtguard proof  <dir> manifest.json <file> [--json proof.json]
```
Exit codes: 0 = ok, 1 = tampered or proof invalid, 2 = error.