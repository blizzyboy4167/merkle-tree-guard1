# Merkle Tree Guard

A file-integrity checker written in C99 that uses a SHA-256 Merkle tree to detect which files in a directory were modified, deleted, or added. It builds a manifest of file hashes, verifies a directory against that manifest, and can produce cryptographic inclusion proofs for individual files. A bundled 3D visualiser renders the tree in the browser, highlighting tampered paths and proof paths.

Everything is self-contained: no external libraries (SHA-256 is implemented from scratch), no package managers.

## Demo

A real session on a 5-file demo folder (`a.txt`, `b.txt`, `c.txt`, `e.txt`, `sub/d.txt`): build the manifest, verify clean, edit one file, verify again — the tampered file is named and the exit code is 1 — then prove the untouched file valid and the modified file invalid:

![mtguard CLI session: build, verify clean, tamper, verify detects b.txt, proofs](docs/images/cli-demo.png)

The 3D visualiser in action: the demo tree is loaded with `verify.json` on top of it — the tampered path is traced in red from the modified leaf to the root, the TAMPERED banner shows both roots, and the Verify Report panel lists the modified and missing files:

![Merkle tree of the demo folder](docs/images/merkle-tree.png)

## Features

- **File hashing** — files are streamed in 64 KB chunks through the SHA-256 API.
- **Directory manifests** — recursive walk (skips `.git`), relative paths with `/` separators, sorted by path; saved to and loaded from `manifest.json` with a hand-written JSON writer/parser.
- **Verify** — rebuilds the current state from disk and compares it against a manifest, reporting modified, missing, and added files, exported to `verify.json`.
- **CLI** — three commands (`build`, `verify`, `proof`) with defined exit codes.
- **JSON export** — `tree.json` (full tree, level by level), `verify.json`, and `proof.json`, all matching the schemas in `CONTRACT.md`.
- **3D visualiser** — a Three.js web app in `ui/` (works fully offline, vendored) that loads the exported JSON files.

## Requirements and build

- gcc and make. That's it.

On Windows, the toolchain is used through MSYS2's UCRT64 environment. From PowerShell:

```powershell
$env:MSYSTEM = "UCRT64"; $env:CHERE_INVOKING = "1"; & C:\msys64\usr\bin\bash.exe -lc "make test"
```

- `make test` — builds and runs all test suites (sha256, merkle, integrity).
- `make all` — builds the `mtguard` binary into `build/` (`build/mtguard.exe` on Windows).
- `make clean` — removes objects, test binaries, and the `build/` directory.

The default flags are `-std=c99 -Wall -Wextra -Wpedantic` (set via `CFLAGS ?=`, so they can be overridden on the command line, e.g. with sanitizer flags).

## CLI usage

```
mtguard build <dir> -o manifest.json [--tree tree.json]
mtguard verify <dir> manifest.json [--json verify.json]
mtguard proof <dir> manifest.json <file> [--json proof.json]
```

Exit codes: `0` ok, `1` tampered or proof invalid, `2` error.

Worked example (from the demo session above):

```console
$ mtguard build demo -o manifest.json --tree tree.json
build: 5 file(s) under demo
root 6857186bb78454d9dffd4f01eb2c409341098b9b6688ba8b9d2ff6fb827adff6
manifest written to manifest.json
tree written to tree.json

$ mtguard verify demo manifest.json --json verify.json
verify: OK (5 file(s) match)                        # exit 0

$ # ... b.txt is edited ...

$ mtguard verify demo manifest.json --json verify_bad.json
verify: TAMPERED                                    # exit 1
  modified: b.txt
  root expected 6857186bb78454d9dffd4f01eb2c409341098b9b6688ba8b9d2ff6fb827adff6
  root actual   dae743ea868d852b4a5b92fd84b104986f915f5db4ce542bd5b76e6c4672c88a

$ mtguard proof demo manifest.json a.txt
proof: VALID for a.txt (leaf 0, 3 step(s))          # exit 0
$ mtguard proof demo manifest.json b.txt
proof: INVALID for b.txt (leaf 1, 3 step(s))        # exit 1
```

The exported JSON for the clean and tampered verifications:

```json
// verify.json — clean
{ "ok": true,
  "root_expected": "6857186bb78454d9dffd4f01eb2c409341098b9b6688ba8b9d2ff6fb827adff6",
  "root_actual":   "6857186bb78454d9dffd4f01eb2c409341098b9b6688ba8b9d2ff6fb827adff6",
  "modified": [], "missing": [], "added": [], "changed_leaves": [] }

// verify_bad.json — after editing b.txt
{ "ok": false,
  "root_expected": "6857186bb78454d9dffd4f01eb2c409341098b9b6688ba8b9d2ff6fb827adff6",
  "root_actual":   "dae743ea868d852b4a5b92fd84b104986f915f5db4ce542bd5b76e6c4672c88a",
  "modified": ["b.txt"], "missing": [], "added": [], "changed_leaves": [1] }
```

## 3D visualiser

The `ui/` folder contains a browser-based 3D Merkle tree viewer. Because it uses ES modules, it must be served over HTTP:

```console
cd ui
python -m http.server
# open http://localhost:8000
```

**Loading data** — three file buttons (tree.json, verify.json, proof.json), a "Load sample" button (`sample/tree.json`), or drag-and-drop anywhere on the scene. Each file is validated against the CONTRACT.md schema. Loading `verify.json` or `proof.json` on top of a loaded tree re-colours the existing nodes; both can be combined.

**Colours and shapes** (also shown in the in-app Legend panel):

| Node | Colour | Shape |
|---|---|---|
| Leaf | cyan | sphere |
| Internal node | indigo | sphere |
| Root | green | sphere |
| Promoted (odd last node) | amber | octahedron |
| Modified leaf / tampered path & root | red | icosahedron (slightly larger) |
| Proof target leaf | sky blue | sphere with ring |
| Proof path (incl. proof root) | purple | sphere, or octahedron if promoted, with ring |
| Proof sibling | yellow | box |

Tampered paths and proof paths are also traced by brighter edges, and animated pulses travel leaf-to-root: blue for a proof, red for each tampered leaf. Leaf nodes show their file path as a floating label (`[!]` prefix for modified, `[PROOF]` for the proof target).

**Interaction** — orbit by dragging, scroll to zoom, WASD to pan, `+`/`-` to zoom, `R` to re-fit the camera. Clicking a node opens an inspector with its level, index, file label, promoted flag, and hash (with a copy button). Loading `verify.json` shows an OK/TAMPERED banner with the expected and actual roots plus a report listing modified, missing, and added files; loading `proof.json` shows a VALID/INVALID panel with each step's sibling side (L/R) and hash. A collapsible "Text Outline" panel provides a text-only rendering of the whole tree for screen readers. "Reduce motion" (also respecting the OS preference) disables animations; "Light UI" switches the overlay theme.

## Design

- **Hash function**: SHA-256, implemented from scratch (`src/sha256.c`) with streaming update/final.
- **Leaf hash**: `SHA-256(0x00 || leafdata)` where `leafdata` = the file's relative path bytes, a `0x00` separator, then the 32-byte file hash. Leaves are ordered by `strcmp` on the relative path.
- **Internal hash**: `SHA-256(0x01 || left || right)`.
- **Odd-node promotion**: at a level with an odd width, the last unmatched node is promoted to the next level unchanged (flagged in `tree.json`).
- **Empty tree**: the root of an empty directory is `SHA-256("")`.
- **Proofs**: sibling hashes from leaf to root; promoted levels contribute no step. Verification replays the hashes and compares against the manifest root.

## Complexity

| Operation | Complexity |
|---|---|
| File hashing | O(n) per file, O(1) memory (streamed) |
| Tree build | O(n) hashes |
| Leaf update | O(log n) hashes |
| Inclusion proof | O(log n) |
| Proof verify | O(log n) hash replays |
| Tree-descent diff | O(k log n) for k changed leaves (no extra hashing) |
| Memory (tree) | O(n) |

## Testing

`make test` builds and runs three suites:

- **test_sha256** — NIST standard vectors (empty string, `"abc"`, the 448-bit message, one million `a`), plus chunked-vs-one-shot agreement on uneven boundaries.
- **test_merkle** — hand-computed roots and level sizes for 0–5 leaves, promoted flags, update-equals-rebuild, proofs for every leaf of 1–9-leaf trees, tamper/wrong-index rejection, tree-descent diff, and a fixed-seed randomised suite.
- **test_integrity** — temp-directory tests (nested folders, empty folder, >64 KB file, creation-order independence), manifest round-trips including hostile paths, corrupt-JSON rejection, all verify classifications, and end-to-end CLI tests that parse `tree.json`/`verify.json`/`proof.json` back.

The full run passes with 351 checks, both under the default flags and with `CFLAGS` overridden to add `-g -fsanitize=address,undefined`.

## Project layout

```
CONTRACT.md        authoritative spec: structs, signatures, hash rules, JSON schemas, CLI
src/sha256.[ch]    SHA-256 implementation
src/merkle.[ch]    Merkle tree: build, update, proofs, verify, tree-descent diff
src/integrity.[ch] file/directory hashing, manifest build/save/load, verify_dir
src/json.[ch]      minimal JSON writer and parser (manifest schema)
src/main.c         CLI: build, verify, proof
tests/             test_sha256.c, test_merkle.c, test_integrity.c
ui/                3D visualiser (index.html, app.js, style.css, vendored Three.js, samples)
docs/images/       screenshots used by this README
Makefile           targets: all, test, clean
```
