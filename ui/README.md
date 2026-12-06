# Merkle Tree Guard UI

## Run locally

The UI is static and uses vendored Three.js modules; no build step or internet connection is needed. Start a local server from this directory:

```sh
cd ui
python -m http.server
```

Then open http://localhost:8000/ in a browser. Opening `index.html` directly with `file://` is not supported because browsers restrict ES modules and `fetch()` there.

## Accepted JSON files

Load any of these with its matching file button, or drag and drop the JSON onto the page. The UI checks the JSON shape against `CONTRACT.md` and, when the relevant data is loaded together, checks proof and changed-leaf indices against the tree.

- `tree.json` — tree view: `algorithm` (`sha256`), `leaf_count`, `root`, and bottom-up `levels` containing node hashes, optional leaf labels, and optional `promoted` flags. Generate it while building a manifest:

  ```sh
  mtguard build <dir> -o manifest.json --tree tree.json
  ```

- `verify.json` — verification result: `ok`, `root_expected`, `root_actual`, and `modified`, `missing`, `added`, and `changed_leaves` arrays. Generate it while verifying a directory:

  ```sh
  mtguard verify <dir> manifest.json --json verify.json
  ```

- `proof.json` — inclusion proof for one file: `file`, `leaf_index`, `valid`, and ordered `steps` with sibling hashes and `sibling_is_left`. Generate it for a manifest entry:

  ```sh
  mtguard proof <dir> manifest.json <file> --json proof.json
  ```

The output paths above are relative to the current working directory. Hashes in these files must be lowercase 64-character SHA-256 hex strings. `changed_leaves` indices use manifest order.

## Node colours and shapes

- Cyan sphere: leaf.
- Indigo sphere: internal node.
- Green sphere: root.
- Orange octahedron: promoted node (an odd-width level's unmatched node carried upward unchanged).
- Red icosahedron: modified leaf or a tampered ancestor/root.
- Blue ringed sphere: proof leaf.
- Violet ringed sphere: proof path node.
- Amber box: proof sibling.

Tamper highlighting takes precedence over the normal/proof appearance. The legend in the UI shows these visual keys.
