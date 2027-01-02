# Immutable Digest-Addressed Manifolds (`goldens/manifolds/`)

This directory stores immutable `UxManifold` definitions addressed by their 64-character SHA-256 `config_digest`:

```text
goldens/manifolds/<config_digest>.manifold.json
```

## Why Historical Manifolds Live Here

`nfrd ux-golden verify` only uses a compiled built-in manifold (such as `golden-30`) when **both** `id` and `config_digest` match the baseline's pinned `manifold` block. Whenever a baseline pins a custom org manifold or a superseded built-in digest, `ux-golden verify` resolves it strictly by 64-hex digest from `<goldens_dir>/manifolds/<config_digest>.manifold.json`, verifies `manifold_config_digest(parsed) == baseline.manifold.config_digest` and `parsed.id == baseline.manifold.id`, and fails closed (`ManifoldMissing`, `HashMismatch`, `ManifoldMismatch`, `ManifoldInvalid`) on deletion or tampering.

### Committed Historical Manifolds

| File | Manifold ID | Digest | Provenance & Migration Note |
| --- | --- | --- | --- |
| `a84926de37cfdcfce25b06e72db71aba5089644b7322593b924b5fb926b402b4.manifold.json` | `golden-30` | `a84926de37cf...` | Built-in `golden-30` manifold from `v0.2.5..v0.2.9`, pinned by 38 historical baselines in `goldens/reference/` and `goldens/heldout/`. Superseded in `v0.2.10` (`81f0c6332b4c...`) when Tailwind v4 CSS Color 4 (`oklch()`) resolution required refreshing `06_supabase.json` and `26_nuxt.json`. Archived here so historical baselines continue verifying deterministically without blind regeneration. |

## Historical Manifold Migration Runbook

When upgrading or re-calibrating a reference manifold (built-in or team-owned):

1. **Archive the previous manifold by digest** before updating the active manifold:
   ```sh
   cp path/to/old.manifold.json <goldens_dir>/manifolds/<old_config_digest>.manifold.json
   ```
   Existing baselines pinned to `<old_config_digest>` continue to verify byte-for-byte deterministically with zero CI churn.
2. **Record new goldens against the new manifold** (pass `--curve-file <new.manifold.json>` or update `[ux].default_curve` in `nfrd.toml`):
   `ux-golden record` automatically persists `<goldens_dir>/manifolds/<new_config_digest>.manifold.json` (refusing symlinks or digest collisions).
3. **Migrate individual historical baselines explicitly only after auditing diffs** — never bulk-regenerate baselines merely to silence CI:
   ```sh
   nfrd ux-golden record \
     --dir <goldens_dir> \
     --slug <slug> \
     --url <url> \
     --split reference \
     --surface <surface> \
     --preset <preset> \
     --curve-file <new.manifold.json> \
     --scene <goldens_dir>/reference/<slug>.scene.json
   ```
4. **Verify reproducibility and accuracy separately:**
   ```sh
   nfrd ux-golden verify --dir <goldens_dir>
   nfrd ux-golden eval-accuracy --dir <goldens_dir>
   ```
