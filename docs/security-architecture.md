# Security-first architecture (ADR draft)

Status: implemented seed + mandatory future acceptance gates. This is not a claim of completed security hardening.

## Inspiration

NVIDIA SkillSpector (https://github.com/NVIDIA/SkillSpector, Apache-2.0 upstream) demonstrates static patterns, AST/behavioral analysis, optional semantic analysis and pre-publication review. NFRD adopts the design principle of non-executing inspection and structured findings; no upstream code or rule corpus has been copied. Pin an audited upstream revision, inspect licenses/notices and establish rule parity before importing anything.

## Threat boundaries

Treat external skills, prompts, tool descriptions, schemas, assets, manifests, repository text, registry responses and executable artifacts as untrusted. Treat signed content as attributable, not automatically safe. Host/user authority and granted permissions are never superseded by persona text. Agents may request read-only discovery and approved execution; only the user/admin may install, enable, grant, revoke or upgrade packages. The scanner cannot grant permissions.

| Threat | Required control | Seed status |
|---|---|---|
| Prompt injection, approval bypass, concealment | Static and semantic inspection, explicit provenance, host authority | Lexical checks only |
| Tool poisoning, schema drift, hidden tool exposure | Exact tool inventory, strict argument schema, reviewed contract diffs | Strict args + smoke tests written |
| Unauthorized feature activation | Immutable enablement snapshot, dependency closure | Explicit `--enable` or `--config <workspace.toml>` (no ambient CWD loading; verifies `[packages]` before `Registry::new`); zero admin/registry MCP tools |
| Data exfiltration, secret access, unsafe execution | Brokered IO, grants, runtime isolation, behavior analysis | No IO/execution capabilities exposed; lexical signals |
| Malicious signed binary / build compromise | Artifact binding, signatures, provenance, SBOM, independent verification, sandbox | Ed25519 stamps for `.nfrd.tar` bundles, M-of-N `TrustRoot` signed static indexes (`--min-seq` / `last_verified_seq`, revoked-key fail-closed), `registries.toml` trust-root SHA-256 pinning, and optional `--package-trust-root`; no executable binaries/SBOM/sandbox |
| Archive traversal, symlink escape, decompression bomb | Bounded non-executing ingestion, normalized paths, no symlink follow, archive limits | Strict `192 KiB` canonical `ustar` parser (`Nfrd.toml` + `scan-report.json` only); rejects traversal/links/padding; non-symlink cellar/history/blob/dist/index/config checks, lexical local path validation (no URL/UNC/`..`/BiDi), unique atomic writes |
| Denial of service | Frame, request, graph, parser, memory, CPU, timeout and concurrency limits | Application + `256 KiB` stdio frame/index/history + `192 KiB` archive + `64 KiB` scan/registries + `32 KiB` workspace config + bounded backtracking solver (`4096` steps / `32` requests / `256` packages) |
| Scanner manipulation / second-order injection | Untrusted evidence never treated as directives; redaction; isolated semantic scanner | Redacted SHA-256 evidence digests; no raw snippets; no LLM |
| Alias or dependency confusion | Canonical IDs, strict version/digest resolution, explicit dependencies | IDs + namespace + SHA-256 lockfile + `history.toml` integrity chain + pure bounded backtracking SemVer solver (`solve_install` / `solve_upgrade`) + transactional index-to-bundle dependency/digest parity + `DigestConflict`/`AheadOfIndex` guards + non-reverting `registries.toml` sequence floor |
| Compromised CI / dependency | Minimal job permissions, immutable action refs, locked dependency checks, release separation | Read-only CI, pinned actions, `Cargo.lock` + `--locked` enforced; offline release stamp, M-of-N index signing & 8 closed Draft 2020-12 JSON Schemas |

## Core contracts

The scanner is shared by CI, runtime catalog audit, CLI and MCP. Keep analysis pure. Source acquisition, file IO, artifact verification and optional isolated analysis belong to outer adapters. Model typed ScanTarget, Analyzer, Finding, Coverage, Severity, EvidenceRef, PolicyDecision; preserve deterministic ordering and stable rule IDs. Separate detection (findings), coverage (complete/incomplete for requested analyzers) and admission policy (allow/review/deny). Severity is not confidence. The seed's four verdicts are deliberately conservative: NoFindings, Review, Block, Incomplete. It rejects any finding for the built-in catalog. Later exceptions must be explicit, versioned, scoped to exact evidence and approved by a human; never blanket suppression.

Ruleset `0.2.0` rules: `NFRD-PI-001` authority override; `NFRD-PI-002` approval bypass; `NFRD-PI-003` concealment; `NFRD-PI-004` delimiter spoofing; `NFRD-DATA-001` secret access; `NFRD-EXEC-001` dynamic execution; `NFRD-SC-001` unverified execution; `NFRD-EXFIL-001` exfiltration signal; `NFRD-FS-001` sensitive path traversal; `NFRD-ENC-001` hidden control characters; `NFRD-MCP-001` MCP tool poisoning; `NFRD-MCP-002` open MCP input schema; `NFRD-DEP-001` unsafe manifest policy; `NFRD-AST-001` undeclared code effect; `NFRD-FLOW-001` intra-scope modeled source-to-sink flow. Targets (`skill-text`, `mcp-tools`, `manifest`, `rust`, `python`, `typescript`) emit deterministic `tsv`, `json` or `sarif` with redacted 64-bit SHA-256 evidence digests and line locations (never literal source snippets). Syntax errors, malformed MCP JSON, oversized inputs (`> 64 KiB`) or disabled AST features fail closed with `Incomplete`. MCP stdio enforces a `256 KiB` per-frame ceiling; search results enforce hard UTF-8 byte budgets.

## Verification pyramid

1. Unit tests: every rule's positive/negative fixtures, Unicode/control handling, multi-line normalization, stable output, explicit incomplete verdict and no raw-input reflection. Unit test typed request/response contracts, unknown fields, alias resolution, disabled and unresolved dependencies, invalid graph and budget behavior.
2. Integration tests: real stdio MCP initialize, tools/list, exact allowed tool set, invalid parameters, unknown and disabled capabilities, request limits, scanner parity and valid pure skill execution. Run with feature variants and on supported operating systems. Never execute third-party fixtures.
3. Property/fuzz tests: malformed JSON-RPC, Unicode, serialization, graph cycles, resource limits, malicious metadata, paths and archives (when supported). Add parser-level limits before accepting remote transport or package ingestion.
4. Source / dependency gates: cargo fmt/clippy, locked builds, cargo audit/deny, secrets scanning, static Rust analysis, action pinning and review of dependency/license changes. Add externally maintained security checks independent of the code under test, so a PR cannot silently weaken its own scanner. Keep tests unprivileged with no secrets and no pull_request_target execution of untrusted code.
5. Release gates: reproducible or independently verifiable build artifacts, signed manifests, SBOM, build provenance, signed artifact digests, exact scanner/ruleset version and attestations, no publish on incomplete/rejected checks. Promotion requires a trusted workflow distinct from PR builds.

## Package lifecycle (future, fail closed)

Candidate -> bounded non-executing ingestion -> schema + digest/signature/provenance verification -> static/behavioral source scan -> policy decision -> explicit user approval/grants -> atomic installation -> immutable activation snapshot -> brokered execution -> revocation/rollback. Separate Quarantined, ReviewRequired and Rejected outcomes; missing evidence or incomplete coverage blocks automatic admission. Bind assessment to artifact digest, source revision, ruleset and policy versions. Re-scan on upgrade or rule changes; never execute an untrusted binary merely to discover metadata. Artifact/source mismatch cannot be accepted. Native extension permissions require OS isolation; WASM requires a restrictive host interface and resource budgets. No dynamic packages until these boundaries are proven.

## Scanner roadmap

- Inspect external SKILL.md and other agent instructions as data; bounded local directories/archives with no traversal; explicitly configured URL fetch later, no arbitrary MCP host file reads.
- Parse JS/TS, Python, shell, Rust and package manifests via language-aware analyzers; detect risky effect chains, dependency redirects, dynamic execution and undeclared access. Scan MCP descriptions, schemas, resources and context graph metadata for poisoning and drift.
- Implement structured coverage, rule metadata, redacted evidence hashes, SARIF/JSON for CI and compact YAML/TSV for models; keep reports consistent across interfaces. Add explicit thresholds, approved suppressions and regression baselines.
- Optional semantic analysis is advisory and isolated, opt-in, with no secrets, tools or ambient network and explicit data-sharing controls; remote model consent required. Dynamic behavior tests, if any, run only in a separately approved disposable sandbox, never as a default scanner action.
- Test against curated safe and adversarial corpora. Measure false positives, false negatives, rule coverage, latency and resource use; do not advertise security certification or equivalence to SkillSpector without evidence.
