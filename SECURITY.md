# AgentKit security policy (framework v0.1)

Security is a core invariant, not an opt-in feature. Report suspected vulnerabilities privately to the repository maintainer using GitHub private vulnerability reporting if available. Do not publish live secrets, customer data or operational exploit details in issues. A verified contact and disclosure policy must be established before public release.

## Current guarantees and limits

- The compiled catalog and any `--store` cellar packages are screened at startup, including disabled features. Graph validation, SHA-256 lockfile verification and explicit feature selection remain separate checks.
- The shared scanner (`ruleset 0.2.0`) performs bounded (`64 KiB`) non-executing analysis of literal UTF-8 input across `skill-text`, `mcp-tools`, `manifest`, `rust`, `python` and `typescript`. It never executes inspected input, opens paths via MCP, requests URLs, calls models or reflects raw source snippets. Findings include redacted 64-bit SHA-256 evidence digests (`tsv`, `json`, `sarif`). `NoFindings` does not certify safety; syntax errors or disabled analyzers fail closed with `Incomplete`.
- CLI `scan` consumes stdin and exits 2 on findings or `Incomplete` coverage. MCP `scan` consumes literal text over a bounded `256 KiB` JSON-RPC frame transport (`AsyncRwTransport::with_max_line_length`) and returns an inspection report, never an admission grant.
- Local cellar packages (`AgentKit.toml` + `AgentKit.lock`) are CLI-controlled (`install`, `uninstall`, `list`, `doctor`), reject symlinks, require canonical SHA-256 digests, enforce `<package.id>.*` capability namespacing, and admit zero-privilege declarative content (`persona`, `policy`, `knowledge`) with `permissions = []` only. No third-party executable binary/WASM loading, remote registry fetching, cryptographic signature verification or OS sandbox exists yet.
- Workspace AST indexing (`agentkit workspace index`) is CLI-only, checks `symlink_metadata` without following symlinks, skips sensitive credential filenames and enforces file/byte/node/edge ceilings.

See [security architecture](docs/security-architecture.md) and [graph architecture](docs/graph-architecture.md) for the threat model, verification gates and remaining roadmap items.
