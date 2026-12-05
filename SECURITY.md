# AgentKit security policy (framework seed)

Security is a core invariant, not an opt-in feature. Report suspected vulnerabilities privately to the repository maintainer using GitHub private vulnerability reporting if available. Do not publish live secrets, customer data or operational exploit details in issues. A verified contact and disclosure policy must be established before public release.

## Current guarantees and limits

- The built-in catalog is screened at startup, including disabled nodes. Graph validation and explicit feature selection remain separate checks.
- The seed scanner performs bounded lexical analysis of literal UTF-8 text. It never executes the inspected input, opens paths, requests URLs, calls models or forwards raw snippets to an agent. Findings are conservative signals, not a claim of malicious intent. NoFindings does not mean safe.
- CLI `scan` consumes stdin; MCP `scan` consumes a literal text field. A report with findings or incomplete coverage returns CLI exit 2. MCP returns the report as a successful inspection result, not a successful admission verdict.
- No third-party package installation, native binary loading, artifact verification or sandbox exists yet. No package can be admitted based solely on the seed scanner.
- Current application limits apply after MCP parsing; transport frame size and concurrency enforcement remain open. Native trusted code is not sandboxed by Rust's type system.

See [security architecture](docs/security-architecture.md) for the threat model, tests, release gates and planned scanner coverage.

Graph analysis: see [graph architecture](docs/graph-architecture.md). The modeled data-flow prototype is not connected to source extraction or package admission. Its results cannot certify safety. Public scan remains lexical.

The `extract` operation only accepts bounded literal text and a closed artifact-kind enum. It emits untrusted topology and line references, not source snippets or authority. A successful extraction does not mean a skill is safe. Use `scan` for the lexical gate.
