# NFRD Context Engineering Loop & Mathematical Proof

Status: Accepted & Verified (2026-12-26).

Related: [`adr-agent-enhanced-harness.md`](adr-agent-enhanced-harness.md), [`adr-token-economy.md`](adr-token-economy.md), [`adr-learning-memory.md`](adr-learning-memory.md), [`packages/ponytail/Nfrd.toml`](../packages/ponytail/Nfrd.toml).

## Overview

NFRD's **Context Engineering Loop** refines workspace memory, friction dossiers, and harness code through a closed feedback cycle governed by **Ponytail** (structural minimalism, deletion over indirection, domain purity) and **Barberism** (`barberism.audit` `BRB-000..010` and `barberism.diff-audit` `BRD-001..006`).

```mermaid
flowchart LR
  subgraph T0["Tier 0: Deterministic Floor (0 LLM Tokens)"]
    ING["Trace Ingest (Antigravity/Grok/OpenAI/Junie/NDJSON)"]
    REC["Ordered Session Recovery Pairs (c_fail -> c_ok)"]
    RED["Redaction Gate (IgnoreRules + NFRD-* scan_text)"]
    FLT["MCP FailureLoopTracker ([loop_warning])"]
    ING --> REC --> RED
  end

  subgraph T1["Tier 1: Opt-In Bounded Assist (nfrd-llm)"]
    CB["AssistCircuitBreaker (Input+Output Spend Ratio Cap)"]
    DRV["API / CLI Driver (native-certs + Schema Prompt)"]
    GND["Command-Hint Grounding + Trust Stamp (Proposed)"]
    CB -->|"Admitted"| DRV --> GND
    CB -->|"Denied / Fallback"| DOS["Dossier-Only Output"]
  end

  subgraph Q["Quarantine & Verification"]
    PROP[".nfrd/proposed.toml (Untrusted Quarantine)"]
    MEM[".nfrd/memory.toml (Verified via memory promote)"]
    PROP -->|"Explicit Promote"| MEM
  end

  subgraph PB["Ponytail + Barberism Structural Lyapunov Gate"]
    BA["barberism.audit (BRB-000..010)"]
    BD["barberism.diff-audit (BRD-001..006)"]
    PT["Ponytail Cut-List (Nesting <= 4, LOC <= 400)"]
    BA --> BD --> PT
  end

  RED -->|"Friction >= threshold"| CB
  GND --> PROP
  MEM -. "prime_projected (TokenBudget)" .-> FLT
  PT -. "Strict Descent Psi(S_t+1) < Psi(S_t)" .-> ING
```

## Formal System State

At refinement iteration $t \in \mathbb{N}$, let the harness state be:

$$S_t = (C_t,\ M_t,\ P_t,\ L_t,\ F_t,\ B_t)$$

- $C_t$: codebase/context files audited by `barberism.audit` and `barberism.diff-audit`
- $M_t$: verified workspace memory (`.nfrd/memory.toml`, $|M_t| \le 128$)
- $P_t$: quarantined proposals (`.nfrd/proposed.toml`, $|P_t| \le 128$)
- $L_t$: session `HydrationLedger` ($|L_t| \le 512$)
- $F_t$: session `FailureLoopTracker` ($|F_t| \le 128$, repeat threshold $\theta \ge 2$)
- $B_t = (a_t, k_t, T_t)$: `AssistCircuitBreaker` (`assist_tokens_spent`, `calls_this_turn`, `session_tokens_observed`) under policy $(u_{\max}, k_{\max}, \rho, \tau_{\text{sess}})$ with $u_{\max} \in [16, 4096]$, $k_{\max} \in [1, 8]$, $\rho \in [0, 10000]$, $\tau_{\text{sess}} \in [1, 100]$.

---

## Five Theorems & Proofs

### Theorem 1 — Tight Total-Token ROI Spend Bound (`AssistCircuitBreaker`)

**Statement.** Let each assist call $j \ge 1$ carry conservative input token upper bound $\hat{I}_j = \text{estimate\_tokens\_upper}(p_j) \ge I_j$ (system prompt + dossier) and output ceiling $u_j \le u_{\max}$, with realized spend $s_j = I_j + O_j \le \hat{I}_j + u_j$. `AssistCircuitBreaker::check` admits call $j$ iff:

1. $1 \le u_j \le u_{\max}$,
2. $k_{j-1} < k_{\max}$,
3. $\rho > 0$ (if $\rho = 0$, return `SpendRatioExceeded` unconditionally, even when $T = 0$),
4. $T > 0 \implies \big(a_{j-1} + \hat{I}_j + u_j\big) \cdot 10^4 \le T \cdot \rho$ (evaluated in `u128` without overflow).

Then for every admitted execution:
- **(1a)** $k_t \le k_{\max} \le 8$,
- **(1b)** Whenever $T > 0$, $\frac{a_j}{T} \le \frac{\rho}{10^4}$,
- **(1c)** Whenever $T = 0$: if $\rho = 0$ then $a_j = 0$; if $\rho > 0$ then per-turn spend is bounded by $k_{\max} \cdot (\hat{I}_{\max} + u_{\max})$.

**Proof.** By induction on $j$: at $j = 0$, $a_0 = k_0 = 0$. For step $j - 1 \to j$, condition (2) gives $k_j = k_{j-1} + 1 \le k_{\max} \le 8$. If $\rho = 0$, condition (3) rejects call $j$, keeping $a_j = 0$. If $T > 0$ and $\rho > 0$, condition (4) yields:

$$a_j = a_{j-1} + I_j + O_j \le a_{j-1} + \hat{I}_j + u_j \le \left\lfloor \frac{\rho \cdot T}{10^4} \right\rfloor \implies \frac{a_j}{T} \le \frac{\rho}{10^4}$$

For $T = 0, \rho > 0$, each call has bounded input $\hat{I}_j \le \hat{I}_{\max}$ (enforced by `MAX_DOSSIER_BYTES = 16 KiB`) and bounded output $u_j \le u_{\max}$, repeated at most $k_{\max}$ times per turn. $\blacksquare$

---

### Theorem 2 — Egress & Ingress Trust-Boundary Non-Interference

**Statement.** Define $\mathcal{U}(x)$ to hold iff $x$ triggers any `NFRD-*` rule in `scan_text(x)`, references any path ignored by `IgnoreRules` (including non-overridable `.env` patterns), or contains control/BiDi characters.

- **(2a) Egress Non-Interference:** Every command string inside `build_friction_dossier` (both `failed_commands` and `recovery_pairs`) satisfies $\neg\mathcal{U}(c)$, and zero `prompt`, `thought`, or `content` fields are read by any trace parser.
- **(2b) Ingress Quarantine Soundness:** For any adversarial LLM response $y \in \Sigma^*$:
  $$M_{t+1} = M_t \quad \land \quad \forall e \in P_{t+1} \setminus P_t:\ \neg\mathcal{U}(e) \land e.\text{status} = \text{Proposed} \land e.\text{ruleset\_version} = \text{RULESET\_VERSION}$$

**Proof.** Trace parsers in `crates/nfrd-core/src/trace/formats.rs` project strictly onto `(session_id, step_id, tool, command, outcome, usage)`. Every command in `failed_commands` and both endpoints of every pair in `recovery_pairs` pass `command_is_safe(cmd, ignore)`. On ingress, `distill_proposals` never writes `paths.memory_path` ($M_{t+1} = M_t$), deserializes with `#[serde(deny_unknown_fields)]`, overwrites `status = MemoryStatus::Proposed` and `ruleset_version = RULESET_VERSION`, and gates every entry through `validate_entry` before atomic write to `.nfrd/proposed.toml`. $\blacksquare$

---

### Theorem 3 — Finite-Step Failure-Loop Detection & Bounded Space (`FailureLoopTracker` in MCP)

**Statement.** For an MCP session running `FailureLoopTracker::new(θ)` ($\theta \ge 2$, $F_{\max} = 128$) over failing tool signatures $\sigma = (\text{tool\_id}, H(\text{args}), H(\text{err}))$:
- **(3a)** $|F_t| \le 128$ for all $t \ge 0$,
- **(3b)** Any failing signature $\sigma$ recurring $\theta$ times within a window containing at most $127$ newer distinct failing signatures triggers `[loop_warning]` on step $\theta$ and every subsequent repeat $r \ge \theta$, incrementing `LedgerStats.loop_warnings`,
- **(3c)** Detection consumes $0$ LLM tokens and preserves the exact 9-tool read-only MCP surface (`< 4 KiB` combined input schemas; ~`5.5 KiB` full `tools/list` response with descriptions).

**Proof.** FIFO eviction before insertion keeps $|\text{buckets}| = |\text{order}| \le 128$ by induction. Since $\sigma$ is only evicted after $128$ newer distinct keys arrive, fewer than $128$ distinct intervening signatures guarantee $\sigma$ stays resident until its counter hits $\theta$, emitting `LoopWarning` and recording `ledger.record_assist_event(true, 0)`. $\blacksquare$

---

### Theorem 4 — Grounded Command-Hint Precision via Ordered Recovery Pairs

**Statement.** Let $\mathcal{C}_{\text{safe}}(E)$ be the set of normalized commands observed in trace $E$ satisfying `command_is_safe(c, ignore)`, and let $\mathcal{R}(E) \subseteq \mathcal{C}_{\text{safe}}(E)^2$ be the set of same-session transitions $(c_{\text{fail}} \to c_{\text{ok}})$ within lookahead $W = 3$ terminal steps. Under command-hint grounding in `validate_and_commit_proposals` (stripping any $h \notin \mathcal{C}_{\text{safe}}(E)$ to `None`):
- **(4a)** Every non-`None` `command_hint` written to `.nfrd/proposed.toml` satisfies $h \in \mathcal{C}_{\text{safe}}(E)$ (zero hallucinated shell commands),
- **(4b)** Providing $\mathcal{R}(E)$ in the dossier satisfies Shannon's conditioning inequality $H(c_{\text{fix}} \mid E_{\text{fail}}, \mathcal{R}(E)) \le H(c_{\text{fix}} \mid E_{\text{fail}})$, with strict inequality whenever $\mathcal{R}(E)$ carries mutual information about $c_{\text{fix}}$.

**Proof.** (4a) follows directly from the exact membership check `observed_safe_cmds.contains(&c)` before `validate_entry`; (4b) follows from $H(X \mid Y, Z) = H(X \mid Y) - I(X; Z \mid Y)$ and non-negativity of conditional mutual information $I(X; Z \mid Y) \ge 0$. $\blacksquare$

---

### Theorem 5 — Context Engineering Loop Termination & Complexity Convergence (Ponytail + Barberism Lyapunov Proof)

**Statement.** Define the lexicographic Lyapunov potential $\Psi: \mathcal{S} \to \mathbb{N}^3$ under $<_{\text{lex}}$:

$$\Psi(S_t) = \Big(\ \Phi_{\text{high}}(C_t),\ \ \Phi_{\text{rev}}(C_t) + U_{\text{inv}}(S_t),\ \ \text{LOC}_{\text{excess}}(C_t)\ \Big)$$

where $\Phi_{\text{high}}$ counts `Severity::High` Barberism findings (`BRB-000..010`, `BRD-001..006`), $\Phi_{\text{rev}}$ counts `Severity::Review` findings, $U_{\text{inv}}$ counts unsatisfied verification obligations, and $\text{LOC}_{\text{excess}}(C_t) = \sum_f \max(0, \text{code\_lines}(f) - 400)$.

An iteration $S_t \to S_{t+1}$ is admitted iff all tests pass, $\Phi_{\text{high}}(C_{t+1}) = 0$, and $\Psi(S_{t+1}) <_{\text{lex}} \Psi(S_t)$.

**Proof.** $(\mathbb{N}, <)$ is well-founded, so the finite lexicographic product $(\mathbb{N}^3, <_{\text{lex}})$ is well-founded with minimum $(0, 0, 0)$. Every strictly descending chain $\Psi(S_0) >_{\text{lex}} \Psi(S_1) >_{\text{lex}} \cdots$ must be finite, guaranteeing finite-step termination with zero infinite refactor/assist cycles and monotonic convergence toward $\Psi = (0, 0, 0)$. $\blacksquare$

---

## Mechanized Proof Traceability

| Theorem | Code Implementation | Automated Witness Test |
| --- | --- | --- |
| **Theorem 1** (ROI Total-Token Spend Bound) | `crates/nfrd-llm/src/policy.rs`, `router.rs` | `crates/nfrd-llm/tests/routing.rs::circuit_breaker_bounds_total_tokens_and_zero_bps_fails_closed` |
| **Theorem 2** (Egress/Ingress Non-Interference) | `crates/nfrd-core/src/trace/recovery.rs`, `formats.rs`, `crates/nfrd/src/assist_cli.rs` | `crates/nfrd-core/tests/context_loop_proof.rs::theorem_2_egress_redaction_strips_prompts_ignored_and_injections` |
| **Theorem 3** (MCP Failure-Loop Liveness & Bound) | `crates/nfrd-core/src/economy/session.rs`, `crates/nfrd/src/mcp.rs` | `crates/nfrd-core/tests/context_loop_proof.rs::theorem_3_failure_loop_bounded_space_and_exact_detection`, `crates/nfrd/src/mcp/tests.rs::session_failure_loop_tracker_warns_and_resets` |
| **Theorem 4** (Recovery-Pair Grounding Precision) | `crates/nfrd-core/src/trace/recovery.rs`, `formats.rs`, `crates/nfrd/src/assist_cli.rs` | `crates/nfrd-core/tests/context_loop_proof.rs::theorem_4_ordered_recovery_pairs_and_safe_command_grounding` |
| **Theorem 5** (Ponytail-Barberism Lyapunov Gate) | `crates/nfrd-core/src/skills/barberism.rs`, `barberism_diff.rs` | `crates/nfrd-core/tests/context_loop_proof.rs::theorem_5_barberism_self_audit_on_trace_modules` |
