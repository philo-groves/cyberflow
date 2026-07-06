# Source Code Audit Deep Workflow

Use this guide for deep authorized source code audits. The workflow is for production code research: understand the system deeply, build source/sink and threat models, audit production symbols with state tracking, then prove primitives through static analysis and chains through end-to-end PoVs.

## Operating Rules

- Work from authorized source, build, test, and runtime scope. Do not assume production proof actions are allowed.
- Do not stop at shallow evidence when scope permits a stronger proof. Prefer controlled environments that let the audit demonstrate real impact.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Separate production code from test code, examples, fixtures, generated code, vendored dependencies, and tooling.
- Treat the production symbol ledger as required state. If a symbol is production and in scope, it should appear in the ledger.
- Mark symbols `untouched`, `partial`, or `complete` only. Use `partial` when any references, reachable sources, relevant sinks, call paths, or mitigations remain unreviewed.
- Analyze each symbol with all known references and relevant sinks/sources before marking it `complete`.
- Preserve negative evidence: validation, authorization, canonicalization, sandboxing, type checks, bounds checks, sanitizer behavior, and unreachable paths.
- Record secrets only as redacted identifiers, scopes, claims, hashes, key IDs, or timestamps.

## Phase 1: Deep Recon

Goal: build the project map before choosing bug paths.

Collect:

- Production roots, packages, modules, binaries, services, CLIs, libraries, generated clients, build scripts, and runtime deployment shape.
- Exclusions: tests, examples, fixtures, mocks, sample apps, vendored code, generated files, docs, and non-shipping tools.
- Entry points: public APIs, RPC, HTTP routes, CLI commands, background jobs, parsers, file readers, plugins, deserializers, import/load paths, IPC, network listeners, and privileged operations.
- Architecture: component ownership, data flow, control flow, state stores, caches, queues, policy engines, sandbox boundaries, process boundaries, tenant boundaries, and trust assumptions.
- Source/sink universe: attacker-controlled input sources; file, network, process, memory, parser, interpreter, SQL, template, path, crypto, authz, deserialization, SSRF, and privilege sinks.
- Bug history: prior security fixes, bug tracker labels, CVEs/advisories, regression tests, fuzzing history, blame-heavy files, and recurring weakness classes.
- Patch history: recent diffs touching validation, parsing, authz, privilege boundaries, defaults, memory safety, dependency upgrades, and "defense in depth" changes.

Ledger requirement:

- Seed `production-symbols` with in-scope production symbols at the audit granularity chosen for the project: exported functions, public methods, route handlers, parser entry points, deserializers, policy checks, validators, privilege transitions, sink wrappers, source adapters, and security-relevant internal functions.
- Start each new symbol as `untouched`.
- Include file path, signature or selector, owning component, tags, known references, likely sources, likely sinks, and any history notes when known.

Exit gate:

- Production versus non-production code is separated.
- Architecture, source/sink map, bug history, and patch history are summarized.
- The production symbol ledger exists and is seeded.

## Phase 2: Source Threat Modeling

Goal: convert recon into attackable models and symbol priorities.

Model:

- Attacker-controlled sources and how they enter production symbols.
- Sensitive sinks and what security property they affect.
- Sanitizers, validators, canonicalizers, schema checks, policy checks, permission checks, and type/state invariants.
- Trust boundaries: untrusted-to-parser, user-to-service, tenant-to-tenant, low-privilege-to-high-privilege, file-to-runtime, network-to-internal, extension-to-host, build-to-runtime.
- Historical weakness patterns: repeated patch themes, nearby bug fixes, incomplete regression tests, and changed assumptions.
- High-risk clusters: symbols that sit near both sources and sinks, dispatchers, normalization code, compatibility layers, fallback paths, async/job boundaries, and privileged wrappers.

Ledger requirement:

- Prioritize ledger symbols by sink proximity, source reachability, exposed attack surface, privilege boundary, history, complexity, and reference count.
- Add or refine `sources`, `sinks`, `references`, `tags`, and `notes` for each prioritized symbol.
- Keep symbols `untouched` until real analysis begins.

Exit gate:

- Threat model names attacker positions, protected assets, invariants, source/sink paths, and high-risk symbol clusters.
- Ledger priorities are sufficient to drive analysis order.

## Phase 3: Vulnerability Analysis

Goal: audit production symbols and paths while tracking progress honestly.

For each symbol:

- Inspect implementation, callers, callees, references, tests, history, nearby patches, and generated or external interfaces.
- Trace relevant sources into the symbol and from the symbol to relevant sinks.
- Identify validation, authorization, canonicalization, sanitization, type narrowing, bounds checks, state checks, and error handling.
- Check alternate paths: async workers, retries, caches, legacy modes, fallback parsers, feature flags, platform-specific branches, and direct internal callers.
- Record hypotheses, primitives, chain edges, mitigations, negative evidence, and open questions.

Ledger states:

- `untouched`: The symbol has not been meaningfully analyzed.
- `partial`: Some analysis exists, but references, sources, sinks, history, or proof obligations remain.
- `complete`: All known references and relevant sources/sinks have been considered; evidence and residual risk are recorded.

Do not mark a symbol `complete` merely because no issue was obvious. Completion requires reference coverage and source/sink reasoning.

Exit gate:

- High-risk ledger symbols are marked `partial` or `complete` with notes.
- Candidate primitives and chains are recorded with evidence and confidence.
- Blockers are explicit where references, environments, build artifacts, or authorization are missing.

## Phase 4: Source Proofing

Goal: verify claims at the right level.

For primitives:

- Use static analysis, manual code traces, type/flow reasoning, call graph slices, minimal tests, symbolic reasoning, Semgrep/CodeQL-style queries, compiler diagnostics, or decompiler evidence where relevant.
- Show source-to-sink feasibility or the exact invariant violation.
- Record why the primitive is security-relevant and what chain edge it enables.

For chains:

- Build a controlled end-to-end PoV executable, test harness, script, command sequence, or integration test that demonstrates the impact inside authorization.
- Include setup, dependencies, fixture data, inputs, exact command, expected output, cleanup, and false-positive checks.
- Prefer local or controlled test targets. If live proofing would affect host systems, production services, real accounts, or shared environments, get explicit approval or produce a static proof packet and record the limitation.

Exit gate:

- Primitive and chain claims have proof artifacts or clearly marked limitations.
- Proof actions that may affect host systems, production services, real accounts, shared environments, persistent state, or real users have explicit approval recorded.
- Ledger symbols involved in proofs are updated with evidence, proof references, and final state.

## Symbol Ledger Shape

Use the `cyberflow_ledger` MCP tool when available. Default ledger:

- `ledger_id`: `production-symbols`
- `item_type`: `symbol`
- Allowed states: `untouched`, `partial`, `complete`

Each symbol item should carry:

- Symbol name and signature or selector.
- File path and component.
- State and state rationale.
- All known references reviewed or still pending.
- Relevant sources and sinks.
- Tags such as `parser`, `authz`, `path`, `sql`, `deserialization`, `privilege`, `network`, `filesystem`, `crypto`, `history`.
- Notes on bug history, patch history, mitigations, negative evidence, and proof obligations.

When MCP tools are unavailable, maintain the same ledger under `tmp/cyberflow/<case-id>/production-symbols.md` and keep it synchronized with the flow packet.

## Handoff Shape

When pausing or handing off, include:

- Architecture and production-code boundary summary.
- Source/sink and bug/patch history summary.
- Ledger counts by state, plus the next symbols to audit.
- Top hypotheses, primitives, chains, confidence, and proof status.
- Symbols blocked by missing references, build context, runtime setup, or authorization.
- Exact next actions.
