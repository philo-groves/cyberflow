# Cyberflow

A lightweight cyber research workflow plugin for Codex TAC members.

Cyberflow provides:

- A compact `cyberflow` skill for authorized research planning.
- Per-workflow guidance under `skills/cyberflow/references/workflows/`.
- A reusable eight-tool MCP server for workflow selection, flow creation, structured reads, guarded updates, exact corrections, records, ledgers, and reports.

The default workflow is the general four-phase flow: recon, modeling, analysis, and proofing. Source workflows add ledgers for production symbols, UAF lifetime symbols and objects, ownership flows, OOB bounds symbols, buffer objects, range flows, patch commits, public disclosures, problematic modules, candidates, and active bug variants. Binary workflows add ledgers for target binaries, decompiled units, major systems, symbol renames, binary pairs, changed functions, and binary variant hunting. Dynamic workflows let agents define custom phases and optional ledgers when the named workflows do not fit.

## Flow Packets

Cyberflow v2 stores the authoritative packet at:

```txt
tmp/cyberflow/<case-id>/flow.json
```

It also renders a human-readable `flow.md`. V2 packets include a monotonically increasing `revision`, structured gate dispositions, stable record and ledger identities, and at most one in-progress phase. Mutating tools require `expected_revision`; stale writers fail instead of silently overwriting another agent's work. Writes use a per-flow lock and atomic file replacement.

V1 packets remain readable. Their next successful guarded mutation persists them as v2.

## MCP Tools

- `cyberflow_workflow`: List workflow templates or inspect one template and its guide.
- `cyberflow_get`: Read packet revision, phases, gate items, record IDs, Cybermem references, and ledger summaries.
- `cyberflow_start`: Create a v2 packet, including optional custom phases for Dynamic workflows.
- `cyberflow_update`: Add phase progress, dispose gate items, change status, or advance after gates pass.
- `cyberflow_record`: Add a transient flow record with optional Cybermem node/revision references.
- `cyberflow_correct`: Exactly replace or remove flow, phase, or record state.
- `cyberflow_ledger`: Read, upsert, correct, or delete coverage-ledger items.
- `cyberflow_report`: Produce distinct status, gate, handoff, and proofing reports.

Call `cyberflow_get` before mutations and pass the returned revision as `expected_revision`. Use additive updates for progress and exact corrections when stale state must be replaced or cleared.

## Gates

Every catalog exit-gate statement becomes a gate item with one of four states: `pending`, `satisfied`, `waived`, or `blocked`. Satisfied gates may carry evidence references. Waived gates require a rationale and the ID of a `decision` record. A phase cannot become complete or advance while a gate is pending/blocked or the phase contains unresolved blockers.

## Cybermem Boundary

Cyberflow owns transient orchestration: phase state, gates, decisions, blockers, proof obligations, next actions, and coverage ledgers. Cybermem owns durable reusable knowledge. When both plugins are present, store durable primitives, chains, sources, sinks, invariants, mitigations, assets, bug history, and trajectories in Cybermem, then reference their node ID and revision from the Cyberflow record. Cyberflow continues to work standalone when Cybermem is unavailable.
