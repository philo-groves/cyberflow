# Dynamic Workflow

Use this guide when the General workflow and targeted workflows do not fit the task cleanly. Dynamic is a miscellaneous workflow for authorized cyber work that needs custom phases, careful scope definition, and optional ledger tracking.

## Operating Rules

- Do not force a targeted workflow when the task shape is different.
- Record why Dynamic is being used and what would cause a switch to another workflow.
- Define objective, scope, non-goals, success criteria, deliverables, proof limits, and excluded actions before execution.
- Use ledgers only when coverage matters. Simple linear work can use records and phase updates without a ledger.
- If a ledger is used, define the item type and completion criteria before filling it.
- Keep scope changes explicit. A scope change is a decision, not an implicit drift.
- Avoid vulnerability claims unless the dynamic task explicitly includes vulnerability research and authorization covers that work.
- When vulnerability proofing is in scope, do not stop at shallow evidence if a controlled stronger proof is feasible.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.

## Phase 1: Fit and Scope

Goal: establish why this task needs a custom workflow and what "done" means.

Decide:

- Why General is not suitable.
- Why no targeted workflow is suitable yet.
- Whether the task is research, artifact preparation, triage, audit support, tool setup, reproduction, evidence packaging, or something else.
- What deliverable is expected: notes, map, report, ledger, proof packet, decompiled source, test result, reproduction, patch review, or handoff.

Record:

- Authorized scope and excluded actions.
- Target assets, versions, environments, accounts, binaries, repositories, systems, or artifacts.
- Proof limits and side-effect constraints.
- Success criteria and non-goals.
- Questions or blockers that affect workflow design.

Exit gate:

- The reason for Dynamic is explicit.
- Scope, deliverable, non-goals, and success criteria are clear.
- Approval requirements for persistent host, production, real-account, shared-environment, or real-user effects are clear.
- Blocking unknowns are recorded.

## Phase 2: Phase and Ledger Design

Goal: create a small workflow that fits the work.

Design custom phases:

- Use 3-6 phases unless the work is truly tiny.
- Give each phase a goal and exit gate.
- Prefer concrete phase names such as "Artifact Intake", "Coverage Map", "Reproduction", "Evidence Review", "Report Handoff".
- Decide what should be done before moving to the next phase.
- Decide what evidence or artifacts each phase should produce.

Pass these definitions as `custom_phases` when calling `cyberflow_start`. If the design changes, call `cyberflow_get`, then use revision-guarded `cyberflow_correct` with target `flow` and the exact replacement phase list. Cyberflow preserves matching phase state and rejects removal of a phase still referenced by records.

Decide ledger use:

- No ledger: use for small linear tasks where coverage is obvious.
- `work-items`: use for coverage-sensitive units such as assets, files, endpoints, samples, questions, modules, experiments, test cases, artifacts, hypotheses, or decisions.
- `scope-decisions`: use when the task has tricky inclusions, exclusions, assumptions, or authorization boundaries.
- Create a custom ledger with `cyberflow_ledger` when the item type is more specific than `work-items`.

Ledger design:

- Item type:
- Allowed states: usually `untouched`, `partial`, `complete`.
- Required fields:
- Completion criteria:
- What counts as negative evidence:
- What should be recorded as blocker:

Exit gate:

- Custom phases and exit gates are documented.
- Ledger choice is documented.
- If a ledger is used, item fields and completion criteria are clear.

## Phase 3: Execution

Goal: do the work while preserving the custom workflow shape.

Do:

- Follow the custom phases rather than drifting back to a generic template.
- Update phase status and next actions as work progresses.
- Use `cyberflow_record` for scope, architecture, evidence, decisions, blockers, hypotheses, primitives, chains, PoVs, notes, or questions as appropriate.
- Use `cyberflow_ledger` for any coverage-sensitive item set.
- Record scope changes as decisions.
- If a targeted workflow becomes appropriate, record a handoff decision and either switch cleanly or finish the current phase first.

Exit gate:

- Current phase output exists.
- Ledger items or records reflect what has actually been covered.
- Blockers and scope changes are visible.

## Phase 4: Review and Reconcile

Goal: make the work coherent before handoff.

Check:

- Did the work stay inside scope?
- Did outputs match the deliverable and success criteria?
- Are non-goals still respected?
- Are ledger states honest?
- Are incomplete items, blockers, and assumptions explicit?
- Is there enough evidence for the claims being made?
- Should the next step switch to General, source audit, source patch, binary decompile, binary patch diff, web workflow, or another future targeted workflow?

Exit gate:

- Coverage and residual risk are clear.
- Ledgers, if used, are reconciled.
- Deliverables are ready or blockers explain why not.

## Phase 5: Handoff

Goal: package the custom workflow so another Codex turn can resume.

Handoff should include:

- Why Dynamic was used.
- Objective, scope, non-goals, and success criteria.
- Custom phases and current phase.
- Ledger IDs, item types, counts by state, and top incomplete items.
- Records, evidence, artifacts, decisions, blockers, and assumptions.
- Next actions.
- Suggested targeted workflow if one now fits.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available.

Default ledgers:

- `work-items`: custom coverage units such as assets, files, endpoints, samples, modules, experiments, questions, test cases, or artifacts.
- `scope-decisions`: inclusions, exclusions, assumptions, authorization limits, workflow-shaping decisions, and non-goals.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful item fields:

- Name, item type, path or identifier, component, summary, state rationale, tags, references, notes, and metadata.
- For scope decisions: inclusion/exclusion, reason, source, date/context, affected phases, and whether user confirmation is needed.
- For work items: coverage criteria, evidence needed, evidence collected, blocker, and next action.

Completion means the item has been handled according to the custom criteria, not that it is necessarily safe, vulnerable, or important.
