---
name: cyberflow
description: Use Cyberflow to plan and track authorized cyber research workflows for Codex TAC members, including the default recon/modeling/analysis/proofing flow, phase gates, scoped vulnerability reasoning, threat modeling, proof packet planning, and reusable flow state across research types.
---

# Cyberflow

Use Cyberflow to keep authorized cyber research aligned across long Codex turns. Cyberflow is a lightweight planning and tracking layer: it organizes scope, phases, hypotheses, evidence, blockers, and proof readiness. It is expected to pair well with Cybermem when that plugin is available, but it must remain useful without Cybermem.

## Operating Rules

- Confirm authorized scope, proof limits, and excluded actions before active testing or proofing.
- Keep `SKILL.md` lean. Load workflow-specific detail from the referenced workflow guide after selecting a workflow.
- Prefer a workspace flow packet under `tmp/cyberflow/<case-id>/` when the task will span phases or turns.
- Keep claims tied to evidence, negative evidence, or explicit assumptions.
- Do not store live secrets, bearer tokens, session credentials, private keys, or sensitive customer data in flow records.

## Workflow Selection

- **General workflow**: Use by default for broad or uncertain targets. Read `references/workflows/general.md`.
- **Source code audit deep workflow**: Planned deeper source audit workflow.
- **Source code audit patch workflow**: Planned patch-focused source audit workflow.
- **Binary decompile workflow**: Planned binary decompilation workflow.
- **Binary patch diff workflow**: Planned patch-diff workflow.
- **Webapp form audit workflow**: Planned web application form workflow.
- **Webapp BAC audit workflow**: Planned broken access control workflow.
- **Dynamic workflow**: Planned target-driven workflow.

When a planned workflow is requested, use the General workflow as the fallback structure and note that the specialized guide has not been added yet.

## MCP Tool Pattern

Use the Cyberflow MCP tools when available. They are intentionally workflow-agnostic and should be reused across workflow types by passing `workflow_id`, `phase_id`, and `workspace`.

- `cyberflow_workflow`: List workflows or show a selected workflow and guide path.
- `cyberflow_start`: Create a workspace flow packet for a selected workflow.
- `cyberflow_update`: Update phase status, notes, findings, evidence, blockers, decisions, or next actions.
- `cyberflow_record`: Add reusable records such as scope, architecture, threat model, hypothesis, primitive, chain, evidence, PoV, decision, or blocker.
- `cyberflow_report`: Summarize phase gates, blockers, proofing readiness, and handoff context.

If MCP tools are unavailable, manually maintain the same packet shape in `tmp/cyberflow/<case-id>/flow.md`.

## General Workflow

Use `references/workflows/general.md` for the default workflow. Its four phases are:

- **Recon**: Thoroughly understand the authorized system, scope, assets, entry points, trust boundaries, controls, and observability.
- **Modeling**: Build architecture and threat models that name assets, actors, boundaries, attacker positions, and security invariants.
- **Analysis**: Actively reason about vulnerabilities, primitives, chains, mitigations, confidence, and negative evidence.
- **Proofing**: Verify chains with end-to-end PoV executables or command sequences, and verify primitives with static analysis, traces, tests, or minimized reasoning.

Before moving to a later phase, check the previous phase gate and either satisfy it or record the reason for carrying risk forward.

## Output Discipline

- Keep updates concise enough for another Codex turn to resume quickly.
- Split unproven behavior into hypotheses, verified primitive behavior, and chain claims.
- Use `blocker` records for scope uncertainty, unsafe proof paths, missing credentials, missing environments, or unresolved assumptions.
- Use `decision` records when parking a path, choosing a proof strategy, or narrowing the workflow.
- End handoffs with current phase, gate status, top hypotheses, strongest evidence, blockers, and next actions.
