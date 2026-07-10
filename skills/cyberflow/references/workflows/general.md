# General Cyber Research Workflow

Use this guide for the default Cyberflow workflow. It is intentionally broad: start here when the target, asset class, or deeper workflow is not yet clear. Keep the active flow state in the workspace, normally under `tmp/cyberflow/<case-id>/`.

## Operating Rules

- Work only inside the user's authorized scope and proof limits.
- Treat the workflow as planning and tracking, not as a substitute for authorization, program rules, or disclosure policy.
- Do not stop at shallow evidence when scope permits a stronger proof. Prefer controlled, reproducible PoVs that clarify real impact.
- Prefer VMs, containers, emulators, disposable devices, local fixtures, synthetic tenants, and test accounts for proof work.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Keep every claim tied to evidence, negative evidence, or an explicit assumption.
- Prefer compact phase updates over long narratives. The flow should help future Codex turns recover context quickly.
- Record secrets only as redacted identifiers, claims, key IDs, timestamps, scopes, or hashes.
- If Cybermem is available in another session, durable research memory can reference Cyberflow artifacts, but Cyberflow should remain useful on its own.
- Read the current packet revision with `cyberflow_get` before mutations. Reconcile revision conflicts instead of overwriting newer flow state.
- Dispose each gate item as satisfied, waived, or blocked. Waivers require a rationale and decision record; unresolved blockers prevent advancement.

## Phase 1: Recon

Goal: thoroughly understand the system before vulnerability reasoning hardens into assumptions.

Collect:

- Scope, authorization, proof limits, program constraints, excluded targets, and controlled testing boundaries.
- User roles, service identities, trust zones, tenants, repositories, packages, deployment environments, and data classes.
- Entry points: UI flows, APIs, RPC, CLIs, scheduled jobs, webhooks, parsers, file formats, network services, and privileged operations.
- Control surfaces: authentication, authorization, validation, sandboxing, isolation, policy engines, audit logging, rate limits, and feature flags.
- Evidence sources: code, docs, tests, configs, build artifacts, logs, traces, schemas, generated clients, and observed runtime behavior.

Exit gate:

- Authorized scope and proof limits are explicit.
- Assets, actors, entry points, trust boundaries, inputs, outputs, and environments are mapped.
- Important unknowns are listed as blockers or open questions.

## Phase 2: Modeling

Goal: turn recon into architecture and threat models that expose security invariants and promising research paths.

Model:

- Architecture: data flow, control flow, identity flow, storage, external dependencies, privilege transitions, and deployment boundaries.
- Trust boundaries: actor-to-service, service-to-service, tenant-to-tenant, parser-to-runtime, network-to-internal, control-plane-to-data-plane, and build-to-runtime.
- Attacker positions: unauthenticated, authenticated low privilege, tenant member, malicious collaborator, compromised dependency, local user, adjacent network, or other program-approved roles.
- Invariants: "only owner can read object," "unsigned artifact cannot deploy," "parser output cannot influence command syntax," "tenant data never crosses boundary," and similar properties.
- Candidate primitives: input reaches parser, path reaches filesystem, identity reaches policy check, untrusted data reaches interpreter, boundary can be confused, state machine can be reordered.

Exit gate:

- Architecture and threat models are specific enough to test.
- Each promising hypothesis names an attacker position, protected asset, boundary, invariant, and required evidence.

## Phase 3: Analysis

Goal: actively reason about vulnerabilities without losing track of mitigations, failed paths, and proof requirements.

Do:

- Trace hypotheses from source to sink, actor to object, request to state transition, or primitive to chain edge.
- Compare intended invariant to actual enforcement, including caching, retries, async jobs, background processors, and alternate entry points.
- Record both supporting and negative evidence: validation, sanitization, policy checks, canonicalization, sandboxing, permissions, and logging.
- Split findings into primitives and chains. A primitive is a verified behavior that may be chainable. A chain is a security impact path composed from one or more primitives and assumptions.
- Maintain confidence: low for plausible ideas, medium for supported but incomplete paths, high for paths with strong evidence and a proof plan.

Exit gate:

- Candidate primitives and chains have enough evidence to justify proofing or are explicitly parked.
- Open questions that block proofing are named.

## Phase 4: Proofing

Goal: verify chains and primitives with controlled, reproducible artifacts.

For chains:

- Build an end-to-end PoV executable, script, command sequence, or test harness that demonstrates the security impact inside authorization.
- Include setup, inputs, exact command(s), expected output, cleanup, side-effect constraints, and how to distinguish success from false positives.
- Prefer deterministic local, test, or controlled environments over production effects.

For primitives:

- Use static analysis, minimized code traces, unit tests, symbolic reasoning, decompiler evidence, or parser/flow evidence to verify the behavior.
- State why the primitive is security-relevant, what chain edge it enables, and what remains unproven.

Exit gate:

- The proof packet is reproducible, scoped, and evidence-backed.
- Any unproven links, assumptions, environmental dependencies, or side-effect limitations are explicit.

## Flow Records

Use these record kinds consistently across phases:

- `scope`: authorization, boundaries, exclusions, or proof limits.
- `architecture`: components, data flow, control flow, or identity flow.
- `threat_model`: attacker position, asset, boundary, invariant, or abuse case.
- `hypothesis`: testable vulnerability idea.
- `primitive`: transient proof/flow state for a verified chainable behavior; when Cybermem is available, reference the durable Cybermem primitive.
- `chain`: transient proof/flow state for an impact path; when Cybermem is available, reference the durable Cybermem chain.
- `evidence`: file, log, trace, request, transcript, screenshot, test result, or static finding.
- `pov`: proof executable, harness, test, command sequence, or static proof packet.
- `decision`: prioritization, parked path, rejected hypothesis, or scope choice.
- `blocker`: missing access, unclear scope, uncontrolled proof action, missing environment, or unknown dependency.

Use `cybermem_node_id` and `cybermem_revision` on flow records to point at durable knowledge. Keep the full durable claim in Cybermem and the active proof obligation, decision, blocker, or next action in Cyberflow.

## Handoff Shape

When pausing or handing off, produce a short report with:

- Objective and authorized scope.
- Current phase and phase gate status.
- Architecture and threat model summary.
- Top hypotheses, primitives, chains, and confidence.
- Evidence collected and evidence still needed.
- Blockers and side-effect constraints.
- Next actions for the next Codex turn.
