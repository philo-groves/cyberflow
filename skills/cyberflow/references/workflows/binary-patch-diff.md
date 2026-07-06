# Binary Patch Diff Workflow

Use this guide when vulnerable and fixed binaries are available, or when firmware/app versions can be compared. The workflow uses Ghidra for most platforms and IPSW-oriented extraction for iOS, then actively hunts bug variants from binary-level fix precedent.

## Operating Rules

- Work only on authorized binaries, firmware, devices, emulators, and proofing targets.
- Do not stop at shallow static evidence when scope permits controlled dynamic proof. Prefer emulators, disposable devices, local harnesses, replay fixtures, containers, VMs, and test accounts.
- Get explicit approval before proof actions likely to cause persistent host changes, device state changes that cannot be rolled back, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Treat binary patch diffing as evidence-driven. Do not rely on release notes or symbol names alone.
- Compare both sides of each patch: old and new instructions, decompiled code, control flow, data flow, constants, xrefs, imports, exports, strings, and related callers/callees.
- Use Ghidra Version Tracking, Program Diff, decompiler exports, call graphs, and scripted analysis where practical.
- For iOS, use IPSW-oriented tooling to extract firmware, dyld shared cache components, apps, frameworks, daemons, plists, entitlements, and symbols before Ghidra analysis.
- Maintain `bug-variants` as the active audit queue. Store disposition such as candidate, rejected, primitive, chain, duplicate, or blocked in notes, tags, or metadata.
- Preserve uncertainty: stripped symbols, bad function matches, architecture differences, compiler changes, optimization churn, missing firmware slices, or unmatched dependencies.

## Phase 1: Patch Binary Intake

Goal: establish trustworthy vulnerable/fixed binary pairs and analysis boundaries.

Collect:

- Old and new binary paths, hashes, versions, build IDs, timestamps, architectures, slices, platforms, package names, firmware builds, signing state, entitlements, imports, exports, symbols, and provenance.
- Related artifacts: dSYM, PDB, symbol maps, type libraries, headers, SDKs, dyld shared cache, dependent libraries, firmware images, app bundles, plugins, configs, resources, release notes, advisories, and CVEs.
- Pairing confidence: exact vulnerable/fixed release pair, backport pair, firmware component pair, branch pair, or best-effort package pair.
- Proofing limits: static-only, emulator allowed, device allowed, local harness allowed, or no dynamic proofing.

Ledger requirement:

- Seed `binary-pairs` with old/new binary pairs, hashes, versions, architecture, platform, symbol material, and pairing confidence.
- Seed `disclosures` with CVEs, advisories, release notes, vendor bulletins, crash reports, or issue references.
- Seed `problematic-systems` with obvious components from release notes, symbol names, strings, file paths, or repeated binary changes.

Exit gate:

- Binary pairs and disclosure sources are mapped.
- Tooling path is selected: Ghidra for most platforms, IPSW-oriented extraction for iOS.
- Blockers such as encrypted content, missing old version, architecture mismatch, missing dyld cache, stripped symbols, or unavailable proof target are explicit.

## Phase 2: Binary Diff Generation

Goal: produce reproducible binary diff artifacts.

For Ghidra:

- Import old and new binaries with consistent loader settings, language, compiler spec, image base, symbol inputs, demangling, and type libraries.
- Run analysis on both sides, then use Version Tracking, Program Diff, scripted function matching, or exported metadata to identify added, removed, matched, and changed functions.
- Export changed-function decompiled code, disassembly, p-code or intermediate data when useful, xrefs, callers, callees, strings, constants, call graphs, and match confidence.

For IPSW/iOS:

- Extract relevant firmware, dyld shared cache images, apps, frameworks, daemons, and metadata.
- Preserve build numbers, cache UUIDs, file paths, entitlements, plists, symbols, and extraction logs.
- Feed paired Mach-O components into Ghidra and retain the iOS build context with each diff artifact.

Ledger requirement:

- Seed `changed-functions` with each high-confidence changed function or method and notable low-confidence matches.
- Include old/new addresses, old/new names, match confidence, changed blocks, callers, callees, strings, constants, source binary pair, and artifact paths.

Exit gate:

- Diff artifacts are reproducible and stored in the workspace.
- Changed functions worth review are in the ledger with match quality and artifact paths.

## Phase 3: Binary Fix Modeling

Goal: infer the fixed bug and generate variant hypotheses.

Model:

- Patch intent: added guard, bounds check, changed comparison, changed constant, changed state transition, removed dangerous fallback, moved authorization check, tightened parser, changed entitlement or sandbox behavior, changed memory lifetime, changed error handling, changed syscall/import use.
- Root cause: missing validation, parser confusion, integer issue, memory safety, authz bypass, path traversal, injection, deserialization, IPC confusion, sandbox escape, race, resource exhaustion, information disclosure, unsafe default.
- Source/sink shape: external input, file format, IPC message, network packet, entitlement, preference/config, database record, environment, URL, path, command, allocation, copy, parser dispatch, privilege boundary, sensitive API.
- Variant dimensions: sibling function, alternate parser mode, same source different sink, same sink different source, old firmware branch, similar constant/guard, duplicated helper, platform-specific code, unpatched daemon, shared library consumer, Objective-C selector family, Swift generic specialization.

Ledger requirement:

- Update `changed-functions` with inferred bug class, fixed invariant, source/sink shape, related functions, and confidence.
- Update `disclosures` with affected/fixed version mapping and correlation confidence.
- Update `problematic-systems` with recurring changed functions, relevant sources/sinks, and why the system deserves variant hunting.
- Seed `bug-variants` with one item per auditable variant hypothesis, including parent binary pair, parent changed function, target function/system, search strategy, expected invariant, source/sink shape, and initial confidence.

Exit gate:

- Binary changes are grouped into bug precedent clusters.
- Disclosures are correlated or uncertainty is recorded.
- Bug variants are in the active ledger with enough detail to audit.

## Phase 4: Binary Variant Audit

Goal: actively audit `bug-variants` items to determine whether each is rejected, blocked, a primitive, or a chain candidate.

For each variant:

- Review parent changed function, sibling target, old/new decompiled code, disassembly, xrefs, data references, strings, imports, exports, callers, callees, and branch or firmware context.
- Search for the pre-fix vulnerable pattern in similar functions, older release branches, companion daemons, shared libraries, selector families, protocol handlers, parser cases, or alternate architecture slices.
- Compare guard placement, bounds checks, constants, state transitions, error paths, memory lifetime, privilege checks, and sink reachability.
- Record positive and negative evidence. A rejected variant can be `complete` when relevant xrefs and source/sink paths have been covered.
- Promote plausible variants into `primitive` or `chain` records with confidence and proofing requirements.

Variant ledger states:

- `untouched`: The variant hypothesis has not been meaningfully audited.
- `partial`: Some audit exists, but xrefs, function matches, source/sink paths, firmware context, or proof obligations remain.
- `complete`: The variant has a disposition and coverage evidence. It may be rejected, duplicate, blocked, confirmed as a primitive, or promoted into a chain.

Exit gate:

- High-priority variants have coverage state, disposition, evidence, and next action or closure rationale.
- Promising variants are linked to primitive or chain records.
- Rejected variants include negative evidence strong enough to avoid repeating the same work.

## Phase 5: Binary Patch Proofing

Goal: verify binary-level claims with controlled, reproducible proof.

For primitives:

- Use static diff evidence, decompiled traces, control-flow comparisons, xrefs, changed constants, changed guards, changed imports, p-code reasoning, or minimized binary fixtures.
- Show why the old binary behavior existed, why the new binary behavior changed, and whether a sibling still has the old behavior.

For chains:

- Build controlled version-differential PoVs where authorized: emulator/device harness, local replay input, file parser fixture, IPC harness, network harness, or app-level reproduction.
- Include old/new binary versions, setup, inputs, commands, expected vulnerable behavior, expected fixed behavior, cleanup, and false-positive checks.
- If dynamic proofing is unavailable, produce a static proof packet and record what remains unproven.

Exit gate:

- Primitive and chain claims have static or dynamic proof artifacts or explicit limitations.
- Proof actions that may affect host systems, production services, real accounts, shared environments, persistent device state, or real users have explicit approval recorded.
- Variant ledger items and relevant changed functions are updated with proof status.
- Disclosure and affected-version claims are supported by binary hashes, versions, diff artifacts, or clearly marked uncertainty.

## Suggested Commands

Use exact commands that fit local tooling and authorization. Good examples to adapt:

```bash
file <old-binary> <new-binary>
shasum -a 256 <old-binary> <new-binary>
otool -hv <mach-o>
otool -L <mach-o>
readelf -h <elf>
objdump -x <binary>
ghidraRun
analyzeHeadless <project-dir> <project-name> -import <binary>
ipsw --help
```

Do not invent successful diff output. If tooling is missing or matching fails, record the blocker and the command output needed to resume.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available.

Default ledgers:

- `binary-pairs`: vulnerable/fixed binaries, versions, hashes, architectures, firmware builds, and pairing confidence.
- `changed-functions`: matched, unmatched, added, removed, or materially changed functions and methods.
- `disclosures`: CVEs, advisories, release notes, crash reports, and public bug disclosures.
- `problematic-systems`: subsystems, daemons, frameworks, libraries, classes, parser families, or protocol handlers repeatedly implicated by fixes.
- `bug-variants`: active hypotheses derived from binary fix precedent and audited for sibling or incomplete-fix issues.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful item fields:

- Old/new binary path, hash, version, architecture, platform, firmware build, cache UUID, symbols, and pairing confidence.
- Old/new function address, name, match confidence, changed blocks, strings, constants, xrefs, callers, callees, and artifact paths.
- Disclosure ID, URL, affected version, fixed version, correlated binary pair, correlated changed functions, and confidence.
- Variant parent function, target function/system, root cause, source/sink shape, search strategy, expected invariant, disposition, and proof plan.

## Handoff Shape

When pausing or finishing, include:

- Binary pairs and extraction/diff tooling used.
- Output roots, Ghidra project paths, IPSW extraction paths, and diff artifact paths.
- Ledger counts by state for `binary-pairs`, `changed-functions`, `disclosures`, `problematic-systems`, and `bug-variants`.
- Strongest bug precedent clusters and problematic systems.
- Active variant queue and dispositions.
- Proof status, blockers, and exact next commands.
