# Source Code Audit Patch Workflow

Use this guide when source history is available, such as a Git repository, release tarballs with diffs, mirrored pull requests, issue links, changelogs, or advisory references. The workflow studies previous fixes, derives bug-variant hypotheses, and actively audits those variants to closure through ledgers.

## Operating Rules

- Work only within authorized source, history, and proofing scope.
- Do not stop at shallow evidence when scope permits a stronger proof. Prefer controlled vulnerable versions, local fixtures, synthetic reproductions, containers, VMs, emulators, disposable devices, or test accounts.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Prefer local repository history first. Use public CVEs, advisories, release notes, issues, and disclosures when available, and record source URLs, dates, affected versions, and confidence.
- Treat disclosure-to-commit correlation as evidence that can be weak, partial, or wrong. Record uncertainty rather than forcing a match.
- Analyze both sides of a patch: the vulnerable pre-patch behavior and the fixed post-patch invariant.
- Separate security patches from generic refactors, formatting churn, dependency updates, test-only changes, and release automation.
- Do not rely on commit messages alone. Confirm with diffs, touched code paths, tests, issue references, and surrounding history.
- Treat `bug-variants` as the active work queue. Every credible sibling pattern, incomplete fix, unpatched branch, alternate source/sink pair, or problematic-module hypothesis should become a ledger item.
- Treat ledger states as audit coverage states, not finding verdicts. Store disposition such as candidate, rejected, plausible, primitive, chain, duplicate, or blocked in notes, tags, or metadata.

## Phase 1: History Recon

Goal: inventory the available history and seed tracking ledgers.

Collect:

- Repository shape: remotes, branches, tags, release branches, submodules, generated code, vendored code, and monorepo package boundaries.
- History surfaces: `git log`, tags, merge commits, pull requests, issue links, changelogs, release notes, advisory databases, CVE pages, vendor advisories, security policy files, regression tests, and available backport branches.
- Patch candidates: commits mentioning security, CVE, advisory IDs, validation, sanitization, bounds, overflow, authorization, path traversal, injection, parser hardening, sandboxing, permissions, race, regression, crash, fuzz, panic, OOB, UAF, null deref, or "defense in depth".
- Problematic modules: files or packages repeatedly touched by security fixes, parser changes, validation rewrites, hardening commits, revert/reapply cycles, fuzz fixes, or high-churn bug fixes.
- Version windows: affected versions, fixed versions, release dates, backports, cherry-picks, and branch-specific fixes.

Ledger requirement:

- Seed `patch-commits` with commits, ranges, pull requests, release diffs, or backports worth review.
- Seed `disclosures` with CVEs, advisories, issue reports, release-note entries, blog posts, and other public disclosures worth correlating.
- Seed `problematic-modules` with modules, files, packages, or subsystems repeatedly implicated by fixes or hardening.
- Create `bug-variants` early, even if initially empty. Seed obvious variants immediately when a patch message or disclosure names sibling surfaces, bypasses, affected branches, or incomplete-fix risk.
- Start each item as `untouched` unless real review has already happened.

Exit gate:

- History and disclosure sources are mapped.
- Initial ledgers exist; `patch-commits`, `disclosures`, and `problematic-modules` have candidate items, and `bug-variants` is ready for active audit candidates.
- Gaps such as shallow clone, missing tags, private issue tracker, unavailable advisory detail, or missing old branches are recorded as blockers.

## Phase 2: Bug Precedent Modeling

Goal: turn patch history into models of what has gone wrong before and generate concrete variant hypotheses to audit.

Model:

- Bug classes: memory safety, parser confusion, authz bypass, path traversal, injection, deserialization, SSRF, sandbox escape, race, resource exhaustion, crypto misuse, information disclosure, tenant isolation, privilege confusion, unsafe defaults.
- Patch intent: added guard, changed canonicalization, tightened type/state invariant, denied path, changed parser mode, moved authz check, changed default, added bounds check, removed dangerous fallback, changed privilege context.
- Source/sink shape: attacker-controlled source, trusted boundary crossed, security-sensitive sink, missing or changed mitigation.
- Incomplete-fix risk: narrow allowlist, missed alternate entry point, duplicated vulnerable logic, platform-specific branch, old release branch, silent backport conflict, test only covers one variant.
- Problem module risk: repeated nearby fixes, churn around boundary code, complex dispatch, compatibility layer, generated/runtime boundary, parser, policy engine, privilege wrapper, or dangerous abstraction.
- Variant dimensions: same root cause in a sibling module, same source reaching a different sink, different source reaching the same sink, alternate parser mode, compatibility fallback, platform branch, old release branch, bypass of the new guard, duplicated helper, missing backport, or test coverage gap.

Ledger requirement:

- Update `patch-commits` with inferred bug class, changed files, vulnerable invariant, fixed invariant, references, nearby variants, and confidence.
- Update `disclosures` with affected versions, fixed versions, likely commits, evidence links, and correlation confidence.
- Update `problematic-modules` with recurring bug classes, relevant sources/sinks, patch frequency, and why the module deserves audit focus.
- Seed `bug-variants` with one item per auditable variant hypothesis. Include parent patch or disclosure, root cause, target module or symbol, source/sink shape, expected invariant, search strategy, and initial confidence.

Exit gate:

- Previously fixed bugs are grouped into meaningful precedent clusters.
- Problematic modules and bug classes are ranked for analysis.
- Disclosure correlations are marked as confirmed, plausible, weak, or unknown in item notes or metadata.
- Bug variant candidates are in the `bug-variants` ledger with enough detail to audit.

## Phase 3: Root Cause Diff Analysis

Goal: inspect diffs and adjacent code to extract root cause, fixed invariant, and a precise variant search strategy.

For each selected patch:

- Review the commit message, linked issue/advisory, changed files, tests, and surrounding commits.
- Compare pre-patch and post-patch logic. Identify the exact condition, input, state, boundary, or sink behavior that changed.
- Trace references around the changed symbols or modules: callers, callees, alternate entry points, duplicated logic, old compatibility paths, and backports.
- Look for siblings: same pattern in nearby modules, different parser mode, alternate platform branch, another protocol path, unpatched release branch, or similar source/sink pair.
- Convert each credible sibling into a `bug-variants` ledger item instead of leaving it as prose.
- Preserve negative evidence: tests, validation, guards, canonicalization, authz checks, bounds checks, sanitizers, and unreachable paths.

Ledger states:

- `untouched`: The patch, disclosure, or module has not been meaningfully reviewed.
- `partial`: Some review exists, but linked disclosures, changed files, references, variants, sources/sinks, or affected-version reasoning remain.
- `complete`: The item has been reviewed with relevant diffs, references, source/sink reasoning, and residual risk recorded.

Do not mark patch commits `complete` merely because the diff was read. Completion requires understanding the pre-patch bug hypothesis, post-patch invariant, relevant references, and generated variant candidates or a defensible reason no variant was generated.

Exit gate:

- Reviewed patch items are marked `partial` or `complete` with evidence.
- Variant hypotheses from reviewed patches are represented in `bug-variants`, including rejected or low-confidence variants worth recording for coverage.
- Candidate primitives, incomplete fixes, regressions, and chains are recorded with confidence.
- Problematic modules have enough context to guide deep source audit follow-up.

## Phase 4: Bug Variant Audit

Goal: actively audit `bug-variants` ledger items to determine whether each hypothesis is rejected, blocked, a primitive, or a chain candidate.

For each variant:

- Review the parent patch or disclosure, target module, target symbols, references, branch/version context, source/sink shape, and expected invariant.
- Search for the old vulnerable pattern, incomplete guard, missed source, missed sink, missing backport, incompatible branch, duplicated helper, or bypass of the new mitigation.
- Inspect relevant callers, callees, tests, feature flags, platform branches, compatibility modes, generated code, and release branches.
- Record positive evidence and negative evidence. A rejected variant can be `complete` when the relevant references and source/sink paths have been covered.
- Promote promising variants into `primitive` or `chain` records with confidence, proof obligations, affected versions, and controlled proofing plan.

Variant ledger states:

- `untouched`: The variant hypothesis has not been meaningfully audited.
- `partial`: Some audit exists, but references, source/sink paths, branches, mitigations, or proof obligations remain.
- `complete`: The variant has a disposition and coverage evidence. It may be rejected, duplicate, blocked by authorization, confirmed as a primitive, or promoted into a chain.

Exit gate:

- High-priority variants have coverage state, disposition, evidence, and next action or closure rationale.
- Confirmed or plausible variants are linked to primitive or chain records.
- Rejected variants include negative evidence strong enough to avoid repeating the same work.

## Phase 5: Patch Proofing

Goal: verify inferred bugs and variants with controlled, reproducible proof.

For primitives:

- Use static analysis, manual traces, pre/post diff reasoning, call graph slices, targeted tests, Semgrep/CodeQL-style queries, regression tests, or minimized fixtures.
- Show why the old behavior was vulnerable, why the new behavior changes the invariant, and whether a sibling path still has the old behavior.

For chains:

- Build controlled end-to-end PoVs against authorized vulnerable versions, local fixtures, or synthetic reproductions.
- Include version checkout, setup, inputs, exact commands, expected vulnerable output, expected fixed output, cleanup, and false-positive checks.
- If historical versions cannot be built or executed, produce a static proof packet and record what remains unproven.

Exit gate:

- Primitive and chain claims have proof artifacts or explicit limitations.
- Proof actions that may affect host systems, production services, real accounts, shared environments, persistent state, or real users have explicit approval recorded.
- Disclosure and affected-version claims are supported by source links, tags, commit evidence, or clearly marked uncertainty.
- Follow-on deep audit targets are recorded, especially problematic modules and unresolved variants.

## Suggested History Commands

Use commands that fit the repository and authorization. Good starting points:

```bash
git log --oneline --decorate --all
git tag --sort=-creatordate
git log --all --grep='CVE\\|security\\|advisory\\|sanitize\\|validate\\|overflow\\|bounds\\|auth\\|traversal\\|injection\\|fuzz\\|crash' --regexp-ignore-case
git log --stat -- <path>
git show --stat --patch <commit>
git diff <old>..<new> -- <path>
git branch --contains <commit>
git tag --contains <commit>
```

Avoid depending on these exact commands when another VCS or hosted review system gives better evidence.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available.

Default ledgers:

- `patch-commits`: commits, pull requests, merge commits, backports, or release diffs.
- `disclosures`: CVEs, advisories, issues, release notes, posts, and other public reports.
- `problematic-modules`: files, packages, subsystems, or components repeatedly implicated by fixes.
- `bug-variants`: active hypotheses derived from bug precedent and audited for sibling or incomplete-fix issues.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful item fields:

- Commit hash, range, PR, tag, release, advisory ID, CVE ID, URL, affected version, fixed version.
- Changed files, modules, symbols, tests, references, sources, sinks, and bug-class tags.
- Patch intent, inferred vulnerable invariant, fixed invariant, sibling variants, and correlation confidence.
- Variant parent patch or disclosure, target module or symbol, root cause, source/sink shape, search strategy, expected invariant, disposition, and proof plan.
- Notes on blockers: shallow history, private tracker, missing advisory, unavailable old version, build failure, or ambiguous backport.

When MCP tools are unavailable, maintain equivalent ledgers under `tmp/cyberflow/<case-id>/`.

## Handoff Shape

When pausing or handing off, include:

- History sources reviewed and missing.
- Ledger counts by state for `patch-commits`, `disclosures`, `problematic-modules`, and `bug-variants`.
- Strongest bug precedent clusters and problematic modules.
- Confirmed, plausible, weak, and unresolved disclosure-to-commit correlations.
- Variant audit queue: top untouched variants, partial variants, rejected variants with strong negative evidence, and promoted primitive or chain candidates.
- Exact next commits, disclosures, modules, or variants to inspect.
