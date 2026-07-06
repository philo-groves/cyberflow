# Source Code UAF Audit Workflow

Use this guide for authorized source code audits focused on use-after-free and closely related lifetime bugs. The workflow is source-first: understand object lifetimes, model ownership and attacker influence, run static and dynamic analysis, then prove primitives through static evidence or sanitizer-backed reproductions and prove chains with controlled end-to-end PoVs where authorized.

## Research Baseline

Current effective UAF audits are hybrid. Do not rely on only manual review, only a static query, or only fuzzing.

- Model lifetimes first: allocation/acquire, ownership transfer, borrow, reference count, weak reference, release/free/drop, invalidation, and all later dereferences.
- Use static analysis to find candidate paths and coverage gaps. CodeQL-style UAF queries are useful leads, but approximate pointer values and paths cannot prove absence.
- Build sanitizer targets when possible. ASan remains the default detector for heap UAF, stack lifetime issues, double free, and invalid free in test builds.
- Add HWASan, MemTagSanitizer, MTE, KASAN, or platform memory-tagging checks when the target platform supports them, especially AArch64 and Android targets.
- Use coverage-guided fuzzing with sanitizers for parsers, decoders, protocol handlers, deserializers, file importers, and API surfaces where input can drive lifetime transitions.
- Use TSan or concurrency stress tests when a UAF may depend on races, callback ordering, cancellation, or cross-thread ownership.
- Consider GWP-ASan or platform crash telemetry when available for production-like evidence, but treat sampling detectors as probabilistic and not a replacement for ASan in testing.

Reference anchors for the practices above:

- Clang AddressSanitizer: https://clang.llvm.org/docs/AddressSanitizer.html
- LLVM libFuzzer: https://llvm.org/docs/LibFuzzer.html
- AFL++ fuzzing and sanitizer guidance: https://aflplus.plus/docs/fuzzing_in_depth/
- GitHub CodeQL C/C++ UAF query: https://codeql.github.com/codeql-query-help/cpp/cpp-use-after-free/
- LLVM GWP-ASan: https://llvm.org/docs/GwpAsan.html
- Clang ThreadSanitizer: https://clang.llvm.org/docs/ThreadSanitizer.html
- Android Arm MTE: https://developer.android.com/ndk/guides/arm-mte
- Rust sanitizer support: https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html

## Operating Rules

- Work inside authorized source, build, fuzzing, and proofing scope, and use the strongest proof that scope permits.
- Do not self-limit to shallow crash evidence when controlled exploitability-relevant validation is needed to understand impact.
- Prefer VMs, containers, emulators, disposable devices, local fixtures, synthetic tenants, and test accounts for proof work. Record snapshot, rollback, and cleanup steps.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Separate production code from tests, examples, fixtures, generated code, vendored code, and non-shipping tools before coverage accounting.
- Preserve both positive and negative evidence: source traces, static query results, sanitizer logs, minimized inputs, assertions, tests, guards, refcount invariants, and unreachable-path reasoning.
- Treat sanitizer and fuzzer crashes as leads until they are minimized, symbolized, de-duplicated, and tied back to a lifetime model.
- Never mark a ledger item `complete` merely because no crash occurred. Completion requires reviewed references, modeled lifetimes, and a disposition.

## Phase 1: UAF Recon

Goal: map the code and runtime surfaces that can create, invalidate, or use object lifetimes.

Collect:

- Language/runtime mix: C, C++, Objective-C, Swift, Rust unsafe/FFI, kernel code, JNI, plugins, custom runtimes, or mixed native boundaries.
- Build and test surfaces: sanitizer support, fuzz targets, unit/integration tests, allocator configuration, debug symbols, assertions, CI jobs, and platform constraints.
- Production roots and exclusions: source roots, libraries, daemons, CLIs, extensions, generated code, vendored dependencies, tests, examples, and fixtures.
- Allocation and release APIs: `malloc/free`, `new/delete`, custom allocators, arenas, pools, object caches, reference counting, smart pointers, ownership wrappers, `Drop`, `deinit`, close/destroy APIs, and object invalidators.
- Use sinks: pointer dereferences, method calls, virtual dispatch, callback invocation, iterator/reference use, container element access, type casts, memcpy/string operations, free/release/drop of possibly stale pointers, and FFI boundary calls.
- Lifetime drivers: parsers, decoders, network/file inputs, lifecycle events, cancellation, error paths, shutdown/unload, plugin detach, object eviction, cache invalidation, timers, signals, callbacks, async completions, and cross-thread handoff.
- History: prior UAFs, double frees, refcount fixes, lifetime comments, fuzz bugs, sanitizer suppressions, crash reports, regression tests, and allocator hardening changes.

Ledger requirement:

- Seed `lifetime-symbols` with in-scope production symbols that allocate, release, borrow, retain, dereference, store pointers, invalidate objects, cross threads, or participate in callbacks.
- Seed `lifetime-objects` with object/resource types whose lifetime matters: heap objects, handles, buffers, AST nodes, sessions, requests, channels, tasks, iterators, arenas, cache entries, plugin objects, and FFI-owned values.
- Create empty `ownership-flows`, `uaf-candidates`, and `uaf-variants` ledgers so later phases have an active queue.
- Start new ledger items as `untouched` unless real review has already happened.

Exit gate:

- Production scope, runtime constraints, sanitizer/fuzzer feasibility, lifetime-critical APIs, and object families are mapped.
- Required ledgers exist and are seeded enough to drive modeling.
- Missing build, symbols, history, platform hardware, or authorization is recorded as blockers.

## Phase 2: Lifetime Modeling

Goal: turn recon into explicit ownership, invalidation, and attacker-influence models.

Model:

- For each high-risk object: creator, owner, borrower, transfer rules, refcount rules, weak-reference rules, invalidation event, destructor/free path, and valid post-release states.
- Sources that can influence lifetime order: malformed input, request sequence, concurrent call, cancellation, timeout, shutdown, repeated close, duplicate callback, plugin unload, eviction, partial parse, exception, or error cleanup.
- Sinks that use possibly stale state: deref, method call, virtual dispatch, callback, iterator/reference access, type confusion after reuse, logging, metrics, finalizers, and double release.
- Invariants: "owner outlives borrower", "callback is removed before destroy", "refcount cannot hit zero while queued", "iterator is not used after mutation", "arena outlives all nodes", "FFI caller does not retain borrowed pointer", "lock protects refcount and object state".
- Concurrency and async boundaries: work queues, event loops, futures, cancellation tokens, signals, timers, RCU/hazard pointers, lock order, atomic refcounts, and cross-thread destruction.
- Variant dimensions: sibling object type, alternate owner, alternate error path, alternate callback, alternate release branch, platform-specific code, backport, duplicated helper, or same object used through a different API.

Ledger requirement:

- Update `lifetime-objects` with ownership rules, invalidators, uses, sources, sinks, and invariants.
- Add `ownership-flows` for each auditable acquire/borrow/transfer/release/use path, including cross-thread and callback paths.
- Prioritize `lifetime-symbols` and `lifetime-objects` by attacker influence, sink severity, history, concurrency, custom allocator behavior, and reference count complexity.

Exit gate:

- High-risk object families have explicit lifetime models.
- Ownership-flow ledger items are concrete enough to audit as paths.
- UAF candidate generation criteria are clear before deep analysis begins.

## Phase 3: UAF Analysis

Goal: actively audit lifetime paths with static review, static tooling, sanitizer-backed execution, and fuzzing where useful.

Static analysis:

- Review all references for prioritized `lifetime-symbols`, `lifetime-objects`, and `ownership-flows`: callers, callees, assignments, container storage, callback registration, release paths, error paths, tests, and history.
- Run available static tooling: CodeQL UAF queries, custom CodeQL or Semgrep queries, compiler warnings, clang static analyzer, language linters, type-state checks, and targeted `rg` searches for release/use patterns.
- Trace path order: acquire -> alias/store/borrow -> invalidation/free/drop -> use. Record whether the path is attacker-controllable, reachable, guarded, or impossible.
- Inspect common UAF patterns: error cleanup then logging/use, early free with later goto cleanup, refcount decrement while queued, callback after destroy, weak pointer upgraded incorrectly, observer not deregistered, iterator invalidation, arena reset while nodes escape, custom allocator reuse, reentrancy during destructor, double close, race between close and use, and FFI borrowed pointer retained.

Dynamic analysis:

- Build with ASan where possible and keep symbolized stack traces for allocation, free, and use.
- Enable stack lifetime checks such as use-after-return/use-after-scope when supported and relevant.
- Use HWASan, MTE, MemTagSanitizer, KASAN, or platform memory tagging when ASan is impractical or the platform makes tagged memory especially useful.
- Use TSan or stress scheduling when the suspected UAF requires races or async ordering.
- Fuzz source-driven lifetime surfaces with libFuzzer, AFL++, OSS-Fuzz style harnesses, or project-native fuzzers. Seed corpora with valid and invalid inputs, lifecycle sequences, cancellation events, and regression cases.
- Minimize and de-duplicate crashes. Confirm that the observed crash is the suspected UAF path rather than an unrelated memory bug.

Ledger states:

- `untouched`: The item has not been meaningfully reviewed.
- `partial`: Some analysis exists, but references, lifetime paths, sources, sinks, static leads, dynamic evidence, or proof obligations remain.
- `complete`: The item has reviewed relevant references and lifetime paths, has a disposition, and records evidence or residual risk.

Exit gate:

- High-priority ledger items are `partial` or `complete` with static and/or dynamic evidence.
- Viable UAF candidates are in `uaf-candidates` with affected object, source, invalidator, stale use, confidence, and proof plan.
- Rejected paths include enough negative evidence to avoid repeating the same work.

## Phase 4: Variant Audit

Goal: convert each credible UAF candidate into a systematic search for sibling bugs and incomplete fixes.

For each `uaf-candidates` item:

- Identify the root lifetime invariant that failed or might fail.
- Generate `uaf-variants` across sibling objects, duplicated helpers, alternate owners, alternate release paths, alternate callbacks, branch/version differences, platform-specific code, custom allocator modes, and FFI boundaries.
- Audit each variant with references, sources, sinks, guards, tests, and history.
- Store disposition in notes or metadata: rejected, duplicate, blocked, plausible primitive, confirmed primitive, chain candidate, needs dynamic proof, or static-only proof.
- Promote promising variants into `primitive` or `chain` records only after the lifetime path and affected boundary are clear.

Exit gate:

- Candidate-derived variant space is represented in `uaf-variants`.
- High-priority variants have disposition, evidence, and next action or closure rationale.
- No promising variant remains only as prose.

## Phase 5: UAF Proofing

Goal: prove the lifetime bug deeply, reproducibly, and with side effects contained.

For primitives:

- Prefer static proof packets when a UAF path is clear but full execution is uncontrolled, unavailable, or impractical: source trace, allocation/free/use path, reachability, guards, attacker influence, negative evidence, and residual assumptions.
- When executable proof is feasible, use sanitizer-backed unit tests, regression tests, fuzz harnesses, minimized repro inputs, or small drivers that demonstrate the invalid lifetime access.
- Preserve symbolized ASan/HWASan/MTE/KASAN/GWP-ASan logs, minimized inputs, exact build flags, runtime environment, and false-positive checks.

For chains:

- Build controlled end-to-end PoVs inside authorization. Demonstrate security impact at the workflow's permitted level, such as process crash, invariant violation, denied-service behavior, controlled memory reuse, attacker-influenced stale access, or controlled test assertion.
- Include setup, target version, build flags, input, command, expected output, cleanup, and how the fixed or guarded behavior differs.
- If heap shaping, allocator behavior, post-crash state, or reliability work is needed to understand impact, keep it in a disposable lab target and record the proof boundary. Do not apply those steps to host systems, production services, real accounts, or shared environments without explicit approval.

Exit gate:

- Primitive or chain claims have proof artifacts, static proof packets, or clearly marked limitations.
- Proof actions that may affect host systems, production services, real accounts, shared environments, persistent state, or real users have explicit approval recorded.
- Ledgers are updated with final states, evidence links, rejected variants, blocked items, and unresolved risk.
- Handoff names the next workflow if deeper general source audit, patch diffing, or remediation review is needed.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available. Default ledgers:

- `lifetime-symbols`: production symbols participating in allocation, release, borrow, dereference, invalidation, callbacks, async, refcounting, or FFI lifetime behavior.
- `lifetime-objects`: object, resource, buffer, handle, arena, cache entry, task, session, or FFI value families.
- `ownership-flows`: acquire/borrow/transfer/store/invalidate/free/drop/use paths.
- `uaf-candidates`: active UAF hypotheses with source, invalidator, stale use, affected object, confidence, and proof plan.
- `uaf-variants`: sibling or incomplete-fix hypotheses derived from candidates, history, object families, and ownership patterns.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful fields:

- File, symbol, type, component, allocator, owner, borrower, invalidator, release path, use sink, callback, thread, lock, refcount, source, sink, guard, test, history note, sanitizer evidence, static query evidence, disposition, proof plan, and blockers.

When MCP tools are unavailable, maintain equivalent ledgers under `tmp/cyberflow/<case-id>/`.

## Handoff Shape

When pausing or handing off, include:

- Source scope, language/runtime mix, build and sanitizer feasibility, and excluded code.
- Lifetime model summary for high-risk object families and ownership flows.
- Ledger counts by state for `lifetime-symbols`, `lifetime-objects`, `ownership-flows`, `uaf-candidates`, and `uaf-variants`.
- Top UAF candidates, strongest evidence, rejected paths with negative evidence, and blocked proof obligations.
- Sanitizer/fuzzer/static-analysis commands already run, artifact paths, minimized repro inputs, and exact next actions.
