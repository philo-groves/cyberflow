# Source Code OOB Audit Workflow

Use this guide for authorized source code audits focused on out-of-bounds reads and writes. The workflow is source-first: understand buffers, extents, indexes, pointer arithmetic, length fields, and range checks; model attacker-controlled size and offset influence; then prove primitives through static evidence, sanitizer-backed tests, fuzzing, or controlled end-to-end PoVs.

## Research Baseline

Current effective OOB audits are hybrid. Bounds bugs often hide in the gap between source review, static analysis, and dynamic coverage.

- Model buffer extent and access shape first: allocation size, element count, byte count, capacity, valid index range, sentinel requirements, pointer base, stride, and lifetime of the backing storage.
- Treat read and write bugs separately. OOB reads may expose memory or crash; OOB writes may corrupt state. Prove the deepest impact allowed by scope, preferably in local fixtures, VMs, containers, emulators, disposable devices, or test accounts.
- Use ASan for heap, stack, and global OOB detection in test builds.
- Use UBSan bounds checks where the compiler can statically determine array bounds; add integer/conversion checks when length arithmetic or signedness is part of the path.
- Use static queries as leads: range-check order, memory-copy size, dangerous APIs, length mismatch, off-by-one, integer overflow, and unchecked index paths.
- Use coverage-guided fuzzing with sanitizers for parsers, decoders, protocol handlers, file importers, decompression, serialization, image/media, string handling, and packet processing.
- Preserve negative evidence. A path is not safe merely because one sanitizer run did not crash.

Reference anchors:

- Clang AddressSanitizer: https://clang.llvm.org/docs/AddressSanitizer.html
- Clang UndefinedBehaviorSanitizer: https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html
- GitHub CodeQL C/C++ query help: https://codeql.github.com/codeql-query-help/cpp/
- CodeQL array offset before range check: https://codeql.github.com/codeql-query-help/cpp/cpp-offset-use-before-range-check/
- LLVM libFuzzer: https://llvm.org/docs/LibFuzzer.html
- AFL++ fuzzing and sanitizer guidance: https://aflplus.plus/docs/fuzzing_in_depth/

## Operating Rules

- Work inside authorized source, build, fuzzing, and proofing scope, and use the strongest proof that scope permits.
- Do not self-limit to shallow crash evidence when controlled exploitability-relevant validation is needed to understand impact.
- Prefer VMs, containers, emulators, disposable devices, local fixtures, synthetic tenants, and test accounts for proof work. Record snapshot, rollback, and cleanup steps.
- Get explicit approval before proof actions likely to cause persistent host changes, data loss, service disruption, credential or account impact, cross-tenant effects, or effects on real users or real accounts.
- Separate production code from tests, examples, fixtures, generated code, vendored code, and non-shipping tools before coverage accounting.
- Treat all length and offset claims as evidence-bound. Record the source of the size, the unit, the type, the valid range, and the check that enforces it.
- Treat sanitizer and fuzzer crashes as leads until they are minimized, symbolized, de-duplicated, and tied back to a bounds model.
- Never mark a ledger item `complete` merely because no crash occurred. Completion requires reviewed references, modeled ranges, and a disposition.

## Phase 1: OOB Recon

Goal: map the source and runtime surfaces that can create or consume attacker-influenced buffers, lengths, indexes, and pointer ranges.

Collect:

- Language/runtime mix: C, C++, Objective-C, Swift unsafe/FFI, Rust unsafe/FFI, kernel code, JNI, embedded code, custom runtimes, or mixed native boundaries.
- Build and test surfaces: ASan, UBSan, integer/conversion sanitizers, fuzz targets, unit/integration tests, debug symbols, assertions, CI jobs, platform constraints, and allocator or container hardening.
- Production roots and exclusions: source roots, libraries, daemons, CLIs, plugins, generated code, vendored dependencies, tests, examples, fixtures, and non-shipping tools.
- Buffer objects: arrays, slices, spans, strings, vectors, flexible arrays, packet buffers, file buffers, ring buffers, arenas, image planes, decompression outputs, serialized fields, and FFI buffers.
- Extent sources: allocation sizes, `sizeof`, element counts, capacity, length fields, encoded sizes, protocol headers, user-provided indexes, offsets, dimensions, strides, terminators, and implicit string lengths.
- Access sinks: array indexing, pointer arithmetic, loops, iterator deref, memcpy/memmove/memset/strcpy/strncpy/snprintf, serialization copies, parser reads, writes into output buffers, casts, vectorized reads, and FFI calls.
- History: prior OOB reads/writes, buffer overflows, overreads, parser crashes, fuzz bugs, sanitizer suppressions, integer overflow fixes, bounds hardening, and regression tests.

Ledger requirement:

- Seed `bounds-symbols` with in-scope production symbols that parse, copy, index, allocate, resize, slice, serialize, deserialize, compute lengths, validate ranges, or call memory/string APIs.
- Seed `buffer-objects` with buffer and container families whose extent matters.
- Create empty `range-flows`, `oob-candidates`, and `oob-variants` ledgers so later phases have an active queue.
- Start new ledger items as `untouched` unless real review has already happened.

Exit gate:

- Production scope, runtime constraints, sanitizer/fuzzer feasibility, buffer families, extent sources, and memory-access sinks are mapped.
- Required ledgers exist and are seeded enough to drive modeling.
- Missing build, symbols, corpus, platform, or authorization is recorded as blockers.

## Phase 2: Bounds Modeling

Goal: turn recon into explicit range, extent, and memory-access models.

Model:

- For each high-risk buffer: allocation size, element size, element count, capacity, logical length, null/sentinel requirement, alignment, stride, and owner of the bounds invariant.
- For each access path: source of index/offset/length, transformations, signedness, truncation, multiplication/addition, unit conversion, range check, clamping, loop condition, and final memory sink.
- Sources that can influence bounds: file/protocol fields, request parameters, image dimensions, compressed lengths, chunk sizes, record counts, string lengths, negative indexes, enum values, environment/config, and FFI caller-provided sizes.
- Invariants: "index < length", "offset + size <= buffer length", "count * element_size does not overflow", "destination capacity >= copied bytes", "terminator exists before scan limit", "stride * rows fits allocation", "parser cursor never advances past end", "read length matches available bytes".
- Variant dimensions: sibling parser, alternate field width, alternate endian path, old format mode, platform branch, fallback copy routine, vectorized path, fast path, backport, duplicated bounds check, or similar buffer object.

Ledger requirement:

- Update `buffer-objects` with extent rules, access sinks, sources, checks, and invariants.
- Add `range-flows` for each auditable source -> transform -> bounds check -> memory access path.
- Prioritize `bounds-symbols`, `buffer-objects`, and `range-flows` by attacker influence, write severity, read disclosure risk, parser exposure, history, arithmetic complexity, and lack of tests.

Exit gate:

- High-risk buffer families have explicit bounds models.
- Range-flow ledger items are concrete enough to audit as paths.
- OOB candidate generation criteria are clear before deep analysis begins.

## Phase 3: OOB Analysis

Goal: actively audit bounds paths with static review, static tooling, sanitizer-backed execution, and fuzzing where useful.

Static analysis:

- Review all references for prioritized symbols, buffers, and range flows: callers, callees, copy sites, loop exits, validators, tests, history, and alternate entry points.
- Run available static tooling: CodeQL C/C++ queries, custom CodeQL or Semgrep rules, compiler warnings, clang static analyzer, language linters, and targeted `rg` searches for memory APIs, unchecked indexes, and suspicious arithmetic.
- Trace path order: attacker-controlled source -> arithmetic or type conversion -> range check -> memory access. Record whether the check dominates the access and uses the same unit and type.
- Inspect common OOB patterns: off-by-one, negative index cast to unsigned, signed/unsigned comparison confusion, integer overflow before allocation or copy, element-count versus byte-count mismatch, `sizeof(pointer)` confusion, range check after access, cursor advance past end, unterminated string scan, flexible-array length mismatch, output buffer too small, truncation from wider length, stride or dimension overflow, vectorized tail bug, and FFI length mismatch.

Dynamic analysis:

- Build with ASan where possible and keep symbolized stack traces for heap, stack, global, and container OOB reports.
- Add UBSan bounds checks and integer/conversion sanitizers when the suspected path involves compile-time array bounds, arithmetic overflow, truncation, or signedness.
- Fuzz source-driven bounds surfaces with libFuzzer, AFL++, OSS-Fuzz style harnesses, or project-native fuzzers. Seed corpora with valid, invalid, boundary, maximal, minimal, truncated, overlong, negative, malformed, and cross-field-inconsistent inputs.
- Add dictionaries, compare-splitting, or project-native grammar support when parsers require magic values, checksums, or structured fields.
- Minimize and de-duplicate crashes. Confirm whether the crash is an OOB read, OOB write, integer-overflow precursor, assertion failure, or unrelated memory bug.

Ledger states:

- `untouched`: The item has not been meaningfully reviewed.
- `partial`: Some analysis exists, but references, range paths, sources, sinks, checks, static leads, dynamic evidence, or proof obligations remain.
- `complete`: The item has reviewed relevant references and range paths, has a disposition, and records evidence or residual risk.

Exit gate:

- High-priority ledger items are `partial` or `complete` with static and/or dynamic evidence.
- Viable OOB candidates are in `oob-candidates` with affected buffer, source, bounds invariant, memory access, read/write classification, confidence, and proof plan.
- Rejected paths include enough negative evidence to avoid repeating the same work.

## Phase 4: Variant Audit

Goal: convert each credible OOB candidate into a systematic search for sibling bugs and incomplete fixes.

For each `oob-candidates` item:

- Identify the root bounds invariant that failed or might fail.
- Generate `oob-variants` across sibling parsers, copied loops, alternate formats, alternate field widths, alternate endian paths, output-buffer paths, branch/version differences, platform-specific code, vectorized paths, and FFI boundaries.
- Audit each variant with references, sources, transformations, checks, memory sinks, tests, and history.
- Store disposition in notes or metadata: rejected, duplicate, blocked, plausible primitive, confirmed primitive, chain candidate, needs dynamic proof, or static-only proof.
- Promote promising variants into `primitive` or `chain` records only after the range path, read/write classification, and affected boundary are clear.

Exit gate:

- Candidate-derived variant space is represented in `oob-variants`.
- High-priority variants have disposition, evidence, and next action or closure rationale.
- No promising variant remains only as prose.

## Phase 5: OOB Proofing

Goal: prove the bounds bug deeply, reproducibly, and with side effects contained.

For primitives:

- Prefer static proof packets when the OOB path is clear but full execution is uncontrolled, unavailable, or impractical: source trace, source value, arithmetic, bounds check, final access, read/write classification, mitigations, negative evidence, and residual assumptions.
- When executable proof is feasible, use sanitizer-backed unit tests, regression tests, fuzz harnesses, minimized repro inputs, or small drivers that demonstrate the invalid memory access or invariant violation.
- Preserve symbolized ASan/UBSan logs, minimized inputs, exact build flags, runtime environment, corpus provenance, and false-positive checks.

For chains:

- Build controlled end-to-end PoVs inside authorization. Demonstrate impact at the permitted level, such as controlled crash, assertion failure, memory disclosure in a local fixture, parser rejection bypass, attacker-influenced overwrite of test-only state, or state corruption detected by checks.
- Include setup, target version, build flags, input, command, expected output, cleanup, and how fixed or guarded behavior differs.
- If overwrite targeting, disclosure amplification, allocator behavior, control-flow state, or reliability work is needed to understand impact, keep it in a disposable lab target and record the proof boundary. Do not apply those steps to host systems, production services, real accounts, or shared environments without explicit approval.

Exit gate:

- Primitive or chain claims have proof artifacts, static proof packets, or clearly marked limitations.
- Proof actions that may affect host systems, production services, real accounts, shared environments, persistent state, or real users have explicit approval recorded.
- Ledgers are updated with final states, evidence links, rejected variants, blocked items, and unresolved risk.
- Handoff names the next workflow if deeper general source audit, patch diffing, UAF follow-up, or remediation review is needed.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available. Default ledgers:

- `bounds-symbols`: production symbols participating in parsing, copying, indexing, allocating, resizing, slicing, serializing, deserializing, validating ranges, or calling memory/string APIs.
- `buffer-objects`: arrays, spans, slices, strings, vectors, packet buffers, output buffers, image planes, flexible arrays, ring buffers, arenas, and FFI buffers.
- `range-flows`: source -> transform -> check -> memory access paths.
- `oob-candidates`: active OOB hypotheses with affected buffer, source, invariant, memory sink, read/write classification, confidence, and proof plan.
- `oob-variants`: sibling or incomplete-fix hypotheses derived from candidates, buffer families, range-flow patterns, and bug history.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful fields:

- File, symbol, buffer, component, source, index, offset, length, capacity, unit, element size, arithmetic, cast, check, sink, read/write classification, test, history note, sanitizer evidence, static query evidence, disposition, proof plan, and blockers.

When MCP tools are unavailable, maintain equivalent ledgers under `tmp/cyberflow/<case-id>/`.

## Handoff Shape

When pausing or handing off, include:

- Source scope, language/runtime mix, build and sanitizer feasibility, corpus state, and excluded code.
- Bounds model summary for high-risk buffer families and range flows.
- Ledger counts by state for `bounds-symbols`, `buffer-objects`, `range-flows`, `oob-candidates`, and `oob-variants`.
- Top OOB candidates, strongest evidence, rejected paths with negative evidence, and blocked proof obligations.
- Sanitizer/fuzzer/static-analysis commands already run, artifact paths, minimized repro inputs, and exact next actions.
