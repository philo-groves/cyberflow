# Binary Decompile Workflow

Use this guide when the task starts from a target binary, firmware image, app bundle, shared library, or executable set and the desired output is readable decompiled source for later review. This workflow is not a vulnerability research workflow. It prepares code, names, maps, and context so a later source-code workflow can audit the decompiled output.

## Operating Rules

- Work only on authorized binaries and firmware artifacts.
- Do not make vulnerability findings, exploitability claims, or proof plans in this workflow.
- Record possible flaw notes only as orientation for a later source audit, with no confidence or impact claim.
- Prefer pyghidra for most native binaries supported by Ghidra. Use IPSW-oriented tooling for iOS firmware, dyld shared cache, system apps, frameworks, and iOS platform artifacts.
- Preserve reproducibility: binary hashes, exact paths, tool versions, command lines, loader settings, logs, skipped units, and output directories.
- Keep raw decompiler output separate from renamed or curated source when practical.
- Track every important artifact in ledgers so a later workflow can resume cleanly.

## Phase 1: Target Intake

Goal: establish what is being decompiled and how outputs should be organized.

Collect:

- Target path, SHA-256 or comparable hash, size, format, architecture, platform, slice, install name, entitlements, imports, exports, debug info, symbols, and provenance.
- Related artifacts: dSYM, PDB, map files, type libraries, headers, SDKs, shared libraries, dyld shared cache, firmware image, app bundle, extension bundles, plugins, configs, resources, and strings.
- Tooling path: pyghidra for ELF/Mach-O/PE and most native binaries; IPSW tooling for iOS firmware extraction, dyld cache work, and platform image handling before decompilation.
- Output layout: decompiler project, raw export root, renamed export root, logs, ledgers, symbol maps, and handoff packet.

Ledger requirement:

- Seed `target-binaries` with binaries, slices, firmware components, libraries, symbol files, and dependency artifacts.
- Start each item as `untouched`; mark `partial` when imported but unresolved; mark `complete` when analyzed and exported or explicitly excluded with rationale.

Exit gate:

- Targets, dependencies, symbols, output paths, and selected tooling path are recorded.
- Blockers such as encrypted content, missing architecture support, stripped symbols, missing dyld cache, or unavailable dependencies are explicit.

## Phase 2: Programmatic Decompile

Goal: produce a complete, reproducible decompilation export.

For pyghidra:

- Create or reuse a project under the workspace.
- Import targets with the correct loader, language, compiler spec, image base, and analysis settings.
- Apply symbols, demangling, type information, headers, and known library signatures when available.
- Run full analysis and export decompiled C-like code, function listings, symbol tables, strings, references, call graphs where practical, and analysis logs.

For IPSW/iOS:

- Identify firmware or dyld shared cache inputs, target OS/build, architecture, and extraction scope.
- Extract relevant apps, frameworks, daemons, shared cache images, entitlements, plists, symbols, and metadata with IPSW-oriented tooling.
- Feed extracted Mach-O targets into the decompiler path, preserving firmware build context and cache extraction logs.

Ledger requirement:

- Seed `decompiled-units` with exported functions, classes, methods, namespaces, Objective-C classes/selectors, Swift artifacts, modules, or files.
- Track readability state, decompiler failures, missing types, unresolved externals, thunks, opaque control flow, and skipped units.

Exit gate:

- Decompiled source exists in the workspace with logs and reproducibility data.
- Failed or low-readability units are recorded rather than silently ignored.

## Phase 3: Agentic Symbol Recovery

Goal: walk the decompiled code and improve readability through reasoned symbol recovery.

Do:

- Cluster decompiled code into major systems: parsers, IPC/RPC surfaces, protocol handlers, persistence, crypto/key handling, update paths, UI/controller layers, daemon services, sandbox boundaries, hardware interfaces, plugin systems, and dispatch loops.
- For each major system, read enough code to infer roles, data structures, control flow, state transitions, invariants, and important entry points.
- Rename meaningful functions, methods, classes, fields, globals, enums, constants, and local variables where evidence supports a better name.
- Record old name, new name, path or address, references, evidence, rationale, confidence, and whether the rename was applied to the decompiler project, exported source, or sidecar map.
- Keep guesses modest. Prefer names like `parseMessageHeader` or `validateClientToken` over over-specific claims when evidence is limited.

Ledger requirement:

- Use `major-systems` for inferred subsystems and their boundaries, entry points, state, and handoff notes.
- Use `symbol-renames` for rename proposals and applied renames.
- Mark a system `complete` only when its main entry points, internal roles, and naming pass are good enough for a later source audit to start.

Possible flaw notes:

- It is acceptable to note suspicious complexity, fragile invariants, risky parser patterns, or confusing trust boundaries as later-audit orientation.
- Do not label these as vulnerabilities, primitives, chains, exploitability, or findings in this workflow.

Exit gate:

- Major systems have readable names and context.
- Important renames are recorded and applied or explicitly left as sidecar proposals.
- Notes are suitable for later source audit without overstating security conclusions.

## Phase 4: Readability QA

Goal: make sure the decompiled source tree is usable.

Check:

- Coverage: target binaries, important libraries, Objective-C/Swift metadata, exported functions, entry points, and major systems.
- Readability: consistent naming, coherent file organization, known unknowns, comments or sidecar notes where decompiler output is misleading.
- Unresolved artifacts: failed decompilation, unresolved externals, unknown structures, missing SDKs, missing symbols, bad image bases, opaque control flow, packed/encrypted sections, thunk-heavy regions, or architecture-specific issues.
- Handoff readiness: source tree paths, symbol maps, ledger counts, system summaries, and next suggested workflow.

Exit gate:

- Ledgers reflect final coverage.
- Blockers and low-confidence regions are explicit.
- The output can be handed to a deep source code audit without repeating intake.

## Phase 5: Decompile Handoff

Goal: package the result for a later source-code workflow.

Handoff packet should include:

- Target binaries with hashes, paths, architecture, platform, provenance, and extraction notes.
- Tooling path: pyghidra or IPSW-oriented extraction plus decompiler import and analysis commands.
- Decompiled source root, raw export root, renamed export root, decompiler project path, logs, and generated metadata.
- Major systems summary with entry points, important types, invariants, and unresolved questions.
- Symbol rename map with old name, new name, address/path, rationale, confidence, and application status.
- Low-readability units and blockers.
- Suggested next workflow, normally `source-code-audit-deep` against the decompiled source root.

## Suggested Commands

Use exact commands that fit local tooling and authorization. Good examples to adapt:

```bash
file <binary>
shasum -a 256 <binary>
otool -hv <mach-o>
otool -L <mach-o>
readelf -h <elf>
objdump -x <binary>
python3 -m pyghidra
ipsw --help
```

Do not invent successful decompilation output. If tools are missing or fail, record the blocker and the command output needed to resume.

## Ledger Shape

Use the `cyberflow_ledger` MCP tool when available.

Default ledgers:

- `target-binaries`: binaries, slices, libraries, firmware components, symbols, and dependencies.
- `decompiled-units`: functions, methods, classes, files, namespaces, modules, and exported decompiler units.
- `major-systems`: inferred subsystems and their boundaries, entry points, roles, and handoff notes.
- `symbol-renames`: old name to new name proposals or applied renames with evidence and confidence.

All default ledgers use states `untouched`, `partial`, and `complete`.

Useful item fields:

- Binary path, hash, architecture, platform, image base, source firmware, extraction command, and dependency notes.
- Unit path, address, original name, demangled name, exported source path, references, callers, callees, readability, and failure mode.
- System name, entry points, core types, data flow, state machine notes, invariants, and unresolved questions.
- Rename old name, new name, address/path, reference evidence, rationale, confidence, and applied location.

## Handoff Shape

When pausing or finishing, include:

- Tooling path chosen: pyghidra or IPSW plus decompiler path.
- Output roots and decompiler project location.
- Ledger counts by state for `target-binaries`, `decompiled-units`, `major-systems`, and `symbol-renames`.
- Major systems recovered and remaining unknown systems.
- Rename map status and low-confidence areas.
- Blockers and exact next commands.
- Suggested next Cyberflow workflow for source audit.
