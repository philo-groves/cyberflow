# Cyberflow

A lightweight cyber research workflow plugin for Codex TAC members.

Cyberflow provides:

- A compact `cyberflow` skill for authorized research planning.
- Per-workflow guidance under `skills/cyberflow/references/workflows/`.
- A reusable six-tool MCP server for workflow selection, flow creation, phase updates, records, ledgers, and reports.

The default workflow is the general four-phase flow: recon, modeling, analysis, and proofing. Source workflows add ledgers for production symbols, UAF lifetime symbols and objects, ownership flows, OOB bounds symbols, buffer objects, range flows, patch commits, public disclosures, problematic modules, candidates, and active bug variants. Binary workflows add ledgers for target binaries, decompiled units, major systems, symbol renames, binary pairs, changed functions, and binary variant hunting. Dynamic workflows let agents define custom phases and optional ledgers when the named workflows do not fit.
