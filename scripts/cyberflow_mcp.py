#!/usr/bin/env python3
"""Revision-safe MCP server for Cyberflow v2 workflow tracking."""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha1
from pathlib import Path
from typing import Any, Callable, Iterator

import fcntl


PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SERVER_VERSION = "0.2.0"
CATALOG_FILE = PLUGIN_ROOT / os.environ.get("CYBERFLOW_WORKFLOWS_FILE", "references/workflows.json")
DEFAULT_STORAGE_DIR = "tmp/cyberflow"
FLOW_SCHEMA = "cyberflow.flow.v2"
LEGACY_FLOW_SCHEMAS = {"cyberflow.flow.v1"}
PHASE_STATUSES = {"pending", "in_progress", "complete", "blocked", "skipped"}
GATE_STATUSES = {"pending", "satisfied", "waived", "blocked"}
CONFIDENCE_VALUES = {"low", "medium", "high"}
LEDGER_STATES = {"untouched", "partial", "complete"}
KNOWN_RECORD_KINDS = {
    "scope",
    "architecture",
    "threat_model",
    "hypothesis",
    "primitive",
    "chain",
    "evidence",
    "pov",
    "decision",
    "blocker",
    "question",
    "note",
    "memory_ref",
}


class ToolFailure(Exception):
    """Expected tool error that should be returned to the MCP client."""


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def slugify(value: str, *, fallback: str = "flow") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    slug = re.sub(r"-+", "-", slug)
    return (slug or fallback)[:72]


def stable_identifier(prefix: str, value: str, *, length: int = 48) -> str:
    normalized = value.strip()
    digest = sha1(normalized.encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{slugify(normalized, fallback=prefix)[:length]}-{digest}"


def parse_expected_revision(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ToolFailure("expected_revision must be a positive integer")
    return value


def listify(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    return [str(value).strip()] if str(value).strip() else []


def read_catalog() -> dict[str, Any]:
    try:
        payload = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ToolFailure(f"Workflow catalog not found: {CATALOG_FILE}") from exc
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"Workflow catalog is invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("workflows"), list):
        raise ToolFailure("Workflow catalog must contain a workflows list")
    return payload


def find_workflow(catalog: dict[str, Any], workflow_id: Any = None) -> dict[str, Any]:
    raw_id = workflow_id or catalog.get("default_workflow") or "general"
    target = str(raw_id).strip().lower()
    for workflow in catalog["workflows"]:
        if not isinstance(workflow, dict):
            continue
        names = [workflow.get("id"), workflow.get("name"), *workflow.get("aliases", [])]
        if any(str(name).strip().lower() == target for name in names if name):
            return workflow
    raise ToolFailure(f"Workflow not found: {raw_id}")


def default_workflow(catalog: dict[str, Any]) -> dict[str, Any]:
    return find_workflow(catalog, catalog.get("default_workflow") or "general")


def phases_for(catalog: dict[str, Any], workflow: dict[str, Any]) -> list[dict[str, Any]]:
    phases = workflow.get("phases")
    if isinstance(phases, list) and phases:
        return phases
    default_phases = default_workflow(catalog).get("phases")
    if isinstance(default_phases, list) and default_phases:
        return default_phases
    raise ToolFailure(f"Workflow has no phases: {workflow.get('id')}")


def workflow_summary(workflow: dict[str, Any]) -> dict[str, Any]:
    phases = workflow.get("phases") or []
    ledgers = workflow.get("ledgers") or []
    return {
        "id": workflow.get("id"),
        "name": workflow.get("name"),
        "status": workflow.get("status", "planned"),
        "purpose": workflow.get("purpose", ""),
        "guide": workflow.get("guide"),
        "ledgers": [
            {
                "id": ledger.get("id"),
                "name": ledger.get("name"),
                "item_type": ledger.get("item_type"),
                "states": ledger.get("states"),
            }
            for ledger in ledgers
            if isinstance(ledger, dict)
        ],
        "phases": [
            {"id": phase.get("id"), "name": phase.get("name")}
            for phase in phases
            if isinstance(phase, dict)
        ],
    }


def read_guide(workflow: dict[str, Any]) -> dict[str, str] | None:
    raw_path = workflow.get("guide")
    if not raw_path:
        return None
    guide_path = (PLUGIN_ROOT / str(raw_path)).resolve()
    try:
        guide_path.relative_to(PLUGIN_ROOT)
    except ValueError as exc:
        raise ToolFailure(f"Workflow guide escapes plugin root: {raw_path}") from exc
    try:
        return {"path": str(guide_path), "markdown": guide_path.read_text(encoding="utf-8")}
    except FileNotFoundError as exc:
        raise ToolFailure(f"Workflow guide not found: {guide_path}") from exc


def resolve_workspace(args: dict[str, Any]) -> Path:
    raw = (
        args.get("workspace")
        or os.environ.get("CYBERFLOW_WORKSPACE")
        or os.environ.get("CODEX_WORKSPACE")
        or os.environ.get("WORKSPACE_ROOT")
        or os.getcwd()
    )
    return Path(str(raw)).expanduser().resolve()


def resolve_workspace_path(workspace: Path, raw_path: Any, default_relative: str) -> Path:
    path = Path(str(raw_path or default_relative)).expanduser()
    if not path.is_absolute():
        path = workspace / path
    resolved = path.resolve()
    try:
        resolved.relative_to(workspace)
    except ValueError as exc:
        raise ToolFailure(f"Path must stay inside workspace {workspace}: {resolved}") from exc
    return resolved


def resolve_flow_path(args: dict[str, Any]) -> tuple[Path, Path]:
    workspace = resolve_workspace(args)
    raw_flow_path = args.get("flow_path")
    if raw_flow_path:
        return workspace, resolve_workspace_path(workspace, raw_flow_path, DEFAULT_STORAGE_DIR)
    case_id = str(args.get("case_id", "")).strip()
    if not case_id:
        raise ToolFailure("Provide flow_path or case_id")
    case_id = slugify(case_id)
    storage_dir = resolve_workspace_path(workspace, args.get("storage_dir"), DEFAULT_STORAGE_DIR)
    return workspace, storage_dir / case_id / "flow.json"


def make_gate_item(phase_id: str, value: Any, index: int) -> dict[str, Any]:
    if isinstance(value, dict):
        text = str(value.get("text") or value.get("description") or "").strip()
        gate_id = str(value.get("id") or f"{phase_id}-gate-{index + 1:02d}").strip()
        status = str(value.get("status") or "pending").strip()
        rationale = str(value.get("rationale") or "").strip()
        evidence_refs = listify(value.get("evidence_refs"))
        decision_id = str(value.get("decision_id") or "").strip() or None
    else:
        text = str(value).strip()
        gate_id = f"{phase_id}-gate-{index + 1:02d}"
        status = "pending"
        rationale = ""
        evidence_refs = []
        decision_id = None
    if not text:
        raise ToolFailure(f"Gate item {gate_id} must have text")
    if not gate_id:
        raise ToolFailure("Gate item id must be non-empty")
    if status not in GATE_STATUSES:
        raise ToolFailure(f"Invalid gate status for {gate_id}: {status}")
    if status == "waived" and (not rationale or not decision_id):
        raise ToolFailure(f"Waived gate {gate_id} requires rationale and decision_id")
    return {
        "id": gate_id,
        "text": text,
        "status": status,
        "rationale": rationale,
        "evidence_refs": evidence_refs,
        "decision_id": decision_id,
        "updated_at": str(value.get("updated_at") or now_utc()) if isinstance(value, dict) else now_utc(),
    }


def make_phase_state(phase: dict[str, Any], status: str) -> dict[str, Any]:
    phase_id = str(phase.get("id") or "").strip()
    if not phase_id:
        raise ToolFailure("Phase id must be non-empty")
    raw_gates = phase.get("gate_items", phase.get("exit_gate", []))
    if not isinstance(raw_gates, list):
        raise ToolFailure(f"Phase gates must be an array: {phase_id}")
    return {
        "id": phase_id,
        "name": str(phase.get("name") or phase_id).strip(),
        "status": status,
        "goal": phase.get("goal", ""),
        "gate_items": [make_gate_item(phase_id, gate, index) for index, gate in enumerate(raw_gates)],
        "updates": [],
        "findings": [],
        "evidence": [],
        "blockers": [],
        "decisions": [],
        "next_actions": [],
    }


def phase_definitions(raw_phases: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_phases, list) or not raw_phases:
        raise ToolFailure("custom_phases must be a non-empty array")
    definitions: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_phase in raw_phases:
        if not isinstance(raw_phase, dict):
            raise ToolFailure("Each custom phase must be an object")
        phase_id = str(raw_phase.get("id") or slugify(str(raw_phase.get("name") or "phase"))).strip()
        if phase_id in seen:
            raise ToolFailure(f"Duplicate phase id: {phase_id}")
        seen.add(phase_id)
        definition = dict(raw_phase)
        definition["id"] = phase_id
        if "gate_items" in definition and "exit_gate" not in definition:
            definition["exit_gate"] = definition.pop("gate_items")
        definitions.append(definition)
    return definitions


def make_ledger_state(template: dict[str, Any]) -> dict[str, Any]:
    ledger_id = str(template.get("id") or "ledger").strip()
    states = listify(template.get("states")) or sorted(LEDGER_STATES)
    created_at = now_utc()
    return {
        "id": ledger_id,
        "name": str(template.get("name") or ledger_id).strip(),
        "item_type": str(template.get("item_type") or "item").strip(),
        "description": str(template.get("description") or "").strip(),
        "states": states,
        "items": {},
        "created_at": created_at,
        "updated_at": created_at,
    }


def phase_by_id(flow: dict[str, Any], phase_id: str) -> dict[str, Any]:
    for phase in flow.get("phases", []):
        if phase.get("id") == phase_id:
            return phase
    raise ToolFailure(f"Phase not found in flow: {phase_id}")


def record_by_id(flow: dict[str, Any], record_id: str) -> dict[str, Any]:
    for record in flow.get("records", []):
        if isinstance(record, dict) and record.get("id") == record_id:
            return record
    raise ToolFailure(f"Record not found in flow: {record_id}")


def set_current_phase(flow: dict[str, Any], phase_id: str) -> None:
    target = phase_by_id(flow, phase_id)
    for phase in flow.get("phases", []):
        if not isinstance(phase, dict) or phase is target:
            continue
        if phase.get("status") == "in_progress":
            phase["status"] = "pending"
    target["status"] = "in_progress"
    flow["current_phase"] = phase_id


def ensure_phase_invariants(flow: dict[str, Any]) -> None:
    phases = flow.get("phases", [])
    if not isinstance(phases, list) or not phases:
        raise ToolFailure("Flow must contain at least one phase")
    phase_ids: set[str] = set()
    in_progress: list[str] = []
    for phase in phases:
        if not isinstance(phase, dict):
            raise ToolFailure("Flow phases must be objects")
        phase_id = str(phase.get("id") or "").strip()
        if not phase_id or phase_id in phase_ids:
            raise ToolFailure(f"Invalid or duplicate phase id: {phase_id}")
        phase_ids.add(phase_id)
        status = str(phase.get("status") or "pending")
        if status not in PHASE_STATUSES:
            raise ToolFailure(f"Invalid phase status for {phase_id}: {status}")
        if status == "in_progress":
            in_progress.append(phase_id)
        raw_gates = phase.get("gate_items", phase.get("exit_gate", []))
        if not isinstance(raw_gates, list):
            raise ToolFailure(f"Phase gate_items must be an array: {phase_id}")
        phase["gate_items"] = [
            make_gate_item(phase_id, gate, index) for index, gate in enumerate(raw_gates)
        ]
        phase.pop("exit_gate", None)
        if status == "complete" and phase_gate_failures(phase):
            raise ToolFailure(f"Complete phase has unresolved gate state: {phase_id}")
    if len(in_progress) > 1:
        raise ToolFailure(f"Only one phase may be in_progress: {', '.join(in_progress)}")
    current_phase = str(flow.get("current_phase") or "").strip()
    if current_phase not in phase_ids:
        raise ToolFailure(f"current_phase is not present in phases: {current_phase}")
    if in_progress and in_progress[0] != current_phase:
        raise ToolFailure(
            f"current_phase {current_phase} does not match in_progress phase {in_progress[0]}"
        )
    records = flow.get("records", [])
    if not isinstance(records, list):
        raise ToolFailure("Flow records must be an array")
    record_ids: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise ToolFailure("Flow records must be objects")
        record_id = str(record.get("id") or "").strip()
        if not record_id or record_id in record_ids:
            raise ToolFailure(f"Invalid or duplicate record id: {record_id}")
        record_ids.add(record_id)
        record_phase = record.get("phase_id")
        if record_phase and record_phase not in phase_ids:
            raise ToolFailure(f"Record {record_id} references unknown phase: {record_phase}")
    records_by_id = {record["id"]: record for record in records}
    for phase in phases:
        for gate in phase.get("gate_items", []):
            if gate.get("status") != "waived":
                continue
            decision = records_by_id.get(gate.get("decision_id"))
            if not decision or decision.get("kind") != "decision":
                raise ToolFailure(
                    f"Waived gate {gate.get('id')} must reference an existing decision record"
                )


def phase_gate_failures(phase: dict[str, Any]) -> list[str]:
    failures = [
        f"{gate.get('id')} is {gate.get('status')}"
        for gate in phase.get("gate_items", [])
        if gate.get("status") not in {"satisfied", "waived"}
    ]
    if phase.get("blockers"):
        failures.append(f"{len(phase['blockers'])} unresolved blocker(s)")
    return failures


def require_phase_gate(phase: dict[str, Any]) -> None:
    failures = phase_gate_failures(phase)
    if failures:
        raise ToolFailure(
            f"Phase gate is not ready for {phase.get('id')}: {'; '.join(failures)}"
        )


def append_items(target: dict[str, Any], key: str, values: Any) -> None:
    items = listify(values)
    if not items:
        return
    target.setdefault(key, [])
    target[key].extend(items)


def migrate_flow(flow: dict[str, Any]) -> dict[str, Any]:
    schema_name = flow.get("schema")
    if schema_name == FLOW_SCHEMA:
        migrated = dict(flow)
    elif schema_name in LEGACY_FLOW_SCHEMAS:
        migrated = dict(flow)
        migrated["schema"] = FLOW_SCHEMA
        migrated["revision"] = 1
        migrated_phases = []
        for raw_phase in flow.get("phases", []):
            if not isinstance(raw_phase, dict):
                continue
            phase = make_phase_state(raw_phase, str(raw_phase.get("status") or "pending"))
            for key in [
                "updates",
                "findings",
                "evidence",
                "blockers",
                "decisions",
                "next_actions",
                "notes",
            ]:
                if key in raw_phase:
                    phase[key] = raw_phase[key]
            if phase["status"] == "complete":
                if phase.get("blockers"):
                    phase["status"] = "blocked"
                else:
                    for gate in phase["gate_items"]:
                        gate["status"] = "satisfied"
                        gate["rationale"] = "Migrated from a completed v1 phase."
                        gate["updated_at"] = now_utc()
            migrated_phases.append(phase)
        migrated["phases"] = migrated_phases
    else:
        raise ToolFailure(f"Not a Cyberflow {FLOW_SCHEMA} file")

    if not isinstance(migrated.get("revision"), int) or migrated["revision"] < 1:
        migrated["revision"] = 1
    phases = migrated.get("phases")
    if not isinstance(phases, list) or not phases:
        raise ToolFailure("Flow must contain at least one phase")
    ensure_phase_invariants(migrated)
    return migrated


def load_flow(flow_path: Path) -> dict[str, Any]:
    try:
        flow = json.loads(flow_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ToolFailure(f"Flow file not found: {flow_path}") from exc
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"Flow file is invalid JSON: {exc}") from exc
    if not isinstance(flow, dict):
        raise ToolFailure(f"Not a Cyberflow {FLOW_SCHEMA} file: {flow_path}")
    try:
        return migrate_flow(flow)
    except ToolFailure as exc:
        raise ToolFailure(f"{exc}: {flow_path}") from exc


def ledger_by_id(flow: dict[str, Any], ledger_id: str, *, create: bool = False, item_type: str = "item") -> dict[str, Any]:
    ledgers = flow.setdefault("ledgers", {})
    if not isinstance(ledgers, dict):
        raise ToolFailure("Flow ledgers must be an object")
    if ledger_id not in ledgers:
        if not create:
            raise ToolFailure(f"Ledger not found: {ledger_id}")
        ledgers[ledger_id] = make_ledger_state(
            {
                "id": ledger_id,
                "name": ledger_id,
                "item_type": item_type,
                "states": sorted(LEDGER_STATES),
            }
        )
    ledger = ledgers[ledger_id]
    if not isinstance(ledger, dict):
        raise ToolFailure(f"Ledger must be an object: {ledger_id}")
    ledger.setdefault("id", ledger_id)
    ledger.setdefault("name", ledger_id)
    ledger.setdefault("item_type", item_type)
    ledger.setdefault("states", sorted(LEDGER_STATES))
    ledger.setdefault("items", {})
    if not isinstance(ledger["items"], dict):
        raise ToolFailure(f"Ledger items must be an object: {ledger_id}")
    return ledger


def atomic_write_text(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp_path = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temp_path = Path(raw_temp_path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise
    return path


@contextmanager
def flow_lock(flow_path: Path) -> Iterator[None]:
    flow_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = flow_path.with_suffix(".lock")
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def persist_flow(flow: dict[str, Any], flow_path: Path) -> dict[str, str]:
    flow["schema"] = FLOW_SCHEMA
    flow["updated_at"] = now_utc()
    markdown_path = flow_path.with_suffix(".md")
    json_text = json.dumps(flow, indent=2, sort_keys=True) + "\n"
    markdown_text = render_flow_markdown(flow)
    atomic_write_text(markdown_path, markdown_text)
    atomic_write_text(flow_path, json_text)
    return {"flow_json": str(flow_path), "flow_markdown": str(markdown_path)}


def create_flow(
    flow: dict[str, Any],
    flow_path: Path,
    *,
    overwrite: bool = False,
    expected_revision: int | None = None,
) -> dict[str, str]:
    with flow_lock(flow_path):
        if flow_path.exists():
            if not overwrite:
                raise ToolFailure(f"Flow already exists: {flow_path}")
            if expected_revision is None:
                raise ToolFailure("Overwriting a flow requires expected_revision")
            current = load_flow(flow_path)
            current_revision = int(current.get("revision", 1))
            if current_revision != expected_revision:
                raise ToolFailure(
                    f"Revision conflict: expected {expected_revision}, current {current_revision}"
                )
            flow["revision"] = current_revision + 1
        return persist_flow(flow, flow_path)


@contextmanager
def mutate_flow(flow_path: Path, expected_revision: int) -> Iterator[dict[str, Any]]:
    with flow_lock(flow_path):
        flow = load_flow(flow_path)
        current_revision = int(flow.get("revision", 1))
        if current_revision != expected_revision:
            raise ToolFailure(
                f"Revision conflict: expected {expected_revision}, current {current_revision}"
            )
        yield flow
        ensure_phase_invariants(flow)
        flow["revision"] = current_revision + 1
        persist_flow(flow, flow_path)


def render_list(label: str, values: list[Any]) -> list[str]:
    lines = [f"- {label}:"]
    if not values:
        lines.append("  - None recorded")
        return lines
    for value in values:
        lines.append(f"  - {value}")
    return lines


def render_flow_markdown(flow: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# Cyberflow: {flow.get('case_id')}",
        "",
        f"- Workflow: {flow.get('workflow_name')} (`{flow.get('workflow_id')}`)",
        f"- Revision: `{flow.get('revision', 1)}`",
        f"- Objective: {flow.get('objective', '')}",
        f"- Current phase: `{flow.get('current_phase')}`",
        f"- Created: {flow.get('created_at')}",
        f"- Updated: {flow.get('updated_at')}",
        "",
    ]
    lines.extend(render_list("Scope", flow.get("scope", [])))
    lines.extend(render_list("Constraints", flow.get("constraints", [])))
    if flow.get("authorization"):
        lines.append(f"- Authorization: {flow.get('authorization')}")
    lines.append("")
    lines.append("## Phases")
    for phase in flow.get("phases", []):
        lines.extend(
            [
                "",
                f"### {phase.get('name')} (`{phase.get('id')}`)",
                "",
                f"- Status: `{phase.get('status')}`",
                f"- Goal: {phase.get('goal', '')}",
                "",
                "Gate state:",
            ]
        )
        for gate in phase.get("gate_items", []):
            detail = gate.get("rationale") or ", ".join(gate.get("evidence_refs", []))
            suffix = f" - {detail}" if detail else ""
            lines.append(f"- `{gate.get('status')}` {gate.get('text')} (`{gate.get('id')}`){suffix}")
        for key, label in [
            ("findings", "Findings"),
            ("evidence", "Evidence"),
            ("blockers", "Blockers"),
            ("decisions", "Decisions"),
            ("next_actions", "Next actions"),
        ]:
            values = phase.get(key, [])
            if values:
                lines.append("")
                lines.append(f"{label}:")
                for value in values:
                    lines.append(f"- {value}")
        updates = phase.get("updates", [])
        if updates:
            lines.append("")
            lines.append("Updates:")
            for update in updates[-8:]:
                summary = update.get("summary") or update.get("status") or "Update"
                lines.append(f"- {update.get('at')}: {summary}")
    records = flow.get("records", [])
    if records:
        lines.extend(["", "## Records"])
        for record in records[-20:]:
            memory_ref = (
                f" -> Cybermem `{record.get('cybermem_node_id')}`"
                if record.get("cybermem_node_id")
                else ""
            )
            lines.append(
                f"- `{record.get('kind')}` {record.get('title')} "
                f"({record.get('phase_id') or 'flow'}): {record.get('summary', '')}{memory_ref}"
            )
    ledgers = flow.get("ledgers", {})
    if isinstance(ledgers, dict) and ledgers:
        lines.extend(["", "## Ledgers"])
        for ledger_id, ledger in ledgers.items():
            if not isinstance(ledger, dict):
                continue
            items = ledger.get("items", {})
            counts = ledger_counts(ledger)
            count_text = ", ".join(f"{state}: {count}" for state, count in counts.items())
            lines.extend(["", f"### {ledger.get('name', ledger_id)} (`{ledger_id}`)", "", f"- Item type: `{ledger.get('item_type', 'item')}`", f"- Counts: {count_text or 'none'}"])
            if isinstance(items, dict) and items:
                for item in sorted(items.values(), key=lambda value: (str(value.get("state", "")), str(value.get("name", ""))))[:25]:
                    lines.append(f"- `{item.get('state')}` {item.get('name')} - {item.get('summary', '')}")
    return "\n".join(lines).rstrip() + "\n"


def ledger_counts(ledger: dict[str, Any]) -> dict[str, int]:
    states = listify(ledger.get("states")) or sorted(LEDGER_STATES)
    counts = {state: 0 for state in states}
    items = ledger.get("items", {})
    if not isinstance(items, dict):
        return counts
    for item in items.values():
        state = str(item.get("state", "")).strip() if isinstance(item, dict) else ""
        counts[state] = counts.get(state, 0) + 1
    return counts


def ledger_report_lines(flow: dict[str, Any]) -> list[str]:
    ledgers = flow.get("ledgers", {})
    if not isinstance(ledgers, dict) or not ledgers:
        return ["- None recorded"]
    lines: list[str] = []
    for ledger_id, ledger in ledgers.items():
        if not isinstance(ledger, dict):
            continue
        counts = ledger_counts(ledger)
        count_text = ", ".join(f"{state}: {count}" for state, count in counts.items())
        lines.append(f"- `{ledger_id}` ({ledger.get('item_type', 'item')}): {count_text or 'none'}")
    return lines or ["- None recorded"]


def report_header(flow: dict[str, Any], report_type: str) -> list[str]:
    return [
        f"# Cyberflow {report_type.title()} Report: {flow.get('case_id')}",
        "",
        f"- Workflow: {flow.get('workflow_name')} (`{flow.get('workflow_id')}`)",
        f"- Revision: `{flow.get('revision', 1)}`",
        f"- Objective: {flow.get('objective', '')}",
        f"- Current phase: `{flow.get('current_phase')}`",
        f"- Updated: {flow.get('updated_at')}",
    ]


def all_blockers(flow: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    for phase in flow.get("phases", []):
        blockers.extend(str(item) for item in phase.get("blockers", []))
    return blockers


def render_status_report(flow: dict[str, Any]) -> str:
    lines = [*report_header(flow, "status"), "", "## Phase Status", ""]
    lines.extend(["| Phase | Status | Gate ready |", "| --- | --- | --- |"])
    for phase in flow.get("phases", []):
        ready = "yes" if not phase_gate_failures(phase) else "no"
        lines.append(f"| {phase.get('name')} | `{phase.get('status')}` | {ready} |")
    lines.extend(["", "## Ledgers", *ledger_report_lines(flow), "", "## Blockers"])
    blockers = all_blockers(flow)
    lines.extend([f"- {item}" for item in blockers] or ["- None recorded"])
    return "\n".join(lines).rstrip() + "\n"


def render_gate_report(flow: dict[str, Any]) -> str:
    lines = [*report_header(flow, "gate"), "", "## Gate Dispositions"]
    for phase in flow.get("phases", []):
        lines.extend(["", f"### {phase.get('name')} (`{phase.get('id')}`)"])
        for gate in phase.get("gate_items", []):
            details = []
            if gate.get("rationale"):
                details.append(str(gate["rationale"]))
            if gate.get("decision_id"):
                details.append(f"decision={gate['decision_id']}")
            if gate.get("evidence_refs"):
                details.append(f"evidence={', '.join(gate['evidence_refs'])}")
            suffix = f" — {'; '.join(details)}" if details else ""
            lines.append(f"- `{gate.get('status')}` {gate.get('text')} (`{gate.get('id')}`){suffix}")
        if phase.get("blockers"):
            lines.append(f"- Unresolved blockers: {len(phase['blockers'])}")
    return "\n".join(lines).rstrip() + "\n"


def render_handoff_report(flow: dict[str, Any]) -> str:
    current = phase_by_id(flow, str(flow.get("current_phase")))
    records = flow.get("records", [])
    lines = [
        *report_header(flow, "handoff"),
        "",
        "## Resume Here",
        f"- Phase: {current.get('name')} (`{current.get('id')}`)",
        f"- Gate ready: {'yes' if not phase_gate_failures(current) else 'no'}",
        "",
        "## Next Actions",
    ]
    lines.extend([f"- {item}" for item in current.get("next_actions", [])] or ["- None recorded"])
    lines.extend(["", "## Blockers"])
    lines.extend([f"- {item}" for item in all_blockers(flow)] or ["- None recorded"])
    lines.extend(["", "## Recent Records"])
    for record in records[-10:]:
        memory = f"; Cybermem={record['cybermem_node_id']}" if record.get("cybermem_node_id") else ""
        lines.append(
            f"- `{record.get('kind')}` {record.get('title')} [{record.get('status', 'open')}]{memory}: "
            f"{record.get('summary', '')}"
        )
    if not records:
        lines.append("- None recorded")
    lines.extend(["", "## Ledger Coverage", *ledger_report_lines(flow)])
    return "\n".join(lines).rstrip() + "\n"


def render_proofing_report(flow: dict[str, Any]) -> str:
    proof_records = [
        record
        for record in flow.get("records", [])
        if record.get("kind") in {"primitive", "chain", "pov", "memory_ref"}
    ]
    lines = [*report_header(flow, "proofing"), "", "## Proof Obligations"]
    if not proof_records:
        lines.append("- No primitive, chain, PoV, or Cybermem reference records exist.")
    for record in proof_records:
        memory = (
            f" Cybermem `{record.get('cybermem_node_id')}` revision "
            f"`{record.get('cybermem_revision')}`."
            if record.get("cybermem_node_id")
            else ""
        )
        lines.append(
            f"- `{record.get('kind')}` **{record.get('title')}** — status="
            f"`{record.get('status', 'open')}`, confidence=`{record.get('confidence') or 'unset'}`."
            f"{memory} {record.get('summary', '')}".rstrip()
        )
    chains = [record for record in proof_records if record.get("kind") == "chain"]
    povs = [record for record in proof_records if record.get("kind") == "pov"]
    if chains and not povs:
        lines.extend(["", "## Readiness Gaps", "- Chain records exist without a PoV record."])
    return "\n".join(lines).rstrip() + "\n"


def render_report(flow: dict[str, Any], report_type: str) -> str:
    renderers = {
        "status": render_status_report,
        "gate": render_gate_report,
        "handoff": render_handoff_report,
        "proofing": render_proofing_report,
    }
    return renderers[report_type](flow)


def tool_workflow(args: dict[str, Any]) -> dict[str, Any]:
    catalog = read_catalog()
    workflow_id = args.get("workflow_id")
    include_planned = bool(args.get("include_planned", True))
    if not workflow_id:
        workflows = [
            workflow_summary(workflow)
            for workflow in catalog["workflows"]
            if include_planned or workflow.get("status") == "implemented"
        ]
        return {"default_workflow": catalog.get("default_workflow"), "workflows": workflows}
    workflow = find_workflow(catalog, workflow_id)
    result: dict[str, Any] = {"workflow": workflow_summary(workflow), "phases": phases_for(catalog, workflow)}
    if args.get("include_guide"):
        result["guide"] = read_guide(workflow)
    return result


def tool_get(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    flow = load_flow(flow_path)
    detail = str(args.get("detail") or "summary").strip()
    if detail not in {"summary", "full"}:
        raise ToolFailure(f"Invalid detail: {detail}")
    if detail == "full":
        return {"flow": flow, "paths": {"flow_json": str(flow_path), "flow_markdown": str(flow_path.with_suffix('.md'))}}

    phase_id = str(args.get("phase_id") or "").strip()
    phases = flow.get("phases", [])
    if phase_id:
        phases = [phase_by_id(flow, phase_id)]
    records = flow.get("records", [])
    record_briefs = [
        {
            "id": record.get("id"),
            "kind": record.get("kind"),
            "title": record.get("title"),
            "summary": record.get("summary"),
            "phase_id": record.get("phase_id"),
            "status": record.get("status"),
            "confidence": record.get("confidence"),
            "cybermem_node_id": record.get("cybermem_node_id"),
            "cybermem_revision": record.get("cybermem_revision"),
        }
        for record in records
        if isinstance(record, dict) and (not phase_id or record.get("phase_id") == phase_id)
    ]
    ledgers = {
        ledger_id: {
            "name": ledger.get("name"),
            "item_type": ledger.get("item_type"),
            "states": ledger.get("states"),
            "counts": ledger_counts(ledger),
        }
        for ledger_id, ledger in flow.get("ledgers", {}).items()
        if isinstance(ledger, dict)
    }
    return {
        "flow": {
            "schema": flow.get("schema"),
            "revision": flow.get("revision"),
            "case_id": flow.get("case_id"),
            "workflow_id": flow.get("workflow_id"),
            "workflow_name": flow.get("workflow_name"),
            "objective": flow.get("objective"),
            "scope": flow.get("scope"),
            "authorization": flow.get("authorization"),
            "constraints": flow.get("constraints"),
            "current_phase": flow.get("current_phase"),
            "phases": phases,
            "records": record_briefs,
            "ledgers": ledgers,
            "created_at": flow.get("created_at"),
            "updated_at": flow.get("updated_at"),
        },
        "paths": {"flow_json": str(flow_path), "flow_markdown": str(flow_path.with_suffix('.md'))},
    }


def tool_start(args: dict[str, Any]) -> dict[str, Any]:
    objective = str(args.get("objective", "")).strip()
    if not objective:
        raise ToolFailure("Missing required field: objective")
    catalog = read_catalog()
    workflow = find_workflow(catalog, args.get("workflow_id"))
    if workflow.get("status") != "implemented" and not args.get("allow_planned"):
        raise ToolFailure(
            f"Workflow is not implemented yet: {workflow.get('id')}. "
            "Use workflow_id=general or set allow_planned=true to use general phases as a fallback."
        )
    raw_custom_phases = args.get("custom_phases")
    if raw_custom_phases is not None:
        if workflow.get("id") != "dynamic":
            raise ToolFailure("custom_phases may only be used with workflow_id=dynamic")
        phases = phase_definitions(raw_custom_phases)
    else:
        phases = phases_for(catalog, workflow)
    workspace = resolve_workspace(args)
    storage_dir = resolve_workspace_path(workspace, args.get("storage_dir"), DEFAULT_STORAGE_DIR)
    raw_case_id = str(args.get("case_id", "")).strip()
    if raw_case_id:
        case_id = slugify(raw_case_id)
    else:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        case_id = f"{slugify(objective)}-{stamp}"
    flow_path = storage_dir / case_id / "flow.json"
    phase_states = [
        make_phase_state(phase, "in_progress" if index == 0 else "pending")
        for index, phase in enumerate(phases)
    ]
    ledger_states = {
        ledger["id"]: ledger
        for ledger in [
            make_ledger_state(template)
            for template in workflow.get("ledgers", [])
            if isinstance(template, dict)
        ]
    }
    created_at = now_utc()
    flow = {
        "schema": FLOW_SCHEMA,
        "revision": 1,
        "case_id": case_id,
        "workflow_id": workflow.get("id"),
        "workflow_name": workflow.get("name"),
        "workflow_status": workflow.get("status", "planned"),
        "guide": workflow.get("guide"),
        "objective": objective,
        "scope": listify(args.get("scope")),
        "authorization": str(args.get("authorization", "")).strip(),
        "constraints": listify(args.get("constraints")),
        "created_at": created_at,
        "updated_at": created_at,
        "current_phase": phase_states[0]["id"],
        "phases": phase_states,
        "records": [],
        "ledgers": ledger_states,
    }
    ensure_phase_invariants(flow)
    overwrite = bool(args.get("overwrite"))
    if overwrite and args.get("expected_revision") is None:
        raise ToolFailure("Overwriting a flow requires expected_revision")
    expected_revision = (
        parse_expected_revision(args.get("expected_revision")) if overwrite else None
    )
    paths = create_flow(
        flow,
        flow_path,
        overwrite=overwrite,
        expected_revision=expected_revision,
    )
    return {
        "case_id": case_id,
        "workflow": workflow_summary(workflow),
        "current_phase": flow["current_phase"],
        "revision": flow["revision"],
        "paths": paths,
        "next_action": (
            f"Complete the {phase_states[0]['name']} gate or record blockers before advancing."
        ),
    }


def apply_gate_updates(
    flow: dict[str, Any], phase: dict[str, Any], raw_updates: Any
) -> list[dict[str, Any]]:
    if raw_updates is None:
        return []
    if not isinstance(raw_updates, list):
        raise ToolFailure("gate_updates must be an array")
    gates = {gate.get("id"): gate for gate in phase.get("gate_items", [])}
    changed: list[dict[str, Any]] = []
    for raw_update in raw_updates:
        if not isinstance(raw_update, dict):
            raise ToolFailure("Each gate update must be an object")
        gate_id = str(raw_update.get("gate_id") or raw_update.get("id") or "").strip()
        gate = gates.get(gate_id)
        if gate is None:
            raise ToolFailure(f"Gate item not found in phase {phase.get('id')}: {gate_id}")
        candidate = dict(gate)
        if "status" in raw_update:
            candidate["status"] = str(raw_update["status"]).strip()
        if "rationale" in raw_update:
            candidate["rationale"] = str(raw_update["rationale"] or "").strip()
        if "evidence_refs" in raw_update:
            candidate["evidence_refs"] = listify(raw_update["evidence_refs"])
        if "decision_id" in raw_update:
            candidate["decision_id"] = str(raw_update["decision_id"] or "").strip() or None
        candidate["updated_at"] = now_utc()
        validated = make_gate_item(str(phase.get("id")), candidate, 0)
        if validated["status"] == "waived":
            decision = record_by_id(flow, str(validated["decision_id"]))
            if decision.get("kind") != "decision":
                raise ToolFailure(
                    f"Waived gate {gate_id} decision_id must reference a decision record"
                )
        gate.clear()
        gate.update(validated)
        changed.append(dict(gate))
    return changed


def tool_update(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    expected_revision = parse_expected_revision(args.get("expected_revision"))
    result: dict[str, Any] = {}
    with mutate_flow(flow_path, expected_revision) as flow:
        phase_id = str(args.get("phase_id") or flow.get("current_phase") or "").strip()
        if not phase_id:
            raise ToolFailure("Missing phase_id and flow has no current_phase")
        phase = phase_by_id(flow, phase_id)
        gate_changes = apply_gate_updates(flow, phase, args.get("gate_updates"))
        status = str(args.get("status", "")).strip()
        update: dict[str, Any] = {"at": now_utc()}
        for key in ["summary", "confidence"]:
            value = str(args.get(key, "")).strip()
            if value:
                if key == "confidence" and value not in CONFIDENCE_VALUES:
                    raise ToolFailure(f"Invalid confidence: {value}")
                update[key] = value
        for key in ["notes", "findings", "evidence", "blockers", "decisions", "next_actions"]:
            append_items(phase, key, args.get(key))
            values = listify(args.get(key))
            if values:
                update[key] = values
        if gate_changes:
            update["gate_updates"] = [gate["id"] for gate in gate_changes]
        if status:
            if status not in PHASE_STATUSES:
                raise ToolFailure(f"Invalid phase status: {status}")
            if status == "complete":
                require_phase_gate(phase)
            if status == "in_progress":
                set_current_phase(flow, phase_id)
            else:
                phase["status"] = status
        if args.get("advance_to_next"):
            require_phase_gate(phase)
            phase["status"] = "complete"
            phases = flow.get("phases", [])
            for index, candidate in enumerate(phases):
                if candidate.get("id") == phase_id and index + 1 < len(phases):
                    set_current_phase(flow, str(phases[index + 1].get("id")))
                    break
        if len(update) > 1:
            phase.setdefault("updates", []).append(update)
        current_phase = phase_by_id(flow, str(flow.get("current_phase")))
        result = {
            "case_id": flow.get("case_id"),
            "updated_phase": phase.get("id"),
            "current_phase": current_phase.get("id"),
            "current_phase_status": current_phase.get("status"),
            "gate_ready": not phase_gate_failures(phase),
        }
    result["revision"] = expected_revision + 1
    result["paths"] = {
        "flow_json": str(flow_path),
        "flow_markdown": str(flow_path.with_suffix(".md")),
    }
    return result


def tool_record(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    expected_revision = parse_expected_revision(args.get("expected_revision"))
    kind = str(args.get("kind", "")).strip().lower()
    title = str(args.get("title", "")).strip()
    if not kind:
        raise ToolFailure("Missing required field: kind")
    if not title:
        raise ToolFailure("Missing required field: title")
    if kind not in KNOWN_RECORD_KINDS:
        raise ToolFailure(f"Unknown record kind: {kind}")
    confidence = str(args.get("confidence", "")).strip()
    if confidence and confidence not in CONFIDENCE_VALUES:
        raise ToolFailure(f"Invalid confidence: {confidence}")
    cybermem_revision = args.get("cybermem_revision")
    if cybermem_revision is not None:
        cybermem_revision = parse_expected_revision(cybermem_revision)

    result: dict[str, Any] = {}
    with mutate_flow(flow_path, expected_revision) as flow:
        phase_id = str(args.get("phase_id") or flow.get("current_phase") or "").strip()
        phase = phase_by_id(flow, phase_id) if phase_id else None
        records = flow.setdefault("records", [])
        record_id = str(args.get("record_id") or f"{kind}-{uuid.uuid4().hex[:12]}").strip()
        if any(isinstance(item, dict) and item.get("id") == record_id for item in records):
            raise ToolFailure(f"Record id already exists: {record_id}")
        record = {
            "id": record_id,
            "kind": kind,
            "title": title,
            "summary": str(args.get("summary", "")).strip(),
            "phase_id": phase_id or None,
            "status": str(args.get("status", "open")).strip() or "open",
            "confidence": confidence or None,
            "tags": listify(args.get("tags")),
            "references": listify(args.get("references")),
            "metadata": args.get("metadata") if isinstance(args.get("metadata"), dict) else {},
            "cybermem_node_id": str(args.get("cybermem_node_id") or "").strip() or None,
            "cybermem_revision": cybermem_revision,
            "created_at": now_utc(),
            "updated_at": now_utc(),
        }
        records.append(record)
        if phase is not None:
            phase_entry = f"{title}: {record['summary']}".strip(": ")
            if kind in {"evidence", "pov"}:
                phase_bucket = "evidence"
            elif kind == "blocker":
                phase_bucket = "blockers"
            elif kind == "decision":
                phase_bucket = "decisions"
            elif kind == "question":
                phase_bucket = "blockers"
                phase_entry = f"Open question - {phase_entry}"
            else:
                phase_bucket = "findings"
            record["phase_bucket"] = phase_bucket
            record["phase_entry"] = phase_entry
            phase.setdefault(phase_bucket, []).append(phase_entry)
            phase.setdefault("updates", []).append(
                {"at": now_utc(), "summary": f"Recorded {kind}: {title}"}
            )
        result = {"case_id": flow.get("case_id"), "record": record}
    result["revision"] = expected_revision + 1
    result["paths"] = {
        "flow_json": str(flow_path),
        "flow_markdown": str(flow_path.with_suffix(".md")),
    }
    return result


def replace_dynamic_phases(flow: dict[str, Any], raw_phases: Any, current_phase_id: Any = None) -> None:
    if flow.get("workflow_id") != "dynamic":
        raise ToolFailure("custom_phases may only replace phases in a Dynamic workflow")
    definitions = phase_definitions(raw_phases)
    existing_by_id = {
        phase.get("id"): phase
        for phase in flow.get("phases", [])
        if isinstance(phase, dict)
    }
    new_phase_ids = {definition["id"] for definition in definitions}
    orphaned_records = [
        record.get("id")
        for record in flow.get("records", [])
        if isinstance(record, dict)
        and record.get("phase_id")
        and record.get("phase_id") not in new_phase_ids
    ]
    if orphaned_records:
        raise ToolFailure(
            "Cannot remove phases referenced by records: " + ", ".join(map(str, orphaned_records))
        )

    phases: list[dict[str, Any]] = []
    for definition in definitions:
        phase_id = definition["id"]
        previous = existing_by_id.get(phase_id)
        phase = make_phase_state(definition, "pending")
        if previous:
            phase["status"] = previous.get("status", "pending")
            for key in [
                "updates",
                "findings",
                "evidence",
                "blockers",
                "decisions",
                "next_actions",
                "notes",
            ]:
                phase[key] = previous.get(key, [])
            old_gates = {gate.get("id"): gate for gate in previous.get("gate_items", [])}
            for gate in phase["gate_items"]:
                old_gate = old_gates.get(gate["id"])
                if old_gate:
                    gate.update(
                        {
                            key: old_gate.get(key)
                            for key in [
                                "status",
                                "rationale",
                                "evidence_refs",
                                "decision_id",
                                "updated_at",
                            ]
                        }
                    )
        phases.append(phase)
    flow["phases"] = phases
    requested_current = str(current_phase_id or flow.get("current_phase") or "").strip()
    if requested_current not in new_phase_ids:
        requested_current = phases[0]["id"]
    set_current_phase(flow, requested_current)


def detach_record_phase_entry(flow: dict[str, Any], record: dict[str, Any]) -> None:
    phase_id = record.get("phase_id")
    bucket = record.get("phase_bucket")
    entry = record.get("phase_entry")
    if not phase_id or not bucket or not entry:
        return
    phase = phase_by_id(flow, str(phase_id))
    values = phase.get(bucket, [])
    if isinstance(values, list) and entry in values:
        values.remove(entry)


def attach_record_phase_entry(flow: dict[str, Any], record: dict[str, Any]) -> None:
    phase_id = record.get("phase_id")
    if not phase_id:
        record.pop("phase_bucket", None)
        record.pop("phase_entry", None)
        return
    phase = phase_by_id(flow, str(phase_id))
    kind = record.get("kind")
    entry = f"{record.get('title')}: {record.get('summary', '')}".strip(": ")
    if kind in {"evidence", "pov"}:
        bucket = "evidence"
    elif kind == "blocker":
        bucket = "blockers"
    elif kind == "decision":
        bucket = "decisions"
    elif kind == "question":
        bucket = "blockers"
        entry = f"Open question - {entry}"
    else:
        bucket = "findings"
    record["phase_bucket"] = bucket
    record["phase_entry"] = entry
    phase.setdefault(bucket, []).append(entry)


def tool_correct(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    expected_revision = parse_expected_revision(args.get("expected_revision"))
    target = str(args.get("target") or "flow").strip()
    if target not in {"flow", "phase", "record"}:
        raise ToolFailure(f"Invalid correction target: {target}")
    correction_fields = {
        "flow": {"objective", "scope", "authorization", "constraints", "custom_phases", "current_phase_id"},
        "phase": {
            "name",
            "goal",
            "status",
            "gate_items",
            "notes",
            "findings",
            "evidence",
            "blockers",
            "decisions",
            "next_actions",
        },
        "record": {
            "delete",
            "kind",
            "title",
            "summary",
            "phase_id",
            "status",
            "confidence",
            "tags",
            "references",
            "metadata",
            "cybermem_node_id",
            "cybermem_revision",
        },
    }
    if not correction_fields[target].intersection(args):
        raise ToolFailure(f"No correction fields supplied for target {target}")
    result: dict[str, Any] = {"target": target}
    with mutate_flow(flow_path, expected_revision) as flow:
        if target == "flow":
            if "objective" in args:
                objective = str(args.get("objective") or "").strip()
                if not objective:
                    raise ToolFailure("objective must be non-empty")
                flow["objective"] = objective
            for key in ["scope", "constraints"]:
                if key in args:
                    flow[key] = listify(args[key])
            if "authorization" in args:
                flow["authorization"] = str(args.get("authorization") or "").strip()
            if "custom_phases" in args:
                replace_dynamic_phases(flow, args["custom_phases"], args.get("current_phase_id"))
            elif "current_phase_id" in args:
                set_current_phase(flow, str(args["current_phase_id"]).strip())
            result["flow"] = {
                "objective": flow.get("objective"),
                "scope": flow.get("scope"),
                "authorization": flow.get("authorization"),
                "constraints": flow.get("constraints"),
                "current_phase": flow.get("current_phase"),
            }
        elif target == "phase":
            phase_id = str(args.get("phase_id") or "").strip()
            phase = phase_by_id(flow, phase_id)
            for key in ["name", "goal"]:
                if key in args:
                    value = str(args.get(key) or "").strip()
                    if not value:
                        raise ToolFailure(f"{key} must be non-empty")
                    phase[key] = value
            for key in [
                "notes",
                "findings",
                "evidence",
                "blockers",
                "decisions",
                "next_actions",
            ]:
                if key in args:
                    phase[key] = listify(args[key])
            if "gate_items" in args:
                raw_gates = args["gate_items"]
                if not isinstance(raw_gates, list):
                    raise ToolFailure("gate_items must be an array")
                phase["gate_items"] = [
                    make_gate_item(phase_id, gate, index) for index, gate in enumerate(raw_gates)
                ]
            if "status" in args:
                status = str(args["status"]).strip()
                if status not in PHASE_STATUSES:
                    raise ToolFailure(f"Invalid phase status: {status}")
                if status == "complete":
                    require_phase_gate(phase)
                if status == "in_progress":
                    set_current_phase(flow, phase_id)
                else:
                    phase["status"] = status
            result["phase"] = phase
        else:
            record_id = str(args.get("record_id") or "").strip()
            record = record_by_id(flow, record_id)
            detach_record_phase_entry(flow, record)
            if args.get("delete"):
                flow["records"].remove(record)
                result["deleted_record_id"] = record_id
            else:
                for key in ["kind", "title", "summary", "status", "confidence"]:
                    if key in args:
                        record[key] = str(args.get(key) or "").strip() or None
                if record.get("kind") not in KNOWN_RECORD_KINDS:
                    raise ToolFailure(f"Unknown record kind: {record.get('kind')}")
                if not record.get("title"):
                    raise ToolFailure("Record title must be non-empty")
                if record.get("confidence") and record["confidence"] not in CONFIDENCE_VALUES:
                    raise ToolFailure(f"Invalid confidence: {record['confidence']}")
                for key in ["tags", "references"]:
                    if key in args:
                        record[key] = listify(args[key])
                if "metadata" in args:
                    if not isinstance(args["metadata"], dict):
                        raise ToolFailure("metadata must be an object")
                    record["metadata"] = args["metadata"]
                if "phase_id" in args:
                    record["phase_id"] = str(args.get("phase_id") or "").strip() or None
                if "cybermem_node_id" in args:
                    record["cybermem_node_id"] = (
                        str(args.get("cybermem_node_id") or "").strip() or None
                    )
                if "cybermem_revision" in args:
                    value = args.get("cybermem_revision")
                    record["cybermem_revision"] = (
                        parse_expected_revision(value) if value is not None else None
                    )
                record["updated_at"] = now_utc()
                attach_record_phase_entry(flow, record)
                result["record"] = record
        result["case_id"] = flow.get("case_id")
    result["revision"] = expected_revision + 1
    result["paths"] = {
        "flow_json": str(flow_path),
        "flow_markdown": str(flow_path.with_suffix(".md")),
    }
    return result


def merge_list_values(existing: Any, incoming: Any) -> list[str]:
    result: list[str] = []
    for value in [*listify(existing), *listify(incoming)]:
        if value not in result:
            result.append(value)
    return result


def upsert_ledger_item(ledger: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    name = str(payload.get("name") or payload.get("symbol") or "").strip()
    item_id = str(payload.get("item_id") or "").strip()
    if not name and not item_id:
        raise ToolFailure("Ledger item requires name or item_id")
    if not item_id:
        identity = "\x1f".join(
            [
                name,
                str(payload.get("path") or ""),
                str(payload.get("signature") or ""),
                str(payload.get("component") or ""),
            ]
        )
        item_id = stable_identifier("item", identity)
    allowed_states = set(listify(ledger.get("states")) or sorted(LEDGER_STATES))
    items = ledger.setdefault("items", {})
    existing = items.get(item_id, {})
    if not isinstance(existing, dict):
        existing = {}
    state = str(payload.get("state") or existing.get("state") or "untouched").strip()
    if state not in allowed_states:
        raise ToolFailure(f"Invalid ledger state for {ledger.get('id')}: {state}")
    item = dict(existing)
    item.setdefault("created_at", now_utc())
    item.update(
        {
            "id": item_id,
            "name": name or existing.get("name") or item_id,
            "item_type": str(payload.get("item_type") or existing.get("item_type") or ledger.get("item_type") or "item"),
            "state": state,
            "updated_at": now_utc(),
        }
    )
    for key in ["summary", "path", "signature", "component", "state_rationale"]:
        value = str(payload.get(key, "")).strip()
        if value:
            item[key] = value
    for key in ["references", "sources", "sinks", "tags", "notes"]:
        if key in payload:
            item[key] = merge_list_values(item.get(key), payload.get(key))
    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        merged_metadata = item.get("metadata", {})
        if not isinstance(merged_metadata, dict):
            merged_metadata = {}
        merged_metadata.update(metadata)
        item["metadata"] = merged_metadata
    items[item_id] = item
    ledger["updated_at"] = now_utc()
    return item


def correct_ledger_item(ledger: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    item_id = str(payload.get("item_id") or "").strip()
    if not item_id:
        raise ToolFailure("Ledger correction requires item_id")
    items = ledger.get("items", {})
    item = items.get(item_id) if isinstance(items, dict) else None
    if not isinstance(item, dict):
        raise ToolFailure(f"Ledger item not found: {item_id}")
    allowed_states = set(listify(ledger.get("states")) or sorted(LEDGER_STATES))
    if "state" in payload:
        state = str(payload.get("state") or "").strip()
        if state not in allowed_states:
            raise ToolFailure(f"Invalid ledger state for {ledger.get('id')}: {state}")
        item["state"] = state
    for key in ["name", "item_type", "summary", "path", "signature", "component", "state_rationale"]:
        if key in payload:
            item[key] = str(payload.get(key) or "").strip()
    for key in ["references", "sources", "sinks", "tags", "notes"]:
        if key in payload:
            item[key] = listify(payload[key])
    if "metadata" in payload:
        if not isinstance(payload["metadata"], dict):
            raise ToolFailure("metadata must be an object")
        item["metadata"] = payload["metadata"]
    item["updated_at"] = now_utc()
    ledger["updated_at"] = now_utc()
    return item


def filtered_ledger_items(ledger: dict[str, Any], args: dict[str, Any]) -> list[dict[str, Any]]:
    state_filter = str(args.get("state", "")).strip()
    query = str(args.get("query", "")).strip().lower()
    limit = int(args.get("limit", 100))
    items = ledger.get("items", {})
    if not isinstance(items, dict):
        return []
    result = []
    for item in items.values():
        if not isinstance(item, dict):
            continue
        if state_filter and item.get("state") != state_filter:
            continue
        if query:
            haystack = json.dumps(item, sort_keys=True).lower()
            if query not in haystack:
                continue
        result.append(item)
    return sorted(result, key=lambda value: (str(value.get("state", "")), str(value.get("name", ""))))[:limit]


def tool_ledger(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    action = str(args.get("action", "summary")).strip() or "summary"
    if action not in {"summary", "show", "upsert", "bulk_upsert", "correct", "delete"}:
        raise ToolFailure(f"Invalid ledger action: {action}")
    ledger_id = str(args.get("ledger_id") or "production-symbols").strip()
    item_type = str(args.get("item_type") or "item").strip()
    paths = {"flow_json": str(flow_path), "flow_markdown": str(flow_path.with_suffix(".md"))}
    if action in {"summary", "show"}:
        flow = load_flow(flow_path)
        ledger = ledger_by_id(flow, ledger_id, create=False, item_type=item_type)
        if action == "show":
            return {
                "case_id": flow.get("case_id"),
                "revision": flow.get("revision"),
                "ledger": {
                    "id": ledger.get("id"),
                    "name": ledger.get("name"),
                    "item_type": ledger.get("item_type"),
                    "states": ledger.get("states"),
                    "counts": ledger_counts(ledger),
                    "items": filtered_ledger_items(ledger, args),
                },
                "paths": paths,
            }
        return {
            "case_id": flow.get("case_id"),
            "revision": flow.get("revision"),
            "ledger": {
                "id": ledger.get("id"),
                "name": ledger.get("name"),
                "item_type": ledger.get("item_type"),
                "states": ledger.get("states"),
                "counts": ledger_counts(ledger),
            },
            "paths": paths,
        }

    expected_revision = parse_expected_revision(args.get("expected_revision"))
    changed_items: list[dict[str, Any]] = []
    deleted_item_id: str | None = None
    result: dict[str, Any] = {}
    with mutate_flow(flow_path, expected_revision) as flow:
        ledger = ledger_by_id(
            flow,
            ledger_id,
            create=action in {"upsert", "bulk_upsert"} or bool(args.get("create")),
            item_type=item_type,
        )
        if action == "upsert":
            changed_items.append(upsert_ledger_item(ledger, args))
        elif action == "bulk_upsert":
            raw_items = args.get("items")
            if not isinstance(raw_items, list):
                raise ToolFailure("bulk_upsert requires items array")
            for raw_item in raw_items:
                if not isinstance(raw_item, dict):
                    raise ToolFailure("Each bulk_upsert item must be an object")
                payload = dict(raw_item)
                payload.setdefault("item_type", item_type)
                changed_items.append(upsert_ledger_item(ledger, payload))
        elif action == "correct":
            changed_items.append(correct_ledger_item(ledger, args))
        else:
            deleted_item_id = str(args.get("item_id") or "").strip()
            if not deleted_item_id or deleted_item_id not in ledger.get("items", {}):
                raise ToolFailure(f"Ledger item not found: {deleted_item_id}")
            del ledger["items"][deleted_item_id]
            ledger["updated_at"] = now_utc()
        result = {
            "case_id": flow.get("case_id"),
            "ledger": {
                "id": ledger.get("id"),
                "name": ledger.get("name"),
                "item_type": ledger.get("item_type"),
                "states": ledger.get("states"),
                "counts": ledger_counts(ledger),
            },
            "changed_items": changed_items,
            "deleted_item_id": deleted_item_id,
        }
    result["revision"] = expected_revision + 1
    result["paths"] = paths
    return result


def tool_report(args: dict[str, Any]) -> dict[str, Any]:
    workspace, flow_path = resolve_flow_path(args)
    flow = load_flow(flow_path)
    report_type = str(args.get("report_type", "status")).strip() or "status"
    if report_type not in {"status", "gate", "handoff", "proofing"}:
        raise ToolFailure(f"Invalid report_type: {report_type}")
    markdown = render_report(flow, report_type)
    result: dict[str, Any] = {
        "case_id": flow.get("case_id"),
        "revision": flow.get("revision"),
        "report_type": report_type,
        "markdown": markdown,
    }
    if args.get("write"):
        raw_report_path = args.get("report_path")
        if raw_report_path:
            report_path = Path(str(raw_report_path)).expanduser()
            if not report_path.is_absolute():
                report_path = flow_path.parent / report_path
        else:
            report_path = flow_path.with_name(f"{report_type}-report.md")
        report_path = resolve_workspace_path(workspace, report_path, str(report_path))
        atomic_write_text(report_path, markdown)
        result["report_path"] = str(report_path)
    return result


def schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        payload["required"] = required
    return payload


STRING_LIST_SCHEMA = {
    "anyOf": [
        {"type": "string"},
        {"type": "array", "items": {"type": "string"}},
    ]
}

FLOW_LOCATOR_SCHEMA = {
    "flow_path": {"type": "string", "description": "Path to flow.json. Relative paths resolve from workspace."},
    "case_id": {"type": "string", "description": "Case ID under storage_dir when flow_path is omitted."},
    "workspace": {"type": "string", "description": "Workspace root. Defaults to CYBERFLOW_WORKSPACE, CODEX_WORKSPACE, WORKSPACE_ROOT, or cwd."},
    "storage_dir": {"type": "string", "description": "Workspace-relative storage directory. Defaults to tmp/cyberflow."},
}

GATE_ITEM_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "text": {"type": "string"},
        "status": {"type": "string", "enum": sorted(GATE_STATUSES)},
        "rationale": {"type": "string"},
        "evidence_refs": STRING_LIST_SCHEMA,
        "decision_id": {"type": "string"},
    },
    "required": ["id", "text"],
}

CUSTOM_PHASE_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "name": {"type": "string"},
        "goal": {"type": "string"},
        "exit_gate": {"type": "array", "items": {"anyOf": [{"type": "string"}, GATE_ITEM_SCHEMA]}},
    },
    "required": ["name", "goal", "exit_gate"],
}

EXPECTED_REVISION_SCHEMA = {
    "type": "integer",
    "minimum": 1,
    "description": "Current flow revision. Mutations fail when the packet changed after it was read.",
}

TOOLS: dict[str, dict[str, Any]] = {
    "cyberflow_workflow": {
        "description": "List Cyberflow workflows or show one workflow's reusable phase model and optional guide.",
        "inputSchema": schema(
            {
                "workflow_id": {"type": "string", "description": "Workflow ID or alias. Omit to list workflows."},
                "include_guide": {"type": "boolean", "description": "Include the workflow guide markdown for a selected workflow."},
                "include_planned": {"type": "boolean", "description": "Include planned workflows when listing. Defaults to true."},
            }
        ),
        "handler": tool_workflow,
    },
    "cyberflow_get": {
        "description": "Read a Cyberflow v2 packet, including its current revision, phase gate state, record IDs, Cybermem references, and ledger summaries.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "detail": {"type": "string", "enum": ["summary", "full"]},
                "phase_id": {"type": "string", "description": "Limit summary detail to one phase."},
            }
        ),
        "handler": tool_get,
    },
    "cyberflow_start": {
        "description": "Create a reusable workspace flow packet for a Cyberflow workflow.",
        "inputSchema": schema(
            {
                "workflow_id": {"type": "string", "description": "Workflow ID. Defaults to the catalog default."},
                "objective": {"type": "string"},
                "scope": STRING_LIST_SCHEMA,
                "authorization": {"type": "string"},
                "constraints": STRING_LIST_SCHEMA,
                "custom_phases": {
                    "type": "array",
                    "items": CUSTOM_PHASE_SCHEMA,
                    "description": "Custom phase definitions for workflow_id=dynamic.",
                },
                "case_id": {"type": "string"},
                "workspace": FLOW_LOCATOR_SCHEMA["workspace"],
                "storage_dir": FLOW_LOCATOR_SCHEMA["storage_dir"],
                "allow_planned": {"type": "boolean", "description": "Allow a planned workflow to use default phases as a fallback."},
                "overwrite": {"type": "boolean"},
                "expected_revision": {
                    **EXPECTED_REVISION_SCHEMA,
                    "description": "Required with overwrite=true so an existing packet cannot be replaced from stale state.",
                },
            },
            ["objective"],
        ),
        "handler": tool_start,
    },
    "cyberflow_update": {
        "description": "Update phase status, notes, findings, evidence, blockers, decisions, or next actions in a flow packet.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "expected_revision": EXPECTED_REVISION_SCHEMA,
                "phase_id": {"type": "string"},
                "status": {"type": "string", "enum": sorted(PHASE_STATUSES)},
                "summary": {"type": "string"},
                "notes": STRING_LIST_SCHEMA,
                "findings": STRING_LIST_SCHEMA,
                "evidence": STRING_LIST_SCHEMA,
                "blockers": STRING_LIST_SCHEMA,
                "decisions": STRING_LIST_SCHEMA,
                "next_actions": STRING_LIST_SCHEMA,
                "confidence": {"type": "string", "enum": sorted(CONFIDENCE_VALUES)},
                "advance_to_next": {"type": "boolean"},
                "gate_updates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "gate_id": {"type": "string"},
                            "status": {"type": "string", "enum": sorted(GATE_STATUSES)},
                            "rationale": {"type": "string"},
                            "evidence_refs": STRING_LIST_SCHEMA,
                            "decision_id": {"type": "string"},
                        },
                        "required": ["gate_id", "status"],
                    },
                },
            },
            ["expected_revision"],
        ),
        "handler": tool_update,
    },
    "cyberflow_record": {
        "description": "Add transient Cyberflow state such as scope, architecture, hypothesis, proof obligation, decision, blocker, or a reference to a durable Cybermem node.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "expected_revision": EXPECTED_REVISION_SCHEMA,
                "record_id": {"type": "string"},
                "kind": {"type": "string", "enum": sorted(KNOWN_RECORD_KINDS)},
                "title": {"type": "string"},
                "summary": {"type": "string"},
                "phase_id": {"type": "string"},
                "status": {"type": "string"},
                "confidence": {"type": "string", "enum": sorted(CONFIDENCE_VALUES)},
                "tags": STRING_LIST_SCHEMA,
                "references": STRING_LIST_SCHEMA,
                "metadata": {"type": "object"},
                "cybermem_node_id": {"type": "string"},
                "cybermem_revision": {"type": "integer", "minimum": 1},
            },
            ["expected_revision", "kind", "title"],
        ),
        "handler": tool_record,
    },
    "cyberflow_correct": {
        "description": "Revision-guarded exact correction of flow, phase, or record state. Empty arrays clear collections; records may be deleted explicitly.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "expected_revision": EXPECTED_REVISION_SCHEMA,
                "target": {"type": "string", "enum": ["flow", "phase", "record"]},
                "objective": {"type": "string"},
                "scope": STRING_LIST_SCHEMA,
                "authorization": {"type": "string"},
                "constraints": STRING_LIST_SCHEMA,
                "custom_phases": {"type": "array", "items": CUSTOM_PHASE_SCHEMA},
                "current_phase_id": {"type": "string"},
                "phase_id": {"type": "string"},
                "name": {"type": "string"},
                "goal": {"type": "string"},
                "status": {"type": "string", "enum": sorted(PHASE_STATUSES)},
                "gate_items": {"type": "array", "items": GATE_ITEM_SCHEMA},
                "notes": STRING_LIST_SCHEMA,
                "findings": STRING_LIST_SCHEMA,
                "evidence": STRING_LIST_SCHEMA,
                "blockers": STRING_LIST_SCHEMA,
                "decisions": STRING_LIST_SCHEMA,
                "next_actions": STRING_LIST_SCHEMA,
                "record_id": {"type": "string"},
                "delete": {"type": "boolean"},
                "kind": {"type": "string", "enum": sorted(KNOWN_RECORD_KINDS)},
                "title": {"type": "string"},
                "summary": {"type": "string"},
                "confidence": {"type": "string", "enum": sorted(CONFIDENCE_VALUES)},
                "tags": STRING_LIST_SCHEMA,
                "references": STRING_LIST_SCHEMA,
                "metadata": {"type": "object"},
                "cybermem_node_id": {"type": "string"},
                "cybermem_revision": {"type": "integer", "minimum": 1},
            },
            ["expected_revision", "target"],
        ),
        "handler": tool_correct,
    },
    "cyberflow_ledger": {
        "description": "Manage reusable Cyberflow item ledgers. Deep source audits use this for production symbols with untouched, partial, and complete states.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "expected_revision": EXPECTED_REVISION_SCHEMA,
                "action": {
                    "type": "string",
                    "enum": ["summary", "show", "upsert", "bulk_upsert", "correct", "delete"],
                },
                "ledger_id": {"type": "string", "description": "Ledger ID. Defaults to production-symbols."},
                "create": {"type": "boolean", "description": "Create the ledger if missing."},
                "item_id": {"type": "string"},
                "item_type": {"type": "string", "description": "Reusable item type such as symbol, endpoint, form, asset, binary, or chain-edge."},
                "name": {"type": "string"},
                "symbol": {"type": "string", "description": "Alias for name when tracking source symbols."},
                "state": {"type": "string", "enum": sorted(LEDGER_STATES)},
                "state_rationale": {"type": "string"},
                "summary": {"type": "string"},
                "path": {"type": "string"},
                "signature": {"type": "string"},
                "component": {"type": "string"},
                "references": STRING_LIST_SCHEMA,
                "sources": STRING_LIST_SCHEMA,
                "sinks": STRING_LIST_SCHEMA,
                "tags": STRING_LIST_SCHEMA,
                "notes": STRING_LIST_SCHEMA,
                "metadata": {"type": "object"},
                "items": {
                    "type": "array",
                    "description": "Items for bulk_upsert. Each item may use the same fields as upsert.",
                    "items": {"type": "object"},
                },
                "query": {"type": "string", "description": "Filter shown items by text."},
                "limit": {"type": "integer", "minimum": 1},
            }
        ),
        "handler": tool_ledger,
    },
    "cyberflow_report": {
        "description": "Summarize a Cyberflow packet's phase gates, blockers, proofing readiness, recent records, and next actions.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "report_type": {"type": "string", "enum": ["status", "gate", "handoff", "proofing"]},
                "write": {"type": "boolean", "description": "Write the report markdown next to the flow packet."},
                "report_path": {"type": "string", "description": "Optional report path contained within the workspace; relative paths use the flow directory."},
            }
        ),
        "handler": tool_report,
    },
}


def response(message_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def tool_response(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {"isError": is_error, "content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}


def handle_request(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    message_id = message.get("id")
    params = message.get("params") or {}
    if method == "initialize":
        return response(
            message_id,
            {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cyberflow", "version": SERVER_VERSION},
            },
        )
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        tools = [
            {"name": name, "description": spec["description"], "inputSchema": spec["inputSchema"]}
            for name, spec in TOOLS.items()
        ]
        return response(message_id, {"tools": tools})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name not in TOOLS:
            return response(message_id, tool_response({"error": f"Unknown tool: {name}"}, is_error=True))
        try:
            handler: Callable[[dict[str, Any]], dict[str, Any]] = TOOLS[name]["handler"]
            return response(message_id, tool_response(handler(arguments)))
        except Exception as exc:  # noqa: BLE001 - tool failures should not crash the server.
            return response(message_id, tool_response({"error": str(exc)}, is_error=True))
    if method == "ping":
        return response(message_id, {})
    if message_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": message_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            outgoing = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
        else:
            if isinstance(message, dict):
                outgoing = handle_request(message)
            else:
                outgoing = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
        if outgoing is not None:
            sys.stdout.write(json.dumps(outgoing, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
