#!/usr/bin/env python3
"""Small MCP server for reusable Cyberflow workflow tracking."""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


PLUGIN_ROOT = Path(__file__).resolve().parents[1]
CATALOG_FILE = PLUGIN_ROOT / os.environ.get("CYBERFLOW_WORKFLOWS_FILE", "references/workflows.json")
DEFAULT_STORAGE_DIR = "tmp/cyberflow"
FLOW_SCHEMA = "cyberflow.flow.v1"
PHASE_STATUSES = {"pending", "in_progress", "complete", "blocked", "skipped"}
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
}


class ToolFailure(Exception):
    """Expected tool error that should be returned to the MCP client."""


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def slugify(value: str, *, fallback: str = "flow") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    slug = re.sub(r"-+", "-", slug)
    return (slug or fallback)[:72]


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
        flow_path = Path(str(raw_flow_path)).expanduser()
        if not flow_path.is_absolute():
            flow_path = workspace / flow_path
        return workspace, flow_path.resolve()
    case_id = str(args.get("case_id", "")).strip()
    if not case_id:
        raise ToolFailure("Provide flow_path or case_id")
    storage_dir = resolve_workspace_path(workspace, args.get("storage_dir"), DEFAULT_STORAGE_DIR)
    return workspace, storage_dir / case_id / "flow.json"


def make_phase_state(phase: dict[str, Any], status: str) -> dict[str, Any]:
    return {
        "id": phase.get("id"),
        "name": phase.get("name"),
        "status": status,
        "goal": phase.get("goal", ""),
        "exit_gate": phase.get("exit_gate", []),
        "updates": [],
        "findings": [],
        "evidence": [],
        "blockers": [],
        "decisions": [],
        "next_actions": [],
    }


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


def append_items(target: dict[str, Any], key: str, values: Any) -> None:
    items = listify(values)
    if not items:
        return
    target.setdefault(key, [])
    target[key].extend(items)


def load_flow(flow_path: Path) -> dict[str, Any]:
    try:
        flow = json.loads(flow_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ToolFailure(f"Flow file not found: {flow_path}") from exc
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"Flow file is invalid JSON: {exc}") from exc
    if not isinstance(flow, dict) or flow.get("schema") != FLOW_SCHEMA:
        raise ToolFailure(f"Not a Cyberflow {FLOW_SCHEMA} file: {flow_path}")
    return flow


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


def save_flow(flow: dict[str, Any], flow_path: Path) -> dict[str, str]:
    flow["updated_at"] = now_utc()
    flow_path.parent.mkdir(parents=True, exist_ok=True)
    flow_path.write_text(json.dumps(flow, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path = flow_path.with_suffix(".md")
    markdown_path.write_text(render_flow_markdown(flow), encoding="utf-8")
    return {"flow_json": str(flow_path), "flow_markdown": str(markdown_path)}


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
                "Exit gate:",
            ]
        )
        for gate in phase.get("exit_gate", []):
            lines.append(f"- {gate}")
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
            lines.append(
                f"- `{record.get('kind')}` {record.get('title')} "
                f"({record.get('phase_id') or 'flow'}): {record.get('summary', '')}"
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


def render_report(flow: dict[str, Any], report_type: str) -> str:
    phases = flow.get("phases", [])
    current = flow.get("current_phase")
    blockers: list[str] = []
    for phase in phases:
        blockers.extend(str(item) for item in phase.get("blockers", []))
    records = flow.get("records", [])
    chains = [item for item in records if item.get("kind") == "chain"]
    primitives = [item for item in records if item.get("kind") == "primitive"]
    povs = [item for item in records if item.get("kind") == "pov"]
    lines = [
        f"# Cyberflow {report_type.title()} Report: {flow.get('case_id')}",
        "",
        f"- Workflow: {flow.get('workflow_name')} (`{flow.get('workflow_id')}`)",
        f"- Objective: {flow.get('objective', '')}",
        f"- Current phase: `{current}`",
        f"- Updated: {flow.get('updated_at')}",
        "",
        "## Phase Gates",
        "",
        "| Phase | Status | Gate Items |",
        "| --- | --- | --- |",
    ]
    for phase in phases:
        lines.append(
            f"| {phase.get('name')} | `{phase.get('status')}` | {len(phase.get('exit_gate', []))} |"
        )
    lines.extend(["", "## Blockers"])
    if blockers:
        for blocker in blockers:
            lines.append(f"- {blocker}")
    else:
        lines.append("- None recorded")
    lines.extend(["", "## Ledgers"])
    lines.extend(ledger_report_lines(flow))
    lines.extend(["", "## Proofing Readiness"])
    lines.append(f"- Chains recorded: {len(chains)}")
    lines.append(f"- Primitives recorded: {len(primitives)}")
    lines.append(f"- PoV records: {len(povs)}")
    if chains and not povs:
        lines.append("- At least one chain exists without a recorded PoV.")
    lines.extend(["", "## Recent Records"])
    if records:
        for record in records[-10:]:
            lines.append(
                f"- `{record.get('kind')}` {record.get('title')} "
                f"[{record.get('status', 'open')}]: {record.get('summary', '')}"
            )
    else:
        lines.append("- None recorded")
    lines.extend(["", "## Next Actions"])
    next_actions: list[str] = []
    for phase in phases:
        if phase.get("id") == current:
            next_actions = [str(item) for item in phase.get("next_actions", [])]
            break
    if next_actions:
        for action in next_actions:
            lines.append(f"- {action}")
    else:
        lines.append("- Update the current phase with concrete next actions.")
    return "\n".join(lines).rstrip() + "\n"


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
    if flow_path.exists() and not args.get("overwrite"):
        raise ToolFailure(f"Flow already exists: {flow_path}")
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
    paths = save_flow(flow, flow_path)
    return {
        "case_id": case_id,
        "workflow": workflow_summary(workflow),
        "current_phase": flow["current_phase"],
        "paths": paths,
        "next_action": "Complete recon gate or record blockers before moving to modeling.",
    }


def tool_update(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    flow = load_flow(flow_path)
    phase_id = str(args.get("phase_id") or flow.get("current_phase") or "").strip()
    if not phase_id:
        raise ToolFailure("Missing phase_id and flow has no current_phase")
    phase = phase_by_id(flow, phase_id)
    status = str(args.get("status", "")).strip()
    if status:
        if status not in PHASE_STATUSES:
            raise ToolFailure(f"Invalid phase status: {status}")
        phase["status"] = status
        if status == "in_progress":
            flow["current_phase"] = phase_id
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
    if len(update) > 1:
        phase.setdefault("updates", []).append(update)
    if args.get("advance_to_next"):
        if phase.get("status") != "complete":
            phase["status"] = "complete"
        phases = flow.get("phases", [])
        for index, candidate in enumerate(phases):
            if candidate.get("id") == phase_id and index + 1 < len(phases):
                next_phase = phases[index + 1]
                if next_phase.get("status") == "pending":
                    next_phase["status"] = "in_progress"
                flow["current_phase"] = next_phase.get("id")
                break
    paths = save_flow(flow, flow_path)
    current_phase = phase_by_id(flow, flow.get("current_phase"))
    return {
        "case_id": flow.get("case_id"),
        "updated_phase": phase.get("id"),
        "current_phase": current_phase.get("id"),
        "current_phase_status": current_phase.get("status"),
        "paths": paths,
    }


def tool_record(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    flow = load_flow(flow_path)
    kind = str(args.get("kind", "")).strip().lower()
    title = str(args.get("title", "")).strip()
    if not kind:
        raise ToolFailure("Missing required field: kind")
    if not title:
        raise ToolFailure("Missing required field: title")
    if kind not in KNOWN_RECORD_KINDS:
        raise ToolFailure(f"Unknown record kind: {kind}")
    phase_id = str(args.get("phase_id") or flow.get("current_phase") or "").strip()
    phase = phase_by_id(flow, phase_id) if phase_id else None
    confidence = str(args.get("confidence", "")).strip()
    if confidence and confidence not in CONFIDENCE_VALUES:
        raise ToolFailure(f"Invalid confidence: {confidence}")
    records = flow.setdefault("records", [])
    record = {
        "id": str(args.get("record_id") or f"{kind}-{len(records) + 1:03d}"),
        "kind": kind,
        "title": title,
        "summary": str(args.get("summary", "")).strip(),
        "phase_id": phase_id or None,
        "status": str(args.get("status", "open")).strip() or "open",
        "confidence": confidence or None,
        "tags": listify(args.get("tags")),
        "references": listify(args.get("references")),
        "metadata": args.get("metadata") if isinstance(args.get("metadata"), dict) else {},
        "created_at": now_utc(),
    }
    records.append(record)
    if phase is not None:
        phase_entry = f"{title}: {record['summary']}".strip(": ")
        if kind in {"evidence", "pov"}:
            phase.setdefault("evidence", []).append(phase_entry)
        elif kind == "blocker":
            phase.setdefault("blockers", []).append(phase_entry)
        elif kind == "decision":
            phase.setdefault("decisions", []).append(phase_entry)
        elif kind == "question":
            phase.setdefault("blockers", []).append(f"Open question - {phase_entry}")
        else:
            phase.setdefault("findings", []).append(phase_entry)
        phase.setdefault("updates", []).append({"at": now_utc(), "summary": f"Recorded {kind}: {title}"})
    paths = save_flow(flow, flow_path)
    return {"case_id": flow.get("case_id"), "record": record, "paths": paths}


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
        item_id = slugify(name, fallback="item")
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
    flow = load_flow(flow_path)
    action = str(args.get("action", "summary")).strip() or "summary"
    if action not in {"summary", "show", "upsert", "bulk_upsert"}:
        raise ToolFailure(f"Invalid ledger action: {action}")
    ledger_id = str(args.get("ledger_id") or "production-symbols").strip()
    item_type = str(args.get("item_type") or "item").strip()
    ledger = ledger_by_id(flow, ledger_id, create=action in {"upsert", "bulk_upsert"} or bool(args.get("create")), item_type=item_type)
    changed_items: list[dict[str, Any]] = []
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
    if changed_items:
        paths = save_flow(flow, flow_path)
    else:
        paths = {"flow_json": str(flow_path), "flow_markdown": str(flow_path.with_suffix(".md"))}
    if action == "show":
        return {
            "case_id": flow.get("case_id"),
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
        "ledger": {
            "id": ledger.get("id"),
            "name": ledger.get("name"),
            "item_type": ledger.get("item_type"),
            "states": ledger.get("states"),
            "counts": ledger_counts(ledger),
        },
        "changed_items": changed_items,
        "paths": paths,
    }


def tool_report(args: dict[str, Any]) -> dict[str, Any]:
    _, flow_path = resolve_flow_path(args)
    flow = load_flow(flow_path)
    report_type = str(args.get("report_type", "status")).strip() or "status"
    if report_type not in {"status", "gate", "handoff", "proofing"}:
        raise ToolFailure(f"Invalid report_type: {report_type}")
    markdown = render_report(flow, report_type)
    result: dict[str, Any] = {"case_id": flow.get("case_id"), "report_type": report_type, "markdown": markdown}
    if args.get("write"):
        raw_report_path = args.get("report_path")
        if raw_report_path:
            report_path = Path(str(raw_report_path)).expanduser()
            if not report_path.is_absolute():
                report_path = flow_path.parent / report_path
        else:
            report_path = flow_path.with_name(f"{report_type}-report.md")
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(markdown, encoding="utf-8")
        result["report_path"] = str(report_path.resolve())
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
    "cyberflow_start": {
        "description": "Create a reusable workspace flow packet for a Cyberflow workflow.",
        "inputSchema": schema(
            {
                "workflow_id": {"type": "string", "description": "Workflow ID. Defaults to the catalog default."},
                "objective": {"type": "string"},
                "scope": STRING_LIST_SCHEMA,
                "authorization": {"type": "string"},
                "constraints": STRING_LIST_SCHEMA,
                "case_id": {"type": "string"},
                "workspace": FLOW_LOCATOR_SCHEMA["workspace"],
                "storage_dir": FLOW_LOCATOR_SCHEMA["storage_dir"],
                "allow_planned": {"type": "boolean", "description": "Allow a planned workflow to use default phases as a fallback."},
                "overwrite": {"type": "boolean"},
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
            }
        ),
        "handler": tool_update,
    },
    "cyberflow_record": {
        "description": "Record a reusable Cyberflow item such as scope, architecture, threat_model, hypothesis, primitive, chain, evidence, pov, decision, or blocker.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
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
            },
            ["kind", "title"],
        ),
        "handler": tool_record,
    },
    "cyberflow_ledger": {
        "description": "Manage reusable Cyberflow item ledgers. Deep source audits use this for production symbols with untouched, partial, and complete states.",
        "inputSchema": schema(
            {
                **FLOW_LOCATOR_SCHEMA,
                "action": {"type": "string", "enum": ["summary", "show", "upsert", "bulk_upsert"]},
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
                "report_path": {"type": "string", "description": "Optional report path, relative to the flow directory unless absolute."},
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
                "serverInfo": {"name": "cyberflow", "version": "0.1.0"},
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
