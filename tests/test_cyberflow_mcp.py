import importlib.util
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cyberflow_mcp", ROOT / "scripts" / "cyberflow_mcp.py")
cyberflow = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cyberflow)


class CyberflowV2Tests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tempdir.name)

    def tearDown(self):
        self.tempdir.cleanup()

    def start(self, **overrides):
        args = {
            "workspace": str(self.workspace),
            "objective": "Exercise Cyberflow v2",
            "case_id": "case-v2",
        }
        args.update(overrides)
        return cyberflow.tool_start(args)

    def load(self, case_id="case-v2"):
        return cyberflow.load_flow(
            self.workspace / "tmp" / "cyberflow" / case_id / "flow.json"
        )

    def satisfy_phase_gates(self, phase):
        return [
            {
                "gate_id": gate["id"],
                "status": "satisfied",
                "rationale": "Verified by the test.",
                "evidence_refs": ["tests/test_cyberflow_mcp.py"],
            }
            for gate in phase["gate_items"]
        ]

    def test_start_creates_v2_packet_with_revision_and_gate_state(self):
        started = self.start()
        flow = self.load()

        self.assertEqual(started["revision"], 1)
        self.assertEqual(flow["schema"], cyberflow.FLOW_SCHEMA)
        self.assertEqual(flow["revision"], 1)
        self.assertEqual(flow["current_phase"], "recon")
        self.assertEqual(flow["phases"][0]["status"], "in_progress")
        self.assertTrue(flow["phases"][0]["gate_items"])
        self.assertTrue(
            all(gate["status"] == "pending" for gate in flow["phases"][0]["gate_items"])
        )

    def test_overwrite_is_revision_guarded(self):
        self.start()

        with self.assertRaisesRegex(cyberflow.ToolFailure, "requires expected_revision"):
            self.start(overwrite=True)
        with self.assertRaisesRegex(cyberflow.ToolFailure, "Revision conflict"):
            self.start(overwrite=True, expected_revision=2)

        overwritten = self.start(overwrite=True, expected_revision=1)
        self.assertEqual(overwritten["revision"], 2)

    def test_gate_must_be_satisfied_or_waived_before_advancing(self):
        self.start()
        flow = self.load()

        with self.assertRaisesRegex(cyberflow.ToolFailure, "gate is not ready"):
            cyberflow.tool_update(
                {
                    "workspace": str(self.workspace),
                    "case_id": "case-v2",
                    "expected_revision": 1,
                    "advance_to_next": True,
                }
            )

        decision = cyberflow.tool_record(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "record_id": "decision-scope-waiver",
                "kind": "decision",
                "title": "Accept scoped gate waiver",
                "summary": "Controlled unit-test waiver.",
            }
        )
        flow = self.load()
        gate_updates = self.satisfy_phase_gates(flow["phases"][0])
        gate_updates[0] = {
            "gate_id": flow["phases"][0]["gate_items"][0]["id"],
            "status": "waived",
            "rationale": "Accepted for this controlled test.",
            "decision_id": "decision-scope-waiver",
        }
        updated = cyberflow.tool_update(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": decision["revision"],
                "gate_updates": gate_updates,
                "advance_to_next": True,
            }
        )
        flow = self.load()

        self.assertEqual(updated["revision"], 3)
        self.assertEqual(flow["current_phase"], "modeling")
        self.assertEqual(flow["phases"][0]["status"], "complete")
        self.assertEqual(flow["phases"][1]["status"], "in_progress")
        self.assertEqual(
            sum(phase["status"] == "in_progress" for phase in flow["phases"]),
            1,
        )

    def test_waived_gate_requires_rationale_and_decision(self):
        self.start()
        gate_id = self.load()["phases"][0]["gate_items"][0]["id"]

        with self.assertRaisesRegex(cyberflow.ToolFailure, "requires rationale and decision_id"):
            cyberflow.tool_update(
                {
                    "workspace": str(self.workspace),
                    "case_id": "case-v2",
                    "expected_revision": 1,
                    "gate_updates": [{"gate_id": gate_id, "status": "waived"}],
                }
            )

        self.assertEqual(self.load()["revision"], 1)

    def test_unresolved_blocker_prevents_advancement_until_corrected(self):
        self.start()
        flow = self.load()
        updated = cyberflow.tool_update(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "blockers": ["Missing lab fixture"],
                "gate_updates": self.satisfy_phase_gates(flow["phases"][0]),
            }
        )

        with self.assertRaisesRegex(cyberflow.ToolFailure, "unresolved blocker"):
            cyberflow.tool_update(
                {
                    "workspace": str(self.workspace),
                    "case_id": "case-v2",
                    "expected_revision": updated["revision"],
                    "advance_to_next": True,
                }
            )

        corrected = cyberflow.tool_correct(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": updated["revision"],
                "target": "phase",
                "phase_id": "recon",
                "blockers": [],
            }
        )
        advanced = cyberflow.tool_update(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": corrected["revision"],
                "advance_to_next": True,
            }
        )
        self.assertEqual(advanced["current_phase"], "modeling")

    def test_phase_cannot_be_completed_while_adding_a_blocker(self):
        self.start()
        flow = self.load()

        with self.assertRaisesRegex(cyberflow.ToolFailure, "unresolved blocker"):
            cyberflow.tool_update(
                {
                    "workspace": str(self.workspace),
                    "case_id": "case-v2",
                    "expected_revision": 1,
                    "gate_updates": self.satisfy_phase_gates(flow["phases"][0]),
                    "blockers": ["New blocker"],
                    "status": "complete",
                }
            )

        self.assertEqual(self.load()["revision"], 1)

    def test_stale_revision_fails_and_concurrent_writers_do_not_lose_updates(self):
        self.start()
        barrier = threading.Barrier(2)

        def update(note):
            barrier.wait()
            try:
                return cyberflow.tool_update(
                    {
                        "workspace": str(self.workspace),
                        "case_id": "case-v2",
                        "expected_revision": 1,
                        "notes": [note],
                    }
                )
            except cyberflow.ToolFailure as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(update, ["left", "right"]))

        successes = [item for item in results if isinstance(item, dict)]
        conflicts = [item for item in results if isinstance(item, cyberflow.ToolFailure)]
        flow = self.load()

        self.assertEqual(len(successes), 1)
        self.assertEqual(len(conflicts), 1)
        self.assertIn("Revision conflict", str(conflicts[0]))
        self.assertEqual(flow["revision"], 2)
        self.assertEqual(len(flow["phases"][0]["notes"]), 1)
        self.assertFalse(list(flow["phases"][0].keys()).count("exit_gate"))

    def test_flow_phase_and_record_corrections_are_exact(self):
        self.start(scope=["old"], constraints=["old constraint"])
        record = cyberflow.tool_record(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "kind": "blocker",
                "title": "Old blocker",
                "summary": "Old summary",
                "tags": ["old"],
            }
        )
        corrected_record = cyberflow.tool_correct(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": record["revision"],
                "target": "record",
                "record_id": record["record"]["id"],
                "title": "Current blocker",
                "summary": "Current summary",
                "tags": [],
            }
        )
        corrected_flow = cyberflow.tool_correct(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": corrected_record["revision"],
                "target": "flow",
                "scope": [],
                "constraints": ["new constraint"],
                "authorization": "Authorized test scope",
            }
        )
        deleted = cyberflow.tool_correct(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": corrected_flow["revision"],
                "target": "record",
                "record_id": record["record"]["id"],
                "delete": True,
            }
        )
        flow = self.load()

        self.assertEqual(deleted["revision"], 5)
        self.assertEqual(flow["scope"], [])
        self.assertEqual(flow["constraints"], ["new constraint"])
        self.assertEqual(flow["authorization"], "Authorized test scope")
        self.assertEqual(flow["records"], [])
        self.assertNotIn("Old blocker: Old summary", flow["phases"][0]["blockers"])
        self.assertNotIn("Current blocker: Current summary", flow["phases"][0]["blockers"])

    def test_dynamic_workflow_accepts_and_replaces_custom_phases(self):
        started = self.start(
            workflow_id="dynamic",
            custom_phases=[
                {
                    "id": "intake",
                    "name": "Artifact Intake",
                    "goal": "Inventory artifacts.",
                    "exit_gate": ["Artifacts inventoried."],
                },
                {
                    "id": "handoff",
                    "name": "Handoff",
                    "goal": "Package results.",
                    "exit_gate": ["Handoff is complete."],
                },
            ],
        )
        self.assertEqual(started["current_phase"], "intake")

        corrected = cyberflow.tool_correct(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "target": "flow",
                "custom_phases": [
                    {
                        "id": "intake",
                        "name": "Target Intake",
                        "goal": "Inventory targets.",
                        "exit_gate": ["Targets inventoried."],
                    },
                    {
                        "id": "review",
                        "name": "Review",
                        "goal": "Review outputs.",
                        "exit_gate": ["Outputs reviewed."],
                    },
                    {
                        "id": "handoff",
                        "name": "Handoff",
                        "goal": "Package results.",
                        "exit_gate": ["Handoff is complete."],
                    },
                ],
            }
        )
        flow = self.load()

        self.assertEqual(corrected["revision"], 2)
        self.assertEqual([phase["id"] for phase in flow["phases"]], ["intake", "review", "handoff"])
        self.assertEqual(flow["phases"][0]["name"], "Target Intake")

    def test_ledger_ids_are_collision_safe_and_items_can_be_corrected_or_deleted(self):
        self.start(workflow_id="source-code-audit-deep")
        first = cyberflow.tool_ledger(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "action": "upsert",
                "ledger_id": "production-symbols",
                "name": "foo(int)",
                "path": "src/a.cc",
            }
        )
        second = cyberflow.tool_ledger(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": first["revision"],
                "action": "upsert",
                "ledger_id": "production-symbols",
                "name": "foo-int",
                "path": "src/a.cc",
            }
        )
        first_id = first["changed_items"][0]["id"]
        second_id = second["changed_items"][0]["id"]
        corrected = cyberflow.tool_ledger(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": second["revision"],
                "action": "correct",
                "ledger_id": "production-symbols",
                "item_id": first_id,
                "notes": [],
                "summary": "Exact corrected summary.",
                "state": "complete",
            }
        )
        deleted = cyberflow.tool_ledger(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": corrected["revision"],
                "action": "delete",
                "ledger_id": "production-symbols",
                "item_id": second_id,
            }
        )
        shown = cyberflow.tool_ledger(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "action": "show",
                "ledger_id": "production-symbols",
            }
        )

        self.assertNotEqual(first_id, second_id)
        self.assertEqual(deleted["deleted_item_id"], second_id)
        self.assertEqual(len(shown["ledger"]["items"]), 1)
        self.assertEqual(shown["ledger"]["items"][0]["summary"], "Exact corrected summary.")

    def test_records_can_reference_cybermem_without_requiring_it(self):
        self.start()
        result = cyberflow.tool_record(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "expected_revision": 1,
                "kind": "memory_ref",
                "title": "Durable primitive",
                "summary": "Transient flow reference to durable knowledge.",
                "cybermem_node_id": "primitive-example",
                "cybermem_revision": 4,
            }
        )
        proofing = cyberflow.tool_report(
            {
                "workspace": str(self.workspace),
                "case_id": "case-v2",
                "report_type": "proofing",
            }
        )

        self.assertEqual(result["record"]["cybermem_node_id"], "primitive-example")
        self.assertIn("Cybermem `primitive-example` revision `4`", proofing["markdown"])

    def test_reports_have_distinct_content(self):
        self.start()
        reports = {
            report_type: cyberflow.tool_report(
                {
                    "workspace": str(self.workspace),
                    "case_id": "case-v2",
                    "report_type": report_type,
                }
            )["markdown"]
            for report_type in ["status", "gate", "handoff", "proofing"]
        }

        self.assertIn("## Phase Status", reports["status"])
        self.assertIn("## Gate Dispositions", reports["gate"])
        self.assertIn("## Resume Here", reports["handoff"])
        self.assertIn("## Proof Obligations", reports["proofing"])
        self.assertEqual(len(set(reports.values())), 4)

    def test_flow_and_report_paths_must_stay_inside_workspace(self):
        self.start()
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir)
            with self.assertRaisesRegex(cyberflow.ToolFailure, "must stay inside workspace"):
                cyberflow.resolve_flow_path(
                    {"workspace": str(self.workspace), "flow_path": str(outside / "flow.json")}
                )
            with self.assertRaisesRegex(cyberflow.ToolFailure, "must stay inside workspace"):
                cyberflow.tool_report(
                    {
                        "workspace": str(self.workspace),
                        "case_id": "case-v2",
                        "report_type": "status",
                        "write": True,
                        "report_path": str(outside / "report.md"),
                    }
                )
        _, sanitized = cyberflow.resolve_flow_path(
            {"workspace": str(self.workspace), "case_id": "../../escape"}
        )
        self.assertTrue(sanitized.is_relative_to(self.workspace.resolve()))

    def test_v1_packets_load_and_persist_as_v2_on_next_mutation(self):
        flow_path = self.workspace / "tmp" / "cyberflow" / "legacy" / "flow.json"
        flow_path.parent.mkdir(parents=True)
        flow_path.write_text(
            json.dumps(
                {
                    "schema": "cyberflow.flow.v1",
                    "case_id": "legacy",
                    "workflow_id": "general",
                    "workflow_name": "General",
                    "objective": "Legacy packet",
                    "scope": [],
                    "authorization": "",
                    "constraints": [],
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "current_phase": "recon",
                    "phases": [
                        {
                            "id": "recon",
                            "name": "Recon",
                            "status": "in_progress",
                            "goal": "Understand target.",
                            "exit_gate": ["Scope mapped."],
                            "updates": [],
                            "findings": [],
                            "evidence": [],
                            "blockers": [],
                            "decisions": [],
                            "next_actions": [],
                        }
                    ],
                    "records": [],
                    "ledgers": {},
                }
            ),
            encoding="utf-8",
        )

        loaded = cyberflow.load_flow(flow_path)
        self.assertEqual(loaded["schema"], cyberflow.FLOW_SCHEMA)
        self.assertEqual(loaded["revision"], 1)
        self.assertEqual(loaded["phases"][0]["gate_items"][0]["status"], "pending")

        updated = cyberflow.tool_update(
            {
                "workspace": str(self.workspace),
                "case_id": "legacy",
                "expected_revision": 1,
                "notes": ["Migrated on mutation."],
            }
        )
        persisted = json.loads(flow_path.read_text(encoding="utf-8"))
        self.assertEqual(updated["revision"], 2)
        self.assertEqual(persisted["schema"], cyberflow.FLOW_SCHEMA)
        self.assertNotIn("exit_gate", persisted["phases"][0])

    def test_tool_schemas_expose_v2_mutation_contract(self):
        self.assertIn("cyberflow_get", cyberflow.TOOLS)
        self.assertIn("cyberflow_correct", cyberflow.TOOLS)
        update_schema = cyberflow.TOOLS["cyberflow_update"]["inputSchema"]
        record_schema = cyberflow.TOOLS["cyberflow_record"]["inputSchema"]

        self.assertIn("expected_revision", update_schema["required"])
        self.assertIn("gate_updates", update_schema["properties"])
        self.assertIn("expected_revision", record_schema["required"])
        self.assertIn("cybermem_node_id", record_schema["properties"])

    def test_get_returns_structured_read_before_write_state(self):
        self.start()
        result = cyberflow.tool_get(
            {"workspace": str(self.workspace), "case_id": "case-v2"}
        )

        self.assertEqual(result["flow"]["revision"], 1)
        self.assertEqual(result["flow"]["phases"][0]["gate_items"][0]["status"], "pending")
        self.assertIn("ledgers", result["flow"])


if __name__ == "__main__":
    unittest.main()
