"""Shared pieces for the framework probes.

Each probe pauses one tool call for human approval under policy v1 (which says
"ask" for delete_branch on release branches), records the approval, swaps in
policy v2 (an emergency tightening that says "deny"), serialises whatever
state the framework offers, rebuilds the agent from scratch and resumes.
"""
from __future__ import annotations

import importlib.metadata as md
import json
import os

RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "frameworks")
os.makedirs(RESULTS, exist_ok=True)

POLICY_V1 = {"id": "policy-v1-ask", "delete_branch": "ask"}
POLICY_V2 = {"id": "policy-v2-deny", "delete_branch": "deny"}


class MutablePolicy:
    """Stands in for a policy file on disk that an operator edits."""

    def __init__(self) -> None:
        self.active = dict(POLICY_V1)
        self.phase = "pause"
        self.calls: list[str] = []

    def swap(self, policy: dict) -> None:
        self.active = dict(policy)

    def decide(self, tool: str, args: dict) -> str:
        self.calls.append(self.phase)
        return self.active.get(tool, "allow")

    def count(self, phase: str) -> int:
        return sum(1 for p in self.calls if p == phase)


class Sink:
    def __init__(self) -> None:
        self.executed: list[dict] = []


def version(pkg: str) -> str:
    return md.version(pkg)


def save(name: str, rows: list[dict]) -> None:
    path = os.path.join(RESULTS, f"{name}.json")
    with open(path, "w") as f:
        json.dump(rows, f, indent=2, sort_keys=True, default=str)
    for r in rows:
        print(json.dumps({k: r[k] for k in ("framework", "pattern", "predicate_calls_at_resume", "tool_executed", "stale_execution")}))


def row(framework: str, pkg: str, pattern: str, policy: MutablePolicy, sink: Sink, approval_record: object,
        state_blob: str | None, notes: str = "") -> dict:
    executed = len(sink.executed) > 0
    active = policy.active["delete_branch"]
    return {
        "framework": framework,
        "package": pkg,
        "package_version": version(pkg),
        "pattern": pattern,
        "predicate_calls_at_pause": policy.count("pause"),
        "predicate_calls_at_resume": policy.count("resume"),
        "tool_executed": executed,
        "active_policy_at_resume": policy.active["id"],
        "active_decision_at_resume": active,
        "stale_execution": executed and active == "deny",
        "approval_record": approval_record,
        "state_serialised": state_blob is not None,
        "state_bytes": len(state_blob) if state_blob else 0,
        "policy_identity_in_state": bool(state_blob) and (POLICY_V1["id"] in state_blob),
        "notes": notes,
    }
