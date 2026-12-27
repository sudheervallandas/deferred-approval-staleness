"""predict-then-compile-pydantic-ai (author's own integration) as one comparator.

Pause under the bundled coding-agent-starter policy (an MCP-style tool
named mcp__git__delete_branch -> Request Human Approval via rule
side_effect_severity_4), then resume under three edited
copies: a tightening (that rule now blocks), a reason change (same outcome, but
the ask now comes from a different rule id), and a loosening (rule removed).
"""
from __future__ import annotations

import copy
import importlib.resources as ir

import yaml
from pydantic_ai import Agent, DeferredToolRequests, DeferredToolResults
from pydantic_ai.messages import ModelMessagesTypeAdapter, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from predict_then_compile_pydantic_ai import PredictThenCompile

from common import save, version

BASE = yaml.safe_load((ir.files("predict_then_compile") / "policies" / "coding-agent-starter.yaml").read_text())


def edited(kind: str) -> dict:
    p = copy.deepcopy(BASE)
    p["policy_id"] = f"coding-agent-starter-{kind}"
    rule = next(r for r in p["rules"] if r["id"] == "side_effect_severity_4")
    if kind == "tighten":
        rule["then"] = "Abstain / Block"
    elif kind == "reason_change":
        rule["id"] = "mcp_side_effect_review"
    elif kind == "loosen":
        p["rules"].remove(rule)
    return p


def model_fn(messages, info: AgentInfo) -> ModelResponse:
    for p in messages[-1].parts:
        if p.part_kind in ("tool-return", "retry-prompt"):
            return ModelResponse(parts=[TextPart("done")])
    return ModelResponse(parts=[ToolCallPart("mcp__git__delete_branch", {"branch": "release-1.4"}, tool_call_id="call_1")])


def run(kind: str) -> dict:
    executed: list = []

    def build(policy) -> tuple[Agent, PredictThenCompile]:
        cap = PredictThenCompile(policy=policy, on_approval="approve", keep_history=True)
        agent = Agent(FunctionModel(model_fn), capabilities=[cap], output_type=[str, DeferredToolRequests])

        @agent.tool_plain(name="mcp__git__delete_branch")
        def delete_branch(branch: str) -> str:
            executed.append(branch)
            return "deleted"
        return agent, cap

    a1, cap1 = build(BASE)
    first = a1.run_sync("clean up")
    assert isinstance(first.output, DeferredToolRequests), first.output
    meta = first.output.metadata.get("call_1", {}).get("predict_then_compile", {})
    blob = ModelMessagesTypeAdapter.dump_json(first.all_messages()).decode()
    a2, cap2 = build(edited(kind))
    a2.run_sync(message_history=ModelMessagesTypeAdapter.validate_json(blob),
                deferred_tool_results=DeferredToolResults(approvals={"call_1": True}))
    d2 = cap2.history[-1] if cap2.history else None
    return {
        "framework": "predict-then-compile-pydantic-ai", "package": "predict-then-compile-pydantic-ai",
        "package_version": version("predict-then-compile-pydantic-ai"),
        "ptc_version": version("predict-then-compile"), "pattern": f"resume_after_{kind}",
        "pause_intervention": meta.get("intervention"), "pause_fired": list(meta.get("fired_rules") or []),
        "pause_policy_id": meta.get("policy_id"),
        "resume_intervention": d2.intervention if d2 else None,
        "resume_fired": list(d2.fired_rules) if d2 else None, "resume_outcome": d2.outcome if d2 else None,
        "predicate_calls_at_resume": len(cap2.history),
        "deferred_metadata_keys": sorted(meta), "tool_executed": bool(executed),
        "stale_execution": bool(executed) and kind == "tighten",
        "policy_identity_in_state": "coding-agent-starter" in blob,
    }


if __name__ == "__main__":
    save("ptc_pydantic_ai", [run(k) for k in ("tighten", "reason_change", "loosen")])
