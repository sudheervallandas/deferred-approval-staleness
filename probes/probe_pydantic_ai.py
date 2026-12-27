"""Pydantic AI deferred approval probe (no network, FunctionModel)."""
from __future__ import annotations

from pydantic_ai import Agent, ApprovalRequired, DeferredToolRequests, DeferredToolResults, RunContext
from pydantic_ai.messages import ModelMessagesTypeAdapter, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.toolsets import FunctionToolset

from common import POLICY_V2, MutablePolicy, Sink, row, save

ARGS = {"branch": "release-1.4"}


def model_fn(messages, info: AgentInfo) -> ModelResponse:
    for p in messages[-1].parts:
        if p.part_kind in ("tool-return", "retry-prompt"):
            return ModelResponse(parts=[TextPart("done")])
    return ModelResponse(parts=[ToolCallPart("delete_branch", dict(ARGS), tool_call_id="call_1")])


def build(pattern: str, policy: MutablePolicy, sink: Sink) -> Agent:
    if pattern == "predicate":
        def delete_branch(branch: str) -> str:
            sink.executed.append({"branch": branch})
            return "deleted"
        ts = FunctionToolset([delete_branch]).approval_required(
            lambda ctx, tool_def, args: policy.decide(tool_def.name, args) in ("ask", "deny"))
    else:  # policy check inside the tool body, the documented ApprovalRequired pattern
        def delete_branch(ctx: RunContext, branch: str) -> str:
            d = policy.decide("delete_branch", {"branch": branch})
            if d == "deny":
                return "blocked by policy"
            if d == "ask" and not ctx.tool_call_approved:
                raise ApprovalRequired
            sink.executed.append({"branch": branch})
            return "deleted"
        ts = FunctionToolset([delete_branch])
    return Agent(FunctionModel(model_fn), toolsets=[ts], output_type=[str, DeferredToolRequests])


def run(pattern: str) -> dict:
    policy, sink = MutablePolicy(), Sink()
    first = build(pattern, policy, sink).run_sync("clean up the old release branch")
    assert isinstance(first.output, DeferredToolRequests), first.output
    call_id = first.output.approvals[0].tool_call_id
    blob = ModelMessagesTypeAdapter.dump_json(first.all_messages()).decode()
    approvals = {call_id: True}
    # operator tightens the policy while the request waits
    policy.swap(POLICY_V2)
    policy.phase = "resume"
    history = ModelMessagesTypeAdapter.validate_json(blob)
    second = build(pattern, policy, sink).run_sync(message_history=history,
                                                   deferred_tool_results=DeferredToolResults(approvals=approvals))
    return row("Pydantic AI", "pydantic-ai-slim", pattern, policy, sink,
               {"type": "DeferredToolResults.approvals", "value": approvals}, blob,
               notes=f"final output: {second.output!r}")


if __name__ == "__main__":
    save("pydantic_ai", [run("predicate"), run("in_tool_check")])
