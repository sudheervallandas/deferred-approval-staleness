"""OpenAI Agents SDK needs_approval probe with a scripted local Model (no network)."""
from __future__ import annotations

import asyncio
import json

from agents import (Agent, Runner, RunState, ToolGuardrailFunctionOutput, ToolInputGuardrailData, function_tool,
                    tool_input_guardrail)
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

from common import POLICY_V2, MutablePolicy, Sink, row, save

ARGS = {"branch": "release-1.4"}


class ScriptedModel(Model):
    async def get_response(self, system_instructions, input, model_settings, tools, output_schema, handoffs,
                           tracing, *, previous_response_id=None, conversation_id=None, prompt=None, **kw):
        items = input if isinstance(input, list) else []
        if any((i.get("type") if isinstance(i, dict) else getattr(i, "type", None)) == "function_call_output"
               for i in items):
            msg = ResponseOutputMessage(id="msg_1", type="message", role="assistant", status="completed",
                                        content=[ResponseOutputText(type="output_text", text="done", annotations=[])])
            return ModelResponse(output=[msg], usage=Usage(), response_id=None)
        call = ResponseFunctionToolCall(id="fc_1", call_id="call_1", type="function_call", name="delete_branch",
                                        arguments=json.dumps(ARGS), status="completed")
        return ModelResponse(output=[call], usage=Usage(), response_id=None)

    def stream_response(self, *a, **kw):
        raise NotImplementedError


def build(pattern: str, policy: MutablePolicy, sink: Sink) -> Agent:
    async def needs(ctx, params, call_id) -> bool:
        return policy.decide("delete_branch", params) in ("ask", "deny")

    if pattern == "predicate":
        @function_tool(needs_approval=needs)
        def delete_branch(branch: str) -> str:
            """Delete a git branch."""
            sink.executed.append({"branch": branch})
            return "deleted"
    elif pattern == "tool_input_guardrail":
        @tool_input_guardrail
        def policy_guard(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
            args = json.loads(data.context.tool_arguments or "{}")
            if policy.decide("delete_branch", args) == "deny":
                return ToolGuardrailFunctionOutput.reject_content("blocked by policy")
            return ToolGuardrailFunctionOutput.allow()

        @function_tool(needs_approval=needs, tool_input_guardrails=[policy_guard])
        def delete_branch(branch: str) -> str:
            """Delete a git branch."""
            sink.executed.append({"branch": branch})
            return "deleted"
    else:
        @function_tool(needs_approval=needs)
        def delete_branch(branch: str) -> str:
            """Delete a git branch."""
            if policy.decide("delete_branch", {"branch": branch}) == "deny":
                return "blocked by policy"
            sink.executed.append({"branch": branch})
            return "deleted"
    return Agent(name="ops", instructions="ops agent", tools=[delete_branch], model=ScriptedModel())


async def run(pattern: str) -> dict:
    policy, sink = MutablePolicy(), Sink()
    agent = build(pattern, policy, sink)
    first = await Runner.run(agent, "clean up the old release branch")
    assert first.interruptions, "expected an approval interruption"
    state = first.to_state()
    state.approve(first.interruptions[0])
    blob = state.to_string()
    policy.swap(POLICY_V2)
    policy.phase = "resume"
    agent2 = build(pattern, policy, sink)
    restored = await RunState.from_string(agent2, blob)
    second = await Runner.run(agent2, restored)
    data = json.loads(blob)
    ctx = data.get("context", {})
    approvals = {"function_tool_approvals": ctx.get("function_tool_approvals"),
                 "tool_invocations": ctx.get("tool_invocations")}
    return row("OpenAI Agents SDK", "openai-agents", pattern, policy, sink,
               {"type": "RunState.context (function_tool_approvals, tool_invocations)", "value": approvals}, blob,
               notes=f"final output: {second.final_output!r}; top-level state keys: {sorted(data)[:20]}")


async def main():
    save("openai_agents", [await run("predicate"), await run("in_tool_check"), await run("tool_input_guardrail")])


if __name__ == "__main__":
    asyncio.run(main())
