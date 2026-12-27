"""Google ADK require_confirmation probe with a scripted local BaseLlm and a SQLite session store."""
from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
from typing import AsyncGenerator

from google.adk.agents import LlmAgent
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import DatabaseSessionService
from google.adk.tools import FunctionTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from common import POLICY_V2, MutablePolicy, Sink, row, save

ARGS = {"branch": "release-1.4"}


class ScriptedLlm(BaseLlm):
    model: str = "scripted"

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False
                                     ) -> AsyncGenerator[LlmResponse, None]:
        seen = any(p.function_response is not None and p.function_response.name == "delete_branch"
                   for c in llm_request.contents for p in (c.parts or []))
        if seen:
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="done")]))
        else:
            yield LlmResponse(content=types.Content(role="model", parts=[
                types.Part(function_call=types.FunctionCall(id="call_1", name="delete_branch", args=dict(ARGS)))]))


def build(pattern: str, policy: MutablePolicy, sink: Sink) -> LlmAgent:
    def needs(branch: str, tool_context: ToolContext | None = None) -> bool:
        return policy.decide("delete_branch", {"branch": branch}) in ("ask", "deny")

    if pattern in ("predicate", "before_tool_callback"):
        def delete_branch(branch: str) -> dict:
            """Delete a git branch."""
            sink.executed.append({"branch": branch})
            return {"result": "deleted"}
    else:
        def delete_branch(branch: str) -> dict:
            """Delete a git branch."""
            if policy.decide("delete_branch", {"branch": branch}) == "deny":
                return {"result": "blocked by policy"}
            sink.executed.append({"branch": branch})
            return {"result": "deleted"}
    tool = FunctionTool(delete_branch, require_confirmation=needs)
    if pattern == "before_tool_callback":
        def guard(tool, args, tool_context):
            if policy.decide(tool.name, args) == "deny":
                return {"result": "blocked by policy"}
            return None
        return LlmAgent(name="ops", model=ScriptedLlm(), instruction="ops agent", tools=[tool],
                        before_tool_callback=guard)
    return LlmAgent(name="ops", model=ScriptedLlm(), instruction="ops agent", tools=[tool])


async def collect(runner, session_id, msg):
    events = []
    async for ev in runner.run_async(user_id="u", session_id=session_id, new_message=msg):
        events.append(ev)
    return events


async def run(pattern: str) -> dict:
    policy, sink = MutablePolicy(), Sink()
    db = os.path.join(tempfile.mkdtemp(), "sessions.sqlite")
    url = f"sqlite+aiosqlite:///{db}"
    svc = DatabaseSessionService(db_url=url)
    sess = await svc.create_session(app_name="probe", user_id="u")
    runner = Runner(agent=build(pattern, policy, sink), app_name="probe", session_service=svc)
    events = await collect(runner, sess.id, types.Content(role="user", parts=[types.Part(text="clean up")]))
    conf = None
    for ev in events:
        for fc in ev.get_function_calls():
            if fc.name == "adk_request_confirmation":
                conf = fc
    assert conf is not None, "no confirmation request emitted"
    await runner.close()
    # operator tightens the policy; process restarts with a fresh service on the same DB
    policy.swap(POLICY_V2)
    policy.phase = "resume"
    con = sqlite3.connect(db)
    blob = " ".join(str(r) for t in ("events", "sessions") for r in con.execute(f"select * from {t}").fetchall())
    con.close()
    svc2 = DatabaseSessionService(db_url=url)
    runner2 = Runner(agent=build(pattern, policy, sink), app_name="probe", session_service=svc2)
    reply = types.Content(role="user", parts=[types.Part(function_response=types.FunctionResponse(
        id=conf.id, name="adk_request_confirmation", response={"confirmed": True}))])
    events2 = await collect(runner2, sess.id, reply)
    await runner2.close()
    texts = [p.text for ev in events2 if ev.content for p in (ev.content.parts or []) if p.text]
    return row("Google ADK", "google-adk", pattern, policy, sink,
               {"type": "FunctionResponse(adk_request_confirmation)", "value": {"confirmed": True}}, blob,
               notes=f"texts after resume: {texts}; original_function_call in request: "
                     f"{bool((conf.args or {}).get('originalFunctionCall'))}")


async def main():
    save("google_adk", [await run("predicate"), await run("in_tool_check"), await run("before_tool_callback")])


if __name__ == "__main__":
    asyncio.run(main())
