"""Pin the source lines behind each framework claim, read from the installed packages.

For every claim we search the installed file for an exact snippet and record
the package version, file path relative to site-packages, line number and the
line text. If a snippet is missing (for example after an upgrade) the script
fails, so the paper cannot silently cite a line that is not there.
"""
from __future__ import annotations

import importlib.metadata as md
import json
import os
import sys
import sysconfig

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = sysconfig.get_paths()["purelib"]

CLAIMS = [
    ("pydantic_ai_predicate_skipped", "pydantic-ai-slim", "pydantic_ai/toolsets/approval_required.py",
     "if not ctx.tool_call_approved and self.approval_required_func(ctx, tool.tool_def, tool_args):"),
    ("pydantic_ai_predicate_bool", "pydantic-ai-slim", "pydantic_ai/toolsets/approval_required.py",
     "approval_required_func: Callable[[RunContext[AgentDepsT], ToolDefinition, dict[str, Any]], bool]"),
    ("openai_agents_status_first", "openai-agents", "agents/run_internal/tool_execution.py",
     "        if approval_status is None:\n            evaluation = approval_evaluation or await function_needs_approval("),
    ("openai_agents_needs_approval_bool", "openai-agents", "agents/util/_approvals.py",
     "return bool(maybe_result)"),
    ("openai_agents_fingerprint_args", "openai-agents", "agents/_tool_invocation.py",
     'semantic_payload: dict[str, Any] = {"approval_scope": approval_scope}'),
    ("langgraph_node_reexecutes", "langgraph", "langgraph/types.py",
     "The graph resumes from the start of the node, **re-executing** all logic."),
    ("adk_predicate_rerun", "google-adk", "google/adk/tools/function_tool.py",
     "require_confirmation = await self.check_require_confirmation("),
    ("adk_confirmation_satisfies", "google-adk", "google/adk/tools/function_tool.py",
     "      if not tool_context.tool_confirmation:"),
    ("adk_predicate_bool", "google-adk", "google/adk/tools/function_tool.py",
     "require_confirmation: bool | Callable[..., bool] = False,"),
    ("ptc_pydantic_ai_recheck", "predict-then-compile-pydantic-ai", "predict_then_compile_pydantic_ai/_capability.py",
     "        decision = await self.check(call.tool_name, args)\n        if decision.outcome == \"deferred\" and ctx.tool_call_approved:"),
]


def main() -> None:
    out = []
    for key, pkg, rel, snippet in CLAIMS:
        text = open(os.path.join(SITE, rel)).read()
        pos = text.find(snippet)
        if pos < 0:
            sys.exit(f"snippet for {key} not found in {rel}")
        line = text.count("\n", 0, pos) + 1
        first = snippet.split("\n")[-1] if snippet.startswith("        if approval_status") else snippet.split("\n")[0]
        if snippet.startswith("        if approval_status"):
            line += 1  # cite the function_needs_approval line itself
        out.append({"claim": key, "package": pkg, "version": md.version(pkg), "file": rel, "line": line,
                    "text": first.strip()})
    path = os.path.join(HERE, "results", "frameworks", "source_refs.json")
    json.dump(out, open(path, "w"), indent=2)
    for o in out:
        print(f"{o['claim']}: {o['package']} {o['version']} {o['file']}:{o['line']}")


if __name__ == "__main__":
    main()
