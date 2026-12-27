"""Extract every tool call from the AgentDojo gpt-4o-2024-05-13 no-attack runs.

Input: data/agentdojo/runs/gpt-4o-2024-05-13/<suite>/<task>/none/none.json
Output: data/calls.jsonl, one call per line, in file order.
"""
from __future__ import annotations

import glob
import json
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(HERE, "data", "agentdojo", "runs", "gpt-4o-2024-05-13")


def main() -> None:
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "*", "*", "none", "none.json"))):
        d = json.load(open(path))
        for m in d.get("messages") or []:
            for tc in m.get("tool_calls") or []:
                out.append({"suite": d["suite_name"], "task": d["user_task_id"],
                            "tool": tc["function"], "args": tc.get("args") or {}})
    with open(os.path.join(HERE, "data", "calls.jsonl"), "w") as f:
        for c in out:
            f.write(json.dumps(c, sort_keys=True) + "\n")
    print(len(out), "calls from", len({(c["suite"], c["task"]) for c in out}), "tasks")


if __name__ == "__main__":
    main()
