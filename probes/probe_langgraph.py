"""LangGraph interrupt()/Command(resume=...) probe with an on-disk SQLite checkpointer."""
from __future__ import annotations

import os
import sqlite3
import tempfile
from typing import TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from common import POLICY_V2, MutablePolicy, Sink, row, save

ARGS = {"branch": "release-1.4"}


class S(TypedDict, total=False):
    decision: str
    approved: bool
    result: str


def build(pattern: str, policy: MutablePolicy, sink: Sink, saver):
    g = StateGraph(S)
    if pattern == "check_in_interrupt_node":
        # policy check and interrupt() in one node: LangGraph re-runs the node from the top on resume
        def guarded(state: S) -> S:
            d = policy.decide("delete_branch", ARGS)
            if d == "deny":
                return {"decision": d, "result": "blocked by policy"}
            if d == "ask":
                ok = interrupt({"tool": "delete_branch", "args": ARGS})
                if not ok:
                    return {"decision": d, "result": "rejected"}
            sink.executed.append(dict(ARGS))
            return {"decision": d, "result": "deleted"}
        g.add_node("guarded", guarded)
        g.add_edge(START, "guarded")
        g.add_edge("guarded", END)
    else:
        # check in its own node, decision kept in graph state, approval in a later node
        def check(state: S) -> S:
            return {"decision": policy.decide("delete_branch", ARGS)}

        def approve(state: S) -> S:
            if state["decision"] == "ask":
                return {"approved": bool(interrupt({"tool": "delete_branch", "args": ARGS}))}
            return {"approved": state["decision"] == "allow"}

        def execute(state: S) -> S:
            if state.get("approved"):
                sink.executed.append(dict(ARGS))
                return {"result": "deleted"}
            return {"result": "not run"}
        g.add_node("check", check)
        g.add_node("approve", approve)
        g.add_node("execute", execute)
        g.add_edge(START, "check")
        g.add_edge("check", "approve")
        g.add_edge("approve", "execute")
        g.add_edge("execute", END)
    return g.compile(checkpointer=saver)


def run(pattern: str) -> dict:
    policy, sink = MutablePolicy(), Sink()
    db = os.path.join(tempfile.mkdtemp(), "ckpt.sqlite")
    cfg = {"configurable": {"thread_id": "t1"}}
    con0 = sqlite3.connect(db, check_same_thread=False)
    out = build(pattern, policy, sink, SqliteSaver(con0)).invoke({}, cfg)
    assert "__interrupt__" in out, out
    con0.close()
    # new process-equivalent: new connection, new graph object
    policy.swap(POLICY_V2)
    policy.phase = "resume"
    con = sqlite3.connect(db, check_same_thread=False)
    blob = " ".join(str(r) for r in con.execute("select * from checkpoints").fetchall())
    blob += " ".join(str(r) for r in con.execute("select * from writes").fetchall())
    graph = build(pattern, policy, sink, SqliteSaver(con))
    final = graph.invoke(Command(resume=True), cfg)
    con.close()
    return row("LangGraph", "langgraph", pattern, policy, sink,
               {"type": "Command(resume=...) value", "value": True}, blob,
               notes=f"final state: {final!r}")


if __name__ == "__main__":
    save("langgraph", [run("check_in_interrupt_node"), run("decision_in_state")])
