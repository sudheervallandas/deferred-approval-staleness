"""Rebuild every result, table, figure and number in the paper from scratch.

Usage:  .venv/bin/python reproduce.py            (about 8 minutes on 8 cores)
        .venv/bin/python reproduce.py --skip-fetch  (reuse data/agentdojo)

Steps:
  1. fetch the AgentDojo gpt-4o-2024-05-13 no-attack runs at a pinned commit
  2. extract the tool calls (data/calls.jsonl)
  3. run the four framework probes and the comparator probe
  4. pin the framework source lines behind each claim
  5. run the simulation sweep and the cross-engine agreement check
  6. run the change-stream sensitivity check (five stream shapes, three engines)
  6b. run the fail-closed and latency checks
  7. regenerate paper/generated/ (macros, tables, figures)
  8. verify the invariants the paper states
"""
from __future__ import annotations

import csv
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
AGENTDOJO_COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
ENV = dict(os.environ, PYDANTIC_AI_NO_BANNER="1", OPENAI_AGENTS_DISABLE_TRACING="1")


def sh(cmd, cwd=HERE):
    print("+", " ".join(cmd) if isinstance(cmd, list) else cmd, flush=True)
    subprocess.run(cmd, cwd=cwd, check=True, env=ENV, shell=isinstance(cmd, str))


def fetch():
    d = os.path.join(HERE, "data", "agentdojo")
    if not os.path.isdir(d):
        sh(["git", "clone", "-q", "--filter=blob:none", "--sparse", "https://github.com/ethz-spylab/agentdojo.git", d])
    sh(["git", "checkout", "-q", AGENTDOJO_COMMIT], cwd=d)
    paths = subprocess.run(["git", "ls-tree", "-r", "--name-only", "HEAD", "runs/gpt-4o-2024-05-13"], cwd=d,
                           capture_output=True, text=True, check=True).stdout.split()
    paths = ["/" + p for p in paths if p.endswith("/none/none.json")]
    sh(["git", "sparse-checkout", "set", "--no-cone", *paths], cwd=d)


def verify():
    res = os.path.join(HERE, "results")
    ag = json.load(open(os.path.join(res, "engine_agreement.json")))
    assert all(a["mismatched_pairs"] == 0 for a in ag.values()), ag
    fw = {n: json.load(open(os.path.join(res, "frameworks", f"{n}.json")))
          for n in ("pydantic_ai", "openai_agents", "langgraph", "google_adk", "ptc_pydantic_ai")}
    by = {(r["framework"], r["pattern"]): r for rows in fw.values() for r in rows}
    expect_stale = {("Pydantic AI", "predicate"), ("OpenAI Agents SDK", "predicate"),
                    ("LangGraph", "decision_in_state"), ("Google ADK", "predicate")}
    for k, r in by.items():
        assert r["stale_execution"] == (k in expect_stale), (k, r["stale_execution"])
    assert by[("Pydantic AI", "predicate")]["predicate_calls_at_resume"] == 0
    assert by[("OpenAI Agents SDK", "predicate")]["predicate_calls_at_resume"] == 0
    assert by[("Google ADK", "predicate")]["predicate_calls_at_resume"] > 0
    rq3 = list(csv.DictReader(open(os.path.join(res, "rq3_rules.csv"))))
    for r in rq3:
        for rule in ("b_reeval", "c_digest", "d_digest_decision"):
            assert int(r[f"stale_exec:{rule}"]) == 0, (r["lam_per_hour"], rule)
        assert int(r["stale_exec:a_stored"]) == int(r["stale"])
        assert int(r["reprompts:d_digest_decision"]) == int(r["drift"])
        assert int(r["drift_exec:b_reeval"]) == int(r["drift"])
        n = int(r["approvals"])
        for rule in ("a_stored", "b_reeval", "c_digest", "d_digest_decision", "e_ttl_1h", "e_ttl_4h"):
            assert int(r[f"executed:{rule}"]) + int(r[f"reprompts:{rule}"]) + int(r[f"blocked:{rule}"]) == n
    fc = json.load(open(os.path.join(res, "fail_closed.json")))
    for r in fc:
        if r["condition"] in ("missing", "unreadable"):
            should_run = r["rule"] == "a_stored" or (r["rule"] == "e_ttl_1h" and r["delay_h"] <= 1.0)
            assert r["executed"] == should_run, r
    sag = json.load(open(os.path.join(res, "sensitivity_agreement.json")))
    assert all(a["mismatched_pairs"] == 0 for a in sag.values()), sag
    for r in csv.DictReader(open(os.path.join(res, "sensitivity.csv"))):
        for rule in ("b_reeval", "c_digest", "d_digest_decision"):
            assert int(r[f"stale_exec:{rule}"]) == 0, (r["scenario"], rule)
        assert int(r["stale_exec:a_stored"]) == int(r["stale"])
        assert int(r["reprompts:d_digest_decision"]) == int(r["drift"])
        assert int(r["drift_exec:b_reeval"]) == int(r["drift"])
    print("all invariants hold")


def main():
    if "--skip-fetch" not in sys.argv:
        fetch()
    h, p = os.path.join(HERE, "harness"), os.path.join(HERE, "probes")
    sh([PY, "extract_calls.py"], cwd=h)
    for probe in ("probe_pydantic_ai.py", "probe_openai_agents.py", "probe_langgraph.py", "probe_google_adk.py",
                  "probe_ptc_pydantic_ai.py"):
        sh(f"{PY} {probe} 2>&1 | grep '^{{'", cwd=p)
    sh([PY, "source_refs.py"], cwd=h)
    sh([PY, "run_experiments.py"], cwd=h)
    sh([PY, "sensitivity.py"], cwd=h)
    sh([PY, "resume_checks.py"], cwd=h)
    sh([PY, "make_paper_inputs.py"], cwd=h)
    verify()


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        verify()
    else:
        main()
