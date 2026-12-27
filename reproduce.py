"""Rebuild every result, table, figure and number in the paper from scratch.

Usage:  .venv/bin/python reproduce.py            (about 8 minutes on 8 cores)
        .venv/bin/python reproduce.py --skip-fetch  (reuse data/agentdojo)
        .venv/bin/python reproduce.py --verify      (check the saved results only, offline)
        add --fetch-churn to re-fetch the policy-repository histories from GitHub

Steps:
  1. fetch the AgentDojo gpt-4o-2024-05-13 no-attack runs at a pinned commit
  2. extract the tool calls (data/calls.jsonl)
  3. run the four framework probes and the comparator probe
  4. pin the framework source lines behind each claim
  5. run the simulation sweep and the cross-engine agreement check
  6. run the change-stream sensitivity check (five stream shapes, three engines)
  6b. run the fail-closed and latency checks
  6c. recompute the empirical policy-churn statistics from the saved commit
      records (pass --fetch-churn to re-fetch them from the GitHub REST API)
      and replay RQ3 with the real change times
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
    verify_churn(res)
    print("all invariants hold")


def verify_churn(res):
    """Invariants for the empirical policy-churn calibration and the trace replay."""
    sys.path.insert(0, os.path.join(HERE, "harness"))
    import empirical_churn as EC
    saved = json.load(open(os.path.join(res, "empirical_churn.json")))
    raw = json.load(open(EC.RAW))
    assert saved["window"] == raw["window"] == {"since_utc": EC.SINCE, "until_utc_exclusive": EC.UNTIL}
    assert saved["window_hours"] == 8760.0
    lo = EC.ts(EC.SINCE)
    by_repo = {r["repo"]: r for r in raw["repos"]}
    assert set(by_repo) == set(EC.REPOS) and len(saved["repos"]) == len(EC.REPOS)
    for s in saved["repos"]:
        r = by_repo[s["repo"]]
        fresh = EC.summarise(r, lo, saved["window_hours"])
        for k, v in fresh.items():   # saved summary must match a recomputation from the raw records
            assert v == s[k], (s["repo"], k)
        assert len(s["head_sha"]) == 40 and s["head_sha"] == r["head_sha"]
        assert r["head_committed_at"] < EC.UNTIL
        t = s["policy_commit_hours"]
        assert t == sorted(t) and all(0 <= x < 8760 for x in t) and len(t) == s["policy_commits"]
        assert len({c["sha"] for c in r["commits"]}) == len(r["commits"]) == r["first_parent_commits_in_window"]
        assert all(EC.SINCE <= c["committed_at"] < EC.UNTIL for c in r["commits"])
        assert s["policy_commits"] <= s["first_parent_commits"]
        assert 1 <= s["peak_1h"] <= s["peak_24h"] <= s["peak_7d"] <= s["policy_commits"]
        assert abs(s["mean_rate_per_hour"] - s["policy_commits"] / 8760) < 1e-12
        assert s["peak_30d_rate_per_hour"] >= s["mean_rate_per_hour"]
        if s["interval_stats_reported"]:
            assert s["gap_p10_h"] <= s["gap_p25_h"] <= s["gap_median_h"]
            assert s["frac_gap_le_1h"] <= s["frac_gap_le_4h"] <= s["frac_gap_le_24h"]
            assert s["frac_gap_le_1h"] > s["poisson_frac_gap_le_1h"]   # burstier than Poisson
            assert s["gap_cv"] > 1
    # claims made in the text about the calibration
    assert sum(s["bot_policy_commits"] for s in saved["repos"]) == 0
    assert max(s["mean_rate_per_hour"] for s in saved["repos"]) < 0.05
    assert max(s["peak_30d_rate_per_hour"] for s in saved["repos"]) < 0.2
    tag = json.load(open(os.path.join(res, "trace_agreement.json")))
    assert all(a["mismatched_pairs"] == 0 for a in tag.values()), tag
    rows = list(csv.DictReader(open(os.path.join(res, "trace_replay.csv"))))
    churn = {s["short"]: s for s in saved["repos"]}
    tot = {}
    for r in rows:
        n = int(r["approvals"])
        for rule in ("b_reeval", "c_digest", "d_digest_decision"):
            assert int(r[f"stale_exec:{rule}"]) == 0, (r["repo"], r["slice"], rule)
        assert int(r["stale_exec:a_stored"]) == int(r["stale"])
        assert int(r["reprompts:d_digest_decision"]) == int(r["drift"])
        assert int(r["drift_exec:b_reeval"]) == int(r["drift"])
        for rule in ("a_stored", "b_reeval", "c_digest", "d_digest_decision", "e_ttl_1h", "e_ttl_4h"):
            assert int(r[f"executed:{rule}"]) + int(r[f"reprompts:{rule}"]) + int(r[f"blocked:{rule}"]) == n
        if r["arrivals"] == "trace":   # the replayed changes are exactly the real commits in the slice
            k = int(r["slice"])
            assert int(r["changes"]) == sum(720 * k <= x < 720 * (k + 1) for x in churn[r["repo"]]["policy_commit_hours"])
        key = (r["repo"], r["arrivals"])
        tot.setdefault(key, [0, 0, 0])
        tot[key][0] += int(r["reprompts:c_digest"]); tot[key][1] += int(r["stale_exec:e_ttl_1h"]); tot[key][2] += n
    worst = {k: max(100 * int(r["stale_exec:a_stored"]) / int(r["approvals"]) for r in rows if r["arrivals"] == k)
             for k in ("trace", "poisson")}
    assert worst["trace"] > worst["poisson"]                      # the worst real month beats every Poisson slice
    for (repo, kind), (c, e1, n) in tot.items():
        if kind == "trace":
            assert e1 > 0, repo                                   # a 1-hour expiry leaks for every library
            assert c < tot[(repo, "poisson")][0], repo             # real bursts lower (c) re-prompts vs Poisson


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
    sh([PY, "empirical_churn.py", *(["--fetch"] if "--fetch-churn" in sys.argv else [])], cwd=h)
    sh([PY, "trace_replay.py"], cwd=h)
    sh([PY, "make_paper_inputs.py"], cwd=h)
    verify()


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        verify()
    else:
        main()
