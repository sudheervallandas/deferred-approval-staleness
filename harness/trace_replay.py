"""Trace-driven replay: RQ3 with policy-change arrival times taken from real
policy repositories instead of a Poisson process.

For each repository in results/empirical_churn.json with enough commits for
interval statistics, the 365-day window is cut into twelve consecutive 30-day
slices (the last 5 days are dropped). In each slice, every policy-touching
commit becomes one policy change at its real (relative) landing time; the kind
of change is drawn from the baseline mix, as in the main sweep. Each slice gets
2,000 approvals with delays log-uniform between 1 minute and 24 hours, exactly
as in RQ3. As a control, the same number of slices is run with Poisson arrivals
at the repository's own mean rate, so the effect of burstiness can be seen at
an equal mean rate.

Every distinct policy version is checked by all three engines against the
reference evaluator; the script stops on any disagreement.

Writes results/trace_replay.csv and results/trace_agreement.json.
"""
from __future__ import annotations

import csv
import json
import os
import random
import sys
import time

import engines as E
import policies as P
import simulate as S
from risk import risk_record

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(HERE, "results")
N = 2000
SLICES = 12


def trace_timeline(times_h: list[float], key: str) -> S.Timeline:
    rng = random.Random(f"trace-{key}")
    hist = P.History(rng)
    times, versions, ops = [0.0], [hist.current], ["initial"]
    for t in sorted(times_h):
        ops.append(hist.change())
        times.append(t)
        versions.append(hist.current)
    return S.Timeline(times, versions, [P.digest(v) for v in versions], ops)


def poisson_timeline(lam: float, key: str) -> S.Timeline:
    rng = random.Random(f"trace-poisson-{key}")
    hist = P.History(rng)
    times, versions, ops = [0.0], [hist.current], ["initial"]
    t = 0.0
    while True:
        t += rng.expovariate(lam)
        if t >= S.H:
            break
        ops.append(hist.change())
        times.append(t)
        versions.append(hist.current)
    return S.Timeline(times, versions, [P.digest(v) for v in versions], ops)


def main() -> None:
    churn = json.load(open(os.path.join(RES, "empirical_churn.json")))
    calls = [json.loads(l) for l in open(os.path.join(HERE, "data", "calls.jsonl"))]
    recs = [risk_record(c["tool"], c["args"]) for c in calls]
    tls = {}
    for r in churn["repos"]:
        if not r["interval_stats_reported"]:
            continue
        for k in range(SLICES):
            lo, hi = k * S.H, (k + 1) * S.H
            ts = [t - lo for t in r["policy_commit_hours"] if lo <= t < hi]
            tls[(r["short"], "trace", k)] = trace_timeline(ts, f"{r['repo']}-{k}")
            tls[(r["short"], "poisson", k)] = poisson_timeline(r["mean_rate_per_hour"], f"{r['repo']}-{k}")
    by_digest: dict[str, dict] = {}
    for tl in tls.values():
        for dg, v in zip(tl.digests, tl.versions):
            by_digest.setdefault(dg, v)
    ref = {dg: [P.reference_decide(v, x) for x in recs] for dg, v in by_digest.items()}
    print(f"{len(by_digest)} distinct policy versions", flush=True)
    agreement = {}
    for eng in E.ENGINES:
        t0 = time.time()
        mism = sum(sum(a != b for a, b in zip(E.evaluate(eng, v, recs), ref[dg])) for dg, v in by_digest.items())
        agreement[eng] = {"versions": len(by_digest), "pairs": len(by_digest) * len(recs), "mismatched_pairs": mism,
                          "seconds": round(time.time() - t0, 1)}
        print(eng, agreement[eng], flush=True)
    json.dump(agreement, open(os.path.join(RES, "trace_agreement.json"), "w"), indent=2)
    if any(a["mismatched_pairs"] for a in agreement.values()):
        sys.exit("engines disagree; stopping")
    oracle = lambda dg: ref[dg]
    hdr = ["repo", "arrivals", "slice", "changes", "approvals", "changed", "stale", "drift"]
    for k in ("executed", "stale_exec", "drift_exec", "reprompts", "blocked"):
        hdr += [f"{k}:{x}" for x in S.RULES]
    rows = []
    for (repo, kind, k), tl in tls.items():
        c = S.run_cell(tl, oracle, 500 + k, N, None)
        row = [repo, kind, k, len(tl.times) - 1, c.approvals, c.changed, c.stale, c.drift]
        for f in ("executed", "stale_exec", "drift_exec", "reprompts", "blocked"):
            row += [getattr(c, f)[x] for x in S.RULES]
        rows.append(row)
    with open(os.path.join(RES, "trace_replay.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(hdr)
        w.writerows(rows)
    print("trace replay done", flush=True)


if __name__ == "__main__":
    main()
