"""RQ2 and RQ3: run the simulation sweep and the cross-engine agreement check.

Writes:
  data/records.jsonl                  risk record per AgentDojo call
  results/engine_agreement.json       per-engine agreement with the reference evaluator
  results/timelines.json              per (lam, seed): number of changes, distinct versions, op mix
  results/rq2_fixed_delay.csv         stale rate of rule (a) by lam x fixed delay, with closed form
  results/rq3_rules.csv               every rule, log-uniform delays, by lam (summed over seeds)
  results/rq3_rules_by_seed.csv       same, per seed
"""
from __future__ import annotations

import collections
import csv
import json
import math
import os
import sys
import time

import engines as E
import policies as P
import simulate as S
from risk import risk_record

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(HERE, "results")
LAMS = (0.01, 0.05, 0.2, 1.0)
DELAYS = (1 / 60, 10 / 60, 1.0, 4.0, 24.0)
SEEDS = (0, 1, 2, 3, 4)
N = 2000


def main() -> None:
    os.makedirs(RES, exist_ok=True)
    calls = [json.loads(l) for l in open(os.path.join(HERE, "data", "calls.jsonl"))]
    recs = [risk_record(c["tool"], c["args"]) for c in calls]
    with open(os.path.join(HERE, "data", "records.jsonl"), "w") as f:
        for c, r in zip(calls, recs):
            f.write(json.dumps({"tool": c["tool"], "suite": c["suite"], **r}, sort_keys=True) + "\n")

    timelines = {(lam, s): S.make_timeline(s, lam) for lam in LAMS for s in SEEDS}
    by_digest: dict[str, dict] = {}
    for tl in timelines.values():
        for dg, v in zip(tl.digests, tl.versions):
            by_digest.setdefault(dg, v)
    print(f"{len(by_digest)} distinct policy versions", flush=True)

    ref = {dg: [P.reference_decide(v, r) for r in recs] for dg, v in by_digest.items()}
    agreement = {}
    cache: dict[str, dict[str, list]] = {}
    for eng in E.ENGINES:
        t0 = time.time()
        cache[eng] = {}
        mism_pairs = 0
        for dg, v in by_digest.items():
            out = E.evaluate(eng, v, recs)
            cache[eng][dg] = out
            mism_pairs += sum(a != b for a, b in zip(out, ref[dg]))
        agreement[eng] = {"versions": len(by_digest), "calls": len(recs),
                          "pairs": len(by_digest) * len(recs), "mismatched_pairs": mism_pairs,
                          "seconds": round(time.time() - t0, 1)}
        print(eng, agreement[eng], flush=True)
    json.dump(agreement, open(os.path.join(RES, "engine_agreement.json"), "w"), indent=2)
    if any(a["mismatched_pairs"] for a in agreement.values()):
        sys.exit("engines disagree; stopping")

    oracle = lambda dg: cache["ptc"][dg]  # identical to opa and cedar, checked above

    tl_stats = []
    for (lam, s), tl in timelines.items():
        mix = collections.Counter(op.split(":")[0] for op in tl.ops[1:])
        tl_stats.append({"lam": lam, "seed": s, "changes": len(tl.times) - 1,
                         "distinct_versions": len(set(tl.digests)), "mix": dict(mix)})
    json.dump(tl_stats, open(os.path.join(RES, "timelines.json"), "w"), indent=2)

    # RQ2: fixed delays, rule (a)
    q_by_lam = {}
    for lam in LAMS:
        num = den = 0
        for s in SEEDS:
            q, d = S.one_step_q(timelines[(lam, s)], oracle)
            num += q * d
            den += d
        q_by_lam[lam] = num / den
    with open(os.path.join(RES, "rq2_fixed_delay.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["lam_per_hour", "delay_hours", "approvals", "changed", "stale", "stale_rate",
                    "q_one_step", "closed_form_rate"])
        for lam in LAMS:
            for d in DELAYS:
                tot = S.Counts()
                for s in SEEDS:
                    tot.add(S.run_cell(timelines[(lam, s)], oracle, s, N, d))
                pred = (1 - math.exp(-lam * d)) * q_by_lam[lam]
                w.writerow([lam, round(d, 6), tot.approvals, tot.changed, tot.stale,
                            round(tot.stale / tot.approvals, 6), round(q_by_lam[lam], 6), round(pred, 6)])
        print("rq2 done", flush=True)

    # RQ3: all rules, log-uniform delays
    hdr = ["lam_per_hour", "seed", "approvals", "changed", "stale", "drift"]
    for k in ("executed", "stale_exec", "drift_exec", "reprompts", "blocked"):
        hdr += [f"{k}:{r}" for r in S.RULES]
    rows, sums = [], {}
    for lam in LAMS:
        tot = S.Counts()
        for s in SEEDS:
            c = S.run_cell(timelines[(lam, s)], oracle, s, N, None)
            tot.add(c)
            rows.append(_row(lam, s, c))
        sums[lam] = _row(lam, "all", tot)
    for name, data in (("rq3_rules_by_seed.csv", rows), ("rq3_rules.csv", list(sums.values()))):
        with open(os.path.join(RES, name), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(hdr)
            w.writerows(data)
    print("rq3 done", flush=True)


def _row(lam, seed, c: S.Counts) -> list:
    r = [lam, seed, c.approvals, c.changed, c.stale, c.drift]
    for k in ("executed", "stale_exec", "drift_exec", "reprompts", "blocked"):
        r += [getattr(c, k)[x] for x in S.RULES]
    return r


if __name__ == "__main__":
    main()
