"""Sensitivity check for RQ3: does the comparison between binding rules hold
when the policy change stream looks different?

Scenarios (each at the same mean change rate, five seeds, 2,000 approvals per
seed, delays log-uniform between 1 minute and 24 hours, exactly as in RQ3):
  baseline        the main mix (40% tighten, 30% loosen, 10% swap, 20% rollback)
  tighten-heavy   60 / 15 / 10 / 15
  loosen-heavy    20 / 50 / 10 / 20
  no-swaps        45 / 35 /  0 / 20
  bursty          baseline mix, but changes arrive in incident clusters: clusters
                  start at rate lam/3 and each holds 3 changes spaced by
                  exponential gaps with a 10-minute mean (same mean rate lam)

Decisions come from the reference evaluator. Every distinct policy version that
appears here is also evaluated by predict-then-compile, OPA and Cedar, and the
script stops if any engine disagrees with the reference on any call.

Writes results/sensitivity.csv and results/sensitivity_agreement.json.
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
LAMS = (0.05, 0.2)
SEEDS = (0, 1, 2, 3, 4)
N = 2000
MIXES = {
    "baseline": P.CHANGE_MIX,
    "tighten-heavy": (("tighten", 0.6), ("loosen", 0.15), ("swap", 0.1), ("rollback", 0.15)),
    "loosen-heavy": (("tighten", 0.2), ("loosen", 0.5), ("swap", 0.1), ("rollback", 0.2)),
    "no-swaps": (("tighten", 0.45), ("loosen", 0.35), ("swap", 0.0), ("rollback", 0.2)),
    "bursty": P.CHANGE_MIX,
}
BURST = 3
BURST_GAP_H = 10 / 60


def timeline(scenario: str, seed: int, lam: float) -> S.Timeline:
    if scenario == "baseline":
        return S.make_timeline(seed, lam)  # identical to the main sweep
    P.CHANGE_MIX = MIXES[scenario]
    try:
        rng = random.Random(f"sens-{scenario}-{seed}-{lam}")
        hist = P.History(rng)
        times, versions, ops = [0.0], [hist.current], ["initial"]
        t = 0.0
        while True:
            if scenario == "bursty":
                t += rng.expovariate(lam / BURST)
                starts = [t]
                for _ in range(BURST - 1):
                    starts.append(starts[-1] + rng.expovariate(1 / BURST_GAP_H))
            else:
                t += rng.expovariate(lam)
                starts = [t]
            if t >= S.H:
                break
            for u in starts:
                if u >= S.H:
                    break
                ops.append(hist.change())
                times.append(u)
                versions.append(hist.current)
            t = max(t, times[-1])
        return S.Timeline(times, versions, [P.digest(v) for v in versions], ops)
    finally:
        P.CHANGE_MIX = MIXES["baseline"]


def main() -> None:
    calls = [json.loads(l) for l in open(os.path.join(HERE, "data", "calls.jsonl"))]
    recs = [risk_record(c["tool"], c["args"]) for c in calls]
    tls = {(sc, lam, s): timeline(sc, s, lam) for sc in MIXES for lam in LAMS for s in SEEDS}
    by_digest: dict[str, dict] = {}
    for tl in tls.values():
        for dg, v in zip(tl.digests, tl.versions):
            by_digest.setdefault(dg, v)
    ref = {dg: [P.reference_decide(v, r) for r in recs] for dg, v in by_digest.items()}
    print(f"{len(by_digest)} distinct policy versions", flush=True)

    agreement = {}
    for eng in E.ENGINES:
        t0 = time.time()
        mism = 0
        for dg, v in by_digest.items():
            out = E.evaluate(eng, v, recs)
            mism += sum(a != b for a, b in zip(out, ref[dg]))
        agreement[eng] = {"versions": len(by_digest), "pairs": len(by_digest) * len(recs),
                          "mismatched_pairs": mism, "seconds": round(time.time() - t0, 1)}
        print(eng, agreement[eng], flush=True)
    json.dump(agreement, open(os.path.join(RES, "sensitivity_agreement.json"), "w"), indent=2)
    if any(a["mismatched_pairs"] for a in agreement.values()):
        sys.exit("engines disagree; stopping")

    oracle = lambda dg: ref[dg]
    hdr = ["scenario", "lam_per_hour", "seed", "changes", "approvals", "changed", "stale", "drift"]
    for k in ("stale_exec", "drift_exec", "reprompts"):
        hdr += [f"{k}:{r}" for r in S.RULES]
    rows = []
    for sc in MIXES:
        for lam in LAMS:
            for s in SEEDS:
                tl = tls[(sc, lam, s)]
                c = S.run_cell(tl, oracle, s, N, None)
                r = [sc, lam, s, len(tl.times) - 1, c.approvals, c.changed, c.stale, c.drift]
                for k in ("stale_exec", "drift_exec", "reprompts"):
                    r += [getattr(c, k)[x] for x in S.RULES]
                rows.append(r)
    with open(os.path.join(RES, "sensitivity.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(hdr)
        w.writerows(rows)
    print("sensitivity done", flush=True)


if __name__ == "__main__":
    main()
