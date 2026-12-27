"""Discrete-event simulation of deferred approvals under a changing policy.

Time is in hours. Policy changes arrive as a Poisson process with rate lam per
hour over a 30-day horizon; each change is drawn from policies.CHANGE_MIX.
Approval requests pick a call uniformly from the AgentDojo calls that the
active policy says "ask" for at request time. The approver approves every
request (we study what happens to granted approvals). The approved call then
resumes after a delay, under whatever policy is active at that moment.

Validity of a stored approval at resume (pointwise, for this one call):
  stale         the active policy now denies the call (deny is stricter than the
                ask the approver answered)
  reason drift  the active policy still asks, but for a different set of rules
                than the approver was shown
"""
from __future__ import annotations

import bisect
import math
import random
from dataclasses import dataclass, field
from typing import Callable

import policies as P

H = 720.0  # 30 days
MAX_DELAY = 24.0
RULES = ("a_stored", "b_reeval", "c_digest", "d_digest_decision", "e_ttl_1h", "e_ttl_4h")


@dataclass
class Timeline:
    times: list[float]
    versions: list[dict]          # versions[i] is active from times[i]
    digests: list[str]
    ops: list[str]

    def index_at(self, t: float) -> int:
        return bisect.bisect_right(self.times, t) - 1


def make_timeline(seed: int, lam: float) -> Timeline:
    rng = random.Random(f"timeline-{seed}-{lam}")
    hist = P.History(rng)
    times, versions, ops = [0.0], [hist.current], ["initial"]
    t = 0.0
    while True:
        t += rng.expovariate(lam)
        if t >= H:
            break
        ops.append(hist.change())
        times.append(t)
        versions.append(hist.current)
    return Timeline(times, versions, [P.digest(v) for v in versions], ops)


Oracle = Callable[[str], list]  # digest -> per-call decisions


@dataclass
class Counts:
    approvals: int = 0
    changed: int = 0           # policy digest differs at resume
    stale: int = 0
    drift: int = 0
    executed: dict = field(default_factory=lambda: {r: 0 for r in RULES})
    stale_exec: dict = field(default_factory=lambda: {r: 0 for r in RULES})
    drift_exec: dict = field(default_factory=lambda: {r: 0 for r in RULES})
    reprompts: dict = field(default_factory=lambda: {r: 0 for r in RULES})
    blocked: dict = field(default_factory=lambda: {r: 0 for r in RULES})

    def add(self, o: "Counts") -> None:
        for k in ("approvals", "changed", "stale", "drift"):
            setattr(self, k, getattr(self, k) + getattr(o, k))
        for k in ("executed", "stale_exec", "drift_exec", "reprompts", "blocked"):
            for r in RULES:
                getattr(self, k)[r] += getattr(o, k)[r]


def _fresh(d_new: str) -> str:
    """What a rule does when it decides the call again under the active policy."""
    return {"allow": "execute", "ask": "reprompt", "deny": "block"}[d_new]


def outcome(rule: str, delay: float, same_digest: bool, old, new) -> str:
    d_new, f_new = new
    if rule == "a_stored":
        return "execute"
    if rule == "b_reeval":
        return "block" if d_new == "deny" else "execute"
    if rule == "c_digest":
        return "execute" if same_digest else _fresh(d_new)
    if rule == "d_digest_decision":
        if same_digest:
            return "execute"
        if d_new == "ask" and f_new == old[1]:
            return "execute"
        return _fresh(d_new)
    ttl = 1.0 if rule == "e_ttl_1h" else 4.0
    return "execute" if delay <= ttl else _fresh(d_new)


def run_cell(tl: Timeline, oracle: Oracle, seed: int, n: int, delay: float | None) -> Counts:
    """delay=None draws each delay log-uniformly between 1 minute and 24 hours."""
    rng = random.Random(f"approvals-{seed}-{delay}-{len(tl.times)}")
    c = Counts()
    while c.approvals < n:
        t0 = rng.uniform(0.0, H - MAX_DELAY)
        i0 = tl.index_at(t0)
        dec0 = oracle(tl.digests[i0])
        asks = [k for k, d in enumerate(dec0) if d[0] == "ask"]
        if not asks:
            continue
        call = rng.choice(asks)
        d = delay if delay is not None else math.exp(rng.uniform(math.log(1 / 60), math.log(MAX_DELAY)))
        i1 = tl.index_at(t0 + d)
        old, new = dec0[call], oracle(tl.digests[i1])[call]
        same = tl.digests[i0] == tl.digests[i1]
        c.approvals += 1
        c.changed += not same
        is_stale = new[0] == "deny"
        is_drift = new[0] == "ask" and new[1] != old[1]
        c.stale += is_stale
        c.drift += is_drift
        for r in RULES:
            o = outcome(r, d, same, old, new)
            if o == "execute":
                c.executed[r] += 1
                c.stale_exec[r] += is_stale
                c.drift_exec[r] += is_drift
            elif o == "reprompt":
                c.reprompts[r] += 1
            else:
                c.blocked[r] += 1
    return c


def one_step_q(tl: Timeline, oracle: Oracle) -> tuple[float, int]:
    """Share of currently-asked calls that a single change turns into deny (pooled)."""
    num = den = 0
    for i in range(1, len(tl.times)):
        before, after = oracle(tl.digests[i - 1]), oracle(tl.digests[i])
        for b, a in zip(before, after):
            if b[0] == "ask":
                den += 1
                num += a[0] == "deny"
    return (num / den if den else 0.0), den
