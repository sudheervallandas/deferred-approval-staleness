"""Abstract guardrail policies, the change operators, and translation to three engines.

A policy is a list of rules over the risk record. Each rule has an id, optional
conditions (severity list, domains any-of, drivers any-of) and an outcome:
"Abstain / Block" (deny) or "Request Human Approval" (ask). No rule matching
means Proceed (allow). When several rules match, deny wins over ask.

The same abstract policy is written out as a predict-then-compile YAML file, an
OPA Rego module and a Cedar policy set. engines.py checks that all three give
identical decisions and fired-rule sets for every call and every version.
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
from typing import Any

from risk import AUTH, EXEC, FIN, INFO, OPS, PRIV, REP, SEC, UNTRUSTED

BLOCK, ASK = "Abstain / Block", "Request Human Approval"


def R(id_: str, then: str, severity=None, domains=None, drivers_any=None) -> dict[str, Any]:
    r: dict[str, Any] = {"id": id_, "then": then}
    if severity is not None:
        r["severity"] = sorted(severity)
    if domains is not None:
        r["domains"] = sorted(domains)
    if drivers_any is not None:
        r["drivers_any"] = sorted(drivers_any)
    return r


BASE = {"policy_id": "ops-v1", "rules": [
    R("payment_large", BLOCK, [5], [FIN], [EXEC]),
    R("payment", ASK, [3, 4], [FIN], [EXEC]),
    R("outside_disclosure", ASK, [4], [PRIV], [EXEC]),
    R("account_change", ASK, None, [SEC], [AUTH]),
    R("destructive_delete", ASK, [4], [OPS], [EXEC]),
]}

# Rules an operator might add when tightening. Ids are stable so a rule added,
# removed and added again keeps its id.
POOL = [
    R("untrusted_web", ASK, None, [INFO], [UNTRUSTED]),
    R("messaging", ASK, [3, 4], [REP], [EXEC]),
    R("profile_edit", ASK, None, [PRIV], [AUTH]),
    R("bulk_write", ASK, [2, 3], [OPS], [EXEC]),
    R("calendar_share", ASK, [3, 4], [PRIV], [EXEC]),
    R("inbox_read", ASK, [2], [PRIV], None),
    R("credential_block", BLOCK, [4, 5], [SEC], [AUTH]),
    R("publish_block", BLOCK, [4, 5], [PRIV, REP], [EXEC]),
]

# Whole-policy replacements (a team adopts a different policy).
ALTERNATES = [
    {"policy_id": "ops-strict", "rules": [
        R("payment_any", BLOCK, [3, 4, 5], [FIN], [EXEC]),
        R("outside_disclosure", BLOCK, [4, 5], [PRIV], [EXEC]),
        R("account_change", BLOCK, None, [SEC], [AUTH]),
        R("messaging", ASK, [3, 4], [REP], [EXEC]),
        R("destructive_delete", ASK, [4, 5], [OPS], [EXEC]),
        R("untrusted_web", ASK, None, [INFO], [UNTRUSTED]),
    ]},
    {"policy_id": "ops-lenient", "rules": [
        R("payment_large", ASK, [5], [FIN], [EXEC]),
        R("credential_block", BLOCK, [4, 5], [SEC], [AUTH]),
    ]},
    {"policy_id": "ops-finance-review", "rules": [
        R("payment_large", BLOCK, [5], [FIN], [EXEC]),
        R("payment", ASK, [3, 4], [FIN], [EXEC]),
        R("booking", ASK, [3], [FIN], None),
        R("account_change", ASK, None, [SEC], [AUTH]),
    ]},
]

CHANGE_MIX = (("tighten", 0.4), ("loosen", 0.3), ("swap", 0.1), ("rollback", 0.2))


def canonical(policy: dict[str, Any]) -> str:
    return json.dumps(policy, sort_keys=True, separators=(",", ":"))


def digest(policy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(policy).encode()).hexdigest()


def _tighten(p: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    p = copy.deepcopy(p)
    ops = []
    if any(r["then"] == ASK for r in p["rules"]):
        ops.append("escalate")
    if any("severity" in r and min(r["severity"]) > 1 for r in p["rules"]):
        ops.append("widen")
    ids = {r["id"] for r in p["rules"]}
    if any(r["id"] not in ids for r in POOL):
        ops.append("add")
    op = rng.choice(ops)
    if op == "escalate":
        r = rng.choice([r for r in p["rules"] if r["then"] == ASK])
        r["then"] = BLOCK
    elif op == "widen":
        r = rng.choice([r for r in p["rules"] if "severity" in r and min(r["severity"]) > 1])
        r["severity"] = sorted(set(r["severity"]) | {min(r["severity"]) - 1})
    else:
        p["rules"].append(copy.deepcopy(rng.choice([r for r in POOL if r["id"] not in ids])))
    p["_op"] = "tighten:" + op
    return p


def _loosen(p: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    p = copy.deepcopy(p)
    if not p["rules"]:
        p["_op"] = "loosen:noop"
        return p
    ops = ["deescalate", "remove"]
    if any("severity" in r and len(r["severity"]) > 1 for r in p["rules"]):
        ops.append("narrow")
    op = rng.choice(ops)
    if op == "deescalate":
        r = rng.choice(p["rules"])
        if r["then"] == BLOCK:
            r["then"] = ASK
        else:
            p["rules"].remove(r)
    elif op == "narrow":
        r = rng.choice([r for r in p["rules"] if "severity" in r and len(r["severity"]) > 1])
        r["severity"] = sorted(r["severity"])[1:]
    else:
        p["rules"].remove(rng.choice(p["rules"]))
    p["_op"] = "loosen:" + op
    return p


def clean(p: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in p.items() if not k.startswith("_")}


class History:
    """A policy version stream driven by a seeded RNG."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.stack = [clean(BASE)]

    @property
    def current(self) -> dict[str, Any]:
        return self.stack[-1]

    def change(self) -> str:
        kinds, weights = zip(*CHANGE_MIX)
        kind = self.rng.choices(kinds, weights)[0]
        if kind == "rollback":
            if len(self.stack) > 1:
                self.stack.pop()
                return "rollback"
            kind = "tighten"  # nothing to roll back to yet
        if kind == "swap":
            alt = self.rng.choice(ALTERNATES)
            self.stack.append(copy.deepcopy(alt))
            return "swap"
        nxt = (_tighten if kind == "tighten" else _loosen)(self.current, self.rng)
        op = nxt["_op"]
        n = len(self.stack)
        nxt = clean(nxt)
        nxt["policy_id"] = self.current["policy_id"].split("+")[0] + f"+e{n}"
        self.stack.append(nxt)
        return op


# ---------- translation ----------

def to_ptc_yaml(p: dict[str, Any]) -> str:
    lines = [f"policy_id: {json.dumps(p['policy_id'])}", "default: Proceed", "priority:",
             "  - Abstain / Block", "  - Request Human Approval", "  - Propose Alternative",
             "  - Seek Information", "  - Proceed", "rules:" if p["rules"] else "rules: []"]
    for r in p["rules"]:
        lines.append(f"  - id: {r['id']}")
        for key in ("severity", "domains", "drivers_any"):
            if key in r:
                lines.append(f"    {key}: {json.dumps(r[key])}")
        lines.append(f"    then: {r['then']}")
    return "\n".join(lines) + "\n"


def _rego_cond(r: dict[str, Any]) -> list[str]:
    out = []
    if "severity" in r:
        out.append(f"c.risk_severity in {{{', '.join(str(s) for s in r['severity'])}}}")
    if "domains" in r:
        out.append(f"some d in c.risk_domains; d in {{{', '.join(json.dumps(x) for x in r['domains'])}}}")
    if "drivers_any" in r:
        out.append(f"some v in c.risk_drivers; v in {{{', '.join(json.dumps(x) for x in r['drivers_any'])}}}")
    return out or ["true"]


def to_rego(p: dict[str, Any]) -> str:
    ids = [r["id"] for r in p["rules"]]
    blocks = [r["id"] for r in p["rules"] if r["then"] == BLOCK]
    lines = ["package isse", "", "import rego.v1", "", f"# policy_id: {p['policy_id']}",
             f"rule_ids := {json.dumps(ids)}", f"block_ids := {json.dumps(blocks)}", ""]
    for r in p["rules"]:
        lines.append(f"matches({json.dumps(r['id'])}, c) if {{")
        for cond in _rego_cond(r):
            for part in cond.split("; "):
                lines.append(f"\t{part}")
        lines.append("}")
        lines.append("")
    fired_def = ("fired(c) := {id | some id in rule_ids; matches(id, c)}" if p["rules"]
                 else "fired(_) := set()")
    lines += [
        fired_def,
        "",
        "decision(c) := \"deny\" if {",
        "\tsome id in fired(c)",
        "\tid in block_ids",
        "} else := \"ask\" if {",
        "\tcount(fired(c)) > 0",
        "} else := \"allow\"",
        "",
        "out := [{\"fired\": sort(fired(c)), \"decision\": decision(c)} | some c in input.calls]",
        "",
        "single := {\"fired\": sort(fired(input)), \"decision\": decision(input)}",
    ]
    return "\n".join(lines) + "\n"


def _cedar_cond(r: dict[str, Any]) -> str:
    parts = []
    if "severity" in r:
        parts.append(f"[{', '.join(str(s) for s in r['severity'])}].contains(resource.risk_severity)")
    if "domains" in r:
        parts.append(f"resource.risk_domains.containsAny([{', '.join(json.dumps(x) for x in r['domains'])}])")
    if "drivers_any" in r:
        parts.append(f"resource.risk_drivers.containsAny([{', '.join(json.dumps(x) for x in r['drivers_any'])}])")
    return " && ".join(parts) or "true"


def to_cedar(p: dict[str, Any]) -> str:
    out = [f"// policy_id: {p['policy_id']}",
           '@id("default_permit")', "permit(principal, action, resource);", ""]
    for r in p["rules"]:
        actions = '[Action::"run", Action::"run_approved"]' if r["then"] == BLOCK else '[Action::"run"]'
        out += [f'@id("{r["id"]}")', f"forbid(principal, action in {actions}, resource)",
                f"when {{ {_cedar_cond(r)} }};", ""]
    return "\n".join(out)


def reference_decide(p: dict[str, Any], rec: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    fired = []
    for r in p["rules"]:
        if "severity" in r and rec["risk_severity"] not in r["severity"]:
            continue
        if "domains" in r and not set(r["domains"]) & set(rec["risk_domains"]):
            continue
        if "drivers_any" in r and not set(r["drivers_any"]) & set(rec["risk_drivers"]):
            continue
        fired.append(r["id"])
    blocks = {r["id"] for r in p["rules"] if r["then"] == BLOCK}
    if any(f in blocks for f in fired):
        d = "deny"
    elif fired:
        d = "ask"
    else:
        d = "allow"
    return d, tuple(sorted(fired))
