"""Run one abstract policy version through three real engines, loading each from its file.

- predict-then-compile: PolicyCompiler.from_file on the generated YAML
- Open Policy Agent: the opa binary (opa eval) on the generated Rego module
- Cedar: cedarpy (Rust Cedar bindings) on the generated Cedar policy set

Each returns, per call, (decision in {allow, ask, deny}, sorted fired-rule ids).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Any

import cedarpy
from predict_then_compile.policy_compiler import PolicyCompiler

import policies as P

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPA = os.environ.get("OPA_BIN", os.path.join(HERE, "bin", "opa"))
PTC_MAP = {"Proceed": "allow", "Request Human Approval": "ask", "Abstain / Block": "deny"}

Decision = tuple[str, tuple[str, ...]]


class LoadError(Exception):
    """The policy could not be loaded at all (file missing or unreadable)."""


def write_native(engine: str, policy: dict[str, Any], directory: str) -> str:
    ext = {"ptc": "yaml", "opa": "rego", "cedar": "cedar"}[engine]
    text = {"ptc": P.to_ptc_yaml, "opa": P.to_rego, "cedar": P.to_cedar}[engine](policy)
    path = os.path.join(directory, f"policy.{ext}")
    with open(path, "w") as f:
        f.write(text)
    return path


def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        raise LoadError(f"{type(exc).__name__}: {exc}") from exc


# ---- predict-then-compile ----
def ptc_load(path: str) -> PolicyCompiler:
    read_bytes(path)
    return PolicyCompiler.from_file(path)


def ptc_eval(comp: PolicyCompiler, records: list[dict[str, Any]]) -> list[Decision]:
    out = []
    for r in records:
        res = comp.compile(r["risk_severity"], r["risk_domains"], r["risk_drivers"], speech_act="tool_or_action")
        out.append((PTC_MAP[res.intervention], tuple(sorted(f.rule_id for f in res.fired_rules))))
    return out


# ---- OPA ----
def opa_eval(path: str, records: list[dict[str, Any]]) -> list[Decision]:
    read_bytes(path)
    proc = subprocess.run([OPA, "eval", "-d", path, "-I", "-f", "json", "data.isse.out"],
                          input=json.dumps({"calls": records}), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"opa eval failed: {proc.stderr.strip()[:500]} {proc.stdout.strip()[:500]}")
    val = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    return [(v["decision"], tuple(v["fired"])) for v in val]


# ---- Cedar ----
def cedar_entities(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ents = [{"uid": {"__entity": {"type": "Agent", "id": "agent"}}, "attrs": {}, "parents": []}]
    for i, r in enumerate(records):
        ents.append({"uid": {"__entity": {"type": "Call", "id": f"c{i}"}},
                     "attrs": {"risk_severity": r["risk_severity"], "risk_domains": r["risk_domains"],
                               "risk_drivers": r["risk_drivers"]}, "parents": []})
    return ents


def cedar_eval(path: str, records: list[dict[str, Any]]) -> list[Decision]:
    text = read_bytes(path).decode()
    ents = cedar_entities(records)
    reqs = []
    for i in range(len(records)):
        for act in ("run", "run_approved"):
            reqs.append({"principal": 'Agent::"agent"', "action": f'Action::"{act}"',
                         "resource": f'Call::"c{i}"', "context": {}})
    # Cedar reports satisfied policies by position ("policy0", "policy1", ...);
    # map positions back to the @id annotation of each policy, in file order.
    ids = re.findall(r'^@id\("([^"]+)"\)', text, flags=re.M)
    names = {f"policy{k}": name for k, name in enumerate(ids)}
    res = cedarpy.is_authorized_batch(reqs, text, ents)
    out = []
    for i in range(len(records)):
        run, run_ok = res[2 * i], res[2 * i + 1]
        if run.diagnostics.errors or run_ok.diagnostics.errors:
            raise RuntimeError(f"cedar evaluation error: {run.diagnostics.errors}")
        if run.decision == cedarpy.Decision.Allow:
            out.append(("allow", ()))
            continue
        fired = tuple(sorted(names.get(x, x) for x in run.diagnostics.reasons if names.get(x, x) != "default_permit"))
        out.append(("ask" if run_ok.decision == cedarpy.Decision.Allow else "deny", fired))
    return out


def evaluate(engine: str, policy: dict[str, Any], records: list[dict[str, Any]]) -> list[Decision]:
    with tempfile.TemporaryDirectory() as d:
        path = write_native(engine, policy, d)
        if engine == "ptc":
            return ptc_eval(ptc_load(path), records)
        if engine == "opa":
            return opa_eval(path, records)
        return cedar_eval(path, records)


ENGINES = ("ptc", "opa", "cedar")
