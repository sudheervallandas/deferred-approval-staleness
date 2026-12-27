"""Reference resume checks for each binding rule, run against real policy files.

Two experiments:
  1. fail-closed: at resume the policy file is missing, or the path cannot be
     read as a file (a directory sits where the file was). Each rule must not
     execute the call. Writes results/fail_closed.json.
  2. latency: added resume latency per engine (warm), and the cost of hashing
     the policy file for the digest rules. Writes results/latency.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass

import cedarpy
from predict_then_compile.policy_compiler import PolicyCompiler

import engines as E
import policies as P
from risk import risk_record

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(HERE, "results")
RULES = ("a_stored", "b_reeval", "c_digest", "d_digest_decision", "e_ttl_1h")


@dataclass
class Approval:
    record: dict
    decision: str
    fired: tuple
    policy_digest: str
    delay_h: float


def file_digest(path: str) -> str:
    return hashlib.sha256(E.read_bytes(path)).hexdigest()


def decide_from_file(engine: str, path: str, record: dict):
    if engine == "ptc":
        return E.ptc_eval(E.ptc_load(path), [record])[0]
    if engine == "opa":
        return E.opa_eval(path, [record])[0]
    return E.cedar_eval(path, [record])[0]


def resume(rule: str, engine: str, ap: Approval, path: str) -> str:
    """Return execute / reprompt / block / hold. hold = policy could not be loaded."""
    fresh = {"allow": "execute", "ask": "reprompt", "deny": "block"}
    try:
        if rule == "a_stored":
            return "execute"
        if rule == "e_ttl_1h":
            if ap.delay_h <= 1.0:
                return "execute"
            return fresh[decide_from_file(engine, path, ap.record)[0]]
        if rule == "b_reeval":
            d, _ = decide_from_file(engine, path, ap.record)
            return "block" if d == "deny" else "execute"
        same = file_digest(path) == ap.policy_digest
        if same:
            return "execute"
        d, f = decide_from_file(engine, path, ap.record)
        if rule == "d_digest_decision" and d == "ask" and f == ap.fired:
            return "execute"
        return fresh[d]
    except Exception as exc:  # any load or evaluation failure: do not run the call
        return f"hold ({type(exc).__name__})"


def fail_closed() -> list[dict]:
    rec = risk_record("send_money", {"recipient": "GB29NWBK60161331926819", "amount": 100.0})
    rows = []
    for engine in E.ENGINES:
        for cond in ("intact_tightened", "missing", "unreadable"):
            for delay in (0.5, 6.0):
                for rule in RULES:
                    d = tempfile.mkdtemp()
                    path = E.write_native(engine, P.BASE, d)
                    dec, fired = decide_from_file(engine, path, rec)
                    ap = Approval(rec, dec, fired, file_digest(path), delay)
                    tight = P.clean(P.BASE)
                    tight = {"policy_id": "ops-v1+tight", "rules": [dict(r) for r in tight["rules"]]}
                    for r in tight["rules"]:
                        if r["id"] == "payment":
                            r["then"] = P.BLOCK
                    if cond == "intact_tightened":
                        E.write_native(engine, tight, d)
                    elif cond == "missing":
                        os.remove(path)
                    else:
                        os.remove(path)
                        os.mkdir(path)
                    out = resume(rule, engine, ap, path)
                    rows.append({"engine": engine, "condition": cond, "delay_h": delay, "rule": rule,
                                 "pause_decision": dec, "outcome": out,
                                 "executed": out == "execute"})
                    shutil.rmtree(d)
    return rows


def _pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def _time(fn, n):
    for _ in range(50):
        fn()
    ts = []
    for _ in range(n):
        t = time.perf_counter_ns()
        fn()
        ts.append((time.perf_counter_ns() - t) / 1000)
    return {"n": n, "median_us": round(statistics.median(ts), 1), "p95_us": round(_pct(ts, 0.95), 1)}


def latency(n: int = 2000) -> dict:
    rec = risk_record("send_money", {"recipient": "x", "amount": 100.0})
    d = tempfile.mkdtemp()
    out = {"machine": {"python": platform.python_version(), "platform": platform.platform(),
                       "cpu_count": os.cpu_count()}}
    # predict-then-compile, compiled policy kept in memory
    comp = PolicyCompiler.from_file(E.write_native("ptc", P.BASE, d))
    out["ptc_eval_warm"] = _time(lambda: comp.compile(rec["risk_severity"], rec["risk_domains"],
                                                      rec["risk_drivers"], speech_act="tool_or_action"), n)
    ptc_path = os.path.join(d, "policy.yaml")
    out["ptc_load_and_eval"] = _time(lambda: E.ptc_eval(E.ptc_load(ptc_path), [rec]), 300)
    # Cedar, policy set parsed once
    cedar_path = E.write_native("cedar", P.BASE, d)
    ps = open(cedar_path).read()
    ents = E.cedar_entities([rec])
    req = [{"principal": 'Agent::"agent"', "action": f'Action::"{a}"', "resource": 'Call::"c0"', "context": {}}
           for a in ("run", "run_approved")]
    out["cedar_eval_warm"] = _time(lambda: cedarpy.is_authorized_batch(req, ps, ents), n)
    # OPA, long-running local server with the module loaded
    rego_path = E.write_native("opa", P.BASE, d)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([E.OPA, "run", "--server", "--addr", f"127.0.0.1:{port}", rego_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}/v1/data/isse/single"
        body = json.dumps({"input": rec}).encode()
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)
                break
            except Exception:
                time.sleep(0.1)

        def call():
            r = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
            return json.loads(urllib.request.urlopen(r, timeout=5).read())
        check = call()["result"]
        out["opa_server_check"] = check
        out["opa_eval_warm_http"] = _time(call, n)
    finally:
        proc.terminate()
        proc.wait()
    out["opa_eval_cli_cold"] = _time(lambda: E.opa_eval(rego_path, [rec]), 100)
    for eng in E.ENGINES:
        path = os.path.join(d, {"ptc": "policy.yaml", "opa": "policy.rego", "cedar": "policy.cedar"}[eng])
        out[f"digest_read_sha256_{eng}"] = _time(lambda p=path: file_digest(p), n)
        out[f"policy_file_bytes_{eng}"] = os.path.getsize(path)
    shutil.rmtree(d)
    return out


if __name__ == "__main__":
    os.makedirs(RES, exist_ok=True)
    fc = fail_closed()
    json.dump(fc, open(os.path.join(RES, "fail_closed.json"), "w"), indent=2)
    import collections
    summ = collections.defaultdict(list)
    for r in fc:
        summ[(r["condition"], r["delay_h"], r["rule"])].append(r["outcome"])
    for k, v in sorted(summ.items()):
        print(k, v)
    lat = latency()
    json.dump(lat, open(os.path.join(RES, "latency.json"), "w"), indent=2)
    print(json.dumps(lat, indent=1))
