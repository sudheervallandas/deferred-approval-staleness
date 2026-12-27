"""Empirical policy-churn calibration from public policy-as-code repositories.

The simulation draws policy changes from a Poisson process at 0.01, 0.05, 0.2
and 1.0 changes per hour, plus a bursty variant. This script measures how
often policy files actually change in four public policy libraries, so the
simulated rates can be compared with real histories.

What is measured, per repository:
  * the default branch is pinned to the last commit before the window end
    (HEAD SHA recorded), and its first-parent history is walked back to the
    window start, so every commit counted is one change as it landed on the
    default branch (squash merges, rebase merges and merge commits alike);
  * a commit counts as a policy change if it touches at least one policy file
    (per-repository path rules below; tests, fixtures, docs and CI excluded);
  * its arrival time is the committer date, i.e. when it landed on the branch.

Usage:
  python empirical_churn.py           recompute results/empirical_churn.json
                                      offline from data/empirical_churn_commits.json
  python empirical_churn.py --fetch   re-fetch commit histories from the GitHub
                                      REST API (uses a token from GITHUB_TOKEN
                                      if set, to raise the rate limit; never stored)
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import json
import math
import os
import re
import statistics
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(HERE, "data", "empirical_churn_commits.json")
OUT = os.path.join(HERE, "results", "empirical_churn.json")
SINCE = "2025-12-01T00:00:00Z"
UNTIL = "2026-12-01T00:00:00Z"   # exclusive; 365 days = 8,760 hours
API = "https://api.github.com"


def _not_hidden(p: str) -> bool:
    return not any(seg.startswith(".") for seg in p.split("/")[:-1])


def _gatekeeper(p: str) -> bool:
    if not re.match(r"(library|mutation|src)/", p) or not p.endswith((".yaml", ".yml", ".rego")):
        return False
    base = p.rsplit("/", 1)[-1]
    return not (base.endswith("_test.rego") or base in ("suite.yaml", "artifacthub-pkg.yml", "kustomization.yaml")
                or "/tests/" in p or "/test/" in p)


def _kyverno(p: str) -> bool:
    if p.startswith(("_", "test/")) or "/" not in p or not p.endswith((".yaml", ".yml")) or not _not_hidden(p):
        return False
    base = p.rsplit("/", 1)[-1]
    return base not in ("artifacthub-pkg.yml", "artifacthub-pkg.yaml", "kustomization.yaml", "chainsaw-test.yaml",
                        "kyverno-test.yaml") and not re.search(r"(^|/)(test|tests|resources?)/", p)


def _trivy(p: str) -> bool:
    return p.startswith(("checks/", "lib/")) and p.endswith(".rego") and not p.endswith("_test.rego") \
        and "/test/" not in p


def _regolibrary(p: str) -> bool:
    if not re.match(r"(rules|controls|frameworks)/", p) or not p.endswith((".rego", ".json")):
        return False
    return "/test/" not in p and "/tests/" not in p and "/input/" not in p and not p.endswith("expected.json")


def _kics(p: str) -> bool:
    if not p.startswith(("assets/queries/", "assets/libraries/")) or not p.endswith((".rego", "metadata.json")):
        return False
    return "/test/" not in p and "/tests/" not in p


REPOS = {
    "open-policy-agent/gatekeeper-library": {"short": "Gatekeeper library", "lang": "Rego (OPA Gatekeeper)",
        "rule": "library/, mutation/ and src/ templates, constraints and Rego; tests and suites excluded",
        "is_policy": _gatekeeper},
    "kyverno/policies": {"short": "Kyverno policies", "lang": "Kyverno YAML / CEL",
        "rule": "policy YAML in policy folders; hidden test folders, test resources and package metadata excluded",
        "is_policy": _kyverno},
    "aquasecurity/trivy-checks": {"short": "Trivy checks", "lang": "Rego (Trivy)",
        "rule": "Rego under checks/ and lib/; _test.rego and test folders excluded",
        "is_policy": _trivy},
    "Checkmarx/kics": {"short": "KICS queries", "lang": "Rego (KICS)",
        "rule": "query Rego and metadata under assets/queries/ and assets/libraries/; test folders excluded",
        "is_policy": _kics},
    "kubescape/regolibrary": {"short": "Kubescape regolibrary", "lang": "Rego (Kubescape)",
        "rule": "rules/, controls/ and frameworks/ Rego and JSON; test inputs and expected outputs excluded",
        "is_policy": _regolibrary},
}


def ts(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------- fetching
def _get(path: str):
    tok = os.environ.get("GITHUB_TOKEN")
    hdr = {"Accept": "application/vnd.github+json", "User-Agent": "deferred-approval-staleness"}
    if tok:
        hdr["Authorization"] = "Bearer " + tok
    with urllib.request.urlopen(urllib.request.Request(API + path, headers=hdr), timeout=60) as f:
        return json.load(f)


def _files(repo: str, c: dict) -> tuple[list[str], bool]:
    if len(c["parents"]) > 1:   # merge commit: diff against the first parent
        d = _get(f"/repos/{repo}/compare/{c['parents'][0]}...{c['sha']}")
        files = [f["filename"] for f in d.get("files", [])]
        return files, len(files) >= 300
    files, page = [], 1
    while True:
        d = _get(f"/repos/{repo}/commits/{c['sha']}?per_page=300&page={page}")
        got = [f["filename"] for f in d.get("files", [])]
        files += got
        if len(got) < 300 or page >= 10:
            return files, len(got) >= 300 and page >= 10
        page += 1


def fetch_repo(repo: str) -> dict:
    info = _get(f"/repos/{repo}")
    br = info["default_branch"]
    q = urllib.parse.urlencode({"sha": br, "until": UNTIL, "per_page": 1})
    head = _get(f"/repos/{repo}/commits?{q}")[0]
    listed, page = {}, 1
    while True:
        q = urllib.parse.urlencode({"sha": head["sha"], "since": SINCE, "until": UNTIL, "per_page": 100, "page": page})
        got = _get(f"/repos/{repo}/commits?{q}")
        for c in got:
            listed[c["sha"]] = c
        if len(got) < 100:
            break
        page += 1
    chain, sha = [], head["sha"]
    while sha in listed:            # first-parent walk back to the window start
        c = listed[sha]
        chain.append(c)
        sha = c["parents"][0]["sha"] if c["parents"] else None
    lo, hi = ts(SINCE), ts(UNTIL)
    chain = [c for c in chain if lo <= ts(c["commit"]["committer"]["date"]) < hi]
    with cf.ThreadPoolExecutor(8) as ex:
        file_lists = list(ex.map(lambda c: _files(repo, {"sha": c["sha"], "parents": [p["sha"] for p in c["parents"]]}),
                                 chain))
    commits = []
    for c, (files, trunc) in zip(chain, file_lists):
        a = c.get("author") or {}
        commits.append({"sha": c["sha"], "committed_at": c["commit"]["committer"]["date"],
                        "authored_at": c["commit"]["author"]["date"], "author_login": a.get("login"),
                        "is_merge": len(c["parents"]) > 1, "subject": c["commit"]["message"].split("\n", 1)[0][:120],
                        "files": files, "files_truncated": trunc})
    return {"repo": repo, "default_branch": br, "stars_at_fetch": info["stargazers_count"],
            "head_sha": head["sha"], "head_committed_at": head["commit"]["committer"]["date"],
            "listed_commits_in_window": len(listed), "first_parent_commits_in_window": len(commits),
            "commits": commits}


def fetch() -> None:
    raw = {"window": {"since_utc": SINCE, "until_utc_exclusive": UNTIL},
           "fetched_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "repos": [fetch_repo(r) for r in REPOS]}
    os.makedirs(os.path.dirname(RAW), exist_ok=True)
    json.dump(raw, open(RAW, "w"), indent=1)
    print(f"fetched {sum(len(r['commits']) for r in raw['repos'])} first-parent commits", flush=True)


# ---------------------------------------------------------------- analysis
def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    f = math.floor(k)
    return xs[f] + (xs[min(f + 1, len(xs) - 1)] - xs[f]) * (k - f)


def peak(times: list[float], w: float) -> int:
    best, j = 0, 0
    for i in range(len(times)):
        while times[j] < times[i] - w + 1e-9:
            j += 1
        best = max(best, i - j + 1)
    return best


EPISODE_GAP_H = 10 / 60   # commits landing within 10 minutes of the previous one form one episode
MIN_GAPS = 10             # interval statistics are reported only with at least this many gaps


def episodes(times: list[float]) -> list[int]:
    sizes = []
    for i, t in enumerate(times):
        if i and t - times[i - 1] <= EPISODE_GAP_H:
            sizes[-1] += 1
        else:
            sizes.append(1)
    return sizes


def summarise(r: dict, lo: float, hours: float) -> dict:
    spec = REPOS[r["repo"]]
    pol = [c for c in r["commits"] if any(spec["is_policy"](p) for p in c["files"])]
    times = sorted((ts(c["committed_at"]) - lo) / 3600 for c in pol)
    gaps = [b - a for a, b in zip(times, times[1:])]
    lam = len(times) / hours
    ep = episodes(times)
    ok = len(gaps) >= MIN_GAPS
    mean_gap = statistics.fmean(gaps) if gaps else float("nan")
    g = (lambda f: f() if ok else None)
    per_day = {}
    for t in times:
        per_day[int(t // 24)] = per_day.get(int(t // 24), 0) + 1
    n_files = [sum(spec["is_policy"](p) for p in c["files"]) for c in pol]
    return {
        "repo": r["repo"], "short": spec["short"], "language": spec["lang"], "policy_file_rule": spec["rule"],
        "head_sha": r["head_sha"], "head_committed_at": r["head_committed_at"],
        "first_parent_commits": len(r["commits"]), "policy_commits": len(pol),
        "bot_policy_commits": sum(bool(c["author_login"] and c["author_login"].endswith("[bot]")) for c in pol),
        "merge_policy_commits": sum(c["is_merge"] for c in pol),
        "first_policy_commit_utc": min(c["committed_at"] for c in pol),
        "last_policy_commit_utc": max(c["committed_at"] for c in pol),
        "mean_rate_per_hour": lam,
        "active_days": len(per_day), "rate_on_active_days_per_hour": len(times) / (24 * len(per_day)),
        "peak_1h": peak(times, 1.0), "peak_24h": peak(times, 24.0), "peak_7d": peak(times, 168.0),
        "peak_30d_rate_per_hour": peak(times, 720.0) / 720.0,
        "interval_stats_reported": ok, "n_gaps": len(gaps),
        "gap_median_h": g(lambda: statistics.median(gaps)), "gap_p10_h": g(lambda: pct(gaps, 0.10)),
        "gap_p25_h": g(lambda: pct(gaps, 0.25)), "gap_mean_h": g(lambda: mean_gap),
        "gap_cv": g(lambda: statistics.pstdev(gaps) / mean_gap),
        "frac_gap_le_1h": g(lambda: sum(x <= 1 for x in gaps) / len(gaps)),
        "frac_gap_le_4h": g(lambda: sum(x <= 4 for x in gaps) / len(gaps)),
        "frac_gap_le_24h": g(lambda: sum(x <= 24 for x in gaps) / len(gaps)),
        "episodes_10min": len(ep), "episode_mean_size": len(times) / len(ep), "episode_max_size": max(ep),
        "frac_commits_in_multi_episodes": sum(s for s in ep if s > 1) / len(times),
        "poisson_frac_gap_le_1h": 1 - math.exp(-lam * 1),
        "poisson_frac_gap_le_4h": 1 - math.exp(-lam * 4),
        "poisson_frac_gap_le_24h": 1 - math.exp(-lam * 24),
        "median_policy_files_per_commit": statistics.median(n_files),
        "policy_commit_hours": times,
        "policy_commits_detail": [{"sha": c["sha"], "committed_at": c["committed_at"], "author_login": c["author_login"],
                                   "is_merge": c["is_merge"], "policy_files": f, "subject": c["subject"]}
                                  for c, f in zip(pol, n_files)],
    }


def analyse() -> dict:
    raw = json.load(open(RAW))
    lo, hi = ts(raw["window"]["since_utc"]), ts(raw["window"]["until_utc_exclusive"])
    hours = (hi - lo) / 3600
    repos = [summarise(r, lo, hours) for r in raw["repos"]]
    all_gaps = []
    for s in repos:
        t = s["policy_commit_hours"]
        if s["interval_stats_reported"]:
            all_gaps += [b - a for a, b in zip(t, t[1:])]
    out = {"window": raw["window"], "window_hours": hours, "fetched_at_utc": raw["fetched_at_utc"],
           "method": "first-parent history of the default branch pinned at head_sha; a commit counts if it touches "
                     "at least one policy file; arrival time = committer date (UTC)",
           "simulated_rates_per_hour": [0.01, 0.05, 0.2, 1.0],
           "simulated_burst": {"cluster_size": 3, "mean_gap_minutes": 10},
           "pooled": {"policy_commits": sum(s["policy_commits"] for s in repos),
                      "min_mean_rate": min(s["mean_rate_per_hour"] for s in repos),
                      "max_mean_rate": max(s["mean_rate_per_hour"] for s in repos),
                      "max_peak_1h": max(s["peak_1h"] for s in repos),
                      "max_peak_24h": max(s["peak_24h"] for s in repos),
                      "max_peak_30d_rate": max(s["peak_30d_rate_per_hour"] for s in repos),
                      "frac_gap_le_1h": sum(g <= 1 for g in all_gaps) / len(all_gaps),
                      "frac_gap_le_24h": sum(g <= 24 for g in all_gaps) / len(all_gaps)},
           "repos": repos}
    json.dump(out, open(OUT, "w"), indent=1)
    return out


if __name__ == "__main__":
    if "--fetch" in sys.argv:
        fetch()
    o = analyse()
    for s in o["repos"]:
        print(s["short"], {k: (round(v, 4) if isinstance(v, float) else v) for k, v in s.items()
                           if not isinstance(v, (list, dict)) and k not in ("repo", "short", "language", "policy_file_rule")})
    print(o["pooled"])
