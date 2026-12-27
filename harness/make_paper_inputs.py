"""Turn results/ into LaTeX macros, tables and figures for the paper.

Every number in the paper's results comes from here, so the text cannot drift
from the data. Outputs go to paper/generated/.
"""
from __future__ import annotations

import collections
import csv
import json
import os

import matplotlib

matplotlib.use("Agg")
matplotlib.rcParams["pdf.fonttype"] = 42  # embed TrueType, not Type 3
matplotlib.rcParams["ps.fonttype"] = 42
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(HERE, "results")
GEN = os.path.join(HERE, "paper", "generated")
os.makedirs(GEN, exist_ok=True)

RULE_NAMES = {"a_stored": "(a) execute as stored", "b_reeval": "(b) re-evaluate at resume",
              "c_digest": "(c) digest, re-prompt on change", "d_digest_decision": "(d) digest + same decision",
              "e_ttl_1h": "(e) expiry, 1 h", "e_ttl_4h": "(e) expiry, 4 h"}
RULES = list(RULE_NAMES)
macros: dict[str, str] = {}


def m(name: str, value) -> None:
    macros[name] = str(value)


def fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", "{,}")


def lam_name(lam: float) -> str:
    return {0.01: "A", 0.05: "B", 0.2: "C", 1.0: "D"}[lam]


def delay_label(h: float) -> str:
    return {1 / 60: "1 min", 10 / 60: "10 min", 1.0: "1 h", 4.0: "4 h", 24.0: "24 h"}.get(h) or f"{h:g} h"


def main() -> None:
    # ---------- data ----------
    calls = [json.loads(l) for l in open(os.path.join(HERE, "data", "calls.jsonl"))]
    m("nCalls", fmt_int(len(calls)))
    m("nTasks", len({(c["suite"], c["task"]) for c in calls}))
    m("nSuites", len({c["suite"] for c in calls}))
    m("nTools", len({c["tool"] for c in calls}))
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import policies as P
    from risk import risk_record
    recs = [risk_record(c["tool"], c["args"]) for c in calls]
    base = collections.Counter(P.reference_decide(P.BASE, r)[0] for r in recs)
    m("baseAllow", base["allow"]); m("baseAsk", base["ask"]); m("baseDeny", base["deny"])
    m("nBaseRules", len(P.BASE["rules"])); m("nPoolRules", len(P.POOL)); m("nAlternates", len(P.ALTERNATES))

    ag = json.load(open(os.path.join(RES, "engine_agreement.json")))
    m("nVersions", fmt_int(ag["ptc"]["versions"]))
    m("nPairs", fmt_int(ag["ptc"]["pairs"]))
    m("nMismatch", sum(a["mismatched_pairs"] for a in ag.values()))

    tls = json.load(open(os.path.join(RES, "timelines.json")))
    for lam in (0.01, 0.05, 0.2, 1.0):
        rows = [t for t in tls if t["lam"] == lam]
        m(f"changes{lam_name(lam)}", fmt_int(sum(t["changes"] for t in rows)))
    mix = collections.Counter()
    for t in tls:
        mix.update(t["mix"])
    m("mixTighten", fmt_int(mix["tighten"])); m("mixLoosen", fmt_int(mix["loosen"]))
    m("mixSwap", fmt_int(mix["swap"])); m("mixRollback", fmt_int(mix["rollback"]))
    m("mixTotal", fmt_int(sum(mix.values())))

    # ---------- RQ2 ----------
    rq2 = list(csv.DictReader(open(os.path.join(RES, "rq2_fixed_delay.csv"))))
    lines = [r"\begin{tabular}{llrrrrr}", r"\toprule",
             r"Change rate & Delay & Changed & Stale & Stale rate & Closed form & Ratio \\", r"\midrule"]
    prev = None
    for r in rq2:
        lam, d = float(r["lam_per_hour"]), float(r["delay_hours"])
        sim, pred = float(r["stale_rate"]), float(r["closed_form_rate"])
        ratio = f"{sim / pred:.2f}" if pred > 0 and int(r["stale"]) >= 10 else "--"
        lam_cell = f"{lam:g}/h" if lam != prev else ""
        if prev is not None and lam != prev:
            lines.append(r"\addlinespace")
        prev = lam
        dl = min((1 / 60, 10 / 60, 1.0, 4.0, 24.0), key=lambda x: abs(x - d))
        lines.append(f"{lam_cell} & {delay_label(dl)} & {fmt_int(int(r['changed']))} & {fmt_int(int(r['stale']))} & "
                     f"{100 * sim:.2f}\\% & {100 * pred:.2f}\\% & {ratio} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    open(os.path.join(GEN, "rq2_table.tex"), "w").write("\n".join(lines) + "\n")
    m("rqTwoApprovals", fmt_int(int(rq2[0]["approvals"])))
    small, large = [], []
    for r in rq2:
        lam, d = float(r["lam_per_hour"]), float(r["delay_hours"])
        if int(r["stale"]) >= 10 and float(r["closed_form_rate"]) > 0:
            ratio = float(r["stale_rate"]) / float(r["closed_form_rate"])
            (small if lam * d <= 1.0 else large if lam * d >= 4.0 else []).append(ratio)
    m("ratioSmallMin", f"{min(small):.2f}"); m("ratioSmallMax", f"{max(small):.2f}"); m("ratioSmallN", len(small))
    m("ratioLargeMin", f"{min(large):.2f}"); m("ratioLargeMax", f"{max(large):.2f}"); m("ratioLargeN", len(large))
    for r in rq2:
        lam, d = float(r["lam_per_hour"]), float(r["delay_hours"])
        dl = {1 / 60: "Min", 10 / 60: "TenMin", 1.0: "Hour", 4.0: "FourHour", 24.0: "Day"}[
            min((1 / 60, 10 / 60, 1.0, 4.0, 24.0), key=lambda x: abs(x - d))]
        m(f"stale{lam_name(lam)}{dl}", f"{100 * float(r['stale_rate']):.2f}")
        m(f"pred{lam_name(lam)}{dl}", f"{100 * float(r['closed_form_rate']):.2f}")
        m(f"q{lam_name(lam)}", f"{float(r['q_one_step']):.3f}")

    # figure 1
    fig, ax = plt.subplots(figsize=(5.4, 3.2))
    for lam, mk in zip((0.01, 0.05, 0.2, 1.0), "osD^"):
        rows = [r for r in rq2 if float(r["lam_per_hour"]) == lam]
        xs = [float(r["delay_hours"]) for r in rows]
        ax.plot(xs, [100 * float(r["stale_rate"]) for r in rows], marker=mk, label=f"simulated, {lam:g}/h")
        ax.plot(xs, [100 * float(r["closed_form_rate"]) for r in rows], ls="--", color=ax.lines[-1].get_color(),
                lw=0.9)
    ax.set_xscale("log")
    ax.set_xticks([1 / 60, 10 / 60, 1, 4, 24])
    ax.set_xticklabels(["1 min", "10 min", "1 h", "4 h", "24 h"])
    ax.set_xlabel("Delay between approval and resume")
    ax.set_ylabel("Stale approvals executed (%)")
    ax.legend(fontsize=7, frameon=False, title="dashed: closed form", title_fontsize=7)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(GEN, "fig_rq2.pdf"))
    plt.close(fig)

    # ---------- RQ3 ----------
    rq3 = {float(r["lam_per_hour"]): r for r in csv.DictReader(open(os.path.join(RES, "rq3_rules.csv")))}
    m("rqThreeApprovals", fmt_int(int(rq3[0.01]["approvals"])))
    lines = [r"\begin{tabular}{lrrrrr}", r"\toprule",
             r"Rule & Stale run & Drift run & Re-prompts & Blocked & Re-prompts/100 \\", r"\midrule"]
    for lam in (0.01, 0.05, 0.2, 1.0):
        r = rq3[lam]
        n = int(r["approvals"])
        lines.append(rf"\multicolumn{{6}}{{l}}{{\emph{{Change rate {lam:g}/h: {fmt_int(int(r['changed']))} of "
                     rf"{fmt_int(n)} approvals resumed under a changed policy, {fmt_int(int(r['stale']))} stale, "
                     rf"{fmt_int(int(r['drift']))} with reason drift}}}} \\")
        for x in RULES:
            lines.append(f"\\quad {RULE_NAMES[x]} & {fmt_int(int(r['stale_exec:' + x]))} & "
                         f"{fmt_int(int(r['drift_exec:' + x]))} & {fmt_int(int(r['reprompts:' + x]))} & "
                         f"{fmt_int(int(r['blocked:' + x]))} & {100 * int(r['reprompts:' + x]) / n:.2f} \\\\")
        if lam != 1.0:
            lines.append(r"\addlinespace")
        L = lam_name(lam)
        m(f"changed{L}", fmt_int(int(r["changed"]))); m(f"staleTot{L}", fmt_int(int(r["stale"])))
        m(f"drift{L}", fmt_int(int(r["drift"])))
        for x, short in zip(RULES, ("A", "B", "C", "D", "Ea", "Eb")):
            m(f"rp{short}{L}", f"{100 * int(r['reprompts:' + x]) / n:.2f}")
            m(f"rpN{short}{L}", fmt_int(int(r["reprompts:" + x])))
            m(f"se{short}{L}", fmt_int(int(r["stale_exec:" + x])))
            m(f"de{short}{L}", fmt_int(int(r["drift_exec:" + x])))
            m(f"sePct{short}{L}", f"{100 * int(r['stale_exec:' + x]) / n:.2f}")
        m(f"cOverD{L}", f"{int(r['reprompts:c_digest']) / max(1, int(r['reprompts:d_digest_decision'])):.0f}"
          if int(r['reprompts:d_digest_decision']) else "inf")
    lines += [r"\bottomrule", r"\end{tabular}"]
    open(os.path.join(GEN, "rq3_table.tex"), "w").write("\n".join(lines) + "\n")

    # figure 2
    fig, axs = plt.subplots(1, 2, figsize=(6.6, 2.8))
    lams = (0.01, 0.05, 0.2, 1.0)
    width = 0.13
    for k, x in enumerate(RULES):
        xs = [i + (k - 2.5) * width for i in range(len(lams))]
        axs[0].bar(xs, [100 * int(rq3[l]["stale_exec:" + x]) / int(rq3[l]["approvals"]) for l in lams], width,
                   label=RULE_NAMES[x])
        axs[1].bar(xs, [100 * int(rq3[l]["reprompts:" + x]) / int(rq3[l]["approvals"]) for l in lams], width)
    for ax, t in zip(axs, ("Stale approvals executed per 100", "Re-prompts per 100 approvals")):
        ax.set_xticks(range(len(lams)))
        ax.set_xticklabels([f"{l:g}/h" for l in lams])
        ax.set_xlabel("Policy change rate")
        ax.set_title(t, fontsize=9)
        ax.grid(axis="y", alpha=0.3)
    fig.legend(loc="lower center", ncol=3, fontsize=7, frameon=False, bbox_to_anchor=(0.5, -0.02))
    fig.tight_layout(rect=(0, 0.14, 1, 1))
    fig.savefig(os.path.join(GEN, "fig_rq3.pdf"))
    plt.close(fig)

    # ---------- fail closed ----------
    fc = json.load(open(os.path.join(RES, "fail_closed.json")))
    m("nFailClosedCases", len(fc))
    cell = collections.defaultdict(set)
    for r in fc:
        cell[(r["rule"], r["condition"], r["delay_h"])].add("runs" if r["executed"] else
                                                           ("held" if r["outcome"].startswith("hold") else r["outcome"]))
    cols = [("intact_tightened", 0.5), ("intact_tightened", 6.0), ("missing", 0.5), ("missing", 6.0),
            ("unreadable", 0.5), ("unreadable", 6.0)]
    lines = [r"\begin{tabular}{lcccccc}", r"\toprule",
             r" & \multicolumn{2}{c}{Tightened file} & \multicolumn{2}{c}{File missing} & \multicolumn{2}{c}{Path unreadable} \\",
             r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}",
             r"Rule & 30 min & 6 h & 30 min & 6 h & 30 min & 6 h \\", r"\midrule"]
    for x in ("a_stored", "b_reeval", "c_digest", "d_digest_decision", "e_ttl_1h"):
        vals = []
        for c in cols:
            v = cell[(x, c[0], c[1])]
            vals.append("/".join(sorted(v)) if len(v) > 1 else next(iter(v)))
        vals = [r"\textbf{runs}" if v == "runs" else v for v in vals]
        lines.append(f"{RULE_NAMES[x]} & " + " & ".join(vals) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    open(os.path.join(GEN, "failclosed_table.tex"), "w").write("\n".join(lines) + "\n")

    # ---------- latency ----------
    lat = json.load(open(os.path.join(RES, "latency.json")))
    m("latPtc", lat["ptc_eval_warm"]["median_us"]); m("latPtcLoad", f"{lat['ptc_load_and_eval']['median_us'] / 1000:.1f}")
    m("latCedar", lat["cedar_eval_warm"]["median_us"]); m("latOpa", lat["opa_eval_warm_http"]["median_us"])
    m("latOpaCli", f"{lat['opa_eval_cli_cold']['median_us'] / 1000:.1f}")
    m("latHash", max(lat[f"digest_read_sha256_{e}"]["median_us"] for e in ("ptc", "opa", "cedar")))
    m("latPtcPninetyfive", lat["ptc_eval_warm"]["p95_us"]); m("latCedarPninetyfive", lat["cedar_eval_warm"]["p95_us"])
    m("latOpaPninetyfive", lat["opa_eval_warm_http"]["p95_us"])
    m("cpuCount", lat["machine"]["cpu_count"])

    # ---------- frameworks ----------
    fw = {}
    for name in ("pydantic_ai", "openai_agents", "langgraph", "google_adk", "ptc_pydantic_ai"):
        fw[name] = json.load(open(os.path.join(RES, "frameworks", f"{name}.json")))
    vers = {"verPydanticAI": fw["pydantic_ai"][0]["package_version"],
            "verOpenAIAgents": fw["openai_agents"][0]["package_version"],
            "verLangGraph": fw["langgraph"][0]["package_version"],
            "verADK": fw["google_adk"][0]["package_version"],
            "verPtcPydanticAI": fw["ptc_pydantic_ai"][0]["package_version"],
            "verPtc": fw["ptc_pydantic_ai"][0]["ptc_version"]}
    for k, v in vers.items():
        m(k, v)
    import importlib.metadata as md
    m("verCedarpy", md.version("cedarpy")); m("verLGSqlite", md.version("langgraph-checkpoint-sqlite"))
    m("verMatplotlib", md.version("matplotlib"))
    opa_v = os.popen(os.path.join(HERE, "bin", "opa") + " version").read().split("\n")[0].split(":")[1].strip()
    m("verOpa", opa_v)
    m("adkPredicateCalls", next(r for r in fw["google_adk"] if r["pattern"] == "predicate")["predicate_calls_at_resume"])
    m("openaiStateBytes", fmt_int(next(r for r in fw["openai_agents"] if r["pattern"] == "predicate")["state_bytes"]))
    any_identity = any(r.get("policy_identity_in_state") for rows in fw.values() for r in rows)
    m("anyPolicyIdentity", "yes" if any_identity else "no")

    refs = json.load(open(os.path.join(RES, "frameworks", "source_refs.json")))
    for ref in refs:
        name = "src" + "".join(w.capitalize() for w in ref["claim"].split("_"))
        m(name, (ref["file"] + ":" + str(ref["line"])).replace("_", r"\_").replace("/", r"/\allowbreak{}"))

    # ---------- seed spread (RQ3) ----------
    by_seed = list(csv.DictReader(open(os.path.join(RES, "rq3_rules_by_seed.csv"))))
    for lam in (0.01, 0.05, 0.2, 1.0):
        rr = [r for r in by_seed if float(r["lam_per_hour"]) == lam]
        L = lam_name(lam)
        for key, short in (("stale_exec:a_stored", "A"), ("reprompts:c_digest", "C"),
                           ("reprompts:d_digest_decision", "D")):
            vals = [100 * int(r[key]) / int(r["approvals"]) for r in rr]
            m(f"seed{short}Min{L}", f"{min(vals):.2f}"); m(f"seed{short}Max{L}", f"{max(vals):.2f}")

    # ---------- sensitivity to the change stream ----------
    sens_path = os.path.join(RES, "sensitivity.csv")
    if os.path.exists(sens_path):
        sens = list(csv.DictReader(open(sens_path)))
        sag = json.load(open(os.path.join(RES, "sensitivity_agreement.json")))
        m("sensVersions", fmt_int(sag["ptc"]["versions"])); m("sensPairs", fmt_int(sag["ptc"]["pairs"]))
        m("sensMismatch", sum(a["mismatched_pairs"] for a in sag.values()))
        scen = list(dict.fromkeys(r["scenario"] for r in sens))
        lines = [r"\begin{tabular}{llrrrrrrr}", r"\toprule",
                 r"Stream & Rate & Changes & (a) stale & (b) drift & (c) re-pr. & (d) re-pr. & (c)/(d) & (e) 1 h stale \\",
                 r"\midrule"]
        ratios, a_vals, e_vals, d_low = [], [], [], []
        for k, sc in enumerate(scen):
            if k:
                lines.append(r"\addlinespace")
            for j, lam in enumerate((0.05, 0.2)):
                rr = [r for r in sens if r["scenario"] == sc and float(r["lam_per_hour"]) == lam]
                tot = collections.Counter()
                for r in rr:
                    for h, v in r.items():
                        if h not in ("scenario", "lam_per_hour", "seed"):
                            tot[h] += int(v)
                n = tot["approvals"]
                pc = lambda key: 100 * tot[key] / n
                ratio = tot["reprompts:c_digest"] / max(1, tot["reprompts:d_digest_decision"])
                if lam == 0.05:
                    d_low.append(tot["reprompts:d_digest_decision"])
                ratios.append(ratio); a_vals.append(pc("stale_exec:a_stored")); e_vals.append(pc("stale_exec:e_ttl_1h"))
                lines.append(f"{sc if j == 0 else ''} & {lam:g}/h & {fmt_int(tot['changes'])} & "
                             f"{pc('stale_exec:a_stored'):.2f} & {pc('drift_exec:b_reeval'):.2f} & "
                             f"{pc('reprompts:c_digest'):.2f} & {pc('reprompts:d_digest_decision'):.2f} & "
                             f"{ratio:.0f} & {pc('stale_exec:e_ttl_1h'):.2f} \\\\")
        lines += [r"\bottomrule", r"\end{tabular}"]
        open(os.path.join(GEN, "sensitivity_table.tex"), "w").write("\n".join(lines) + "\n")
        m("sensRatioMin", f"{min(ratios):.0f}"); m("sensRatioMax", f"{max(ratios):.0f}")
        m("sensAMin", f"{min(a_vals):.2f}"); m("sensAMax", f"{max(a_vals):.2f}")
        m("sensEaMin", f"{min(e_vals):.2f}"); m("sensEaMax", f"{max(e_vals):.2f}")
        m("sensScenarios", len(scen)); m("sensDLowMax", max(d_low)); m("sensDLowMin", min(d_low))


    # ---------- empirical policy churn (real repositories) ----------
    churn_path = os.path.join(RES, "empirical_churn.json")
    if os.path.exists(churn_path):
        ch = json.load(open(churn_path))
        tag = {"open-policy-agent/gatekeeper-library": "Gk", "kyverno/policies": "Ky", "aquasecurity/trivy-checks": "Tr",
               "Checkmarx/kics": "Ki", "kubescape/regolibrary": "Rg"}
        repos = sorted(ch["repos"], key=lambda r: r["mean_rate_per_hour"])
        act = [r for r in repos if r["interval_stats_reported"]]
        m("churnRepos", len(repos)); m("churnActive", len(act))
        m("churnCommits", fmt_int(sum(r["policy_commits"] for r in repos)))
        m("churnFirstParent", fmt_int(sum(r["first_parent_commits"] for r in repos)))
        m("churnWindowDays", round(ch["window_hours"] / 24))
        m("churnMinGaps", 10)
        f4 = lambda x: f"{x:.4f}"
        for r in repos:
            t = tag[r["repo"]]
            m(f"churnN{t}", fmt_int(r["policy_commits"])); m(f"churnRate{t}", f4(r["mean_rate_per_hour"]))
            m(f"churnMonth{t}", f"{r['peak_30d_rate_per_hour']:.3f}")
            m(f"churnPeakOne{t}", r["peak_1h"]); m(f"churnPeakDay{t}", r["peak_24h"])
            m(f"churnActiveDays{t}", r["active_days"])
        m("churnRateMin", f4(repos[0]["mean_rate_per_hour"])); m("churnRateMax", f4(repos[-1]["mean_rate_per_hour"]))
        m("churnActRateMin", f4(act[0]["mean_rate_per_hour"]))
        m("churnWeekMax", f"{168 * repos[-1]['mean_rate_per_hour']:.1f}")
        months = [r["peak_30d_rate_per_hour"] for r in repos]
        m("churnMonthMin", f"{min(months):.3f}"); m("churnMonthMax", f"{max(months):.3f}")
        m("churnActMonthMin", f"{min(r['peak_30d_rate_per_hour'] for r in act):.3f}")
        m("churnPeakOneMax", max(r["peak_1h"] for r in repos)); m("churnPeakDayMax", max(r["peak_24h"] for r in repos))
        m("churnPeakOneMinAct", min(r["peak_1h"] for r in act))
        le1 = [100 * r["frac_gap_le_1h"] for r in act]
        m("churnLeOneMin", f"{min(le1):.0f}"); m("churnLeOneMax", f"{max(le1):.0f}")
        m("churnPoisLeOneMax", f"{100 * max(r['poisson_frac_gap_le_1h'] for r in act):.1f}")
        m("churnLeDayMin", f"{100 * min(r['frac_gap_le_24h'] for r in act):.0f}")
        m("churnLeDayMax", f"{100 * max(r['frac_gap_le_24h'] for r in act):.0f}")
        m("churnPoisLeDayMax", f"{100 * max(r['poisson_frac_gap_le_24h'] for r in act):.0f}")
        m("churnCvMin", f"{min(r['gap_cv'] for r in act):.1f}"); m("churnCvMax", f"{max(r['gap_cv'] for r in act):.1f}")
        m("churnEpMaxSize", max(r["episode_max_size"] for r in act))
        mult = [100 * r["frac_commits_in_multi_episodes"] for r in act]
        m("churnMultiMin", f"{min(mult):.0f}"); m("churnMultiMax", f"{max(mult):.0f}")
        m("churnBots", sum(r["bot_policy_commits"] for r in repos))
        busiest = max(repos, key=lambda r: r["peak_1h"])
        m("churnPeakOneRepo", busiest["short"])
        hdr = (r"\begin{tabular}{@{}llrrrrrrrrr@{}}", r"\toprule",
               r"Library & HEAD & Policy & \multicolumn{2}{c}{Rate (changes/h)} & \multicolumn{2}{c}{Peak count} & "
               r"\multicolumn{2}{c}{Gap (h)} & Gaps $\le$1\,h & CV \\",
               r"\cmidrule(lr){4-5}\cmidrule(lr){6-7}\cmidrule(lr){8-9}",
               r" & & commits & mean & busiest 30\,d & 1\,h & 24\,h & median & p10 / p25 & (Poisson) & \\", r"\midrule")
        lines = list(hdr)
        nd = lambda x, f: "--" if x is None else f.format(x)
        for r in repos:
            hh = lambda x: "$<$0.01" if x < 0.005 else f"{x:.2f}"
            gaps = "--" if r["gap_p10_h"] is None else f"{hh(r['gap_p10_h'])} / {hh(r['gap_p25_h'])}"
            le = "--" if r["frac_gap_le_1h"] is None else \
                f"{100 * r['frac_gap_le_1h']:.0f}\\% ({100 * r['poisson_frac_gap_le_1h']:.1f}\\%)"
            lines.append(f"{r['short']} & \\code{{{r['head_sha'][:8]}}} & "
                         f"{r['policy_commits']} & {f4(r['mean_rate_per_hour'])} & {r['peak_30d_rate_per_hour']:.3f} & "
                         f"{r['peak_1h']} & {r['peak_24h']} & {nd(r['gap_median_h'], '{:.1f}')} & {gaps} & {le} & "
                         f"{nd(r['gap_cv'], '{:.1f}')} \\\\")
        lines += [r"\bottomrule", r"\end{tabular}"]
        open(os.path.join(GEN, "churn_table.tex"), "w").write("\n".join(lines) + "\n")

    tr_path = os.path.join(RES, "trace_replay.csv")
    if os.path.exists(tr_path):
        tr = list(csv.DictReader(open(tr_path)))
        tag_ag = json.load(open(os.path.join(RES, "trace_agreement.json")))
        m("traceVersions", fmt_int(tag_ag["ptc"]["versions"])); m("tracePairs", fmt_int(tag_ag["ptc"]["pairs"]))
        m("traceMismatch", sum(a["mismatched_pairs"] for a in tag_ag.values()))
        order = [r["short"] for r in sorted(json.load(open(churn_path))["repos"], key=lambda r: r["mean_rate_per_hour"])]
        names = [n for n in order if any(r["repo"] == n for r in tr)]
        m("traceSlices", len({r["slice"] for r in tr}))
        lines = [r"\begin{tabular}{@{}llrrrrrrrr@{}}", r"\toprule",
                 r"Library & Change & Changes & \multicolumn{2}{c}{(a) stale} & (b) & (c) & (d) & "
                 r"\multicolumn{2}{c}{(e) stale} \\", r"\cmidrule(lr){4-5}\cmidrule(lr){9-10}",
                 r" & times & & all & worst slice & drift & re-pr. & re-pr. & 1\,h & 4\,h \\", r"\midrule"]
        st = collections.defaultdict(list)
        for k, name in enumerate(names):
            if k:
                lines.append(r"\addlinespace")
            for kind in ("trace", "poisson"):
                rr = [r for r in tr if r["repo"] == name and r["arrivals"] == kind]
                tot = collections.Counter()
                for r in rr:
                    for h, v in r.items():
                        if h not in ("repo", "arrivals", "slice"):
                            tot[h] += int(v)
                n = tot["approvals"]
                pc = lambda key: 100 * tot[key] / n
                worst = max(100 * int(r["stale_exec:a_stored"]) / int(r["approvals"]) for r in rr)
                for key in ("stale_exec:a_stored", "reprompts:c_digest", "reprompts:d_digest_decision",
                            "stale_exec:e_ttl_1h", "stale_exec:e_ttl_4h"):
                    st[(kind, key)].append(pc(key))
                st[(kind, "worst")].append(worst)
                st[(kind, "e1count")].append(tot["stale_exec:e_ttl_1h"])
                st[(kind, "approvals")].append(n)
                label = "real" if kind == "trace" else "Poisson"
                lines.append(f"{name if kind == 'trace' else ''} & {label} & {tot['changes']} & "
                             f"{pc('stale_exec:a_stored'):.2f} & {worst:.2f} & {pc('drift_exec:b_reeval'):.3f} & "
                             f"{pc('reprompts:c_digest'):.2f} & {pc('reprompts:d_digest_decision'):.3f} & "
                             f"{pc('stale_exec:e_ttl_1h'):.3f} & {pc('stale_exec:e_ttl_4h'):.3f} \\\\")
        lines += [r"\bottomrule", r"\end{tabular}"]
        open(os.path.join(GEN, "trace_table.tex"), "w").write("\n".join(lines) + "\n")
        m("traceApprovals", fmt_int(st[("trace", "approvals")][0]))
        for kind, P_ in (("trace", "T"), ("poisson", "P")):
            for key, nm, f in (("stale_exec:a_stored", "A", "{:.2f}"), ("reprompts:c_digest", "C", "{:.2f}"),
                               ("reprompts:d_digest_decision", "D", "{:.3f}"), ("stale_exec:e_ttl_1h", "E", "{:.3f}"),
                               ("worst", "W", "{:.2f}")):
                m(f"trace{P_}{nm}Min", f.format(min(st[(kind, key)]))); m(f"trace{P_}{nm}Max", f.format(max(st[(kind, key)])))
            m(f"trace{P_}EOneCountMin", min(st[(kind, "e1count")]))
        m("traceTAPerK", f"{10 * max(st[('trace', 'stale_exec:a_stored')]):.0f}")
        m("traceRatioMin", f"{min(c / max(d, 1e-9) for c, d in zip(st[('trace', 'reprompts:c_digest')], st[('trace', 'reprompts:d_digest_decision')])):.0f}")

    with open(os.path.join(GEN, "numbers.tex"), "w") as f:
        f.write("% generated by harness/make_paper_inputs.py; do not edit\n")
        for k, v in sorted(macros.items()):
            f.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
    json.dump(macros, open(os.path.join(RES, "paper_numbers.json"), "w"), indent=2, sort_keys=True)
    print(len(macros), "macros")


if __name__ == "__main__":
    main()
