# Deferred approval staleness: reproducibility artifact

This repository holds the code and data behind a study of deferred human approvals in AI agent frameworks. The question is simple: a tool call is paused until a person approves it, and the guardrail policy that asked for the approval can change before the run resumes. Do frameworks notice? And if an approval is tied to the policy it was given under, what does that cost?

The artifact does four things:

1. **Framework probes** (`probes/`). Pydantic AI, the OpenAI Agents SDK, LangGraph and Google ADK are each run offline with a scripted model, so no API keys or network calls are needed. Each probe pauses a call for approval, approves it, tightens the policy from "ask" to "deny", saves the run with the framework's own persistence, rebuilds the agent and resumes. A fifth probe runs predict-then-compile-pydantic-ai as a comparator.
2. **Source pinning** (`harness/source_refs.py`). This finds the installed source line behind each claim about framework behaviour and fails if a line is missing.
3. **Simulation** (`harness/`). 409 tool calls taken from the public AgentDojo traces are run against a stream of policy changes (tighten, loosen, swap, rollback). Five binding rules are compared: (a) execute as stored, (b) re-evaluate at resume, (c) bind to the policy digest, (d) bind to the policy digest and the decision, and (e) expiry, run with two windows (1 h and 4 h). Decisions come from predict-then-compile, OPA and Cedar, and the three are checked to agree on every call and policy version. A separate sensitivity run repeats the comparison under five shapes of change stream, and a fail-closed check runs each rule against policy files that are tightened, missing or unreadable.
4. **Policy-churn calibration** (`harness/empirical_churn.py`, `harness/trace_replay.py`). The simulated change rates are checked against a year of real policy-file history (1 December 2025 to 1 December 2026, UTC) from five public policy libraries: [open-policy-agent/gatekeeper-library](https://github.com/open-policy-agent/gatekeeper-library), [kyverno/policies](https://github.com/kyverno/policies), [aquasecurity/trivy-checks](https://github.com/aquasecurity/trivy-checks), [Checkmarx/kics](https://github.com/Checkmarx/kics) and [kubescape/regolibrary](https://github.com/kubescape/regolibrary). Each default branch is pinned at its last commit before the window end and its first-parent history is walked back; a commit counts if it touches a policy file (per-repository path rules are in the script). The script reports rates, rolling 1 h / 24 h / 30 d peaks, gap percentiles and burstiness. `trace_replay.py` then reruns the binding-rule comparison with the real change times, next to Poisson streams at the same mean rate.

   The raw commit records are saved in `data/empirical_churn_commits.json`, so `python harness/empirical_churn.py` and `make verify` work offline. To re-fetch them from the GitHub REST API, run `python harness/empirical_churn.py --fetch` (set `GITHUB_TOKEN` to raise the API rate limit; the token is never written anywhere), or `reproduce.py --fetch-churn`.

## Reproduce

You need Python 3.13, [uv](https://docs.astral.sh/uv/), git and curl. The OPA download in `make env` is the Linux x86-64 build.

```
make env         # create .venv from requirements-lock.txt and fetch the OPA 1.23.3 binary
make reproduce   # about 8 minutes on 8 cores; ends with "all invariants hold"
make verify      # re-check the invariants against the saved results, without rerunning
```

`reproduce.py` fetches the AgentDojo traces at a pinned commit if they are not already in `data/agentdojo/`, extracts the tool calls, runs the probes and the simulation, and writes the tables, figures and number macros to `paper/generated/`. The simulation is fully seeded, so a rerun gives the same counts. Only the latency numbers move from run to run, by a few percent.

If you would rather not use uv, any Python 3.13 environment with `requirements-lock.txt` installed works; run `.venv/bin/python reproduce.py` directly and put the OPA binary at `bin/opa` (or point `OPA_BIN` at it).

## What is in here

```
probes/                 framework probes and shared helpers
harness/                risk table, policies and change operators, engine wrappers,
                        simulation, sensitivity run, fail-closed and latency checks,
                        source pinning, and the script that writes tables and figures
data/agentdojo/         AgentDojo gpt-4o-2024-05-13 no-attack runs at commit 089ed468
                        (MIT licence, see data/agentdojo/LICENSE)
data/calls.jsonl        tool calls extracted from those runs
data/records.jsonl      the risk record assigned to each call
data/empirical_churn_commits.json
                        first-parent commit records (SHA, committer date, files) of
                        the five policy libraries at the pinned HEAD commits
results/                raw outputs (JSON and CSV), run logs, paper_numbers.json
results/frameworks/     probe outputs and the pinned source lines
reproduce.py            rebuilds everything and checks the invariants
requirements-lock.txt   pinned Python dependencies
```

## Pinned versions

pydantic-ai-slim 2.84.0, openai-agents 0.30.0, langgraph 1.3.6 (with langgraph-checkpoint-sqlite 3.2.0), google-adk 2.17.1, predict-then-compile 2.4.0, predict-then-compile-pydantic-ai 0.1.0, OPA 1.23.3, cedarpy 4.12.3, Python 3.13.5.

The workload comes from [AgentDojo](https://github.com/ethz-spylab/agentdojo) at commit `089ed468cf3ed0322acc66b0211f26d9d90dbf60`, the `runs/gpt-4o-2024-05-13` traces with no attack injected.

## Licence

The code and results in this repository are under the Apache License 2.0 (see `LICENSE`). The AgentDojo traces in `data/agentdojo/` are redistributed under their own MIT licence.

## Contact

Sudheer Kumar Vallandas, Independent Researcher. Questions and issues are welcome on this repository.
