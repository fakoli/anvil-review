<p align="center">
  <img src="docs/img/logo.svg" alt="Anvil Review logo" width="64" height="64">
</p>

<h1 align="center">Anvil Review</h1>

<p align="center">
  <strong>Adversarial, evidence-verified code review that runs on the coding-agent CLIs you already use.</strong>
</p>

<p align="center">
  <a href="https://github.com/fakoli/anvil-review/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/fakoli/anvil-review/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/fakoli/anvil-review/releases"><img alt="Release" src="https://img.shields.io/badge/release-v0.2.3--beta.1%20(Beta)-orange"></a>
  <a href="pyproject.toml"><img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue?logo=python&logoColor=white"></a>
  <a href="pyproject.toml"><img alt="Runtime dependencies: 0" src="https://img.shields.io/badge/runtime%20deps-0-brightgreen"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/fakoli/anvil-review"></a>
</p>

<p align="center">
  <a href="#why-anvil-review">Why</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#measured-results">Results</a> ·
  <a href="#installation">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/manual.md">Manual</a> ·
  <a href="docs/harnesses.md">Harnesses</a> ·
  <a href="#documentation">Docs</a>
</p>

<p align="center">
  <img src="docs/img/hero-banner.png" alt="Anvil Review hero banner" width="760">
</p>

---

**Anvil Review** is a code-review engine that puts every AI-generated finding on trial before it reaches a pull request. Independent specialist reviewers look for defects without seeing the author's description, a skeptical judge tries to disprove each claim against the actual code, and a deterministic gate checks every cited file and line against git. Only findings that survive all three are reported.

It drives the agent CLIs you already have installed and signed in to (**Claude Code**, **Codex CLI**, **Antigravity CLI**, or **Pi**) in read-only mode. It can run as a local CLI, as a self-hosted GitHub App, or inside disposable **NVIDIA OpenShell** sandboxes for untrusted PR reviews. The core is pure Python standard library, with zero runtime dependencies.

## Why Anvil Review

AI code review is easy to turn on and hard to trust. Single-pass reviewers tend to fail in four ways:

| Problem | What goes wrong | How Anvil Review responds |
| --- | --- | --- |
| **Noise** | Speculative comments, invented line numbers, and walls of nits. Teams learn to ignore the bot, and verbose review comments have been [measured to slow merges](docs/research-and-references.md). | Findings must survive a skeptical judge **and** a zero-LLM verification gate. At most 5 verified `blocker`/`should_fix` comments are posted inline; everything else goes to a linked report. |
| **Persuasion** | A reviewer that reads the PR description can be talked out of seeing a bug. Persuasive framing has [bypassed LLM reviewers in 32 of 33 CVE scenarios](docs/research-and-references.md). | **Blind review.** Specialists and the judge never see the PR title, description, or commit messages, only the code. |
| **Untrusted input** | Reviewing a PR means pointing an agent at attacker-controlled files that can carry prompt injections or try to read secrets. | Repository policy is read only from the **base** commit. Agents run read-only with an allowlisted environment, and PR reviews in `serve` fail closed unless they run in a disposable OpenShell sandbox. |
| **Unmeasured quality** | Few tools can tell you their precision on real code, or let you swap models without guessing. | Built-in `eval`, `compare`, and `validate` commands, plus a [committed public benchmark](docs/evaluation-results.md) you can re-verify offline. |

## How It Works

```mermaid
flowchart LR
    D["PR diff<br/>(base...head)"] --> S0["Stage 0<br/>Git context, base-commit<br/>policy, tier routing"]
    S0 -- "skip tier<br/>(no LLM calls)" --> OUT
    S0 -- "deep tier" --> S1["Stage 1<br/>Explorer dossier"]
    S0 --> S2
    S1 --> S2["Stage 2<br/>Blind parallel<br/>specialists"]
    S2 --> S3["Stage 3<br/>Skeptical<br/>verifier judge"]
    S3 --> S4["Stage 4<br/>Deterministic gate<br/>(zero LLM)"]
    S4 --> OUT["Case File<br/>+ GitHub Check,<br/>comment, inline notes"]
```

1. **Route.** Stage 0 computes the merge-base diff, loads `.anvil-review.toml` from the base commit, and picks a review depth. In `auto` mode, empty and lockfile-only diffs are skipped, and changes to CI workflows or auth, crypto, and secret code always get the deepest review.
2. **Find.** Stage 2 specialists, each with a narrow mandate such as correctness invariants, API contracts, or unnecessary complexity, review the diff in parallel. They have read-only access to the repository and no access to the author's narrative.
3. **Disprove.** The Stage 3 judge reopens every cited `file:line` cold, discards claims it cannot substantiate, and emits a strict JSON verdict.
4. **Verify.** Stage 4 uses no LLM. It checks that every path exists, every line is in bounds, and every inline comment lands inside a diff hunk. It then fingerprints and deduplicates findings, applies suppressions, and tracks which findings are new, persisting, or resolved across pushes.
5. **Publish.** Results are redacted and written as a **Case File**: a self-contained HTML/Markdown audit trail with every stage's report, the verified findings, and the dropped findings with reasons. As a GitHub App, it also posts one Check Run, one living summary comment, and a small number of inline comments.

| Tier | Chosen automatically when | Explorer | Specialists | LLM calls |
| --- | --- | :---: | :---: | :---: |
| `skip` | Diff is empty, fully ignored, or lockfiles only | – | – | 0 |
| `light` | ≤ 150 changed lines and ≤ 3 files | – | 2 | 3 |
| `standard` | Everything in between | – | 3 | 4 |
| `deep` | ≥ 1000 lines, ≥ 15 files, or any high-risk path | ✓ | 4 | 6 |

Thresholds are configurable per repository. The full design is described in [Architecture](docs/architecture.md).

## Measured Results

On a frozen corpus of **21 real public PRs** (15 with known defects, 6 clean controls), the default `standard` topology was measured against a single-pass reviewer using the same model (`claude-opus-5-5`, medium effort). Unmatched findings were adjudicated by an independent model from a different vendor (`codex` / `gpt-6-astra`).

| Topology | LLM calls | Precision | Recall | F1 | Clean-PR false positives | p50 latency |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| Single pass | 1 | 100% | 26% | 41% | 0 / 6 | 32 s |
| **Anvil `standard`** | 4 | **96%** | **61%** | **74%** | **0 / 6** | 130 s |

The `standard` topology **more than doubled recall** without a single false positive on clean PRs. Recall counts only pre-annotated defects. Precision includes 8 real but unannotated defects confirmed by the cross-vendor adjudicator; strict line-match precision is 61%. The methodology, per-PR outcomes, and calibration history are in [Evaluation Results](docs/evaluation-results.md).

You can check these numbers yourself, offline and with zero LLM calls:

```bash
anvil-review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json
```

## Installation

**Requirements**

- Python **3.12+** and `git`
- At least one supported coding-agent CLI, installed and signed in:

  | Harness | CLI | Read-only mode used |
  | --- | --- | --- |
  | Claude Code | `claude` | Plan mode, `Read`/`Glob`/`Grep` tools only, no MCP servers |
  | Codex CLI | `codex` | `exec --sandbox read-only --ephemeral` |
  | Antigravity CLI | `agy` | `--mode plan --sandbox` |
  | Pi | `pi` | `read`/`grep`/`find`/`ls` tools only, no extensions |

  Anvil Review uses each CLI's own authentication and never asks for model API keys. A built-in `mock` harness is available for offline testing.
- *Optional:* the [NVIDIA OpenShell](docs/github-app.md#7-nvidia-openshell-sandbox--review-isolation-policy) CLI for sandboxed reviews.

**Install the Beta Release (`v0.2.3-beta.1`)**

Anvil Review is currently in public beta (**`v0.2.3-beta.1`**, package version `0.2.3b1`) and is not yet published to PyPI. Install it directly from the beta release tag:

```bash
# As an isolated CLI tool (recommended)
uv tool install "git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"

# Or into the current environment with pip
pip install "git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"
```

To run the GitHub App server (`serve`) with publishing enabled, add the `[github]` extra. It installs `cryptography`, which is used only to sign GitHub App tokens:

```bash
uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"
```

**From source**

```bash
git clone https://github.com/fakoli/anvil-review.git
cd anvil-review
python3 -m pip install -e '.[github]'
```

Without installing, you can also run any command from a checkout with `PYTHONPATH=src python3 -m anvil_review ...`.

## Quick Start

**1. See which harnesses are available**

```bash
anvil-review harnesses
```

**2. Review your branch against `main`**

```bash
anvil-review run \
  --repo . \
  --base origin/main \
  --harness claude \
  --model claude-opus-5-5 \
  --effort medium \
  --out ./anvil-case
```

A model must be pinned explicitly (`--model`, `--harness-model`, or `ANVIL_REVIEW_MODEL`). This keeps reviews reproducible and prevents a silent fallback to a weaker default. Use `--head WORKTREE` to review uncommitted changes, or `--tier deep` to force the deepest review.

**3. Read the Case File**

Open `./anvil-case/case.html` in a browser. It contains:

- `case.html` / `case.md`: verdict, verified findings with evidence and suggested fixes, and dropped findings with the reason each was dropped
- `pr-comment.md`: a compact summary, ready to paste into a PR
- `reports/`: the full output of every stage, for auditing how each conclusion was reached
- `case.json`: machine-readable state; re-running against the same `--out` adds a new round and tracks findings across pushes

**Next steps**

- Tune ignored paths, thresholds, and suppressions in [`.anvil-review.toml`](docs/configuration.md).
- Use a different vendor for the judge: `--stage-harness verifier_judge=codex --harness-model codex=<model>`.
- Deploy as a [self-hosted GitHub App](docs/github-app.md) behind Cloudflare Tunnel.
- Compare models on your own PRs with [`anvil-review compare`](docs/model-comparison.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Step-by-Step Manual](docs/manual.md) | End-to-end walkthrough from installation to host-mode, v2.3 features, and GitHub App setup |
| [Harness Setup & Activation](docs/harnesses.md) | Activation across Claude Code, Codex, Antigravity, Pi, and Hermes |
| [Architecture](docs/architecture.md) | Pipeline stages, tier routing, verification gate, confinement layers, serving |
| [Configuration](docs/configuration.md) | `.anvil-review.toml` schema, model and effort pinning, environment variables |
| [CLI Reference](docs/cli.md) | Every subcommand, flag, default, and exit code |
| [GitHub App Deployment](docs/github-app.md) | App permissions, secrets, Cloudflare Tunnel/Access topologies, OpenShell sandbox isolation |
| [Model Comparison & Validation](docs/model-comparison.md) | Head-to-head model bakeoffs and promotion gates |
| [Evaluation Guide](docs/evaluation.md) | Corpus format, metrics, ablation profiles, independent judging |
| [Evaluation Results](docs/evaluation-results.md) | Measured benchmark, per-PR outcomes, calibration history |
| [System Contracts](docs/contracts.md) | Security, verification, and serving invariants the code enforces |
| [Python API & Schemas](docs/api-reference.md) | Public Python functions and artifact JSON schemas |
| [Research & References](docs/research-and-references.md) | The studies behind each design decision |
| [Roadmap](docs/roadmap.md) | Measured latency diagnosis, wall-clock optimizations, and phased v2 engineering plan |

## Project Status

Anvil Review is currently in **Beta (`v0.2.3-beta.1` / `0.2.3b1`)** (`schema_version = "1.0"`). The latency optimizations (M1–M5), host-delegated review protocol (`M5b`: `--harness host` on `run`, `--allow-host-delegated` in `validate`, and [`.agents/skills/anvil-review`](.agents/skills/anvil-review/SKILL.md)), repo-native contract awareness and opt-in Stage 0.5 Charter Gate (M6–M8: `base_sha` `[policy_docs]` / `[[contract_docs]]`, Stage 4 `base_sha`-verified `contract_ref` citations, and blind `charter_gate` early-stop with `charter_gate_stopped`), memory & refinement capabilities (M9–M12: SQLite/FTS5 `RepoIndex` bounded `<untrusted_repo_activity>` surfacing, opt-in isolated non-waiving `evidence_provenance`, evidence-gated anti-sycophancy `pull_request_review_comment` thread replies, deterministic round risk escalation via `--escalation-stage-model`, `.anvil-review.toml` `[labels]` taxonomy routing, `Untrusted-Content Audit` telemetry, and blind Stage 3.5 `verification_plan` via `--verification-plan` or `@anvil-review test-plan`), GitHub App service, and evaluation/validation suite are implemented and verified by the offline test suite, deterministic receipt validation, and incremental `anvil-review` dogfood reviews; full 21-PR live corpus re-benchmarking against the frozen Opus 5.5 baseline receipt remains an operator-run measurement gate. It is not yet published to PyPI.

## Contributing

Contributions are welcome: bug reports, documentation fixes, new harness adapters, specialist prompt improvements, and new benchmark cases. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, the test commands CI runs, and the project's ground rules (stdlib-only core, blind review, public-safe examples).

## Security

Anvil Review runs AI agents against code that may be untrusted, so security reports are taken seriously. **Please do not open public issues for vulnerabilities.** Report them privately through [GitHub Security Advisories](https://github.com/fakoli/anvil-review/security/advisories/new).

## License

[MIT](LICENSE) © Anvil Contributors
