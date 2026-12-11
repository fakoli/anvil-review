# Contributing to Anvil Review

Thanks for your interest in improving Anvil Review. This guide covers how to set up a development environment, the checks every change must pass, and the ground rules that keep the project secure and dependency-free.

## Ways to Contribute

- **Report a bug.** Open an issue with the command you ran, the output (redact anything sensitive), your Python version, and the harness CLI versions from `anvil-review harnesses`.
- **Improve the docs.** Corrections, clearer examples, and missing explanations are always welcome.
- **Add or improve a harness adapter** in `src/anvil_review/harnesses.py` for another first-party coding-agent CLI.
- **Improve specialist or judge prompts** in `src/anvil_review/prompts.py`. Changes that affect review quality should include evaluation evidence (see [below](#changes-that-affect-review-quality)).
- **Contribute benchmark cases** from public PRs, following the [corpus format](docs/evaluation.md#2-corpus-manifest-json-schema).

For anything larger than a small fix, please open an issue first so the approach can be discussed before you invest time in it.

## Development Setup

You need Python 3.12+ and `git`. No coding-agent CLI is needed to run the test suite; tests use the offline `mock` harness.

```bash
git clone https://github.com/fakoli/anvil-review.git
cd anvil-review
```

Using [uv](https://docs.astral.sh/uv/) (no virtual environment to manage):

```bash
PYTHONPATH=src uv run --no-project --with pytest pytest -q
```

Or with a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[github]' pytest
pytest -q
```

## Required Checks

CI runs the test suite twice, once **without** and once **with** the optional `cryptography` dependency, on Python 3.12 and 3.13, then validates the committed benchmark receipt. Run the same checks locally before opening a pull request:

```bash
# Core install: must pass without cryptography
PYTHONPATH=src uv run --no-project --with pytest pytest -q

# GitHub App extra
PYTHONPATH=src uv run --no-project --with pytest --with 'cryptography>=42' pytest -q

# CLI smoke test (required when you touch cli.py)
PYTHONPATH=src python3 -m anvil_review --help

# Deterministic re-check of the committed benchmark receipt (zero LLM calls)
PYTHONPATH=src python3 -m anvil_review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json
```

Always pass `--no-project` to `uv run` so it does not create a stray `.venv/` or `uv.lock` in this stdlib-only repository.

New behavior needs tests. Tests are offline and deterministic: they must not call real model APIs, require network access, or depend on a specific installed harness CLI.

## Ground Rules

These rules protect the project's security model and its zero-dependency guarantee. Pull requests that break them will be asked to change.

1. **Stdlib-only core.** `src/anvil_review/` has no third-party runtime dependencies (`dependencies = []`). The only approved optional dependency is `cryptography>=42` under the `[github]` extra, imported lazily inside `github_client.py` for GitHub App JWT signing. Every command except GitHub App publishing must work without it.
2. **Read-only, first-party CLIs only.** Harnesses invoke installed CLIs (`claude`, `codex`, `agy`, `pi`) in their strictest read-only modes, pass prompts on stdin, and run with an allowlisted environment (`build_sanitized_env`). Never bypass a CLI's authentication or scrape a private UI.
3. **Blind review.** Stage 2 specialists and the Stage 3 judge must never receive the PR title, PR body, or commit messages.
4. **Untrusted repositories stay untrusted.** Repository policy and prose (`.anvil-review.toml`, `AGENTS.md`, `CONTRIBUTING.md`, workflow names) are read only from the base commit and wrapped in `<untrusted_repo_policy>` delimiters. OpenShell paths fail closed and never fall back to local execution.
5. **Fail closed.** When a security or integrity check cannot be completed, stop with a clear error rather than continue with weaker guarantees.
6. **Public-safe content.** Do not commit personal home paths, private hostnames, internal IP addresses, or credentials, including in tests, fixtures, or docs. Use `127.0.0.1` for loopback and `example.test` domains in examples. Persisted and logged strings go through `redact.py`.
7. **Library code returns values; `cli.py` prints.** Modules return dicts or dataclasses. Only `cli.py` writes to stdout/stderr and chooses exit codes.

[`AGENTS.md`](AGENTS.md) contains the same conventions plus a module map, written for AI coding agents working in this repository.

## Changes That Affect Review Quality

Prompt, routing, and verification changes can silently trade precision for recall. If your change could affect which findings are reported:

- Describe the expected effect in the pull request.
- If you have access to the harnesses, run an evaluation against [`benchmarks/corpus.json`](benchmarks/corpus.json) (see the [Evaluation guide](docs/evaluation.md)) and include the summary metrics.
- **Never commit fabricated, hand-edited, or mock receipts as measured results.** `anvil-review validate` checks receipt integrity.

## Documentation

Update the docs in the same pull request as the behavior they describe:

| If you change... | Update... |
| --- | --- |
| A CLI flag, default, or subcommand | [`docs/cli.md`](docs/cli.md) |
| `.anvil-review.toml` keys or model-pinning rules | [`docs/configuration.md`](docs/configuration.md) |
| Pipeline stages, routing, verification, or sandboxing | [`docs/architecture.md`](docs/architecture.md) and, if an invariant changes, [`docs/contracts.md`](docs/contracts.md) |
| GitHub App behavior or deployment | [`docs/github-app.md`](docs/github-app.md) |
| Public Python APIs or artifact schemas | [`docs/api-reference.md`](docs/api-reference.md) |

When changing demo narration, transcribe the audio from the final MP4 with the captions off. Compare the words with the captions, especially commands, prices, and the last sentence. Check any mismatch in its own clip before publishing.

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep each pull request focused on one change, with tests and docs included.
3. Make sure both test modes pass locally and CI is green.
4. In the description, explain **what** changed and **why**, and link any related issue.

A maintainer will review your pull request. Expect questions about edge cases, failure modes, and security implications.

## Reporting Security Issues

Please **do not** open public issues for security vulnerabilities. Report them privately through [GitHub Security Advisories](https://github.com/fakoli/anvil-review/security/advisories/new).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
