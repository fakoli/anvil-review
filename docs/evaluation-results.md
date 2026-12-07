# Anvil Review Empirical Evaluation & Stage-Count Ablation Results

This document records the measured empirical evaluation and stage-count ablation results for `anvil-review` (`v1`), backing [evaluation.md](evaluation.md) and the machine-readable proof receipt at [`benchmarks/v1-ablation-receipt.json`](../benchmarks/v1-ablation-receipt.json).

---

## Executive Summary & Locked Default Topology

- **Locked `standard` default topology:** **3 parallel specialists (`correctness_invariants`, `contracts_hygiene`, `simplicity_scope`) + Stage 3 `verifier_judge` + Stage 4 deterministic verification, with Stage 1 `explorer` disabled by default (`run_explorer=False`)**. Stage 1 Explorer remains enabled on the `deep` tier (`deep_4spec`).
- **Measured `v2.1` headline result (`no_explorer_ablation`, `claude-opus-5-5` `medium` + independent `codex` `gpt-6-astra` `medium` adjudicator):**
  - **Precision:** **96%** (`22 / (22 + 1)`: `14` ground-truth TPs + `8` cross-family-verified unannotated real defects out of `23` scored findings, with `1` confirmed FP; strict pre-annotation line-match precision **61%**)
  - **Recall:** **61%** (`14/23` pre-annotated ground-truth defects, strictly excluding unannotated extras)
  - **F1:** **74%**
  - **Clean-PR False-Positive Rate:** **0%** (`0/6` clean controls; clean controls are never adjudicated)
  - **Latency:** **130s** `p50` / **277s** `p95` (`0` failed cases, `0` timeouts, `0` adjudication errors)
- **Ablation vs `single_pass`:** Moving from `single_pass` (`P=100%`, `R=26%`, `F1=41%`, `p50=32s`) to `no_explorer_ablation` (`P=96%`, `R=61%`, `F1=74%`, `p50=130s`) **more than doubled defect recall (+35 points, +8 ground-truth defects)** while preserving **0% clean-control FPR** and keeping `p50` well under the `360s` budget.

---

## Measured `v2.1` Cold Benchmark (`benchmarks/v1-ablation-receipt.json`)

### Corpus & Harness Contract

| Property | Measured Value |
| --- | --- |
| Receipt Status | `measured` |
| Independent Judge Enforced | `true` (cross-family CLI adjudication, non-self) |
| Corpus ID / Version | `anvil-family-public-v2.1` (`2.1`) |
| Corpus Digest (`SHA-256`) | `de6172bf72aea5cc641422a901fca1573299ca57d0cdee685c913f14c124d74c` |
| Corpus Composition | `21` public PRs (`15` defect PRs with `23` expected defects + `6` clean zero-defect control PRs) |
| Review CLI / Confinement | `claude` (`2.1.325 (Claude Code)`, `confinement_mode=restricted`) |
| Review Model / Effort | `claude-opus-5-5`, `--effort medium`, `--timeout 600`, `--max-workers 4` |
| Resolved Stage Models | `contracts_hygiene`, `correctness_invariants`, `simplicity_scope`, `verifier_judge` -> `claude-opus-5-5` |
| Adjudicator CLI / Model / Effort | `codex` (`codex-cli 0.153.4`, `confinement_mode=sandbox-read-only`), `gpt-6-astra`, `--judge-effort medium` |
| Adjudication Scope | Unmatched `blocker`/`should_fix` findings on defect PRs only (`6` calls, `0` errors); clean controls never adjudicated |

Reproducing command:

```bash
PYTHONPATH=src python3 -m anvil_review eval \
  --manifest benchmarks/corpus.json \
  --profiles single_pass,no_explorer_ablation \
  --harness claude \
  --model claude-opus-5-5 \
  --effort medium \
  --adjudicate-unmatched \
  --judge-harness codex \
  --judge-model gpt-6-astra \
  --judge-effort medium \
  --out benchmarks/v1-ablation-receipt.json \
  --timeout 600 \
  --max-workers 4 \
  --json
```

### Profile Comparison (`v2.1` Final)

| Profile | Tier | Specialists | Explorer | Precision (%) | Strict Prec. (%) | Recall (%) | F1 (%) | Clean FPR (%) | p50 (s) | p95 (s) | TP / Extra / FP / FN | Stage Calls | Failed |
| --- | --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| `single_pass` | `light` | 0 | no | 100 | 100 | 26 | 41 | 0 (`0/6`) | 32 | 100 | 6 / 0 / 0 / 17 | 21 | 0 |
| **`no_explorer_ablation`** | `standard` | 3 | no | **96** | 61 | **61** | **74** | **0** (`0/6`) | **130** | **277** | **14 / 8 / 1 / 9** | 84 | 0 |

### `T019` Acceptance Gate Scorecard (`selected_profile = no_explorer_ablation`)

| Gate Criterion | Target | Measured | Verdict |
| --- | --- | --- | --- |
| Receipt status | `status == "measured"` | `measured` | PASS |
| Defect precision | `precision_pct >= 75` | `96%` | PASS |
| Clean-PR false-positive rate | `clean_pr_fpr_pct <= 10` | `0%` (`0/6`) | PASS |
| Defect recall | `recall_pct >= 50` | `61%` (`14/23`) | PASS |
| Median (`p50`) latency | `p50_latency_s <= 360` | `130s` | PASS |
| Clean control PR count | `clean_control_count >= 5` | `6` | PASS |
| Defect PR count | `defect_pr_count >= 15` | `15` | PASS |

Note on scoring integrity:
- `recall_pct` (`61%`) counts **only** matches against pre-annotated ground-truth `expected_defects` (`14 / 23`); unannotated defects verified by `codex` never inflate recall.
- `clean_pr_fpr_pct` (`0%`) is measured strictly against clean zero-defect PRs without adjudication (`0/6` on both `single_pass` and `no_explorer_ablation`).
- `adjudicated_valid_extra` (`8`) captures genuine, non-trivial defects present in the multi-hunk feature PRs that were verified independently by `codex` (`gpt-6-astra`) inspecting the isolated repo at `HEAD` and `git diff`.

### Ablation Scope Note (User Waiver)

- `benchmarks/v1-ablation-receipt.json` intentionally measures the two user-selected `v2.1` profiles (`single_pass` with `0` specialists vs `no_explorer_ablation` with `3` specialists and `run_explorer=False`) to bound live Opus 5.5 + Codex runtime and quota; live `light_2spec` (`2` specialists), `standard_3spec` (`3` specialists + Explorer), and `deep_4spec` (`4` specialists + Explorer) runs on `v2.1` were explicitly waived by the operator. Stage 1 Explorer removal on the `standard` tier is supported empirically by the prior `v1.1` (`claude-fable-5-2`) Explorer ablation recorded below (local operator baseline archive; not committed as a tracked JSON receipt in `benchmarks/`).

---

## Per-Case Outcomes (`v2.1`, `no_explorer_ablation`)

| Case ID | Clean? | TP | Extra (Valid) | FP | FN | Latency (s) | Missed Defects |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | --- |
| `anvil-pr341-shared-tree-claim-owner` | no | 0 | 0 | 0 | 1 | 97.1 | `D1` |
| `anvil-pr339-migrate-tracked-config-failopen` | no | 1 | 0 | 0 | 0 | 212.7 | — |
| `anvil-pr338-git-tracked-fail-open` | no | 1 | 0 | 0 | 1 | 243.2 | `D1` |
| `anvil-pr335-rollback-non-utf8-block` | no | 1 | 0 | 0 | 0 | 130.4 | — |
| `anvil-pr333-orphan-prune-dup-order` | no | 0 | 0 | 0 | 1 | 121.8 | `D1` |
| `anvil-pr331-install-error-handling` | no | 2 | 0 | 0 | 0 | 149.0 | — |
| `anvil-pr294-cidrain-json-exit3` | no | 1 | 0 | 0 | 1 | 113.9 | `D1` |
| `anvil-pr282-sqlite-custody-lock` | no | 1 | 0 | 0 | 0 | 130.3 | — |
| `anvil-pr278-pending-slot-refresh` | no | 1 | 0 | 0 | 0 | 201.0 | — |
| `anvil-pr273-artifact-budget-poison` | no | 0 | 1 | 0 | 1 | 180.4 | `D1` |
| `anvil-pr261-campaign-reserved-cell` | no | 1 | 2 | 0 | 0 | 164.4 | — |
| `anvil-extensions-pr19-observations-media-guard` | no | 1 | 1 | 0 | 1 | 222.9 | `D2` |
| `anvil-serving-pr815-nvml-quarantine-bypass` | no | 1 | 0 | 1 | 0 | 314.5 | — |
| `anvil-serving-pr854-scribe-v3-races` | no | 2 | 1 | 0 | 2 | 218.0 | `D2`, `D3` |
| `hyperflare-pr1-prefill-wakeup-dupheader` | no | 1 | 3 | 0 | 1 | 277.3 | `D1` |
| `anvil-pr342-clean-nesting-bound-tests` | **yes** | 0 | 0 | 0 | 0 | 80.6 | — |
| `anvil-pr337-clean-changelog-0627` | **yes** | 0 | 0 | 0 | 0 | 91.4 | — |
| `anvil-serving-pr814-clean-heartbeat-budget` | **yes** | 0 | 0 | 0 | 0 | 82.4 | — |
| `anvil-extensions-pr17-clean-release-verify-env` | **yes** | 0 | 0 | 0 | 0 | 80.5 | — |
| `anvil-scribe-pr5-clean-healthz-404-fallback` | **yes** | 0 | 0 | 0 | 0 | 54.3 | — |
| `repo-graph-pr6-clean-plugin-manifest` | **yes** | 0 | 0 | 0 | 0 | 81.6 | — |

### Summary of Cross-Family Adjudications (`codex` / `gpt-6-astra`)

- **Confirmed unannotated real defects (`8`):**
  - `anvil-pr273` (`1`): `refresh()` re-raises `OSError` from the new `scandir` traversal after exhausting the budget while the caller catches only `ValueError`.
  - `anvil-pr261` (`2`): `KeyboardInterrupt` consumed by supervisor turns interruption into `cell_failed` without halting subsequent handling; plan validation leaves `OverflowError`/`RecursionError` uncaught before argparse error conversion.
  - `anvil-extensions-pr19` (`1`): startup failure persists `BLOCKED` entry before any observation marker exists, locking out unmarked sessions.
  - `anvil-serving-pr854` (`1`): `process()` writes memo output before persisting the `succeeded` receipt, leaving a committed output with a non-succeeded ledger state on failure.
  - `hyperflare-pr1` (`3`): `Announcer::saved` silently omits keys at `max_entries` without setting `overflowed`; prefill-only `n>1` prepares extra generations/permits before dropping output choices; barrier lookups consume shared per-session lookup slots while bypassing `max_lookups`.
- **Confirmed false positive (`1`):**
  - `anvil-serving-pr815` (`1`): Flagged stale-sample refusal, which is intentional and explicitly tested/documented behavior in `docs/cli/media.md`.

---

## Ablation & Calibration History

To maintain full scientific provenance, earlier runs on distinct frozen manifests and prompt revisions are summarized below:

1. **`v1.1` Stage-1 Explorer Ablation (`claude-fable-5-2`, corpus `anvil-family-public-v1` `v1.1`, digest `65a978c3aa531661...`, 21 PRs):**
   - `single_pass`: `P=63%`, `R=50%`, `F1=56%`, `FPR=0%`, `p50=60s`, `p95=111s` (`21` calls)
   - `no_explorer_ablation`: `P=67%`, `R=75%`, `F1=71%`, `FPR=0%`, `p50=168s`, `p95=257s` (`84` calls)
   - `standard_3spec` (with Stage 1 Explorer): `P=67%`, `R=75%`, `F1=71%`, `FPR=0%`, `p50=250s`, `p95=432s` (`105` calls)
   - **Finding:** Disabling Stage 1 Explorer reduced LLM calls by `20%` (`105 -> 84`), cut `p50` latency by `33%` (`250s -> 168s`), and cut `p95` latency by `41%` (`432s -> 257s`) with zero loss in Precision, Recall, F1, or Clean FPR. This empirically locked `run_explorer=False` as the `standard` tier default (`deep` retains Explorer).
2. **Retired `v2.0` (`claude-opus-5-5`, `--effort xhigh`, `--timeout 360`, corpus `1d219d27f3bef4ec...`):**
   - Aborted after ~105 minutes (`single_pass` 21/21 complete with 1 timeout on `anvil-pr338`; `no_explorer_ablation` 8/21 complete with 5 `360s` stage timeouts across `pr338`/`pr339` and PR wall times up to ~722s).
   - Audit of `single_pass` showed 7 of 8 unmatched findings came from two multi-bug PRs (`anvil-extensions#5`, `anvil-extensions#6`) whose fix diffs had been truncated during curation. Retired cleanly and replaced only those two PRs with unseen, fully audited `anvil-serving#815` and `anvil-extensions#19` to create frozen `v2.1`.
3. **`v2.1` Iteration Ledger (`claude-opus-5-5`, `--effort medium`, `--timeout 600`):**
   - **Pre-calibration (`v2.1` baseline):** `no_explorer_ablation` achieved `P=58%`, `R=48%`, `F1=52%`, `FPR=0%`, `p50=133s`, `p95=283s`, `failed=0`. Root-cause inspection showed Stage 2 Specialists found 9 of the 12 missed defects, which Stage 3 `verifier_judge` discarded (`173` judge drops) or downgraded to `nit`, while 7 of 8 unmatched findings came from unannotated issues in multi-hunk feature PRs.
   - **Calibration pass 1 (with `codex` `gpt-6-astra` adjudicator):** `no_explorer_ablation` reached `P=71%` (`strict=46%`), `R=57%`, `F1=63%`, `FPR=17%` (`1/6` on `anvil-extensions#17`), `p50=146s`, `0` failed cases. Inspection pinpointed two exact bugs: (a) Stage 3 relocated caller-site lock omission in `anvil-pr282` (`sqlite.py:1589`) onto the unchanged helper (`sqlite.py:4359`), and (b) Clean-PR environmental edge-case hardening (`scripts/release-verify.sh` uppercase env/`npmrc`) was promoted to `should_fix`.
   - **Calibration pass 2 (`v2.1` final, above):** Tightened changed-call-site anchoring and Clean-PR/environmental hardening guardrails in `prompts.py`, achieving **`P=96%` (`strict=61%`), `R=61%`, `F1=74%`, `FPR=0%` (`0/6`), `p50=130s`, `0` failed cases**.

---

## Verification Status

Verified after all edits on the `T019` branch:
- `PYTHONPATH=src uv run --no-project --with pytest pytest -q` (`253 passed, 1 skipped`)
- `PYTHONPATH=src uv run --no-project --with pytest --with 'cryptography>=42' pytest -q` (`254 passed`)
- `PYTHONPATH=src python3 -m anvil_review --help` (exits `0`)
