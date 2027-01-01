import json

import pytest

from anvil_review import StageTelemetry, validate_eval_receipt
from anvil_review.cli import main


def write_case(directory):
    created = "2025-01-01T00:00:00Z"
    first = {
        "round_number": 1, "created_at": created,
        "base_sha": "a" * 40, "head_sha": "b" * 40, "harness": "mock",
        "status": "completed", "tier": "light",
    }
    attempt = {
        "stage": "contracts_hygiene", "harness": "pi", "model": "anvil/llm.primary",
        "error_code": "output_budget_exhausted",
        "reason": "Pi budget exhausted, output=65536, reasoning=65536",
        "telemetry": StageTelemetry(
            stop_reason="length", last_output_tokens=65536, last_reasoning_tokens=65536,
            thinking_budget=61440, answer_reserve=4096,
        ).to_dict(),
    }
    second = {
        **first, "round_number": 2, "head_sha": "c" * 40,
        "diff_summary": {"stage_failures": [attempt]},
        "summary": {"verified": 2, "dropped_judge": 1},
        "stages": {"contracts_hygiene": {
            "stage": "contracts_hygiene", "harness": "mock", "model": "mock-v1",
            "exit_code": 0, "duration_s": 1.25, "report_relpath": "stages/contracts_hygiene.md",
            "telemetry": {"output_chars": 12, "input_tokens": 120, "cached_input_tokens": 90, "output_tokens": 7},
        }},
    }
    (directory / "case.json").write_bytes(json.dumps({
        "case_id": "sample", "title": "Review", "created_at": created,
        "repo": "demo", "base_ref": "main", "rounds": [first, second],
    }).encode("utf-8"))


def test_profile_shows_recovered_pi_attempt_and_gates_latest_round(tmp_path, capsys):
    directory = tmp_path / "demo"
    directory.mkdir()
    write_case(directory)
    arguments = ["profile", "--case-dir", str(directory)]
    assert main(arguments) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        "Case Profile: demo (round 2, tier=light, status=completed)",
        "  Critical path: 1.25s (stage_0=Nones, stage_1=Nones, stage_2_max=1.25s, stage_3=Nones, stage_4=Nones)",
        "  Stage 2 straggler: contracts_hygiene (skew=0.0s)",
        "  Tokens/cache: prompt_chars=0, output_chars=12, in=120, cached=90, out=7, cache_hit_rate=75.0%",
        "  Cost: total=$0.00 (known_stages=1, unknown_stages=0)",
        "  Judge efficiency: verified=2, dropped_judge=1 (33.33%)",
        "  Regressions: 1 (high=1, warning=0)",
        "    - [HIGH] output_budget_exhausted: Pi budget exhausted, output=65536, reasoning=65536",
    ]
    gated = [*arguments, "--json", "--check-regressions"]
    assert main(gated) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["ok"] is False
    assert report["round_number"] == 2
    assert report["status"] == "completed"
    assert report["tokens"]["cache_hit_rate_pct"] == pytest.approx(75.0)
    assert report["judge_efficiency"]["judge_drop_ratio"] == pytest.approx(0.3333)
    assert report["waterfall"]["critical_path_s"] == pytest.approx(1.25)
    attempt, = report["stage_failures"]
    assert (attempt["harness"], attempt["model"]) == ("pi", "anvil/llm.primary")
    usage = attempt["telemetry"]
    assert usage["stop_reason"] == "length"
    assert (usage["last_output_tokens"], usage["last_reasoning_tokens"]) == (65536, 65536)
    assert (usage["thinking_budget"], usage["answer_reserve"]) == (61440, 4096)
    assert report["regressions"] == {
        "ok": False, "count": 1, "high_count": 1, "warning_count": 0,
        "items": [{
            "id": "output_budget_exhausted", "severity": "high", "stage": "contracts_hygiene",
            "summary": "Pi budget exhausted, output=65536, reasoning=65536",
            "detail": "thinking_budget=61440, answer_reserve=4096",
        }],
    }
    assert main([*gated, "--round", "1"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["ok"] is True
    assert first["round_number"] == 1
    assert first["stage_failures"] == []
    assert first["regressions"] == {
        "ok": True, "count": 0, "high_count": 0, "warning_count": 0, "items": [],
    }


def test_profile_combines_targets_limits_slowest_cases_and_scrubs_both_outputs(tmp_path, capsys):
    write_case(tmp_path)
    receipt = tmp_path / "eval.json"
    receipt.write_bytes(json.dumps({
        "corpus": {"id": "trial", "access_token": "never print this"},
        "profiles": {
            "slow": {"cases": [
                {"case_id": "a", "latency_s": 361, "stage_calls": 4, "predicted_count": 2},
                {"case_id": "b", "latency_s": 360, "stage_calls": 2},
                {"case_id": "c", "latency_s": 505, "stage_calls": 3, "status": "failed"},
            ]},
            "limit": {"cases": [{"case_id": "d", "latency_s": 360, "stage_calls": 2}]},
        },
    }).encode("utf-8"))
    destination = tmp_path / "nested" / "profile.json"
    options = [
        "profile", "--check-regressions", "--eval-receipt", str(receipt), "--top", "1",
        "--out", str(destination), "--json",
    ]
    assert main([*options, "--profile", "limit"]) == 0
    limit = json.loads(capsys.readouterr().out)
    assert limit["ok"] is True
    assert limit["profiles"]["limit"]["p50_latency_s"] == 360
    assert limit["regressions"]["items"] == []
    assert json.loads(destination.read_bytes()) == limit

    assert main([*options, "--case-dir", str(tmp_path), "--round", "1", "--profile", "slow"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "never print this" not in captured.out
    bundle = json.loads(captured.out)
    assert json.loads(destination.read_bytes()) == bundle
    assert bundle["schema_version"] == "1.0"
    assert bundle["ok"] is False
    case, evaluation = bundle["reports"]
    assert (case["target_kind"], case["round_number"], case["ok"]) == ("case_dir", 1, True)
    assert evaluation["target_kind"] == "eval_receipt"
    assert evaluation["ok"] is False
    assert evaluation["corpus"] == {"id": "trial", "access_token": "[REDACTED]"}
    assert set(evaluation["profiles"]) == {"slow"}
    slow = evaluation["profiles"]["slow"]
    assert (slow["p50_latency_s"], slow["p95_latency_s"], slow["stage_call_count"]) == (361, 505, 9)
    assert slow["mean_latency_s"] == pytest.approx(408.667)
    assert slow["slowest_cases"] == [{
        "case_id": "c", "latency_s": pytest.approx(505.0), "is_clean_control": False,
        "status": "failed", "stage_calls": 3, "predicted_count": 0, "dropped_judge": 0,
    }]
    assert [item["id"] for item in evaluation["regressions"]["items"]] == [
        "eval_failed_cases", "eval_p50_latency_regression",
    ]


def test_validation_thresholds_and_multiple_targets(tmp_path, capsys):
    receipt = tmp_path / "eval.json"
    receipt.write_bytes(json.dumps({
        "schema_version": "1.0", "status": "mock", "independent_judge": False,
        "corpus": {"digest": "abcdef9876543210"},
        "selected_profile": {
            "profile": "trial", "precision_pct": 75, "recall_pct": 50,
            "clean_pr_fpr_pct": 10, "p50_latency_s": 360,
            "failed_cases": 0, "adjudication_errors": [],
        },
    }).encode("utf-8"))
    options = ["validate", "--eval-receipt", str(receipt)]
    allowed = [*options, "--allow-simulated", "--allow-non-independent"]
    assert main(allowed) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        "Validation PASS: 12 passed, 0 failed",
        "  [PASS] eval_receipt.receipt_parse: Valid JSON object",
        "  [PASS] eval_receipt.schema_version: schema_version='1.0'",
        "  [PASS] eval_receipt.status_measured: status='mock' allow_simulated=True",
        "  [PASS] eval_receipt.independent_judge: independent_judge=False",
        "  [PASS] eval_receipt.corpus_digest: digest=abcdef987654",
        "  [PASS] eval_receipt.target_profile_present: profile='trial'",
        "  [PASS] eval_receipt.precision_pct: observed=75%",
        "  [PASS] eval_receipt.recall_pct: observed=50%",
        "  [PASS] eval_receipt.clean_pr_fpr_pct: observed=10%",
        "  [PASS] eval_receipt.p50_latency_s: observed=360s",
        "  [PASS] eval_receipt.failed_cases: observed=0",
        "  [PASS] eval_receipt.adjudication_errors: observed=0",
    ]
    assert main([
        *allowed, "--min-precision", "76", "--min-recall", "51",
        "--max-clean-fpr", "9", "--max-p50-latency", "359", "--json",
    ]) == 1
    stricter = json.loads(capsys.readouterr().out)
    assert stricter["ok"] is False
    assert stricter["failed_count"] == 4
    assert [item["id"] for item in stricter["checks"] if not item["passed"]] == [
        "precision_pct", "recall_pct", "clean_pr_fpr_pct", "p50_latency_s",
    ]

    output = tmp_path / "checks" / "bundle.json"
    assert main([
        *options, "--comparison-receipt", str(tmp_path / "missing.json"),
        "--out", str(output), "--json",
    ]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    bundle = json.loads(captured.out)
    assert captured.out == json.dumps(bundle, indent=2) + "\n"
    assert json.loads(output.read_bytes()) == bundle
    assert bundle["ok"] is False
    assert (bundle["target_count"], bundle["passed_count"], bundle["failed_count"]) == (2, 10, 3)
    evaluation, comparison = bundle["reports"]
    assert evaluation == validate_eval_receipt(receipt)
    assert [item["id"] for item in evaluation["checks"] if not item["passed"]] == [
        "status_measured", "independent_judge",
    ]
    assert comparison == {
        "schema_version": "1.0", "ok": False, "target_kind": "comparison_receipt",
        "target_path": "missing.json", "passed_count": 0, "failed_count": 1, "metadata": {},
        "checks": [{
            "id": "comparison_parse", "name": "Comparison receipt parses as JSON object",
            "passed": False, "detail": "Comparison receipt file not found",
        }],
    }
