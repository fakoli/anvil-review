import json
import re

import pytest

from anvil_review import CandidateSpec, ComparisonThresholds, parse_candidate_spec
from anvil_review.cli import main


@pytest.fixture
def manifest(tmp_path):
    path = tmp_path / "corpus.json"
    path.write_bytes(json.dumps({
        "schema_version": "1.0", "corpus_id": "tiny", "version": "1.0",
        "cases": [{
            "case_id": "wrong-answer", "is_clean_control": False,
            "expected_defects": [{
                "id": "D1", "path": "answer.py", "line_start": 1, "line_end": 1,
                "severity": "should_fix",
            }],
            "fixtures": {
                "base_files": {"answer.py": "value = 42\n"},
                "head_files": {"answer.py": "value = 41\n"},
            },
        }],
    }).encode("utf-8"))
    return path


def test_score_one_missed_defect_then_validate_receipt_against_manifest(manifest, tmp_path, capsys):
    destination = tmp_path / "reports" / "eval.json"
    assert main([
        "eval", "--manifest", str(manifest), "--harness", "mock", "--model", "mock-v1",
        "--profile", "light_2spec", "--out", str(destination), "--json",
    ]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["status"] == "mock"
    assert result["independent_judge"] is True
    assert result["corpus"] == {
        "corpus_id": "tiny", "version": "1.0",
        "digest": "bfddcd1bd7430444996edda6aff67543601a4976f81a8939f8290bdcb419cb30",
        "total_cases": 1, "defect_pr_count": 1, "clean_control_count": 0, "total_expected_defects": 1,
    }
    selected = result["selected_profile"]
    assert selected["profile"] == "light_2spec"
    assert selected["specialists"] == ["correctness_invariants", "contracts_simplicity"]
    assert selected["stage_call_count"] == 3
    assert (selected["tp"], selected["fp"], selected["fn"]) == (0, 0, 1)
    case, = result["cases"]
    assert case["case_id"] == "wrong-answer"
    assert case["status"] == "completed"
    assert case["missed_defects"] == ["D1"]
    assert case["matched_defects"] == []
    saved = json.loads(destination.read_bytes())
    assert saved["corpus"] == result["corpus"]
    assert saved["selected_profile"]["fn"] == 1

    # Validate the quality gates with a fixed latency in the input receipt.
    saved["selected_profile"]["p50_latency_s"] = 0
    destination.write_bytes(json.dumps(saved).encode("utf-8"))
    options = ["validate", "--manifest", str(manifest), "--eval-receipt", str(destination), "--json"]
    assert main(options) == 1
    bundle = json.loads(capsys.readouterr().out)
    assert (bundle["target_count"], bundle["passed_count"], bundle["failed_count"]) == (2, 11, 5)
    corpus, evaluation = bundle["reports"]
    assert [check["id"] for check in corpus["checks"] if not check["passed"]] == [
        "defect_pr_count", "clean_control_count",
    ]
    assert [check["id"] for check in evaluation["checks"] if not check["passed"]] == [
        "status_measured", "precision_pct", "recall_pct",
    ]
    assert main([
        *options, "--min-defect-prs", "1", "--min-clean-prs", "0", "--allow-simulated",
        "--min-precision", "0", "--min-recall", "0",
    ]) == 0
    passed = json.loads(capsys.readouterr().out)
    assert passed["ok"] is True
    assert (passed["passed_count"], passed["failed_count"]) == (16, 0)
    assert passed["reports"][1]["checks"][4] == {
        "id": "corpus_digest", "name": "Corpus digest is present and matches manifest",
        "passed": True, "detail": "receipt=bfddcd1bd743 manifest=bfddcd1bd743",
    }


def test_profile_list_enables_ablation_and_selects_requested_row(manifest, tmp_path, capsys):
    receipt = tmp_path / "scores.json"
    markdown = tmp_path / "tables" / "scores.md"
    assert main([
        "eval", "--manifest", str(manifest), "--harness", "mock", "--model", "mock-v1",
        "--profiles", " standard_3spec, ,light_2spec ", "--select-profile", "light_2spec",
        "--out", str(receipt), "--markdown-out", str(markdown),
    ]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    summary, saved_receipt, saved_markdown = captured.out.splitlines()
    assert re.fullmatch(
        r"Eval \(mock\): profile=light_2spec precision=0% recall=0% f1=0% clean_fpr=0% p50=\d+s p95=\d+s",
        summary,
    )
    assert saved_receipt == f"Receipt: {receipt}"
    assert saved_markdown == f"Markdown: {markdown}"
    result = json.loads(receipt.read_bytes())
    assert result["selected_profile"]["profile"] == "light_2spec"
    assert [(row["profile"], row["stage_call_count"]) for row in result["comparison"]] == [
        ("standard_3spec", 5), ("light_2spec", 3),
    ]
    rows = markdown.read_bytes().decode("utf-8").splitlines()
    assert rows[0] == (
        "| Profile | Tier | Specialists | Explorer | Precision (%) | Recall (%) | F1 (%) | "
        "Clean FPR (%) | p50 (s) | p95 (s) | Stage Calls |"
    )
    assert len(rows) == 4
    assert re.fullmatch(r"\| `standard_3spec` \| `standard` \| 3 \| yes \| 0 \| 0 \| 0 \| 0 \| \d+ \| \d+ \| 5 \|", rows[2])
    assert re.fullmatch(r"\| `light_2spec` \| `light` \| 2 \| no \| 0 \| 0 \| 0 \| 0 \| \d+ \| \d+ \| 3 \|", rows[3])


def quality_gate_failures(candidate):
    failures = candidate["gate_failures"]
    if failures and re.fullmatch(r"p50_latency_s=\d+ > 360", failures[-1]):
        return failures[:-1]
    return failures


def test_strict_corpus_comparison_writes_reports_even_when_no_candidate_passes(manifest, tmp_path, capsys):
    destination = tmp_path / "comparison"
    challenger = "name=one,harness=mock,profile=light_2spec"
    parsed = parse_candidate_spec(challenger)
    assert isinstance(parsed, CandidateSpec)
    settings = parsed.to_dict()
    assert (settings["name"], settings["harness"], settings["profile"]) == ("one", "mock", "light_2spec")
    assert settings["timeout_s"] == 300
    assert settings["max_workers"] == 4
    assert settings["allow_default_model"] is False
    options = [
        "compare", "--manifest", str(manifest), "--candidate", challenger,
        "--candidate", "name=two,harness=mock,profile=standard_3spec", "--baseline", "two",
        "--strict", "--json",
    ]
    assert main([*options, "--out-dir", str(destination)]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["kind"] == "corpus_comparison"
    assert report["status"] == "mock"
    assert report["title"] == "Corpus comparison (tiny)"
    assert report["decision"] == {
        "status": "no_passing_candidate", "recommended_candidate": None, "baseline": "two",
        "gate_passed": False, "reasons": ["No candidate met all comparison gates."],
    }
    assert [(row["name"], row["stage_call_count"]) for row in report["candidates"]] == [
        ("one", 3), ("two", 5),
    ]
    for candidate in report["candidates"]:
        assert candidate["gate_passed"] is False
        assert quality_gate_failures(candidate) == ["precision_pct=0 < 75", "recall_pct=0 < 50"]
    assert report["outputs"] == {
        "json": str(destination / "comparison.json"),
        "markdown": str(destination / "comparison.md"),
        "html": str(destination / "comparison.html"),
    }
    saved = json.loads((destination / "comparison.json").read_bytes())
    assert saved["decision"] == report["decision"]
    assert (destination / "comparison.md").read_bytes().decode("utf-8").splitlines()[0] == "# Corpus comparison (tiny)"
    assert b"<title>Corpus comparison (tiny)</title>" in (destination / "comparison.html").read_bytes()

    exit_code = main([
        *options, "--min-precision", "0", "--min-recall", "0", "--max-clean-fpr", "100",
        "--allow-degraded",
    ])
    allowed = json.loads(capsys.readouterr().out)
    assert [quality_gate_failures(row) for row in allowed["candidates"]] == [[], []]
    if any(not row["gate_failures"] for row in allowed["candidates"]):
        assert allowed["decision"]["gate_passed"] is True
        assert exit_code == 0
    else:
        assert allowed["decision"]["gate_passed"] is False
        assert exit_code == 1
    thresholds = ComparisonThresholds(
        min_precision_pct=0, min_recall_pct=0, max_clean_fpr_pct=100, require_no_degraded=False,
    ).to_dict()
    assert thresholds == {
        "min_precision_pct": 0, "min_recall_pct": 0, "max_clean_fpr_pct": 100,
        "max_p50_latency_s": 360, "max_failed_cases": 0, "require_no_degraded": False,
    }
    assert allowed["thresholds"] == thresholds
