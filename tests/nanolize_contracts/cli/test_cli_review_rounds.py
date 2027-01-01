import hashlib
import json
from pathlib import Path
import shutil
import zlib

import pytest

from anvil_review.cli import main


def create_review_repo(repo):
    # Two real Git commits with a one-line addition, using the loose object format.
    git_dir = repo / ".git"
    heads = git_dir / "refs" / "heads"
    heads.mkdir(parents=True)

    def write_object(kind, body):
        data = f"{kind} {len(body)}\0".encode("ascii") + body
        digest = hashlib.sha1(data, usedforsecurity=False).hexdigest()
        path = git_dir / "objects" / digest[:2] / digest[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(data))
        return digest

    author = "Reviewer <reviewer@example.test> 1700000000 +0000"
    signature = f"author {author}\ncommitter {author}\n\n"
    empty_tree = write_object("tree", b"")
    base = write_object("commit", f"tree {empty_tree}\n{signature}Base\n".encode("ascii"))
    source = b"answer = 42\n"
    (repo / "answer.py").write_bytes(source)
    blob = write_object("blob", source)
    tree = write_object("tree", b"100644 answer.py\0" + bytes.fromhex(blob))
    head = write_object("commit", f"tree {tree}\nparent {base}\n{signature}Add answer\n".encode("ascii"))
    (heads / "main").write_bytes(base.encode("ascii") + b"\n")
    (heads / "feature").write_bytes(head.encode("ascii") + b"\n")
    (git_dir / "HEAD").write_bytes(b"ref: refs/heads/feature\n")
    return head


def test_judge_failure_in_terminal_and_json_then_restart_at_round_one(tmp_path, capsys):
    repo = tmp_path / "repo"
    head = create_review_repo(repo)
    output = tmp_path / "review"
    common = [
        "run", "--repo", str(repo), "--base", "main", "--out", str(output),
        "--harness", "mock", "--model", "mock-v1",
    ]
    review = [
        *common, "--tier", "light", "--stages", ", contracts_hygiene, ",
        "--stage-model", "contracts_hygiene=old", "--stage-model", " contracts_hygiene = after ",
        "--stage-effort", "contracts_hygiene=high",
        "--adjudicator-harness", "mock", "--adjudicator-model", "judge",
        "--adjudicator-effort", "low", "--max-cost-usd", "0.1250008",
    ]
    # The built-in mock's default judge response is not a structured verdict.
    reason = (
        "Stage 3 verifier_judge output failed JSON parsing: "
        "Could not parse Judge JSON output: Expecting value: line 1 column 1 (char 0)"
    )
    assert main(review) == 1
    terminal = capsys.readouterr()
    assert terminal.err == reason + "\n"
    assert terminal.out == (
        f"Round 1 failed ({head[:12]}, tier=light, adjudicator=independent, "
        "convergence_guard=inactive, cost=$0.00/$0.1250): Error "
        "[blockers=0 should_fix=0 subtract=0 nits=0 dropped=0]\n"
        f"Case HTML: {output / 'case.html'}\n"
        f"PR Comment: {output / 'pr-comment.md'}\n"
    )

    assert main([*review, "--pi-answer-reserve", "0", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    failure = json.loads(captured.out)
    assert failure["ok"] is False
    assert failure["round_number"] == 2
    assert failure["head_sha"] == head
    assert failure["status"] == "failed"
    assert failure["status_reason"] == reason
    assert failure["summary"]["recommendation"] == "Error"
    assert failure["stage_models"] == {"contracts_hygiene": "after", "verifier_judge": "judge"}
    assert failure["stage_efforts"] == {"contracts_hygiene": "high", "verifier_judge": "low"}
    assert failure["stage_harnesses"] == {"contracts_hygiene": "mock", "verifier_judge": "mock"}
    assert failure["cost_summary"]["max_cost_usd"] == pytest.approx(0.125001, abs=1e-9)

    keep = output / "notes.txt"
    keep.write_bytes(b"keep these notes")
    assert main([*common, "--fresh", "--tier", "skip", "--pi-answer-reserve", "1", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    skipped = json.loads(captured.out)
    assert skipped["ok"] is True
    assert skipped["round_number"] == 1
    assert (skipped["status"], skipped["status_reason"]) == ("skipped", "explicit_skip")
    assert skipped["stages"] == {}
    assert skipped["summary"]["recommendation"] == "Comment"
    assert keep.read_bytes() == b"keep these notes"
    assert main(["profile", "--case-dir", str(output), "--round", "2"]) == 2
    assert json.loads(capsys.readouterr().err) == {
        "ok": False, "error": "Round 2 not found in Case File (available: 1)",
    }


def test_missing_pi_specialist_has_distinct_terminal_and_json_diagnostics(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    head = create_review_repo(repo)
    # Provide Git alone so this is a real missing-command failure even on hosts with Pi.
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "git").symlink_to(shutil.which("git"))
    monkeypatch.setenv("PATH", str(tools))
    monkeypatch.setenv("PI_OFFLINE", "1")
    output = tmp_path / "review"
    arguments = [
        "run", "--repo", str(repo), "--base", "main", "--out", str(output),
        "--harness", "mock", "--model", "mock-v1", "--tier", "light", "--max-workers", "1",
        "--stages", "contracts_hygiene,correctness_invariants", "--strict-specialists",
        "--stage-harness", "contracts_hygiene=pi",
        "--stage-model", "contracts_hygiene=anvil/llm.primary", "--no-tools",
    ]
    status_reason = "Stage 2 specialist failure in strict mode: contracts_hygiene"
    diagnostic_prefix = "Stage contracts_hygiene exited with code 127: "
    assert main(arguments) == 1
    terminal = capsys.readouterr()
    assert terminal.out.splitlines()[0] == (
        f"Round 1 failed ({head[:12]}, tier=light, adjudicator=same-model, "
        "convergence_guard=inactive, cost=$0.00): Error "
        "[blockers=0 should_fix=0 subtract=0 nits=0 dropped=0]"
    )
    summary, detail = terminal.err.splitlines()
    assert summary == status_reason
    assert detail.startswith("pi | " + diagnostic_prefix)

    assert main([*arguments, "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["round_number"] == 2
    assert result["ok"] is False
    assert result["status"] == "failed"
    assert result["status_reason"] == status_reason
    assert result["stages"] == {"contracts_hygiene": 127, "correctness_invariants": 0}
    failure, = result["diff_summary"]["stage_failures"]
    assert failure["stage"] == "contracts_hygiene"
    assert failure["harness"] == "pi"
    assert failure["model"] == "anvil/llm.primary"
    assert failure["exit_code"] == 127
    assert failure["reason"].startswith(diagnostic_prefix)
    assert failure["telemetry"]["output_chars"] == 0


def test_answer_reserve_validation_and_openshell_default(tmp_path, capsys):
    repo = tmp_path / "repo"
    create_review_repo(repo)
    arguments = [
        "run", "--repo", str(repo), "--base", "main", "--out", str(tmp_path / "review"),
        "--tier", "skip", "--harness", "mock", "--json",
    ]
    assert main([*arguments, "--pi-answer-reserve", "-1"]) == 2
    rejected = capsys.readouterr()
    assert rejected.out == ""
    assert json.loads(rejected.err) == {
        "ok": False, "error": "Pi answer reserve must be a non-negative integer",
    }
    openshell = [*arguments, "--sandbox-backend", "openshell"]
    assert main([*openshell, "--pi-answer-reserve", "1"]) == 2
    incompatible = capsys.readouterr()
    assert incompatible.out == ""
    assert json.loads(incompatible.err) == {
        "ok": False, "error": "Pi answer reservation requires local execution.",
    }
    for number, options in [(1, []), (2, ["--pi-answer-reserve", "0"])]:
        assert main([*openshell, *options]) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        report = json.loads(captured.out)
        assert report["round_number"] == number
        assert report["sandbox_backend"] == "openshell"
        assert report["status"] == "skipped"
        assert report["status_reason"] == "explicit_skip"
        assert report["stages"] == {}


def test_fresh_refuses_non_case_directory_before_removing_files(tmp_path, capsys):
    output = tmp_path / "unrelated"
    output.mkdir()
    notes = output / "case.md"
    notes.write_bytes(b"existing report")
    assert main([
        "run", "--repo", str(tmp_path / "repo"), "--base", "main", "--harness", "mock",
        "--out", str(output), "--fresh",
    ]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "ok": False,
        "error": f"--fresh refused: {output} is non-empty and does not contain case.json",
    }
    assert notes.read_bytes() == b"existing report"


def test_stale_host_answer_then_valid_specialist_and_judge(tmp_path, capsys):
    repo = tmp_path / "repo"
    head = create_review_repo(repo)
    output = tmp_path / "review"
    orders = tmp_path / "orders"
    arguments = [
        "run", "--repo", str(repo), "--base", "main", "--out", str(output),
        "--harness", "host", "--model", "review-v1", "--adjudicator-model", "judge-v2",
        "--tier", "light", "--stages", "contracts_hygiene", "--host-dir", str(orders),
        "--public-base-url", "https://example.test/reviews/",
    ]

    def pending_task(stage, model, completed):
        assert main([*arguments, "--json"]) == 3
        captured = capsys.readouterr()
        assert captured.err == ""
        report = json.loads(captured.out)
        assert report["status"] == "awaiting_host"
        assert report["ok"] is False
        assert report["exit_code"] == 3
        assert report["round_number"] == 1
        assert report["pending_stages"] == [stage]
        assert report["stale_stages"] == []
        assert report["completed_stages"] == completed
        assert not (output / "case.json").exists()
        assert not (output / "case.html").exists()
        task, = report["pending_tasks"]
        assert task["stage"] == stage
        assert task["required_model"] == model
        assert task["answer_abs_path"] == str(orders / "answers" / f"{stage}.md")
        assert task["answer_meta_abs_path"] == str(orders / "answers" / f"{stage}.json")
        return task

    specialist = pending_task("contracts_hygiene", "review-v1", [])
    Path(specialist["answer_abs_path"]).write_bytes(
        b"Clean.\n\nCANDIDATE_CLAIMS_JSON\n```json\n[]\n```\n"
    )
    metadata = Path(specialist["answer_meta_abs_path"])
    metadata.write_bytes(json.dumps({"model": "review-v1", "prompt_sha256": "0" * 64}).encode("utf-8"))
    assert main(arguments) == 3
    stale = capsys.readouterr()
    assert stale.err == ""
    assert stale.out == (
        "Round 1 awaiting_host (pending=contracts_hygiene, stale=contracts_hygiene): "
        f"host_dir={orders}\n"
    )

    metadata.write_bytes(json.dumps({
        "model": "review-v1", "prompt_sha256": specialist["prompt_sha256"],
    }).encode("utf-8"))
    judge = pending_task("verifier_judge", "judge-v2", ["contracts_hygiene"])
    Path(judge["answer_abs_path"]).write_bytes(json.dumps({
        "schema_version": "1.0", "recommendation": "Approve", "summary_markdown": "Clean.",
        "findings": [], "dropped_findings": [],
    }).encode("utf-8"))
    Path(judge["answer_meta_abs_path"]).write_bytes(json.dumps({
        "model": "judge-v2", "prompt_sha256": judge["prompt_sha256"],
    }).encode("utf-8"))
    assert main(arguments) == 0
    final = capsys.readouterr()
    assert final.err == ""
    assert final.out == (
        f"Round 1 completed ({head[:12]}, tier=light, adjudicator=independent, "
        "convergence_guard=inactive): Approve [blockers=0 should_fix=0 subtract=0 nits=0 dropped=0]\n"
        f"Case HTML: {output / 'case.html'}\n"
        f"PR Comment: {output / 'pr-comment.md'}\n"
    )
    case = json.loads((output / "case.json").read_bytes())
    assert f"https://example.test/reviews/cases/{case['case_id']}" in (
        output / "pr-comment.md"
    ).read_bytes().decode("utf-8")
    assert not orders.exists()
    validation = ["validate", "--case-dir", str(output), "--json"]
    assert main(validation) == 1
    rejected = json.loads(capsys.readouterr().out)
    assert [check["id"] for check in rejected["checks"] if not check["passed"]] == [
        "host_delegated", "round_custody",
    ]
    assert main([*validation, "--allow-host-delegated"]) == 0
    allowed = json.loads(capsys.readouterr().out)
    assert allowed["ok"] is True
    assert (allowed["passed_count"], allowed["failed_count"]) == (7, 0)

    assert main([
        "render", "--case-dir", str(output), "--public-base-url", "https://new.example.test/",
    ]) == 0
    rendered = capsys.readouterr()
    assert rendered.err == ""
    assert json.loads(rendered.out) == {
        "case_html": str(output / "case.html"),
        "case_md": str(output / "case.md"),
        "pr_comment_md": str(output / "pr-comment.md"),
        "style_css": str(output / "assets" / "style.css"),
    }
    updated = (output / "pr-comment.md").read_bytes().decode("utf-8")
    assert f"https://new.example.test/cases/{case['case_id']}" in updated
    assert "https://example.test/reviews/" not in updated


def test_diff_comparison_merges_matrix_and_cli_then_applies_strict_gate(tmp_path, capsys):
    repo = tmp_path / "repo"
    head = create_review_repo(repo)
    matrix = tmp_path / "matrix.json"
    matrix.write_bytes(json.dumps({
        "title": "Review pair", "baseline": "initial",
        "candidates": [{"name": "initial", "harness": "mock", "tier": "skip"}],
    }).encode("utf-8"))
    arguments = [
        "compare", "--matrix", str(matrix), "--repo", str(repo), "--base", "main",
        "--candidate", "name=second,harness=mock,tier=skip", "--baseline", "second", "--json",
    ]
    for options, code, passed, tolerance in [
        ([], 0, False, 5),
        (["--strict"], 1, False, 5),
        (["--strict", "--allow-degraded", "--line-tolerance", "0"], 0, True, 0),
    ]:
        assert main([*arguments, *options]) == code
        captured = capsys.readouterr()
        assert captured.err == ""
        result = json.loads(captured.out)
        assert result["kind"] == "diff_comparison"
        assert result["status"] == "mock"
        assert result["title"] == "Review pair"
        assert result["target"]["head_sha"] == head
        assert result["target"]["changed_files"] == 1
        assert result["finding_overlap"]["line_tolerance"] == tolerance
        assert result["finding_overlap"]["clusters"] == []
        assert [(row["name"], row["round_status"]) for row in result["candidates"]] == [
            ("initial", "skipped"), ("second", "skipped"),
        ]
        assert result["decision"] == {
            "status": "degraded_candidates", "baseline": "second", "gate_passed": passed,
            "clean_candidates": [], "degraded_candidates": ["initial", "second"],
            "failed_candidates": [], "notes": [],
        }
