"""Tests for deterministic zero-LLM validation gates."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

from anvil_review.validate import (
    combine_validation_reports,
    validate_case_dir,
    validate_comparison_receipt,
    validate_corpus_manifest,
    validate_eval_receipt,
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_repo_with_fix(tmp_path: Path) -> tuple[Path, str, str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Val Test")
    _git(repo, "config", "user.email", "val@example.test")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "app.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "buggy head")
    head_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "secret-fix-branch")
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "fix commit")
    fix_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "main")
    return repo, base_sha, head_sha, fix_sha


def test_validate_corpus_manifest_detects_fix_sha_leak(tmp_path: Path) -> None:
    repo, base_sha, head_sha, fix_sha = _init_repo_with_fix(tmp_path)
    manifest = tmp_path / "corpus.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "corpus_id": "leak-test",
                "version": "1.0",
                "cases": [
                    {
                        "case_id": "d1",
                        "is_clean_control": False,
                        "source": "local",
                        "repo_path": str(repo),
                        "base_ref": base_sha,
                        "head_ref": head_sha,
                        "metadata": {"fix_sha": fix_sha},
                        "expected_defects": [
                            {"id": "D1", "path": "app.py", "line_start": 1, "line_end": 1}
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    rep = validate_corpus_manifest(
        manifest, min_defect_prs=1, min_clean_prs=0, check_repos=True
    )
    assert rep["ok"] is False
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["repo_refs_resolvable"]["passed"] is True
    assert by_id["fix_sha_cleanroom"]["passed"] is False

    # Detach and delete the secret-fix-branch so fix_sha is isolated from refs.
    _git(repo, "branch", "-D", "secret-fix-branch")
    rep_clean = validate_corpus_manifest(
        manifest, min_defect_prs=1, min_clean_prs=0, check_repos=True
    )
    assert rep_clean["ok"] is True


def test_validate_eval_and_comparison_receipts(tmp_path: Path) -> None:
    eval_path = tmp_path / "eval.json"
    eval_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "status": "measured",
        "independent_judge": True,
        "corpus": {"digest": "abc123"},
        "selected_profile": {
            "profile": "no_explorer_ablation",
            "precision_pct": 90,
            "recall_pct": 60,
            "clean_pr_fpr_pct": 0,
            "p50_latency_s": 130,
            "failed_cases": 0,
            "adjudication_errors": [],
        },
    }
    eval_path.write_text(json.dumps(eval_payload), encoding="utf-8")
    ok_rep = validate_eval_receipt(eval_path)
    assert ok_rep["ok"] is True

    # Simulate a threshold violation
    eval_payload["selected_profile"]["precision_pct"] = 50
    eval_path.write_text(json.dumps(eval_payload), encoding="utf-8")
    bad_rep = validate_eval_receipt(eval_path, min_precision_pct=75)
    assert bad_rep["ok"] is False

    cmp_path = tmp_path / "compare.json"
    cmp_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "kind": "corpus_comparison",
                "baseline": "base",
                "corpus": {"digest": "abc123"},
                "candidates": [
                    {"name": "base", "precision_pct": 80, "recall_pct": 55, "clean_pr_fpr_pct": 0, "p50_latency_s": 120, "degraded_cases": 0, "failed_cases": 0},
                    {"name": "chal", "precision_pct": 92, "recall_pct": 65, "clean_pr_fpr_pct": 0, "p50_latency_s": 95, "degraded_cases": 0, "failed_cases": 0},
                ],
                "decision": {"recommended_candidate": "chal", "status": "challenger_wins", "gate_passed": True},
            }
        ),
        encoding="utf-8",
    )
    cmp_rep = validate_comparison_receipt(cmp_path, require_winner=True)
    assert cmp_rep["ok"] is True


def test_validate_case_dir_checks_custody_and_redaction(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"
    (case_dir / "assets").mkdir(parents=True)
    (case_dir / "rounds" / "round-01").mkdir(parents=True)
    (case_dir / "case.json").write_text(json.dumps({"rounds": [{"round_number": 1}]}), encoding="utf-8")
    (case_dir / "case.md").write_text("# Clean Case\n", encoding="utf-8")
    (case_dir / "pr-comment.md").write_text("Clean comment\n", encoding="utf-8")
    (case_dir / "case.html").write_text("<html>Clean</html>\n", encoding="utf-8")
    (case_dir / "assets" / "style.css").write_text("body{}\n", encoding="utf-8")
    (case_dir / "rounds" / "round-01" / "round.json").write_text(
        json.dumps({"status": "completed", "sandbox_receipt": {"custody_verified": True}}),
        encoding="utf-8",
    )

    rep_ok = validate_case_dir(case_dir)
    assert rep_ok["ok"] is True

    # Introduce an unredacted bearer token into pr-comment.md
    (case_dir / "pr-comment.md").write_text("Authorization: Bearer supersecretvalue12345\n", encoding="utf-8")
    rep_leak = validate_case_dir(case_dir)
    assert rep_leak["ok"] is False

    combined = combine_validation_reports([rep_ok, rep_leak])
    assert combined["ok"] is False
    assert combined["target_count"] == 2


def test_validate_case_dir_gates_host_delegated_and_mixed_rounds(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-host"
    (case_dir / "assets").mkdir(parents=True)
    (case_dir / "rounds" / "round-01").mkdir(parents=True)
    (case_dir / "case.md").write_text("# Host Case\n", encoding="utf-8")
    (case_dir / "pr-comment.md").write_text("Host comment\n", encoding="utf-8")
    (case_dir / "case.html").write_text("<html>Host</html>\n", encoding="utf-8")
    (case_dir / "assets" / "style.css").write_text("body{}\n", encoding="utf-8")

    host_round = {
        "round_number": 1,
        "status": "completed",
        "execution_mode": "host",
        "harness": "host",
        "sandbox_receipt": {
            "backend": "local",
            "custody_verified": False,
            "teardown_status": "host_attested",
            "host_attested_stages": ["verifier_judge"],
            "stages": {},
        },
    }
    (case_dir / "case.json").write_text(json.dumps({"rounds": [host_round]}), encoding="utf-8")
    (case_dir / "rounds" / "round-01" / "round.json").write_text(
        json.dumps(host_round), encoding="utf-8"
    )

    rep_denied = validate_case_dir(case_dir)
    assert rep_denied["ok"] is False
    denied_ids = {c["id"]: c["passed"] for c in rep_denied["checks"]}
    assert denied_ids["host_delegated"] is False
    assert denied_ids["round_custody"] is False

    rep_allowed = validate_case_dir(case_dir, allow_host_delegated=True)
    assert rep_allowed["ok"] is True
    assert rep_allowed["metadata"]["execution_mode"] == "host"

    # Forged custody_verified=True on a host-delegated round fails honest attestation check.
    forged_round = dict(host_round)
    forged_round["sandbox_receipt"] = {
        "backend": "local",
        "custody_verified": True,
        "teardown_status": "host_attested",
        "host_attested_stages": ["verifier_judge"],
    }
    (case_dir / "rounds" / "round-01" / "round.json").write_text(
        json.dumps(forged_round), encoding="utf-8"
    )
    rep_forged = validate_case_dir(case_dir, allow_host_delegated=True)
    assert rep_forged["ok"] is False

    # Mixed round with verified CLI stage receipt passes only with allow_host_delegated=True.
    mixed_round = {
        "round_number": 1,
        "status": "completed",
        "execution_mode": "mixed",
        "harness": "host",
        "sandbox_receipt": {
            "backend": "local",
            "custody_verified": False,
            "teardown_status": "completed",
            "host_attested_stages": ["verifier_judge"],
            "stages": {"contracts_hygiene": {"custody_verified": True}},
        },
    }
    (case_dir / "case.json").write_text(json.dumps({"rounds": [mixed_round]}), encoding="utf-8")
    (case_dir / "rounds" / "round-01" / "round.json").write_text(
        json.dumps(mixed_round), encoding="utf-8"
    )
    assert validate_case_dir(case_dir)["ok"] is False
    assert validate_case_dir(case_dir, allow_host_delegated=True)["ok"] is True

    # Multi-round Case File: Round 1 host, Round 2 (latest) CLI with custody_verified=True.
    cli_round_2 = {
        "round_number": 2,
        "status": "completed",
        "execution_mode": "cli",
        "harness": "claude",
        "sandbox_receipt": {
            "backend": "local",
            "custody_verified": True,
            "teardown_status": "completed",
            "stages": {"verifier_judge": {"custody_verified": True}},
        },
    }
    (case_dir / "rounds" / "round-02").mkdir(parents=True)
    (case_dir / "case.json").write_text(
        json.dumps({"rounds": [host_round, cli_round_2]}), encoding="utf-8"
    )
    (case_dir / "rounds" / "round-02" / "round.json").write_text(
        json.dumps(cli_round_2), encoding="utf-8"
    )
    rep_multi_denied = validate_case_dir(case_dir)
    assert rep_multi_denied["ok"] is False
    multi_denied_checks = {c["id"]: c["passed"] for c in rep_multi_denied["checks"]}
    assert multi_denied_checks["host_delegated"] is False
    assert multi_denied_checks["round_custody"] is True

    rep_multi_allowed = validate_case_dir(case_dir, allow_host_delegated=True)
    assert rep_multi_allowed["ok"] is True
    assert rep_multi_allowed["metadata"]["execution_mode"] == "cli"

    # Skip-tier round invoked with --harness host has execution_mode="cli" and zero host stages:
    # must validate as a normal CLI/skipped round without requiring --allow-host-delegated.
    skip_case = tmp_path / "skip-host-case"
    (skip_case / "assets").mkdir(parents=True)
    (skip_case / "rounds" / "round-01").mkdir(parents=True)
    for fname in ("case.html", "case.md", "pr-comment.md"):
        (skip_case / fname).write_text("clean\n", encoding="utf-8")
    (skip_case / "assets" / "style.css").write_text("body{}\n", encoding="utf-8")
    skip_round = {
        "round_number": 1,
        "status": "skipped",
        "execution_mode": "cli",
        "harness": "host",
        "stage_harnesses": {},
        "stages": {},
        "sandbox_receipt": {
            "backend": "local",
            "custody_verified": True,
            "teardown_status": "completed",
            "stages": {},
        },
    }
    (skip_case / "case.json").write_text(json.dumps({"rounds": [skip_round]}), encoding="utf-8")
    (skip_case / "rounds" / "round-01" / "round.json").write_text(
        json.dumps(skip_round), encoding="utf-8"
    )
    rep_skip = validate_case_dir(skip_case, require_completed=False)
    assert rep_skip["ok"] is True

    # Tampered round claiming execution_mode="cli" alongside host markers must fail custody check.
    inconsistent_round = dict(mixed_round)
    inconsistent_round["execution_mode"] = "cli"
    (case_dir / "case.json").write_text(
        json.dumps({"rounds": [inconsistent_round]}), encoding="utf-8"
    )
    (case_dir / "rounds" / "round-01" / "round.json").write_text(
        json.dumps(inconsistent_round), encoding="utf-8"
    )
    rep_inconsistent = validate_case_dir(case_dir, allow_host_delegated=True)
    assert rep_inconsistent["ok"] is False
