"""Tests for atomic Case Store persistence, locking, schema round-trip, and secret redaction."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from anvil_review import case_store
from anvil_review.case_store import (
    case_lock,
    load_case,
    load_or_create_case,
    load_round_record,
    read_prior_explorer,
    save_case,
    save_round_artifact,
    save_round_record,
    utc_now_iso,
)
from anvil_review.models import (
    CaseRecord,
    ReviewSummary,
    ReviewTarget,
    RoundRecord,
    SCHEMA_VERSION,
    StageArtifact,
)
from anvil_review.redact import redact_data, redact_text
from anvil_review.verify import DroppedFinding, Finding, VerificationReport


def _make_sample_round(
    round_number: int = 1,
    *,
    relpath: str = "rounds/round-01/explorer.md",
    verification_report: dict | None = None,
    sandbox_receipt: dict | None = None,
    notes: list[str] | None = None,
) -> RoundRecord:
    return RoundRecord(
        round_number=round_number,
        created_at=utc_now_iso(),
        base_sha="1111111111111111",
        head_sha=f"222222222222{round_number:04d}",
        prior_head_sha=None if round_number == 1 else f"222222222222{round_number - 1:04d}",
        harness="claude",
        stage_harnesses={"explorer": "claude", "verifier_judge": "codex"},
        stages={
            "explorer": StageArtifact(
                stage="explorer",
                harness="claude",
                model="opus",
                exit_code=0,
                duration_s=1.25,
                report_relpath=relpath,
                stderr="",
            )
        },
        summary=ReviewSummary(
            recommendation="Changes Requested",
            blockers=1,
            should_fix=0,
            subtract=0,
            nits=0,
            dropped=1,
            verified=1,
            suppressed=1,
            resolved=1,
            inline_selected=1,
            dropped_deterministic=1,
            dropped_judge=0,
        ),
        schema_version=SCHEMA_VERSION,
        status="degraded",
        tier="deep",
        review_tier="auto",
        sandbox_backend="openshell",
        status_reason="Simulated partial specialist failure",
        sandbox_receipt=sandbox_receipt,
        policy_warnings=["Large diff threshold exceeded"],
        verification_report=verification_report,
        diff_summary={"changed_files_count": 4, "total_changed_lines": 120},
        delta_mode="two-dot",
        merge_base_sha="0000000000000000",
        language_hints=["python"],
        notes=notes or [],
    )


def test_redact_text_covers_all_secret_families_without_false_positives() -> None:
    gh_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
    gh_fine = "github_pat_" + "11AAAAAA0000BBBB_ccccDDDD"
    gh_server = "ghs_" + "LiveServerToken998877"
    aws_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    aws_asia = "ASIA" + "1234567890ABCDEF"
    aws_secret = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
    sk_ant = "sk-ant-" + "api03_secret_1234567890"
    sk_proj = "sk-proj-" + "openai_secret_1234567890"
    sk_gen = "sk-" + "abcdefghijklmnopqrstuvwxyz1234"
    g_api = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3nam"
    bearer_tok = "tok_live_9876543210abcdef"
    basic_b64 = "dXNlcjpzZWNyZXRwYXNz"
    url_secret_1 = "v1.1234567890abcdef"
    url_secret_2 = "super_url_pass_99"
    pem_block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAsomeSecretKeyBodyLine1\n"
        "MIIEowIBAAKCAQEAsomeSecretKeyBodyLine2\n"
        "-----END RSA PRIVATE KEY-----"
    )

    sample = "\n".join(
        [
            f"token1={gh_pat}",
            f"token2={gh_fine}",
            f"token3={gh_server}",
            f"aws_id={aws_akia} temp={aws_asia}",
            f"AWS_SECRET_ACCESS_KEY={aws_secret}",
            f"AWS_SECRET_ACCESS_KEY = {aws_secret}",
            f"ANTHROPIC_API_KEY=\"{sk_ant}\"",
            f"OPENAI_API_KEY: {sk_proj}",
            f"legacy={sk_gen}",
            f"google={g_api}",
            f"Authorization: Bearer {bearer_tok}",
            f"Proxy-Authorization: Basic {basic_b64}",
            "Bearer standalone-secret-1234",
            "Bearer v1.opaque_dot_token",
            f"GITHUB_TOKEN=raw_gh_env_secret_value",
            f"GH_TOKEN = 'raw_gh_cli_secret_value'",
            f"https://x-access-token:{url_secret_1}@github.com/org/repo.git",
            f"https://oauth2:{url_secret_2}@gitlab.example/org/repo",
            pem_block,
            # Benign code / prose that must NOT be mangled:
            'val = os.environ.get("GITHUB_TOKEN")',
            "if GITHUB_TOKEN == expected:",
            "if GITHUB_TOKEN==expected:",
            "GITHUB_TOKEN: str",
            "GITHUB_TOKEN: os.environ['GITHUB_TOKEN']",
            "def get_github_token(): return None",
            "Must scrub Bearer token.",
            "Bearer auth-header",
            "Supports Bearer / Basic auth",
            "Bearer\n0123456789abcdef0123456789abcdef01234567",
            "GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')",
            "https://github.com/org/repo",
            "https://example.com/foo/@user/bar",
        ]
    )

    redacted = redact_text(sample)

    for secret in (
        gh_pat,
        gh_fine,
        gh_server,
        aws_akia,
        aws_asia,
        aws_secret,
        sk_ant,
        sk_proj,
        sk_gen,
        g_api,
        bearer_tok,
        basic_b64,
        url_secret_1,
        url_secret_2,
        "standalone-secret-1234",
        "v1.opaque_dot_token",
        "raw_gh_env_secret_value",
        "raw_gh_cli_secret_value",
        "MIIEowIBAAKCAQEAsomeSecretKeyBodyLine1",
        "MIIEowIBAAKCAQEAsomeSecretKeyBodyLine2",
    ):
        assert secret not in redacted

    assert "[REDACTED:PEM_PRIVATE_KEY]" in redacted
    assert "[REDACTED:GITHUB_TOKEN]" in redacted
    assert "[REDACTED:AWS_ACCESS_KEY]" in redacted
    assert "[REDACTED:API_KEY]" in redacted
    assert "https://[REDACTED]@github.com/org/repo.git" in redacted
    assert "https://[REDACTED]@gitlab.example/org/repo" in redacted
    assert "AWS_SECRET_ACCESS_KEY = [REDACTED]" in redacted
    assert 'os.environ.get("GITHUB_TOKEN")' in redacted
    assert "if GITHUB_TOKEN == expected:" in redacted
    assert "if GITHUB_TOKEN==expected:" in redacted
    assert "GITHUB_TOKEN: str" in redacted
    assert "GITHUB_TOKEN: os.environ['GITHUB_TOKEN']" in redacted
    assert "def get_github_token(): return None" in redacted
    assert "Must scrub Bearer token." in redacted
    assert "Bearer auth-header" in redacted
    assert "Supports Bearer / Basic auth" in redacted
    assert "Bearer\n0123456789abcdef0123456789abcdef01234567" in redacted
    assert "GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')" in redacted
    assert "https://github.com/org/repo" in redacted
    assert "https://example.com/foo/@user/bar" in redacted
    # Idempotency
    assert redact_text(redacted) == redacted


def test_redact_text_linear_time_on_adversarial_input() -> None:
    adversarial = (
        ("-----BEGIN PRIVATE KEY-----\n" * 4000)
        + ("Authorization: Bearer \n" * 4000)
        + ("sk-short " * 4000)
    )
    start = time.monotonic()
    out = redact_text(adversarial)
    elapsed = time.monotonic() - start
    assert elapsed < 1.0
    assert "-----BEGIN PRIVATE KEY-----" in out


def test_redact_data_non_mutating_ordered_and_depth_bounded() -> None:
    secret = "ghp_" + "SecretToken1234567890"
    original = {
        "z_key": 1,
        "a_key": ["ok", f"Bearer {secret}", True, 3.14, None],
        "tuple_key": (f"AKIA1234567890ABCDEF", 42),
        "GITHUB_TOKEN": "direct_secret_value",
        "Authorization": "Basic dXNlcjpzZWNyZXQ=",
        "Proxy-Authorization": "Token opaque_proxy_tok",
        "x-access-token": "v1.installation_tok",
        "webhook_secret": "whsec_abcdef123456",
        "title": "Keep title intact",
        "evidence": "Keep evidence intact",
        "sha256": "deadbeef1234",
    }
    snapshot = copy.deepcopy(original)

    redacted = redact_data(original)

    assert original == snapshot
    assert list(redacted.keys()) == list(original.keys())
    assert isinstance(redacted["tuple_key"], tuple)
    assert secret not in str(redacted)
    assert "AKIA1234567890ABCDEF" not in str(redacted)
    assert redacted["GITHUB_TOKEN"] == "[REDACTED]"
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Proxy-Authorization"] == "[REDACTED]"
    assert redacted["x-access-token"] == "[REDACTED]"
    assert redacted["webhook_secret"] == "[REDACTED]"
    assert redacted["title"] == "Keep title intact"
    assert redacted["evidence"] == "Keep evidence intact"
    assert redacted["sha256"] == "deadbeef1234"
    assert redacted["a_key"][2] is True
    assert redacted["a_key"][3] == 3.14
    assert redacted["a_key"][4] is None

    # Deeply nested structure terminates safely without RecursionError
    nested: dict = {}
    cur = nested
    for _ in range(120):
        nxt: dict = {}
        cur["child"] = nxt
        cur = nxt
    cur["leaf"] = secret
    bounded = redact_data(nested, max_depth=16)
    assert isinstance(bounded, dict)

    # Circular references terminate safely
    cyclic: dict = {"safe": "ok"}
    cyclic["self"] = cyclic
    red_cyclic = redact_data(cyclic)
    assert red_cyclic["self"] == "[REDACTED:CIRCULAR_REF]"


def test_secrets_redacted_before_disk_across_artifacts_and_json(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"
    gh_tok = "ghp_" + "DiskSecretToken123456"
    aws_key = "AKIA" + "DISKSECRET123456"
    sk_ant = "sk-ant-" + "disk_secret_123456789"
    bearer = "bearer_disk_secret_12345"
    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "PRIVATE_KEY_MATERIAL_SHOULD_NEVER_HIT_DISK\n"
        "-----END PRIVATE KEY-----"
    )

    relpath, art_path = save_round_artifact(
        case_dir,
        1,
        "explorer",
        f"# Findings\n- {gh_tok}\n- {aws_key}\n- Authorization: Bearer {bearer}\n{pem}\n",
    )
    rnd = _make_sample_round(
        1,
        relpath=relpath,
        sandbox_receipt={"backend": "openshell", "stderr": f"sk={sk_ant}"},
        verification_report={
            "schema_version": SCHEMA_VERSION,
            "recommendation": "Comment",
            "summary_markdown": f"Found {gh_tok} and {pem}",
            "verified_findings": [],
            "inline_findings": [],
            "suppressed_findings": [],
            "resolved_findings": [],
            "dropped_deterministic": [],
            "dropped_judge": [],
            "dropped_judge_count": 0,
            "counts": {},
            "notes": [f"Authorization: Bearer {bearer}"],
            "parse_mode": "json",
        },
        notes=[f"AWS={aws_key}"],
    )
    round_path = save_round_record(case_dir, rnd)
    case = load_or_create_case(
        case_dir,
        repo="/tmp/demo-repo",
        base_ref="main",
        title=f"Leaked {gh_tok}",
    )
    case.rounds.append(rnd)
    case_path = save_case(case_dir, case)

    # Caller in-memory object was not mutated
    assert gh_tok in case.title

    for disk_file in (art_path, round_path, case_path):
        raw = disk_file.read_text(encoding="utf-8")
        for secret in (
            gh_tok,
            aws_key,
            sk_ant,
            bearer,
            "PRIVATE_KEY_MATERIAL_SHOULD_NEVER_HIT_DISK",
        ):
            assert secret not in raw, f"{secret} leaked to {disk_file}"

    # No stray temp files remain
    assert not list(case_dir.rglob("*.tmp"))


def test_interrupted_write_preserves_prior_files_and_leaves_no_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_dir = tmp_path / "case"
    case = load_or_create_case(
        case_dir, repo="org/repo", pr_number=7, case_id="case-fixed"
    )
    rel, art_path = save_round_artifact(case_dir, 1, "explorer", "# Initial Dossier\n")
    rnd1 = _make_sample_round(1, relpath=rel)
    case.rounds.append(rnd1)
    round_path = save_round_record(case_dir, rnd1)
    case_path = save_case(case_dir, case)

    prior_case_bytes = case_path.read_bytes()
    prior_round_bytes = round_path.read_bytes()
    prior_art_bytes = art_path.read_bytes()

    def boom(_src: str | Path, _dst: str | Path) -> None:
        raise OSError("simulated power loss before rename")

    monkeypatch.setattr(case_store.os, "replace", boom)

    with pytest.raises(OSError, match="simulated power loss"):
        case.title = "Corrupted Update"
        save_case(case_dir, case)

    with pytest.raises(OSError, match="simulated power loss"):
        save_round_record(case_dir, _make_sample_round(1, relpath=rel, notes=["broken"]))

    with pytest.raises(OSError, match="simulated power loss"):
        save_round_artifact(case_dir, 1, "explorer", "TRUNCATED")

    assert case_path.read_bytes() == prior_case_bytes
    assert round_path.read_bytes() == prior_round_bytes
    assert art_path.read_bytes() == prior_art_bytes
    assert not list(case_dir.rglob("*.tmp"))

    loaded = load_case(case_dir)
    assert loaded.case_id == "case-fixed"
    assert len(loaded.rounds) == 1


def test_full_round_trip_preserves_schema_verification_and_receipts(
    tmp_path: Path,
) -> None:
    case_dir = tmp_path / "case"
    target = ReviewTarget(
        repo="org/repo",
        base_ref="main",
        head_ref="feature/t008",
        base_sha="aaaa",
        head_sha="bbbb",
        title="Harden persistence",
    )
    case = load_or_create_case(case_dir, target=target, case_id="case-rt-1", pr_number=99)
    assert case.schema_version == SCHEMA_VERSION

    finding = Finding(
        finding_id="F1",
        severity="blocker",
        category="security",
        path="src/app.py",
        line_start=10,
        line_end=12,
        side="RIGHT",
        title="Missing lock",
        evidence="Direct write_text call",
        why_it_matters="Concurrent writes truncate file",
        suggested_fix="Use atomic temp-and-replace",
        verification_proof="Inspected src/app.py:10-12",
        source_stages=["contracts_gates"],
        fingerprint="fp-1",
        status="new",
        inline_eligible=True,
        inline_selected=True,
    )
    dropped_det = DroppedFinding(
        title="Hallucinated path",
        path="src/missing.py",
        line_start=4,
        side="RIGHT",
        severity="nit",
        finding_id="F2",
        source_stage="code_correctness",
        source_stages=["code_correctness"],
        reason="missing_path_at_head",
        raw={"extra": "ok"},
    )
    v_report = VerificationReport(
        schema_version=SCHEMA_VERSION,
        recommendation="Changes Requested",
        summary_markdown="1 verified blocker, 1 dropped deterministically.",
        verified_findings=[finding],
        inline_findings=[finding],
        suppressed_findings=[],
        resolved_findings=[],
        dropped_deterministic=[dropped_det],
        dropped_judge=[],
        dropped_judge_count=0,
        counts={
            "blockers": 1,
            "should_fix": 0,
            "subtract": 0,
            "nits": 0,
            "dropped": 1,
            "verified": 1,
            "suppressed": 0,
            "resolved": 0,
            "inline_selected": 1,
            "dropped_deterministic": 1,
            "dropped_judge": 0,
        },
        notes=["Deterministic verification complete"],
        parse_mode="json",
    )
    receipt = {
        "backend": "openshell",
        "custody_verified": True,
        "teardown_status": "deleted",
        "sandboxes": ["sbx-1"],
        "stages": {"explorer": {"exit_code": 0, "custody_verified": True}},
    }

    rel, _ = save_round_artifact(case_dir, 1, "explorer", "# Explorer Dossier\nAll good.\n")
    rnd = _make_sample_round(
        1,
        relpath=rel,
        verification_report=v_report.to_dict(),
        sandbox_receipt=receipt,
        notes=["Round 1 note"],
    )
    save_round_record(case_dir, rnd)
    case.rounds.append(rnd)
    save_case(case_dir, case)

    loaded_case = load_case(case_dir)
    loaded_round = load_round_record(case_dir, 1)

    assert loaded_case.schema_version == SCHEMA_VERSION
    assert loaded_case.title == "Harden persistence"
    assert len(loaded_case.rounds) == 1
    assert loaded_round.schema_version == SCHEMA_VERSION
    assert loaded_round.status == "degraded"
    assert loaded_round.tier == "deep"
    assert loaded_round.sandbox_receipt == receipt
    assert loaded_round.policy_warnings == ["Large diff threshold exceeded"]

    rebuilt_report = VerificationReport.from_dict(loaded_round.verification_report)
    assert rebuilt_report.schema_version == SCHEMA_VERSION
    assert len(rebuilt_report.verified_findings) == 1
    assert rebuilt_report.verified_findings[0].finding_id == "F1"
    assert len(rebuilt_report.dropped_deterministic) == 1
    assert rebuilt_report.dropped_deterministic[0].reason == "missing_path_at_head"

    prior_sha, prior_md = read_prior_explorer(case_dir, loaded_case)
    assert prior_sha == rnd.head_sha
    assert prior_md is not None and "Explorer Dossier" in prior_md


def test_concurrent_thread_and_process_writes_never_corrupt_or_lose_rounds(
    tmp_path: Path,
) -> None:
    case_dir = tmp_path / "concurrent-case"
    worker_count = 10

    def thread_worker(idx: int) -> int:
        with case_lock(case_dir):
            case = load_or_create_case(
                case_dir, repo="org/repo", base_ref="main", title="Concurrent"
            )
            rnd_num = len(case.rounds) + 1
            rel, _ = save_round_artifact(
                case_dir, rnd_num, "explorer", f"# Thread worker {idx}\n"
            )
            rnd = _make_sample_round(rnd_num, relpath=rel, notes=[f"worker-{idx}"])
            save_round_record(case_dir, rnd)
            case.rounds.append(rnd)
            save_case(case_dir, case)
            return rnd_num

    with ThreadPoolExecutor(max_workers=6) as pool:
        assigned = list(pool.map(thread_worker, range(worker_count)))

    assert sorted(assigned) == list(range(1, worker_count + 1))
    loaded = load_case(case_dir)
    assert len(loaded.rounds) == worker_count
    assert [r.round_number for r in loaded.rounds] == list(range(1, worker_count + 1))
    for rnd_num in range(1, worker_count + 1):
        rec = load_round_record(case_dir, rnd_num)
        assert rec.round_number == rnd_num

    # Cross-process locking verification via separate Python processes
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    proc_script = "\n".join(
        [
            "import sys",
            "from anvil_review.case_store import (",
            "    case_lock, load_or_create_case, save_case, save_round_artifact, save_round_record",
            ")",
            "from anvil_review.models import ReviewSummary, RoundRecord, StageArtifact",
            "case_dir, pid_tag = sys.argv[1], sys.argv[2]",
            "with case_lock(case_dir):",
            "    case = load_or_create_case(case_dir, repo='org/repo', base_ref='main')",
            "    n = len(case.rounds) + 1",
            "    rel, _ = save_round_artifact(case_dir, n, 'explorer', f'# Proc {pid_tag}\\n')",
            "    rnd = RoundRecord(",
            "        round_number=n,",
            "        created_at='2026-12-05T12:00:00+00:00',",
            "        base_sha='aaa',",
            "        head_sha=f'bbb{n}',",
            "        prior_head_sha=None,",
            "        harness='claude',",
            "        stages={'explorer': StageArtifact('explorer', 'claude', None, 0, 0.1, rel)},",
            "        summary=ReviewSummary(),",
            "        notes=[pid_tag],",
            "    )",
            "    save_round_record(case_dir, rnd)",
            "    case.rounds.append(rnd)",
            "    save_case(case_dir, case)",
        ]
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", proc_script, str(case_dir), f"proc-{i}"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for i in range(5)
    ]
    for proc in procs:
        out, err = proc.communicate(timeout=20)
        assert proc.returncode == 0, f"subprocess failed: {out}\n{err}"

    final_case = load_case(case_dir)
    assert len(final_case.rounds) == worker_count + 5
    assert [r.round_number for r in final_case.rounds] == list(
        range(1, worker_count + 6)
    )
    raw_json = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    assert len(raw_json["rounds"]) == worker_count + 5


def test_path_containment_and_validation_errors(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"

    for bad_stage in ("", "../escape", "/etc/passwd", "a/b", "a\\b", ".hidden", "..", "a\x00b"):
        with pytest.raises(ValueError):
            save_round_artifact(case_dir, 1, bad_stage, "hello")

    for bad_round in (0, -1, True):
        with pytest.raises(ValueError):
            save_round_artifact(case_dir, bad_round, "explorer", "hello")
        with pytest.raises(ValueError):
            load_round_record(case_dir, bad_round)

    # read_prior_explorer rejects escaping report_relpath
    case_dir.mkdir(parents=True, exist_ok=True)
    bad_round = _make_sample_round(1, relpath="../../etc/passwd")
    bad_case = CaseRecord(
        case_id="c1",
        title="Bad",
        repo="org/repo",
        base_ref="main",
        created_at=utc_now_iso(),
        rounds=[bad_round],
    )
    with pytest.raises(ValueError):
        read_prior_explorer(case_dir, bad_case)

    # read_prior_explorer returns (head_sha, None) when report_relpath is empty
    empty_exp_round = _make_sample_round(1, relpath="")
    empty_exp_case = CaseRecord(
        case_id="c-empty",
        title="Empty explorer path",
        repo="https://x-access-token:secret_tok_999@github.com/org/repo.git",
        base_ref="main",
        created_at=utc_now_iso(),
        rounds=[empty_exp_round],
    )
    assert read_prior_explorer(case_dir, empty_exp_case) == (empty_exp_round.head_sha, None)

    # URL repo label preserves URL without Path.resolve() and redacts userinfo
    url_case = load_or_create_case(
        tmp_path / "url-case",
        repo="https://x-access-token:secret_tok_999@github.com/org/repo.git",
        base_ref="main",
    )
    assert url_case.repo == "https://[REDACTED]@github.com/org/repo.git"

    # Symlink escape rejected for case.json and round artifacts
    outside_file = tmp_path / "outside-secret.txt"
    outside_file.write_text("outside", encoding="utf-8")
    sym_case_dir = tmp_path / "sym-case"
    sym_case_dir.mkdir()
    (sym_case_dir / "case.json").symlink_to(outside_file)
    with pytest.raises(ValueError, match="escapes case directory"):
        load_case(sym_case_dir)
    with pytest.raises(ValueError, match="escapes case directory"):
        save_case(sym_case_dir, bad_case)

    sym_round_dir = sym_case_dir / "rounds" / "round-01"
    sym_round_dir.mkdir(parents=True)
    (sym_round_dir / "explorer.md").symlink_to(outside_file)
    with pytest.raises(ValueError, match="escapes case directory"):
        read_prior_explorer(sym_case_dir, CaseRecord(
            case_id="c-sym",
            title="Symlink",
            repo="org/repo",
            base_ref="main",
            created_at=utc_now_iso(),
            rounds=[_make_sample_round(1, relpath="rounds/round-01/explorer.md")],
        ))

    # Missing case / round files raise FileNotFoundError without creating directory
    missing_dir = tmp_path / "never-created"
    with pytest.raises(FileNotFoundError):
        load_case(missing_dir)
    assert not missing_dir.exists()
    with pytest.raises(FileNotFoundError):
        load_round_record(missing_dir, 1)
    assert not missing_dir.exists()

    # Unsupported schema_version raises ValueError (top-level and nested round)
    (case_dir / "case.json").write_text(
        json.dumps({"schema_version": "99.0", "case_id": "x", "title": "t", "repo": "r", "base_ref": "m", "created_at": "2026-01-01T00:00:00Z", "rounds": []}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="schema_version"):
        load_case(case_dir)

    (case_dir / "case.json").write_text(
        json.dumps({
            "schema_version": SCHEMA_VERSION,
            "case_id": "x",
            "title": "t",
            "repo": "r",
            "base_ref": "m",
            "created_at": "2026-01-01T00:00:00Z",
            "rounds": [{"schema_version": "99.0", "round_number": 1}],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="rounds\\[0\\]\\.schema_version"):
        load_case(case_dir)
