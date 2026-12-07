"""Tests for host-delegated work-order protocol, cache, guards, and tree_snapshot."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess

import pytest

from anvil_review import harnesses
from anvil_review.harnesses import HarnessError, get_harness, probe_harnesses
from anvil_review.host_harness import (
    HostHarness,
    HostProtocolError,
    HostSession,
    HostSessionBinding,
    StageKey,
    cleanup_host_dir,
    compute_stage_prompt_sha256,
    format_host_task_markdown,
    resolve_host_dir,
    tree_snapshot,
)
from anvil_review.models import HarnessResult, SCHEMA_VERSION, StageTelemetry
from anvil_review.pipeline import _run_stage
from anvil_review.prompts import JUDGE_VERDICT_SCHEMA, serialize_json_schema


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, name: str = "repo") -> tuple[Path, str, str]:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Anvil Tester")
    _git(repo, "config", "user.email", "tester@example.test")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "init")
    base_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "change")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def _make_binding(
    repo: Path,
    out_dir: Path,
    base_sha: str,
    head_sha: str,
    *,
    round_number: int = 1,
    tier: str = "standard",
    planned_stages: tuple[str, ...] = ("correctness_invariants", "verifier_judge"),
    stage_harnesses: dict[str, str] | None = None,
    stage_models: dict[str, str | None] | None = None,
    stage_efforts: dict[str, str | None] | None = None,
) -> HostSessionBinding:
    return HostSessionBinding(
        repo=str(repo.resolve()),
        out_dir=str(out_dir.resolve()),
        base_ref="HEAD~1",
        head_ref="HEAD",
        base_sha=base_sha,
        head_sha=head_sha,
        round_number=round_number,
        tier=tier,
        planned_stages=planned_stages,
        stage_harnesses=stage_harnesses or {st: "host" for st in planned_stages},
        stage_models=stage_models or {st: "claude-opus-5-5" for st in planned_stages},
        stage_efforts=stage_efforts or {st: "medium" for st in planned_stages},
    )


def test_host_protocol_error_is_distinct_and_not_swallowed_by_run_stage(
    tmp_path: Path,
) -> None:
    assert issubclass(HostProtocolError, Exception)
    for forbidden in (ValueError, RuntimeError, OSError, HarnessError):
        assert not issubclass(HostProtocolError, forbidden)

    assert "host" not in harnesses._REGISTRY
    assert "host" not in probe_harnesses()
    with pytest.raises(HarnessError):
        get_harness("host")

    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "case-out"
    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(repo, out_dir, base_sha, head_sha)
    session = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    session.initialize()

    harness = HostHarness(session=session)
    sys_prompt = "Role instructions for judge."
    user_prompt = "# Review Target\nDiff here."
    res = session.resolve_stage(
        stage="verifier_judge",
        harness_name="host",
        model="claude-opus-5-5",
        effort="medium",
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        json_schema=JUDGE_VERDICT_SCHEMA,
    )
    assert res.status == "missing"

    # Malformed answer JSON must raise HostProtocolError straight out of _run_stage.
    (host_dir / "answers" / "verifier_judge.md").write_text("{}", encoding="utf-8")
    (host_dir / "answers" / "verifier_judge.json").write_text("{corrupt", encoding="utf-8")

    with pytest.raises(HostProtocolError, match="Invalid JSON"):
        _run_stage(
            "verifier_judge",
            harness,
            sys_prompt,
            user_prompt,
            repo,
            60,
            "claude-opus-5-5",
            "medium",
            json_schema=JUDGE_VERDICT_SCHEMA,
        )


def test_resolve_host_dir_guards_in_repo_and_enclosing_paths(tmp_path: Path) -> None:
    repo, _, _ = _init_repo(tmp_path)
    out_dir = tmp_path / "out"

    default_host = resolve_host_dir(repo=repo, out_dir=out_dir)
    assert default_host == (out_dir / ".host").resolve()

    sibling_host = resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=tmp_path / "host-state")
    assert sibling_host == (tmp_path / "host-state").resolve()

    # --out inside --repo or equal to --repo is refused even with outside --host-dir.
    with pytest.raises(HostProtocolError, match="--out"):
        resolve_host_dir(repo=repo, out_dir=repo / "case", host_dir=tmp_path / "host-state")
    with pytest.raises(HostProtocolError, match="--out"):
        resolve_host_dir(repo=repo, out_dir=repo, host_dir=tmp_path / "host-state")

    # --host-dir inside --repo (including symlink escape) is refused.
    with pytest.raises(HostProtocolError, match="--host-dir"):
        resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=repo / ".host")
    with pytest.raises(HostProtocolError, match="--host-dir"):
        resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=repo)
    sym_dir = tmp_path / "sym-host"
    sym_dir.symlink_to(repo / "inside-target")
    with pytest.raises(HostProtocolError, match="--host-dir"):
        resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=sym_dir)

    # --host-dir equal to, enclosing --out, or enclosing --repo is refused so cleanup
    # never deletes Case Files or the repository.
    with pytest.raises(HostProtocolError, match="enclosing --out"):
        resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=out_dir)
    nested_parent = tmp_path / "case-parent"
    with pytest.raises(HostProtocolError, match="enclosing --out"):
        resolve_host_dir(repo=repo, out_dir=nested_parent / "out", host_dir=nested_parent)
    encl_parent = tmp_path / "encl"
    encl_repo = encl_parent / "repo"
    encl_repo.mkdir(parents=True)
    with pytest.raises(HostProtocolError, match="enclosing --repo"):
        resolve_host_dir(repo=encl_repo, out_dir=out_dir, host_dir=encl_parent)
    with pytest.raises(HostProtocolError, match="enclosing --repo"):
        cleanup_host_dir(encl_parent, repo=encl_repo, out_dir=out_dir)

    # Populated non-session directory and symlinked host_dir stay safe on cleanup.
    foreign_dir = tmp_path / "foreign"
    foreign_dir.mkdir()
    foreign_file = foreign_dir / "keep.txt"
    foreign_file.write_text("keep", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="session.json"):
        cleanup_host_dir(foreign_dir, repo=repo, out_dir=out_dir)
    assert foreign_file.is_file()

    sym_cleanup = tmp_path / "sym-cleanup"
    sym_cleanup.symlink_to(foreign_dir)
    assert cleanup_host_dir(sym_cleanup, repo=repo, out_dir=out_dir) is True
    assert not sym_cleanup.is_symlink()
    assert foreign_file.is_file()

    owned_target = tmp_path / "owned-target"
    owned_target.mkdir()
    (owned_target / "session.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "binding": {
                    "repo": str(repo.resolve()),
                    "out_dir": str(out_dir.resolve()),
                },
            }
        ),
        encoding="utf-8",
    )
    (owned_target / "tasks").mkdir()
    sym_owned = tmp_path / "sym-owned"
    sym_owned.symlink_to(owned_target)
    assert cleanup_host_dir(sym_owned, repo=repo, out_dir=out_dir) is True
    assert not sym_owned.is_symlink()
    assert not owned_target.exists()

    # Foreign session.json marker with unrelated cache/ is refused by both initialize() and cleanup().
    foreign_session = tmp_path / "foreign-session"
    (foreign_session / "cache").mkdir(parents=True)
    foreign_other_repo = tmp_path / "other-repo"
    (foreign_session / "session.json").write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "binding": _make_binding(foreign_other_repo, out_dir, "0" * 40, "1" * 40).to_dict(),
            }
        ),
        encoding="utf-8",
    )
    foreign_cache_file = foreign_session / "cache" / "other-tool.bin"
    foreign_cache_file.write_text("precious", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="binding mismatch"):
        HostSession(
            host_dir=foreign_session,
            repo=repo,
            out_dir=out_dir,
            binding=_make_binding(repo, out_dir, "0" * 40, "1" * 40),
        ).initialize()
    assert foreign_cache_file.is_file()
    with pytest.raises(HostProtocolError, match="session.json"):
        cleanup_host_dir(foreign_session, repo=repo, out_dir=out_dir)
    assert foreign_cache_file.is_file()
    sym_foreign_session = tmp_path / "sym-foreign-session"
    sym_foreign_session.symlink_to(foreign_session)
    assert cleanup_host_dir(sym_foreign_session, repo=repo, out_dir=out_dir) is True
    assert not sym_foreign_session.is_symlink()
    assert foreign_cache_file.is_file()

    # Unmarked directory containing a populated cache/ subdir is refused both directly and via symlink.
    unmarked_cache = tmp_path / "unmarked-cache"
    (unmarked_cache / "cache").mkdir(parents=True)
    unrelated_cache_file = unmarked_cache / "cache" / "tool.bin"
    unrelated_cache_file.write_text("tool", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="session.json"):
        cleanup_host_dir(unmarked_cache, repo=repo, out_dir=out_dir)
    assert unrelated_cache_file.is_file()
    sym_unmarked = tmp_path / "sym-unmarked"
    sym_unmarked.symlink_to(unmarked_cache)
    assert cleanup_host_dir(sym_unmarked, repo=repo, out_dir=out_dir) is True
    assert not sym_unmarked.is_symlink()
    assert unrelated_cache_file.is_file()

    # Existing regular file passed as --host-dir is refused by resolve and cleanup.
    regular_file = tmp_path / "host-file.txt"
    regular_file.write_text("operator-data", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="directory"):
        resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=regular_file)
    with pytest.raises(HostProtocolError, match="non-directory"):
        cleanup_host_dir(regular_file, repo=repo, out_dir=out_dir)
    assert regular_file.read_text(encoding="utf-8") == "operator-data"

    # Empty / whitespace / NUL paths are refused.
    for bad in ("", "   ", "bad\x00path"):
        with pytest.raises(HostProtocolError):
            resolve_host_dir(repo=repo, out_dir=out_dir, host_dir=bad)


def test_tree_snapshot_detects_dirty_tracked_and_untracked_byte_edits(tmp_path: Path) -> None:
    repo, _, _ = _init_repo(tmp_path)
    tracked = repo / "app.py"
    untracked = repo / "notes.txt"

    # Pre-existing dirty tracked file + pre-existing untracked file before WORKTREE review.
    tracked.write_text("def add(a: int, b: int) -> int:\n    return a * b\n", encoding="utf-8")
    untracked.write_text("draft-v1\n", encoding="utf-8")

    snap1 = tree_snapshot(repo)
    assert snap1 == tree_snapshot(repo)

    # 1-byte edit inside already-dirty tracked file (git status remains " M app.py").
    tracked.write_text("def add(a: int, b: int) -> int:\n    return a / b\n", encoding="utf-8")
    snap2 = tree_snapshot(repo)
    assert snap2 != snap1

    # 1-byte edit inside already-existing untracked file (git status remains "?? notes.txt").
    untracked.write_text("draft-v2\n", encoding="utf-8")
    snap3 = tree_snapshot(repo)
    assert snap3 != snap2

    # Staging tracked file changes index ls-files -s even if working tree matches index.
    _git(repo, "add", "app.py")
    snap4 = tree_snapshot(repo)
    assert snap4 != snap3

    # Committing changes HEAD.
    _git(repo, "commit", "-m", "commit dirty edit")
    snap5 = tree_snapshot(repo)
    assert snap5 != snap4

    # Non-git directory fails closed.
    non_git = tmp_path / "plain"
    non_git.mkdir()
    with pytest.raises(HostProtocolError):
        tree_snapshot(non_git)


def test_task_formatting_puts_role_and_canonical_schema_before_diff(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "out"
    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(
        repo,
        out_dir,
        base_sha,
        head_sha,
        stage_efforts={"correctness_invariants": "medium", "verifier_judge": "high"},
    )
    session = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    session.initialize()

    large_diff = "# Review Target\n\n## Full Diff Against Base\n```diff\n" + ("+line\n" * 500) + "```\n"
    sys_prompt = "You are Stage 3 Verification Judge.\nCheck every citation."
    res = session.resolve_stage(
        stage="verifier_judge",
        harness_name="host",
        model="claude-opus-5-5",
        effort="high",
        system_prompt=sys_prompt,
        user_prompt=large_diff,
        json_schema=JUDGE_VERDICT_SCHEMA,
    )
    assert res.status == "missing"
    assert res.pending_task is not None

    task_md = (host_dir / "tasks" / "verifier_judge.md").read_text(encoding="utf-8")
    task_meta = json.loads((host_dir / "tasks" / "verifier_judge.json").read_text(encoding="utf-8"))

    canonical_schema = serialize_json_schema(JUDGE_VERDICT_SCHEMA)
    role_idx = task_md.index(sys_prompt)
    schema_idx = task_md.index(canonical_schema)
    diff_idx = task_md.index("## Full Diff Against Base")
    assert role_idx < schema_idx < diff_idx

    assert task_meta["schema_version"] == SCHEMA_VERSION
    assert task_meta["stage"] == "verifier_judge"
    assert task_meta["harness"] == "host"
    assert task_meta["required_model"] == "claude-opus-5-5"
    assert task_meta["effort"] == "high"
    assert task_meta["prompt_lines"] == len(task_md.splitlines())
    assert task_meta["prompt_bytes"] == len(task_md.encode("utf-8"))
    assert task_meta["prompt_sha256"] == compute_stage_prompt_sha256(
        system_prompt=sys_prompt,
        user_prompt=large_diff,
        json_schema=JUDGE_VERDICT_SCHEMA,
    )
    assert Path(task_meta["prompt_abs_path"]).is_absolute()
    assert Path(task_meta["answer_abs_path"]).is_absolute()
    assert Path(task_meta["answer_meta_abs_path"]).is_absolute()
    assert task_meta["prompt_abs_path"] == str((host_dir / "tasks" / "verifier_judge.md").resolve())
    assert task_meta["answer_abs_path"] == str((host_dir / "answers" / "verifier_judge.md").resolve())
    assert task_meta["answer_meta_abs_path"] == str((host_dir / "answers" / "verifier_judge.json").resolve())


def test_session_binding_mismatches_and_unsafe_stage_names(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "out"
    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(
        repo,
        out_dir,
        base_sha,
        head_sha,
        stage_efforts={"correctness_invariants": "medium", "verifier_judge": "high"},
    )
    HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding).initialize()

    # Exact same binding resumes cleanly.
    resumed = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    resumed.initialize()
    unchanged, _, _ = resumed.check_tree_unchanged()
    assert unchanged is True

    # Binding mismatches across target / round / plan fail closed with HostProtocolError.
    efforts = {"correctness_invariants": "medium", "verifier_judge": "high"}
    bad_bindings = [
        _make_binding(repo, out_dir, head_sha, head_sha, stage_efforts=efforts),  # base_sha changed
        _make_binding(repo, out_dir, base_sha, base_sha, stage_efforts=efforts),  # head_sha changed
        _make_binding(repo, out_dir, base_sha, head_sha, round_number=2, stage_efforts=efforts),
        _make_binding(repo, out_dir, base_sha, head_sha, tier="deep", stage_efforts=efforts),
        _make_binding(
            repo,
            out_dir,
            base_sha,
            head_sha,
            planned_stages=("verifier_judge",),
            stage_efforts={"verifier_judge": "high"},
        ),
        _make_binding(
            repo,
            out_dir,
            base_sha,
            head_sha,
            stage_harnesses={"correctness_invariants": "claude", "verifier_judge": "host"},
            stage_efforts=efforts,
        ),
        _make_binding(
            repo,
            out_dir,
            base_sha,
            head_sha,
            stage_models={"correctness_invariants": "sonnet", "verifier_judge": "claude-opus-5-5"},
            stage_efforts=efforts,
        ),
        _make_binding(
            repo,
            out_dir,
            base_sha,
            head_sha,
            stage_efforts={"correctness_invariants": "low", "verifier_judge": "high"},
        ),
    ]
    for bad_binding in bad_bindings:
        with pytest.raises(HostProtocolError, match="binding mismatch"):
            HostSession(
                host_dir=host_dir, repo=repo, out_dir=out_dir, binding=bad_binding
            ).initialize()

    # Per-stage plan mismatches fail closed inside resolve_stage before creating task files.
    for kwargs, match in (
        (
            {
                "stage": "explorer",
                "harness_name": "host",
                "model": "claude-opus-5-5",
                "effort": "medium",
            },
            "not in session planned_stages",
        ),
        (
            {
                "stage": "correctness_invariants",
                "harness_name": "claude",
                "model": "claude-opus-5-5",
                "effort": "medium",
            },
            "Harness mismatch",
        ),
        (
            {
                "stage": "correctness_invariants",
                "harness_name": "host",
                "model": "sonnet",
                "effort": "medium",
            },
            "Model mismatch",
        ),
        (
            {
                "stage": "verifier_judge",
                "harness_name": "host",
                "model": "claude-opus-5-5",
                "effort": "medium",
            },
            "Effort mismatch",
        ),
    ):
        with pytest.raises(HostProtocolError, match=match):
            resumed.resolve_stage(system_prompt="s", user_prompt="u", **kwargs)

    # Corrupted and wrong-schema session.json fail closed with specific diagnostics.
    (host_dir / "session.json").write_text(json.dumps({"schema_version": "9.9"}), encoding="utf-8")
    with pytest.raises(HostProtocolError, match="Unsupported session.json schema_version"):
        HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding).initialize()
    (host_dir / "session.json").write_text("[]", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="JSON object"):
        HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding).initialize()

    # Unsafe stage names fail closed.
    for bad_stage in ("", "../escape", "sub/dir", ".hidden", "a..b"):
        with pytest.raises(HostProtocolError):
            StageKey(
                stage=bad_stage,
                harness="host",
                model="m1",
                effort=None,
                prompt_sha256="abc",
            )


def test_answer_validation_errors_and_stale_detection(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "out"
    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(
        repo,
        out_dir,
        base_sha,
        head_sha,
        stage_efforts={"correctness_invariants": "medium", "verifier_judge": "high"},
    )
    session = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    session.initialize()

    sys_prompt = "Role instructions"
    user_prompt = "Diff content"
    pending = session.resolve_stage(
        stage="correctness_invariants",
        harness_name="host",
        model="claude-opus-5-5",
        effort="medium",
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
    )
    assert pending.status == "missing"
    expected_sha = pending.key.prompt_sha256

    ans_md = host_dir / "answers" / "correctness_invariants.md"
    ans_json = host_dir / "answers" / "correctness_invariants.json"

    # 1. Stale prompt_sha256 -> status="stale", stale=True, tasks re-issued.
    ans_md.write_text("Old answer", encoding="utf-8")
    ans_json.write_text(
        json.dumps({"model": "claude-opus-5-5", "prompt_sha256": "old-stale-sha"}),
        encoding="utf-8",
    )
    stale_res = session.resolve_stage(
        stage="correctness_invariants",
        harness_name="host",
        model="claude-opus-5-5",
        effort="medium",
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
    )
    assert stale_res.status == "stale"
    assert stale_res.pending_task is not None
    assert stale_res.pending_task.stale is True

    # 2. Missing answer body when metadata matches sha -> HostProtocolError.
    ans_md.unlink()
    ans_json.write_text(
        json.dumps({"model": "claude-opus-5-5", "effort": "medium", "prompt_sha256": expected_sha}),
        encoding="utf-8",
    )
    with pytest.raises(HostProtocolError, match="Missing host answer body"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )

    # 3. Empty/whitespace answer body -> HostProtocolError.
    ans_md.write_text("   \n\t  \n", encoding="utf-8")
    with pytest.raises(HostProtocolError, match="empty or whitespace-only"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )

    # 4. Model mismatch -> HostProtocolError.
    ans_md.write_text("Valid findings markdown", encoding="utf-8")
    ans_json.write_text(
        json.dumps({"model": "claude-sonnet-4-5", "prompt_sha256": expected_sha}),
        encoding="utf-8",
    )
    with pytest.raises(HostProtocolError, match="model mismatch"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )

    # 4b. Effort mismatch or omitted effort -> HostProtocolError.
    ans_json.write_text(
        json.dumps(
            {
                "model": "claude-opus-5-5",
                "effort": "low",
                "prompt_sha256": expected_sha,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(HostProtocolError, match="effort mismatch"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )
    ans_json.write_text(
        json.dumps(
            {
                "model": "claude-opus-5-5",
                "prompt_sha256": expected_sha,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(HostProtocolError, match="effort mismatch"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )

    # 5. Missing metadata when body exists -> HostProtocolError.
    ans_json.unlink()
    with pytest.raises(HostProtocolError, match="Missing host answer metadata"):
        session.resolve_stage(
            stage="correctness_invariants",
            harness_name="host",
            model="claude-opus-5-5",
            effort="medium",
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
        )

    # 6. Valid answer loads cleanly via HostHarness.run and writes cache/<stage>.json.
    ans_json.write_text(
        json.dumps(
            {
                "stage": "correctness_invariants",
                "model": "claude-opus-5-5",
                "effort": "medium",
                "prompt_sha256": expected_sha,
                "duration_s": 1.25,
                "telemetry": {"input_tokens": 1200, "output_tokens": 300, "turn_count": 2},
            }
        ),
        encoding="utf-8",
    )
    harness = HostHarness(session=session)
    h_res = harness.run(
        prompt=user_prompt,
        system_prompt=sys_prompt,
        cwd=repo,
        model="claude-opus-5-5",
        effort="medium",
        stage="correctness_invariants",
    )
    assert h_res.harness == "host"
    assert h_res.exit_code == 0
    assert h_res.stdout == "Valid findings markdown"
    assert h_res.resolved_model == "host-attested:claude-opus-5-5"
    assert h_res.telemetry is not None
    assert h_res.telemetry.input_tokens == 1200
    assert (host_dir / "cache" / "correctness_invariants.json").is_file()


def test_cli_stage_and_receipt_caching_replay_and_thread_safety(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "out"
    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(
        repo,
        out_dir,
        base_sha,
        head_sha,
        planned_stages=("correctness_invariants", "contracts_hygiene", "verifier_judge"),
        stage_harnesses={
            "correctness_invariants": "host",
            "contracts_hygiene": "mock",
            "verifier_judge": "host",
        },
        stage_models={
            "correctness_invariants": "claude-opus-5-5",
            "contracts_hygiene": "mock-v1",
            "verifier_judge": "claude-opus-5-5",
        },
    )
    session = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    session.initialize()

    sha = compute_stage_prompt_sha256(system_prompt="sys", user_prompt="usr")
    cli_key = StageKey(
        stage="contracts_hygiene",
        harness="mock",
        model="mock-v1",
        effort="medium",
        prompt_sha256=sha,
    )
    cli_res = HarnessResult(
        harness="mock",
        model="mock-v1",
        command=["mock", "--cwd", str(repo)],
        exit_code=0,
        stdout="### Findings\nNone.",
        stderr="",
        duration_s=0.05,
        resolved_model="mock-v1",
        telemetry=StageTelemetry(prompt_chars=6, output_chars=19),
    )
    cli_receipt = {
        "backend": "local",
        "sandbox_name": None,
        "exit_code": 0,
        "custody_verified": True,
        "teardown_status": "completed",
    }
    session.save_cached_result(cli_key, cli_res, sandbox_receipt=cli_receipt)

    # Replay restores both HarnessResult and sandbox_receipt.
    replayed = session.get_cached_result(cli_key)
    assert replayed is not None
    got_res, got_receipt = replayed
    assert got_res.stdout == "### Findings\nNone."
    assert got_receipt == cli_receipt

    # Key mismatch misses cache.
    other_key = StageKey(
        stage="contracts_hygiene",
        harness="mock",
        model="mock-v1",
        effort="high",
        prompt_sha256=sha,
    )
    assert session.get_cached_result(other_key) is None

    # Refuses caching non-completed / empty CLI outputs.
    with pytest.raises(HostProtocolError):
        session.save_cached_result(
            cli_key,
            HarnessResult(
                harness="mock",
                model="mock-v1",
                command=["mock"],
                exit_code=1,
                stdout="err",
                stderr="boom",
                duration_s=0.1,
            ),
        )

    # Thread-safe concurrent reads/writes across worker pool.
    def _worker(idx: int) -> tuple[str, dict[str, object] | None]:
        if idx % 3 == 0:
            session.save_cached_result(
                cli_key,
                HarnessResult(
                    harness="mock",
                    model="mock-v1",
                    command=["mock"],
                    exit_code=0,
                    stdout="### Findings\nNone.",
                    stderr="",
                    duration_s=0.1,
                ),
                sandbox_receipt=cli_receipt,
            )
        got = session.get_cached_result(cli_key)
        assert got is not None
        return got[0].stdout, got[1]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_worker, range(12)))
    assert all(out == "### Findings\nNone." and rec == cli_receipt for out, rec in results)

    # Corrupted cache JSON fails closed.
    (host_dir / "cache" / "contracts_hygiene.json").write_text("{bad", encoding="utf-8")
    with pytest.raises(HostProtocolError):
        session.get_cached_result(cli_key)


def test_cleanup_removes_host_dir_and_preserves_case_out_dir(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "case-out"
    out_dir.mkdir(parents=True)
    case_marker = out_dir / "case.json"
    case_marker.write_text('{"ok": true}\n', encoding="utf-8")

    host_dir = resolve_host_dir(repo=repo, out_dir=out_dir)
    binding = _make_binding(
        repo,
        out_dir,
        base_sha,
        head_sha,
        stage_efforts={"correctness_invariants": "medium", "verifier_judge": "high"},
    )
    session = HostSession(host_dir=host_dir, repo=repo, out_dir=out_dir, binding=binding)
    session.initialize()
    assert (host_dir / "session.json").is_file()

    assert session.cleanup() is True
    assert not host_dir.exists()
    assert case_marker.is_file()
    assert session.cleanup() is False
    assert cleanup_host_dir(host_dir, repo=repo, out_dir=out_dir) is False

    # Terminal failure in initialize() before session.json is written still cleans up cleanly.
    non_git_repo = tmp_path / "not-a-git-repo"
    non_git_repo.mkdir()
    failing_host = resolve_host_dir(repo=non_git_repo, out_dir=out_dir, host_dir=tmp_path / "fail-host")
    failing_session = HostSession(
        host_dir=failing_host,
        repo=non_git_repo,
        out_dir=out_dir,
        binding=_make_binding(non_git_repo, out_dir, base_sha, head_sha),
    )
    with pytest.raises(HostProtocolError):
        failing_session.initialize()
    assert (failing_host / "tasks").is_dir()
    assert not (failing_host / "session.json").exists()
    assert failing_session.cleanup() is True
    assert not failing_host.exists()

    # HostSession initialized via a symlink cleans both the target artifacts and the symlink itself.
    sym_target = tmp_path / "sym-session-target"
    sym_target.mkdir()
    sym_link = tmp_path / "sym-session-link"
    sym_link.symlink_to(sym_target)
    sym_session = HostSession(
        host_dir=sym_link,
        repo=repo,
        out_dir=out_dir,
        binding=binding,
    )
    sym_session.initialize()
    assert (sym_target / "session.json").is_file()
    assert sym_session.cleanup() is True
    assert not sym_link.is_symlink()
    assert not sym_target.exists()
    assert sym_session.cleanup() is False

    # Terminal failure in initialize() through a symlink also removes empty skeleton dirs & unlinks link.
    sym_fail_target = tmp_path / "sym-fail-target"
    sym_fail_target.mkdir()
    sym_fail_link = tmp_path / "sym-fail-link"
    sym_fail_link.symlink_to(sym_fail_target)
    sym_fail_session = HostSession(
        host_dir=sym_fail_link,
        repo=non_git_repo,
        out_dir=out_dir,
        binding=_make_binding(non_git_repo, out_dir, base_sha, head_sha),
    )
    with pytest.raises(HostProtocolError):
        sym_fail_session.initialize()
    assert (sym_fail_target / "tasks").is_dir()
    assert sym_fail_session.cleanup() is True
    assert not sym_fail_link.is_symlink()
    assert not sym_fail_target.exists()

    # If a host-dir symlink is repointed before cleanup(), fail closed without touching the new target.
    repoint_a = tmp_path / "repoint-a"
    repoint_b = tmp_path / "repoint-b"
    repoint_a.mkdir()
    repoint_b.mkdir()
    b_marker = repoint_b / "keep.txt"
    b_marker.write_text("stay", encoding="utf-8")
    repoint_link = tmp_path / "repoint-link"
    repoint_link.symlink_to(repoint_a)
    repoint_session = HostSession(
        host_dir=repoint_link,
        repo=repo,
        out_dir=out_dir,
        binding=binding,
    )
    repoint_session.initialize()
    repoint_link.unlink()
    repoint_link.symlink_to(repoint_b)
    with pytest.raises(HostProtocolError, match="now resolves to"):
        repoint_session.cleanup()
    assert b_marker.is_file()
