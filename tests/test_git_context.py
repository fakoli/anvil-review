"""Tests for merge-base git context extraction, hunk maps, budgeting, and deltas."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from anvil_review.git_context import (
    DiffContext,
    collect_delta,
    collect_diff_context,
    is_generated_or_lockfile,
    parse_unified_diff,
    resolve_ref,
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.invalid")
    return repo


def test_diff_context_backward_compatible_init() -> None:
    ctx = DiffContext(
        repo="/tmp/r",
        base_ref="main",
        head_ref="HEAD",
        base_sha="a" * 40,
        head_sha="b" * 40,
        changed_files=["a.py"],
        diff_stat="1 file changed",
        commit_log="b feat",
        diff_text="diff",
    )
    assert ctx.merge_base_sha == ""
    assert ctx.file_diffs == []
    assert ctx.omitted_files == []
    assert ctx.truncated_files == []
    assert ctx.delta_mode == "none"


def test_merge_base_excludes_advancing_base_commits_and_preserves_worktree(
    tmp_path: Path,
) -> None:
    repo = _init_repo(tmp_path)
    (repo / "shared.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "feat.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    c0 = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "feature")
    (repo / "feat.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "feat.py")
    _git(repo, "commit", "-m", "feature commit")
    f1 = _git(repo, "rev-parse", "HEAD")

    # Advance main with unrelated commits after feature branched
    _git(repo, "checkout", "main")
    (repo / "main_only.py").write_text("MAIN = True\n", encoding="utf-8")
    (repo / "shared.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "main advances")
    main_tip = _git(repo, "rev-parse", "HEAD")

    ctx = collect_diff_context(repo, "main", "feature")
    assert ctx.base_sha == main_tip
    assert ctx.head_sha == f1
    assert ctx.merge_base_sha == c0
    assert ctx.changed_files == ["feat.py"]
    assert "main_only.py" not in ctx.diff_text
    assert "VALUE = 2" not in ctx.diff_text
    assert [fd.path for fd in ctx.file_diffs] == ["feat.py"]
    assert ctx.delta_mode == "none"

    # WORKTREE mode against advancing main must also diff from merge-base C0
    _git(repo, "checkout", "feature")
    (repo / "feat.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}!'\n",
        encoding="utf-8",
    )
    wt_ctx = collect_diff_context(repo, "main", "WORKTREE")
    assert wt_ctx.head_sha == "WORKTREE"
    assert wt_ctx.merge_base_sha == c0
    assert wt_ctx.changed_files == ["feat.py"]
    assert "main_only.py" not in wt_ctx.diff_text
    assert "main advances" not in wt_ctx.commit_log
    assert "feature commit" in wt_ctx.commit_log
    assert "+    return f'hello {name}!'" in wt_ctx.diff_text


def test_orphan_branch_merge_base_fallback(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-m", "root main")
    main_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "--orphan", "orphan")
    _git(repo, "rm", "-rf", ".")
    (repo / "b.py").write_text("b = 2\n", encoding="utf-8")
    _git(repo, "add", "b.py")
    _git(repo, "commit", "-m", "orphan root")

    ctx = collect_diff_context(repo, "main", "orphan")
    assert ctx.merge_base_sha == main_sha
    assert set(ctx.changed_files) == {"a.py", "b.py"}


def test_hunk_mapping_for_added_modified_deleted_renamed_binary_and_spaces(
    tmp_path: Path,
) -> None:
    repo = _init_repo(tmp_path)
    (repo / "mod.py").write_text(
        "\n".join(
            [
                "HEADER = 1",
                "",
                "def compute(x: int) -> int:",
                "    a = x + 1",
                "    b = a + 2",
                "    c = b + 3",
                "    d = c + 4",
                "    e = d + 5",
                "    return e",
                "",
                "FOOTER = 99",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "deleted.py").write_text("old1 = 1\nold2 = 2\n", encoding="utf-8")
    (repo / "old_mod.py").write_text(
        "def keep1():\n    return 1\n\ndef keep2():\n    return 2\n\ndef change():\n    return 3\n",
        encoding="utf-8",
    )
    (repo / "pure_old.py").write_text("SAME = 'unchanged'\n", encoding="utf-8")
    (repo / "logo.bin").write_bytes(b"\x00\x01\x02\x03")
    (repo / "my space file.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Modify line 7 inside compute()
    (repo / "mod.py").write_text(
        "\n".join(
            [
                "HEADER = 1",
                "",
                "def compute(x: int) -> int:",
                "    a = x + 1",
                "    b = a + 2",
                "    c = b + 3",
                "    d = c + 40",
                "    e = d + 5",
                "    return e",
                "",
                "FOOTER = 99",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Add new file without trailing newline
    (repo / "added.py").write_text("line1 = 1\nline2 = 2", encoding="utf-8")
    (repo / "empty_added.py").write_text("", encoding="utf-8")
    (repo / "deleted.py").unlink()
    # Rename with edit (high similarity)
    (repo / "old_mod.py").unlink()
    (repo / "new_mod.py").write_text(
        "def keep1():\n    return 1\n\ndef keep2():\n    return 2\n\ndef change():\n    return 99\n",
        encoding="utf-8",
    )
    # Pure rename
    (repo / "pure_old.py").rename(repo / "pure_new.py")
    # Binary modification
    (repo / "logo.bin").write_bytes(b"\x00\x01\x04\x05")
    # File with spaces in path
    (repo / "my space file.py").write_text("x = 1\ny = 20\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "changes")

    ctx = collect_diff_context(repo, base_sha, "HEAD")
    by_path = {fd.path: fd for fd in ctx.file_diffs}

    mod_fd = by_path["mod.py"]
    assert mod_fd.status == "M"
    assert mod_fd.old_path is None
    assert len(mod_fd.hunks) == 1
    assert "def compute(x: int) -> int:" in mod_fd.hunks[0].header
    assert mod_fd.right_commentable_lines == {4, 5, 6, 7, 8, 9, 10}
    assert mod_fd.left_commentable_lines == {7}
    assert 1 not in mod_fd.right_commentable_lines
    assert mod_fd.added_lines == 1
    assert mod_fd.deleted_lines == 1

    add_fd = by_path["added.py"]
    assert add_fd.status == "A"
    assert add_fd.old_path is None
    assert add_fd.right_commentable_lines == {1, 2}
    assert add_fd.left_commentable_lines == set()
    assert add_fd.added_lines == 2

    empty_fd = by_path["empty_added.py"]
    assert empty_fd.status == "A"
    assert empty_fd.hunks == []
    assert empty_fd.right_commentable_lines == set()

    del_fd = by_path["deleted.py"]
    assert del_fd.status == "D"
    assert del_fd.old_path is None
    assert del_fd.left_commentable_lines == {1, 2}
    assert del_fd.right_commentable_lines == set()
    assert del_fd.deleted_lines == 2

    ren_fd = by_path["new_mod.py"]
    assert ren_fd.status == "R"
    assert ren_fd.old_path == "old_mod.py"
    assert ren_fd.left_commentable_lines == {8}
    assert 8 in ren_fd.right_commentable_lines

    pure_ren = by_path["pure_new.py"]
    assert pure_ren.status == "R"
    assert pure_ren.old_path == "pure_old.py"
    assert pure_ren.hunks == []

    bin_fd = by_path["logo.bin"]
    assert bin_fd.is_binary is True
    assert bin_fd.hunks == []

    space_fd = by_path["my space file.py"]
    assert space_fd.right_commentable_lines == {1, 2}
    assert space_fd.left_commentable_lines == {2}


def test_parse_unified_diff_quoted_octal_and_zero_count_hunks() -> None:
    sample = (
        'diff --git "a/dir/caf\\303\\251.py" "b/dir/caf\\303\\251.py"\n'
        "index 1111111..2222222 100644\n"
        '--- "a/dir/caf\\303\\251.py"\n'
        '+++ "b/dir/caf\\303\\251.py"\n'
        "@@ -1 +1 @@\n"
        "-x = 1\n"
        "+x = 2\n"
        'diff --git "a/bad\\400\\777.py" "b/bad\\400\\777.py"\n'
        "index 1111111..2222222 100644\n"
        '--- "a/bad\\400\\777.py"\n'
        '+++ "b/bad\\400\\777.py"\n'
        "@@ -3,0 +3,2 @@\n"
        "+a = 1\n"
        "+b = 2\n"
        "@@ -10,2 +11,0 @@\n"
        "-old1 = 1\n"
        "-old2 = 2\n"
    )
    parsed = parse_unified_diff(sample)
    assert len(parsed) == 2
    assert parsed[0].path == "dir/café.py"
    assert parsed[0].right_commentable_lines == {1}
    assert parsed[0].left_commentable_lines == {1}

    # Out-of-range octal escapes (\400, \777) must not raise ValueError
    assert parsed[1].path == "bad\\400\\777.py"
    assert parsed[1].hunks[0].old_count == 0
    assert parsed[1].hunks[0].new_count == 2
    assert parsed[1].hunks[0].right_lines == {3, 4}
    assert parsed[1].hunks[0].left_lines == set()
    assert parsed[1].hunks[1].old_count == 2
    assert parsed[1].hunks[1].new_count == 0
    assert parsed[1].hunks[1].right_lines == set()
    assert parsed[1].hunks[1].left_lines == {10, 11}
    assert parsed[1].right_commentable_lines == {3, 4}
    assert parsed[1].left_commentable_lines == {10, 11}


def test_file_aware_budget_prioritizes_sources_and_never_cuts_mid_hunk(
    tmp_path: Path,
) -> None:
    assert is_generated_or_lockfile("package-lock.json") is True
    assert is_generated_or_lockfile("sub/Cargo.lock") is True
    assert is_generated_or_lockfile("uv.lock") is True
    assert is_generated_or_lockfile("poetry.lock") is True
    assert is_generated_or_lockfile("yarn.lock") is True
    assert is_generated_or_lockfile("pnpm-lock.yaml") is True
    assert is_generated_or_lockfile("static/app.min.js") is True
    assert is_generated_or_lockfile("tests/__snapshots__/ui.snap") is True
    assert is_generated_or_lockfile("dist/bundle.js") is True
    assert is_generated_or_lockfile("src/dist_helper.py") is False

    repo = _init_repo(tmp_path)
    # Lockfile sorts alphabetically before src/z_main.py
    (repo / "package-lock.json").write_text('{"lock": 1}\n', encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "z_main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "package-lock.json").write_text(
        "\n".join(f'  "pkg_{i}": "{i}.0.0",' for i in range(60)) + "\n",
        encoding="utf-8",
    )
    (repo / "src" / "z_main.py").write_text("def run():\n    return 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "update lockfile and source")

    ctx = collect_diff_context(repo, base_sha, "HEAD", max_chars=260)
    assert "diff --git a/src/z_main.py b/src/z_main.py" in ctx.diff_text
    assert "+    return 2" in ctx.diff_text
    assert "diff --git a/package-lock.json" not in ctx.diff_text
    assert "package-lock.json" in ctx.omitted_files
    assert "src/z_main.py" not in ctx.omitted_files
    assert "diff budget manifest" in ctx.diff_text
    assert "package-lock.json" in ctx.diff_text.splitlines()[-1]

    # Multi-hunk source file truncation: keep whole hunks, never cut mid-hunk
    (repo / "package-lock.json").unlink()
    lines = [f"line_{i} = {i}" for i in range(60)]
    (repo / "src" / "z_main.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "multi-hunk base")
    mh_base = _git(repo, "rev-parse", "HEAD")

    lines[2] = "line_2 = 'changed_first_hunk'"
    lines[45] = "line_45 = 'changed_second_hunk'"
    (repo / "src" / "z_main.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "two hunks")

    mh_ctx = collect_diff_context(repo, mh_base, "HEAD", max_chars=360)
    assert "changed_first_hunk" in mh_ctx.diff_text
    assert "changed_second_hunk" not in mh_ctx.diff_text
    assert "src/z_main.py" in mh_ctx.truncated_files
    assert "src/z_main.py" in mh_ctx.omitted_files
    # First hunk must be intact (including trailing context line_5 = 5)
    assert " line_5 = 5" in mh_ctx.diff_text

    # Single hunk exceeding budget is omitted cleanly with no partial lines
    tiny_ctx = collect_diff_context(repo, mh_base, "HEAD", max_chars=40)
    assert "changed_first_hunk" not in tiny_ctx.diff_text
    assert "diff --git" not in tiny_ctx.diff_text
    assert tiny_ctx.omitted_files == ["src/z_main.py"]


def test_force_push_safe_delta_direct_rebased_and_missing(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("v = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "feat")
    (repo / "app.py").write_text("v = 2\n", encoding="utf-8")
    _git(repo, "commit", "-am", "round 1")
    r1_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "app.py").write_text("v = 3\n", encoding="utf-8")
    _git(repo, "commit", "-am", "round 2")
    r2_sha = _git(repo, "rev-parse", "HEAD")

    direct_ctx = collect_diff_context(repo, base_sha, "HEAD", prev_head=r1_sha)
    assert direct_ctx.delta_mode == "direct"
    assert direct_ctx.delta_stat is not None and "app.py" in direct_ctx.delta_stat
    assert direct_ctx.delta_diff is not None and "+v = 3" in direct_ctx.delta_diff

    # Direct delta in WORKTREE mode
    (repo / "app.py").write_text("v = 4\n", encoding="utf-8")
    wt_delta = collect_diff_context(repo, base_sha, "WORKTREE", prev_head=r2_sha)
    assert wt_delta.delta_mode == "direct"
    assert wt_delta.delta_diff is not None and "+v = 4" in wt_delta.delta_diff
    (repo / "app.py").write_text("v = 3\n", encoding="utf-8")

    # Force-push / amend so r2_sha is no longer an ancestor of HEAD
    (repo / "app.py").write_text("v = 5\n", encoding="utf-8")
    _git(repo, "commit", "--amend", "-m", "round 2 amended")

    rebased_ctx = collect_diff_context(repo, base_sha, "HEAD", prev_head=r2_sha)
    assert rebased_ctx.delta_mode == "rebased_fallback"
    assert rebased_ctx.delta_diff is not None
    assert "rebased_fallback" in rebased_ctx.delta_diff

    # Completely missing / GC'd prior head SHA must not raise CalledProcessError
    missing_sha = "0" * 40
    missing_ctx = collect_diff_context(repo, base_sha, "HEAD", prev_head=missing_sha)
    assert missing_ctx.delta_mode == "rebased_fallback"
    assert missing_ctx.delta_stat == ""
    assert missing_ctx.delta_diff is not None
    assert "rebased_fallback" in missing_ctx.delta_diff

    stat, diff = collect_delta(repo, missing_sha, "HEAD")
    assert stat == ""
    assert "rebased_fallback" in diff


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "--revs-only",
        "--show-toplevel",
        "--output=/tmp/injected",
        "-n",
        "main --stat",
        "main\n--flag",
        "main\x00evil",
    ],
)
def test_rejects_option_injection_and_malformed_refs(
    tmp_path: Path, bad_ref: str
) -> None:
    repo = _init_repo(tmp_path)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-m", "init")

    with pytest.raises(ValueError):
        resolve_ref(repo, bad_ref)

    with pytest.raises(ValueError):
        collect_delta(repo, bad_ref, "HEAD")

    with pytest.raises(ValueError):
        collect_delta(repo, "HEAD", bad_ref)

    with pytest.raises(ValueError):
        collect_diff_context(repo, bad_ref, "HEAD")

    with pytest.raises(ValueError):
        collect_diff_context(repo, "HEAD", bad_ref)

    with pytest.raises(ValueError):
        collect_diff_context(repo, "HEAD", "HEAD", prev_head=bad_ref)


def test_rejects_worktree_as_base_ref(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-m", "init")

    with pytest.raises(ValueError):
        collect_diff_context(repo, "WORKTREE", "HEAD")
