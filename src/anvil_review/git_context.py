"""Read-only git context extraction for diff and amendment rounds."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import subprocess


MAX_DIFF_CHARS = 120_000


@dataclass(slots=True)
class DiffContext:
    """Snapshot of repository refs, changed files, commits, and unified diff."""

    repo: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    changed_files: list[str]
    diff_stat: str
    commit_log: str
    diff_text: str
    delta_stat: str | None = None
    delta_diff: str | None = None


def _git(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip("\n")


def resolve_ref(repo: str | Path, ref: str) -> str:
    """Resolve a git ref to its full commit SHA, or return ``WORKTREE``."""
    repo_path = Path(repo).resolve()
    if ref == "WORKTREE":
        return "WORKTREE"
    return _git(repo_path, ["rev-parse", ref]).strip()


def collect_delta(
    repo: str | Path,
    prev_head: str,
    head: str,
    *,
    max_chars: int = MAX_DIFF_CHARS,
) -> tuple[str, str]:
    """Collect ``--stat`` and unified diff between two commits for Round 2+."""
    repo_path = Path(repo).resolve()
    diff_range = prev_head if head == "WORKTREE" else f"{prev_head}..{head}"
    stat = _git(repo_path, ["diff", "--stat", diff_range])
    raw = _git(repo_path, ["diff", diff_range])
    if len(raw) > max_chars:
        raw = raw[:max_chars] + f"\n\n[truncated after {max_chars} chars]"
    return stat, raw


def collect_diff_context(
    repo: str | Path,
    base: str,
    head: str = "HEAD",
    *,
    prev_head: str | None = None,
    max_chars: int = MAX_DIFF_CHARS,
) -> DiffContext:
    """Gather read-only git diff context between ``base`` and ``head``."""
    repo_path = Path(repo).resolve()
    base_sha = resolve_ref(repo_path, base)
    head_sha = resolve_ref(repo_path, head)

    if head == "WORKTREE":
        diff_args = [base_sha]
        log_range = f"{base_sha}..HEAD"
    else:
        diff_args = [f"{base_sha}..{head_sha}"]
        log_range = f"{base_sha}..{head_sha}"

    names_raw = _git(repo_path, ["diff", "--name-only", *diff_args])
    changed_files = [line for line in names_raw.splitlines() if line.strip()]
    diff_stat = _git(repo_path, ["diff", "--stat", *diff_args])
    commit_log = _git(repo_path, ["log", "--oneline", "--no-decorate", log_range])
    diff_text = _git(repo_path, ["diff", *diff_args])
    if len(diff_text) > max_chars:
        diff_text = (
            diff_text[:max_chars] + f"\n\n[diff truncated after {max_chars} chars]"
        )

    delta_stat: str | None = None
    delta_diff: str | None = None
    if prev_head and prev_head != head_sha:
        delta_stat, delta_diff = collect_delta(
            repo_path, prev_head, head, max_chars=max_chars
        )

    return DiffContext(
        repo=str(repo_path),
        base_ref=base,
        head_ref=head,
        base_sha=base_sha,
        head_sha=head_sha,
        changed_files=changed_files,
        diff_stat=diff_stat,
        commit_log=commit_log,
        diff_text=diff_text,
        delta_stat=delta_stat,
        delta_diff=delta_diff,
    )
