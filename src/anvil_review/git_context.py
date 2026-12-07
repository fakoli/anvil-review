"""Read-only git context extraction, hunk mapping, and delta collection."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
import subprocess


MAX_DIFF_CHARS = 120_000
MAX_FUNCTION_CONTEXT_BYTES = 16_384
_DEFAULT_GIT_TIMEOUT_S = 15
_DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".rst", ".txt", ".adoc"})

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"
)

_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "cargo.lock",
        "uv.lock",
        "poetry.lock",
        "pipfile.lock",
        "pdm.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "flake.lock",
    }
)

_GENERATED_SUFFIXES: tuple[str, ...] = (
    ".lock",
    ".min.js",
    ".min.mjs",
    ".min.css",
    ".snap",
    ".js.map",
    ".css.map",
    ".pb.go",
    "_pb2.py",
    "_pb2_grpc.py",
    ".g.dart",
    ".freezed.dart",
    ".generated.ts",
    ".generated.js",
)

_GENERATED_DIRS: frozenset[str] = frozenset(
    {
        "dist",
        "build",
        "out",
        "coverage",
        ".next",
        ".nuxt",
        "__snapshots__",
        "node_modules",
        "vendor",
    }
)

_C_UNESCAPES: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "t": 0x09,
    "n": 0x0A,
    "v": 0x0B,
    "f": 0x0C,
    "r": 0x0D,
    '"': ord('"'),
    "\\": ord("\\"),
}


@dataclass(slots=True)
class Hunk:
    """One unified diff hunk with commentable RIGHT and LEFT line numbers."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    right_lines: set[int] = field(default_factory=set)
    left_lines: set[int] = field(default_factory=set)
    lines: list[str] = field(default_factory=list)


@dataclass(slots=True)
class FileDiff:
    """Structured per-file diff metadata, hunks, and commentable line sets."""

    path: str
    old_path: str | None = None
    status: str = "M"
    is_binary: bool = False
    is_generated_or_lockfile: bool = False
    hunks: list[Hunk] = field(default_factory=list)
    right_commentable_lines: set[int] = field(default_factory=set)
    left_commentable_lines: set[int] = field(default_factory=set)
    added_lines: int = 0
    deleted_lines: int = 0
    header_lines: list[str] = field(default_factory=list)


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
    merge_base_sha: str = ""
    file_diffs: list[FileDiff] = field(default_factory=list)
    omitted_files: list[str] = field(default_factory=list)
    truncated_files: list[str] = field(default_factory=list)
    delta_mode: str = "none"


def is_generated_or_lockfile(path: str) -> bool:
    """Return True for lockfiles, minified bundles, snapshots, or build outputs."""
    posix = PurePosixPath(path.replace("\\", "/"))
    name_lower = posix.name.lower()
    if name_lower in _LOCKFILE_NAMES:
        return True
    if any(name_lower.endswith(suffix) for suffix in _GENERATED_SUFFIXES):
        return True
    parts_lower = {part.lower() for part in posix.parts[:-1]}
    return bool(parts_lower & _GENERATED_DIRS)


def _is_doc_path(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in _DOC_SUFFIXES


def _git_run(
    repo: Path,
    args: list[str],
    *,
    timeout_s: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )


def _git(
    repo: Path,
    args: list[str],
    *,
    timeout_s: int | None = None,
) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=True,
    )
    return proc.stdout.strip("\n")


def _unquote_git_path(token: str) -> str:
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        return token
    inner = token[1:-1]
    buf = bytearray()
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in _C_UNESCAPES:
                buf.append(_C_UNESCAPES[nxt])
                i += 2
                continue
            if i + 3 < n and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                byte_val = int(inner[i + 1 : i + 4], 8)
                if byte_val <= 0xFF:
                    buf.append(byte_val)
                    i += 4
                    continue
        buf.extend(ch.encode("utf-8"))
        i += 1
    return buf.decode("utf-8", errors="replace")


def _strip_diff_prefix(path: str, prefix: str) -> str:
    if path.startswith(prefix):
        return path[len(prefix) :]
    return path


def _parse_header_path(raw: str, prefix: str) -> str | None:
    cleaned = _unquote_git_path(raw.rstrip("\t"))
    if cleaned == "/dev/null":
        return None
    return _strip_diff_prefix(cleaned, prefix)


def _split_diff_git_tokens(rest: str) -> tuple[str, str]:
    tokens: list[str] = []
    i = 0
    n = len(rest)
    while i < n and len(tokens) < 2:
        while i < n and rest[i] == " ":
            i += 1
        if i >= n:
            break
        if rest[i] == '"':
            j = i + 1
            while j < n:
                if rest[j] == "\\" and j + 1 < n:
                    j += 2
                elif rest[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            tokens.append(_unquote_git_path(rest[i:j]))
            i = j
        else:
            break
    if len(tokens) == 2:
        return _strip_diff_prefix(tokens[0], "a/"), _strip_diff_prefix(tokens[1], "b/")

    if (len(rest) - 1) % 2 == 0:
        mid = (len(rest) - 1) // 2
        if (
            mid >= 2
            and rest[mid] == " "
            and rest.startswith("a/")
            and rest[mid + 1 :].startswith("b/")
            and rest[2:mid] == rest[mid + 3 :]
        ):
            p = rest[2:mid]
            return p, p

    marker = " b/"
    if rest.startswith("a/") and marker in rest:
        idx = rest.find(marker, 2)
        if idx != -1:
            return rest[2:idx], rest[idx + len(marker) :]

    parts = rest.split(" ", 1)
    if len(parts) == 2:
        return _strip_diff_prefix(parts[0], "a/"), _strip_diff_prefix(parts[1], "b/")
    return _strip_diff_prefix(rest, "a/"), _strip_diff_prefix(rest, "b/")


def _parse_file_section(section_lines: list[str]) -> FileDiff:
    header_lines: list[str] = []
    hunk_chunks: list[list[str]] = []
    current_hunk_lines: list[str] | None = None

    for line in section_lines:
        if line.startswith("@@ "):
            if current_hunk_lines is not None:
                hunk_chunks.append(current_hunk_lines)
            current_hunk_lines = [line]
        elif current_hunk_lines is not None:
            current_hunk_lines.append(line)
        else:
            header_lines.append(line)

    if current_hunk_lines is not None:
        hunk_chunks.append(current_hunk_lines)

    hdr_a, hdr_b = _split_diff_git_tokens(header_lines[0][len("diff --git ") :])
    status = "M"
    old_path: str | None = None
    new_path: str | None = None
    a_path: str | None = None
    b_path: str | None = None
    is_binary = False

    for line in header_lines[1:]:
        if line.startswith("new file mode "):
            status = "A"
        elif line.startswith("deleted file mode "):
            status = "D"
        elif line.startswith("rename from "):
            status = "R"
            old_path = _unquote_git_path(line[len("rename from ") :])
        elif line.startswith("rename to "):
            status = "R"
            new_path = _unquote_git_path(line[len("rename to ") :])
        elif line.startswith("copy from "):
            status = "C"
            old_path = _unquote_git_path(line[len("copy from ") :])
        elif line.startswith("copy to "):
            status = "C"
            new_path = _unquote_git_path(line[len("copy to ") :])
        elif line.startswith("--- "):
            a_path = _parse_header_path(line[len("--- ") :], "a/")
        elif line.startswith("+++ "):
            b_path = _parse_header_path(line[len("+++ ") :], "b/")
        elif (line.startswith("Binary files ") and line.endswith(" differ")) or (
            line == "GIT binary patch"
        ):
            is_binary = True

    if status in {"R", "C"}:
        final_path = new_path or b_path or hdr_b
        final_old_path = old_path or a_path or hdr_a
    elif status == "D":
        final_path = a_path or hdr_a
        final_old_path = None
    elif status == "A":
        final_path = b_path or hdr_b
        final_old_path = None
    else:
        final_path = b_path or a_path or hdr_b or hdr_a
        final_old_path = None

    hunks: list[Hunk] = []
    right_all: set[int] = set()
    left_all: set[int] = set()
    added_total = 0
    deleted_total = 0

    for chunk in hunk_chunks:
        hunk_header = chunk[0]
        match = _HUNK_HEADER_RE.match(hunk_header)
        if not match:
            continue
        old_start = int(match.group(1))
        old_count = int(match.group(2)) if match.group(2) is not None else 1
        new_start = int(match.group(3))
        new_count = int(match.group(4)) if match.group(4) is not None else 1

        old_line = old_start
        new_line = new_start
        right_lines: set[int] = set()
        left_lines: set[int] = set()
        body_lines = chunk[1:]

        for body_line in body_lines:
            if body_line.startswith("+"):
                right_lines.add(new_line)
                added_total += 1
                new_line += 1
            elif body_line.startswith("-"):
                left_lines.add(old_line)
                deleted_total += 1
                old_line += 1
            elif body_line.startswith(" "):
                right_lines.add(new_line)
                old_line += 1
                new_line += 1
            elif body_line.startswith("\\"):
                # '\ No newline at end of file' metadata line does not advance line numbers.
                continue

        hunk = Hunk(
            old_start=old_start,
            old_count=old_count,
            new_start=new_start,
            new_count=new_count,
            header=hunk_header,
            right_lines=right_lines,
            left_lines=left_lines,
            lines=body_lines,
        )
        hunks.append(hunk)
        right_all |= right_lines
        left_all |= left_lines

    return FileDiff(
        path=final_path,
        old_path=final_old_path,
        status=status,
        is_binary=is_binary,
        is_generated_or_lockfile=is_generated_or_lockfile(final_path),
        hunks=hunks,
        right_commentable_lines=right_all,
        left_commentable_lines=left_all,
        added_lines=added_total,
        deleted_lines=deleted_total,
        header_lines=header_lines,
    )


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse ``git diff`` unified output into per-file ``FileDiff`` records."""
    if not diff_text:
        return []

    sections: list[list[str]] = []
    current: list[str] | None = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current is not None:
                sections.append(current)
            current = [line]
        elif current is not None:
            current.append(line)

    if current is not None:
        sections.append(current)

    return [_parse_file_section(sec) for sec in sections]


def _render_hunk(hunk: Hunk) -> str:
    if hunk.lines:
        return "\n".join([hunk.header, *hunk.lines])
    return hunk.header


def _budget_diff_text(
    file_diffs: list[FileDiff],
    *,
    max_chars: int,
) -> tuple[str, list[str], list[str]]:
    """Assemble diff text within ``max_chars`` without cutting mid-hunk.

    Source files are prioritized ahead of lockfiles and generated artifacts.
    Returns ``(diff_text, omitted_files, truncated_files)`` where
    ``omitted_files`` lists every completely omitted or partially truncated file.
    """
    if not file_diffs:
        return "", [], []

    prioritized = [
        fd
        for _, fd in sorted(
            enumerate(file_diffs),
            key=lambda item: (item[1].is_generated_or_lockfile, item[0]),
        )
    ]

    blocks: list[str] = []
    omitted_files: list[str] = []
    truncated_files: list[str] = []
    used_chars = 0

    for fd in prioritized:
        file_header = "\n".join(fd.header_lines)
        sep_len = 1 if blocks else 0

        if not fd.hunks:
            if max_chars > 0 and used_chars + sep_len + len(file_header) <= max_chars:
                blocks.append(file_header)
                used_chars += sep_len + len(file_header)
            else:
                omitted_files.append(fd.path)
            continue

        hunk_texts = [_render_hunk(h) for h in fd.hunks]
        full_block = "\n".join([file_header, *hunk_texts])

        if max_chars > 0 and used_chars + sep_len + len(full_block) <= max_chars:
            blocks.append(full_block)
            used_chars += sep_len + len(full_block)
            continue

        # Whole file exceeds remaining budget: try whole-hunk assembly without cutting mid-hunk.
        partial_parts = [file_header]
        partial_len = len(file_header)
        included_hunks = 0

        for hunk_text in hunk_texts:
            candidate_len = partial_len + 1 + len(hunk_text)
            if max_chars > 0 and used_chars + sep_len + candidate_len <= max_chars:
                partial_parts.append(hunk_text)
                partial_len = candidate_len
                included_hunks += 1
            else:
                break

        if included_hunks > 0:
            partial_block = "\n".join(partial_parts)
            blocks.append(partial_block)
            used_chars += sep_len + len(partial_block)
            truncated_files.append(fd.path)
            omitted_files.append(fd.path)
        else:
            omitted_files.append(fd.path)

    body = "\n".join(blocks)
    if omitted_files:
        truncated_set = set(truncated_files)
        omitted_only = [p for p in omitted_files if p not in truncated_set]
        manifest_parts: list[str] = []
        if truncated_files:
            manifest_parts.append(f"truncated: {', '.join(truncated_files)}")
        if omitted_only:
            manifest_parts.append(f"omitted: {', '.join(omitted_only)}")
        footer = (
            f"[diff budget manifest (max_chars={max_chars}): "
            f"{'; '.join(manifest_parts)}]"
        )
        body = f"{body}\n\n{footer}" if body else footer

    return body, omitted_files, truncated_files


def _validate_git_ref(ref: str, *, allow_worktree: bool = False) -> str:
    """Reject empty, whitespace/control-char, or option-like git refs."""
    if not isinstance(ref, str) or not ref:
        raise ValueError("Git ref must be a non-empty string")
    if ref.startswith("-"):
        raise ValueError(f"Git ref must not start with '-': {ref!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise ValueError(
            f"Git ref must not contain whitespace or control characters: {ref!r}"
        )
    if ref == "WORKTREE" and not allow_worktree:
        raise ValueError("'WORKTREE' is not valid in this git ref position")
    return ref


def _compute_merge_base(
    repo_path: Path,
    base_sha: str,
    target_ref: str,
    *,
    timeout_s: int | None = None,
) -> str:
    proc = _git_run(
        repo_path,
        ["merge-base", "--end-of-options", base_sha, target_ref],
        timeout_s=timeout_s,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return base_sha


def resolve_ref(
    repo: str | Path,
    ref: str,
    *,
    timeout_s: int | None = None,
) -> str:
    """Resolve a git ref to its full commit SHA, or return ``WORKTREE``."""
    _validate_git_ref(ref, allow_worktree=True)
    repo_path = Path(repo).resolve()
    if ref == "WORKTREE":
        return "WORKTREE"
    return _git(
        repo_path,
        ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        timeout_s=timeout_s,
    ).strip()


def _truncate_lines(text: str, max_chars: int, label: str) -> str:
    if len(text) <= max_chars:
        return text
    kept: list[str] = []
    used = 0
    for line in text.splitlines():
        add_len = len(line) + (1 if kept else 0)
        if used + add_len > max_chars:
            break
        kept.append(line)
        used += add_len
    body = "\n".join(kept)
    notice = f"[{label} truncated after {max_chars} chars]"
    return f"{body}\n\n{notice}" if body else notice


def is_safe_repo_relpath(path: str) -> bool:
    """Return True when ``path`` is a safe repository-relative POSIX path."""
    if not path or not isinstance(path, str):
        return False
    if path.startswith("/") or path.endswith("/") or path[0] in {"-", ":"} or "\\" in path:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return False
    parts = path.split("/")
    return not any(part in {"", ".", ".."} or part.lower() == ".git" for part in parts)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _format_byte_budget_manifest(
    max_bytes: int,
    truncated_files: Sequence[str],
    omitted_files: Sequence[str],
) -> str:
    truncated_set = set(truncated_files)
    omitted_only = [p for p in omitted_files if p not in truncated_set]
    manifest_parts: list[str] = []
    if truncated_files:
        manifest_parts.append(f"truncated: {', '.join(truncated_files)}")
    if omitted_only:
        manifest_parts.append(f"omitted: {', '.join(omitted_only)}")
    full_footer = (
        f"[diff budget manifest (max_bytes={max_bytes}): {'; '.join(manifest_parts)}]"
    )
    if _utf8_len(full_footer) <= max_bytes:
        return full_footer
    compact_parts: list[str] = []
    if truncated_files:
        compact_parts.append(f"{len(truncated_files)} truncated")
    if omitted_only:
        compact_parts.append(f"{len(omitted_only)} omitted")
    return f"[diff budget manifest (max_bytes={max_bytes}): {', '.join(compact_parts)}]"


@dataclass(slots=True)
class _BudgetBlock:
    path: str
    header: str
    hunks: list[str]
    rendered: str


def _budget_diff_bytes(
    file_diffs: Sequence[FileDiff],
    *,
    max_bytes: int,
    deprioritize_docs: bool = True,
) -> tuple[str, list[str], list[str]]:
    """Assemble whole-hunk diff text + manifest footer strictly within UTF-8 ``max_bytes``."""
    if not file_diffs or max_bytes <= 0:
        return "", [], []

    prioritized = [
        fd
        for _, fd in sorted(
            enumerate(file_diffs),
            key=lambda item: (
                item[1].is_generated_or_lockfile,
                _is_doc_path(item[1].path) if deprioritize_docs else False,
                item[1].path,
                item[0],
            ),
        )
    ]

    kept_items: list[_BudgetBlock] = []
    omitted_files: list[str] = []
    truncated_files: list[str] = []
    used_bytes = 0

    for fd in prioritized:
        file_header = "\n".join(fd.header_lines)
        sep_len = 1 if kept_items else 0

        if not fd.hunks:
            hdr_bytes = _utf8_len(file_header)
            if used_bytes + sep_len + hdr_bytes <= max_bytes:
                kept_items.append(_BudgetBlock(fd.path, file_header, [], file_header))
                used_bytes += sep_len + hdr_bytes
            else:
                omitted_files.append(fd.path)
            continue

        hunk_texts = [_render_hunk(h) for h in fd.hunks]
        kept_hunks: list[str] = []
        for h_text in hunk_texts:
            cand_block = "\n".join([file_header, *kept_hunks, h_text])
            if used_bytes + sep_len + _utf8_len(cand_block) <= max_bytes:
                kept_hunks.append(h_text)
            else:
                break

        if kept_hunks:
            block = "\n".join([file_header, *kept_hunks])
            kept_items.append(_BudgetBlock(fd.path, file_header, kept_hunks, block))
            used_bytes += sep_len + _utf8_len(block)
            if len(kept_hunks) < len(hunk_texts):
                truncated_files.append(fd.path)
                omitted_files.append(fd.path)
        else:
            omitted_files.append(fd.path)

    if not omitted_files:
        return "\n".join(item.rendered for item in kept_items), [], []

    while kept_items:
        body = "\n".join(item.rendered for item in kept_items)
        footer = _format_byte_budget_manifest(max_bytes, truncated_files, omitted_files)
        candidate = f"{body}\n\n{footer}"
        if _utf8_len(candidate) <= max_bytes:
            return candidate, omitted_files, truncated_files

        last = kept_items[-1]
        if len(last.hunks) > 1:
            last.hunks.pop()
            last.rendered = "\n".join([last.header, *last.hunks])
            if last.path not in truncated_files:
                truncated_files.append(last.path)
            if last.path not in omitted_files:
                omitted_files.append(last.path)
        else:
            kept_items.pop()
            if last.path in truncated_files:
                truncated_files.remove(last.path)
            if last.path not in omitted_files:
                omitted_files.append(last.path)

    return "", omitted_files, truncated_files


def _resolve_rename_old_paths(
    repo_path: Path,
    diff_args: Sequence[str],
    target_paths: set[str],
) -> set[str]:
    """Return old paths for renamed/copied files whose destination is in ``target_paths``."""
    proc = _git_run(
        repo_path,
        ["diff", "--name-status", "-M", "-z", "--end-of-options", *diff_args, "--"],
        timeout_s=_DEFAULT_GIT_TIMEOUT_S,
    )
    if proc.returncode != 0 or not proc.stdout:
        return set()
    tokens = proc.stdout.split("\0")
    old_paths: set[str] = set()
    i = 0
    n = len(tokens)
    while i < n:
        status = tokens[i]
        i += 1
        if not status:
            continue
        if status[0] in {"R", "C"}:
            if i + 1 < n:
                old_p, new_p = tokens[i], tokens[i + 1]
                i += 2
                if new_p in target_paths and is_safe_repo_relpath(old_p):
                    old_paths.add(old_p)
            else:
                break
        elif i < n:
            i += 1
    return old_paths


def collect_function_context_diff(
    repo: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    *,
    paths: Sequence[str] | None = None,
    max_bytes: int = MAX_FUNCTION_CONTEXT_BYTES,
) -> str:
    """Collect a bounded ``git diff -W`` function-context patch without mutating caller diffs."""
    if max_bytes <= 0:
        return ""
    _validate_git_ref(base_ref, allow_worktree=False)
    _validate_git_ref(head_ref, allow_worktree=True)

    valid_path_set: set[str] | None = None
    if paths is not None:
        valid_paths = sorted(
            {p for p in paths if is_safe_repo_relpath(p)},
            key=lambda p: (is_generated_or_lockfile(p), _is_doc_path(p), p),
        )
        if not valid_paths:
            return ""
        valid_path_set = set(valid_paths)

    repo_path = Path(repo).resolve()
    base_sha = resolve_ref(repo_path, base_ref, timeout_s=_DEFAULT_GIT_TIMEOUT_S)
    if head_ref == "WORKTREE":
        merge_base_sha = _compute_merge_base(
            repo_path, base_sha, "HEAD", timeout_s=_DEFAULT_GIT_TIMEOUT_S
        )
        diff_args = [merge_base_sha]
    else:
        head_sha = resolve_ref(repo_path, head_ref, timeout_s=_DEFAULT_GIT_TIMEOUT_S)
        merge_base_sha = _compute_merge_base(
            repo_path, base_sha, head_sha, timeout_s=_DEFAULT_GIT_TIMEOUT_S
        )
        diff_args = [f"{merge_base_sha}..{head_sha}"]

    pathspecs: list[str] | None = None
    if valid_path_set is not None:
        extra_old_paths = _resolve_rename_old_paths(repo_path, diff_args, valid_path_set)
        pathspecs = sorted(
            {*valid_path_set, *extra_old_paths},
            key=lambda p: (is_generated_or_lockfile(p), _is_doc_path(p), p),
        )

    cmd = [
        "--literal-pathspecs",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "-M",
        "-W",
        "-U3",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--end-of-options",
        *diff_args,
        "--",
    ]
    if pathspecs is not None:
        cmd.extend(pathspecs)
    raw_diff = _git(repo_path, cmd, timeout_s=_DEFAULT_GIT_TIMEOUT_S)
    if not raw_diff.strip():
        return ""
    parsed = parse_unified_diff(raw_diff)
    if valid_path_set is not None:
        parsed = [fd for fd in parsed if fd.path in valid_path_set]
    budgeted, _, _ = _budget_diff_bytes(
        parsed, max_bytes=max_bytes, deprioritize_docs=True
    )
    return budgeted


def _collect_delta_detail(
    repo_path: Path,
    prev_head: str,
    head: str,
    *,
    max_chars: int = MAX_DIFF_CHARS,
) -> tuple[str, str, str]:
    _validate_git_ref(prev_head, allow_worktree=True)
    _validate_git_ref(head, allow_worktree=True)
    target_ref = "HEAD" if head == "WORKTREE" else head

    exists_proc = _git_run(
        repo_path, ["cat-file", "-e", "--end-of-options", f"{prev_head}^{{commit}}"]
    )
    if exists_proc.returncode == 0:
        anc_proc = _git_run(
            repo_path,
            ["merge-base", "--is-ancestor", "--end-of-options", prev_head, target_ref],
        )
        if anc_proc.returncode == 0:
            delta_args = [prev_head] if head == "WORKTREE" else [f"{prev_head}..{target_ref}"]
            stat = _git(repo_path, ["diff", "--stat", "-M", "--end-of-options", *delta_args, "--"])
            raw = _git(
                repo_path,
                [
                    "diff",
                    "-M",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    "--end-of-options",
                    *delta_args,
                    "--",
                ],
            )
            parsed = parse_unified_diff(raw)
            budgeted, _, _ = _budget_diff_text(parsed, max_chars=max_chars)
            return stat, budgeted, "direct"

        # Commit exists but is not an ancestor (rebased / force-pushed / amended).
        range_proc = _git_run(
            repo_path,
            [
                "range-diff",
                "--no-color",
                "--end-of-options",
                f"{prev_head}...{target_ref}",
            ],
        )
        notice = (
            f"[rebased_fallback: prior head {prev_head} is not an ancestor of "
            f"{target_ref}; showing range-diff]"
        )
        if range_proc.returncode == 0 and range_proc.stdout.strip():
            r_text = _truncate_lines(
                range_proc.stdout.strip("\n"),
                max(0, max_chars - len(notice) - 2),
                "range-diff",
            )
            return "", f"{notice}\n\n{r_text}", "rebased_fallback"

        return (
            "",
            f"[rebased_fallback: prior head {prev_head} is not an ancestor of "
            f"{target_ref} and range-diff is unavailable; review full diff against merge-base]",
            "rebased_fallback",
        )

    return (
        "",
        f"[rebased_fallback: prior head {prev_head} was not found in repository "
        f"(rebased or GC'd); review full diff against merge-base]",
        "rebased_fallback",
    )


def collect_delta(
    repo: str | Path,
    prev_head: str,
    head: str,
    *,
    max_chars: int = MAX_DIFF_CHARS,
) -> tuple[str, str]:
    """Collect ``--stat`` and force-push-safe diff between two commits for Round 2+."""
    _validate_git_ref(prev_head, allow_worktree=True)
    _validate_git_ref(head, allow_worktree=True)
    repo_path = Path(repo).resolve()
    stat, delta_diff, _ = _collect_delta_detail(
        repo_path, prev_head, head, max_chars=max_chars
    )
    return stat, delta_diff


def collect_diff_context(
    repo: str | Path,
    base: str,
    head: str = "HEAD",
    *,
    prev_head: str | None = None,
    max_chars: int = MAX_DIFF_CHARS,
    function_context: bool = False,
) -> DiffContext:
    """Gather read-only merge-base git diff context between ``base`` and ``head``."""
    _validate_git_ref(base, allow_worktree=False)
    _validate_git_ref(head, allow_worktree=True)
    if prev_head is not None:
        _validate_git_ref(prev_head, allow_worktree=True)
    repo_path = Path(repo).resolve()
    base_sha = resolve_ref(repo_path, base)
    head_sha = resolve_ref(repo_path, head)

    if head == "WORKTREE":
        merge_base_sha = _compute_merge_base(repo_path, base_sha, "HEAD")
        diff_args = [merge_base_sha]
        log_range = f"{merge_base_sha}..HEAD"
    else:
        merge_base_sha = _compute_merge_base(repo_path, base_sha, head_sha)
        diff_args = [f"{merge_base_sha}..{head_sha}"]
        log_range = f"{merge_base_sha}..{head_sha}"

    names_proc = _git_run(
        repo_path, ["diff", "--name-only", "-M", "-z", "--end-of-options", *diff_args, "--"]
    )
    if names_proc.returncode == 0:
        changed_files = [item for item in names_proc.stdout.split("\0") if item]
    else:
        names_raw = _git(
            repo_path, ["diff", "--name-only", "-M", "--end-of-options", *diff_args, "--"]
        )
        changed_files = [line for line in names_raw.splitlines() if line.strip()]

    diff_stat = _git(
        repo_path, ["diff", "--stat", "-M", "--end-of-options", *diff_args, "--"]
    )

    log_proc = _git_run(
        repo_path,
        ["log", "--oneline", "--no-decorate", "--end-of-options", log_range, "--"],
    )
    commit_log = log_proc.stdout.strip("\n") if log_proc.returncode == 0 else ""

    diff_cmd = ["diff", "-M", "--src-prefix=a/", "--dst-prefix=b/"]
    if function_context:
        diff_cmd.append("-W")
    diff_cmd.extend(["--end-of-options", *diff_args, "--"])
    raw_diff = _git(repo_path, diff_cmd)

    file_diffs = parse_unified_diff(raw_diff)
    diff_text, omitted_files, truncated_files = _budget_diff_text(
        file_diffs, max_chars=max_chars
    )

    delta_stat: str | None = None
    delta_diff: str | None = None
    delta_mode = "none"
    if prev_head is not None and prev_head != head_sha:
        delta_stat, delta_diff, delta_mode = _collect_delta_detail(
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
        merge_base_sha=merge_base_sha,
        file_diffs=file_diffs,
        omitted_files=omitted_files,
        truncated_files=truncated_files,
        delta_mode=delta_mode,
    )


def collect_changed_file_paths(
    repo: str | Path,
    base: str,
    head: str = "HEAD",
) -> tuple[str, list[str]]:
    """Return ``(base_sha, changed_files)`` for ``merge_base(base, head)..head``."""
    _validate_git_ref(base, allow_worktree=False)
    _validate_git_ref(head, allow_worktree=True)
    repo_path = Path(repo).resolve()
    base_sha = resolve_ref(repo_path, base, timeout_s=_DEFAULT_GIT_TIMEOUT_S)
    if head == "WORKTREE":
        merge_base_sha = _compute_merge_base(
            repo_path, base_sha, "HEAD", timeout_s=_DEFAULT_GIT_TIMEOUT_S
        )
        diff_args = [merge_base_sha]
    else:
        head_sha = resolve_ref(repo_path, head, timeout_s=_DEFAULT_GIT_TIMEOUT_S)
        merge_base_sha = _compute_merge_base(
            repo_path, base_sha, head_sha, timeout_s=_DEFAULT_GIT_TIMEOUT_S
        )
        diff_args = [f"{merge_base_sha}..{head_sha}"]

    names_proc = _git_run(
        repo_path,
        ["--literal-pathspecs", "diff", "--name-only", "-M", "-z", "--end-of-options", *diff_args, "--"],
        timeout_s=_DEFAULT_GIT_TIMEOUT_S,
    )
    if names_proc.returncode == 0:
        changed_files = [item for item in names_proc.stdout.split("\0") if item]
    else:
        names_raw = _git(
            repo_path,
            ["--literal-pathspecs", "diff", "--name-only", "-M", "--end-of-options", *diff_args, "--"],
            timeout_s=_DEFAULT_GIT_TIMEOUT_S,
        )
        changed_files = [line for line in names_raw.splitlines() if line.strip()]
    return base_sha, changed_files


def collect_touched_file_commits(
    repo: str | Path,
    base_sha: str,
    active_files: Sequence[str],
    *,
    max_commits: int = 5,
) -> list[str]:
    """Return up to ``max_commits`` ``--oneline`` commits at ``base_sha`` touching ``active_files``.

    Validates ``base_sha`` and filters ``active_files`` with :func:`is_safe_repo_relpath`.
    Returns ``[]`` gracefully when no safe paths remain, no matching commits exist, or
    ``repo`` / ``base_sha`` is not in a valid git state.
    """
    _validate_git_ref(base_sha, allow_worktree=False)
    if isinstance(max_commits, bool) or not isinstance(max_commits, int) or max_commits <= 0:
        return []

    safe_files = list(
        dict.fromkeys(p for p in active_files if isinstance(p, str) and is_safe_repo_relpath(p))
    )
    if not safe_files:
        return []

    repo_path = Path(repo).resolve()
    if not repo_path.is_dir():
        return []

    try:
        proc = _git_run(
            repo_path,
            [
                "--literal-pathspecs",
                "log",
                "-n",
                str(max_commits),
                "--oneline",
                "--no-decorate",
                "--end-of-options",
                base_sha,
                "--",
                *safe_files,
            ],
            timeout_s=_DEFAULT_GIT_TIMEOUT_S,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    if proc.returncode != 0 or not proc.stdout:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
