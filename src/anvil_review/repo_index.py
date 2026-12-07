"""Stdlib SQLite FTS5 repository activity index and bounded Stage 0 formatter."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import re
import sqlite3
import subprocess
from typing import Any

from .git_context import collect_touched_file_commits, is_safe_repo_relpath
from .queue_store import QueueStore, _validate_pr_number


MAX_REPO_ACTIVITY_BYTES: int = 4096

VALID_PR_STATES: frozenset[str] = frozenset({"open", "closed", "merged"})
VALID_ITEM_KINDS: frozenset[str] = frozenset({"issue", "pr", "adr"})

_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_OUTER_ACTIVITY_BLOCK_RE = re.compile(
    r"^\s*<untrusted_repo_activity\b[^>]*>\r?\n?(.*?)\r?\n?</untrusted_repo_activity>\s*$",
    re.DOTALL | re.IGNORECASE,
)
_XML_TAG_OPEN_RE = re.compile(r"<(?=\s*/|\s*[a-zA-Z!?])")
_UNTRUSTED_TAG_RE = re.compile(
    r"<(\s*/?\s*untrusted_repo_(?:activity|context|policy)\b)",
    re.IGNORECASE,
)

_GENERIC_TERM_STOPWORDS: frozenset[str] = frozenset(
    {
        "src",
        "lib",
        "test",
        "tests",
        "spec",
        "py",
        "pyi",
        "rs",
        "ts",
        "tsx",
        "js",
        "jsx",
        "mjs",
        "cjs",
        "go",
        "md",
        "rst",
        "txt",
        "json",
        "toml",
        "yaml",
        "yml",
        "init",
        "__init__",
        "__main__",
        "mod",
        "index",
        "main",
        "utils",
        "helpers",
        "common",
        "core",
        "base",
        "types",
    }
)

_SQL_BATCH_SIZE = 400
_OPEN_TAG = "<untrusted_repo_activity>\n"
_CLOSE_TAG = "\n</untrusted_repo_activity>"
_TAG_OVERHEAD_BYTES = len((_OPEN_TAG + _CLOSE_TAG).encode("utf-8"))
_TRUNCATION_SUFFIX = "\n... [truncated]"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_repo_full_name(repo_full_name: str) -> str:
    if not isinstance(repo_full_name, str) or not repo_full_name.strip():
        raise ValueError("repo_full_name must be a non-empty string")
    return repo_full_name.strip()


def extract_fts_terms(
    terms: Sequence[str] | str,
    *,
    max_terms: int = 32,
) -> list[str]:
    """Extract clean alphanumeric/underscore search tokens for FTS5 querying."""
    if max_terms <= 0:
        return []
    raw_items: Sequence[str] = [terms] if isinstance(terms, str) else terms
    extracted: list[str] = []
    seen_lower: set[str] = set()
    for raw in raw_items:
        if not isinstance(raw, str) or not raw:
            continue
        for token in _FTS_TOKEN_RE.findall(raw):
            key = token.lower()
            if key in seen_lower:
                continue
            seen_lower.add(key)
            extracted.append(token)
            if len(extracted) >= max_terms:
                return extracted
    return extracted


def format_fts5_or_query(
    terms: Sequence[str] | str,
    *,
    max_terms: int = 32,
) -> str:
    """Build a syntax-safe quoted FTS5 ``OR`` query string from untrusted terms."""
    tokens = extract_fts_terms(terms, max_terms=max_terms)
    if not tokens:
        return ""
    return " OR ".join(f'"{tok}"' for tok in tokens)


def extract_search_terms_from_files(
    active_files: Sequence[str],
    *,
    max_terms: int = 24,
) -> list[str]:
    """Derive clean repository search tokens from ``active_files`` paths."""
    if max_terms <= 0:
        return []
    terms: list[str] = []
    seen_lower: set[str] = set()
    for relpath in active_files:
        if not isinstance(relpath, str) or not relpath:
            continue
        posix = PurePosixPath(relpath.replace("\\", "/"))
        for part in posix.parts:
            for token in _FTS_TOKEN_RE.findall(part):
                lowered = token.lower()
                if len(lowered) < 2 or lowered in _GENERIC_TERM_STOPWORDS:
                    continue
                if lowered in seen_lower:
                    continue
                seen_lower.add(lowered)
                terms.append(token)
                if len(terms) >= max_terms:
                    return terms
    return terms


def sanitize_activity_text(text: str) -> str:
    """Strip unsafe control chars and neutralize untrusted XML/delimiter tags."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CONTROL_CHAR_RE.sub("", normalized)
    cleaned = _UNTRUSTED_TAG_RE.sub(r"&lt;\1", cleaned)
    return _XML_TAG_OPEN_RE.sub("&lt;", cleaned)


def _sanitize_activity_inline(value: Any, *, max_chars: int = 200) -> str:
    if value is None:
        return ""
    normalized = str(value).replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CONTROL_CHAR_RE.sub("", normalized)
    cleaned = cleaned.replace("\n", " ").replace("\t", " ").strip()
    cleaned = " ".join(cleaned.split())
    if max_chars > 3 and len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned.replace("<", "&lt;").replace(">", "&gt;")


def _truncate_utf8_bytes(
    text: str,
    max_bytes: int,
    *,
    suffix: str = _TRUNCATION_SUFFIX,
) -> str:
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if len(suffix_bytes) >= max_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()
    target = max_bytes - len(suffix_bytes)
    prefix = encoded[:target].decode("utf-8", errors="ignore").rstrip()
    if not prefix:
        return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()
    return f"{prefix}{suffix}"


def sanitize_and_bound_repo_activity(
    raw_text: str,
    *,
    max_bytes: int = MAX_REPO_ACTIVITY_BYTES,
) -> str:
    """Neutralize tags/control chars, wrap in ``<untrusted_repo_activity>``, and cap UTF-8 bytes."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return ""
    if max_bytes <= _TAG_OVERHEAD_BYTES:
        return ""
    match = _OUTER_ACTIVITY_BLOCK_RE.match(raw_text)
    inner = match.group(1) if match else raw_text
    sanitized = sanitize_activity_text(inner).strip()
    if not sanitized:
        return ""
    inner_budget = max_bytes - _TAG_OVERHEAD_BYTES
    bounded = _truncate_utf8_bytes(sanitized, inner_budget)
    if not bounded:
        return ""
    return f"{_OPEN_TAG}{bounded}{_CLOSE_TAG}"


class RepoIndex:
    """SQLite WAL + FTS5 index of PR file touches, PR states, and repository items."""

    def __init__(
        self,
        store_or_path: QueueStore | str | Path,
        *,
        timeout: float = 30.0,
    ) -> None:
        if isinstance(store_or_path, QueueStore):
            self._store = store_or_path
            self._owns_store = False
        else:
            self._store = QueueStore(store_or_path, timeout=timeout)
            self._owns_store = True

    @property
    def store(self) -> QueueStore:
        """Return the underlying :class:`QueueStore` instance."""
        return self._store

    def close(self) -> None:
        """Close the underlying :class:`QueueStore` when owned by this index."""
        if self._owns_store:
            self._store.close()

    def __enter__(self) -> RepoIndex:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def upsert_pr(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        state: str,
        title: str,
        head_sha: str,
        files: Sequence[str] = (),
        updated_at: str | None = None,
        allow_reopen: bool = False,
    ) -> None:
        """Insert or update PR metadata and transactionally replace its touched file map.

        When ``allow_reopen`` is False (default), an ``open`` upsert preserves any already-recorded
        ``closed`` or ``merged`` state so delayed in-flight jobs or comment reruns cannot resurrect
        resolved PRs into overlap warnings.
        """
        repo = _validate_repo_full_name(repo_full_name)
        pr_num = _validate_pr_number(pr_number)
        if not isinstance(state, str) or not state.strip():
            raise ValueError("state must be a non-empty string")
        norm_state = state.strip().lower()
        if norm_state not in VALID_PR_STATES:
            valid = ", ".join(sorted(VALID_PR_STATES))
            raise ValueError(f"Unsupported PR state {state!r}; expected one of: {valid}")
        if not isinstance(title, str):
            raise ValueError("title must be a string")
        if not isinstance(head_sha, str):
            raise ValueError("head_sha must be a string")
        ts = updated_at.strip() if isinstance(updated_at, str) and updated_at.strip() else _utc_now_iso()

        clean_files = sorted(
            {
                p
                for p in files
                if isinstance(p, str) and is_safe_repo_relpath(p)
            }
        )

        with self._store._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO pr_index (
                    repo_full_name, pr_number, state, title, head_sha, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (repo_full_name, pr_number) DO UPDATE SET
                    state = CASE
                        WHEN excluded.state IN ('closed', 'merged') THEN excluded.state
                        WHEN ? THEN excluded.state
                        WHEN pr_index.state IN ('closed', 'merged') THEN pr_index.state
                        ELSE excluded.state
                    END,
                    title = excluded.title,
                    head_sha = excluded.head_sha,
                    updated_at = excluded.updated_at
                """,
                (repo, pr_num, norm_state, title, head_sha, ts, 1 if allow_reopen else 0),
            )
            conn.execute(
                "DELETE FROM pr_files WHERE repo_full_name = ? AND pr_number = ?",
                (repo, pr_num),
            )
            if clean_files:
                conn.executemany(
                    "INSERT INTO pr_files (repo_full_name, pr_number, path) VALUES (?, ?, ?)",
                    [(repo, pr_num, path) for path in clean_files],
                )

    def update_pr_state(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        state: str,
        title: str | None = None,
        head_sha: str | None = None,
        updated_at: str | None = None,
    ) -> None:
        """Update PR lifecycle state (e.g. ``merged``/``closed``) without clearing indexed files."""
        repo = _validate_repo_full_name(repo_full_name)
        pr_num = _validate_pr_number(pr_number)
        if not isinstance(state, str) or not state.strip():
            raise ValueError("state must be a non-empty string")
        norm_state = state.strip().lower()
        if norm_state not in VALID_PR_STATES:
            valid = ", ".join(sorted(VALID_PR_STATES))
            raise ValueError(f"Unsupported PR state {state!r}; expected one of: {valid}")
        ts = updated_at.strip() if isinstance(updated_at, str) and updated_at.strip() else _utc_now_iso()

        with self._store._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE pr_index
                SET state = ?,
                    title = COALESCE(?, title),
                    head_sha = COALESCE(?, head_sha),
                    updated_at = ?
                WHERE repo_full_name = ? AND pr_number = ?
                """,
                (norm_state, title, head_sha, ts, repo, pr_num),
            )
            if cur.rowcount == 0:
                conn.execute(
                    """
                    INSERT INTO pr_index (
                        repo_full_name, pr_number, state, title, head_sha, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        repo,
                        pr_num,
                        norm_state,
                        title if title is not None else "",
                        head_sha if head_sha is not None else "",
                        ts,
                    ),
                )

    def upsert_issue(
        self,
        repo_full_name: str,
        item_number: int,
        *,
        kind: str,
        state: str,
        title: str,
        summary: str,
        updated_at: str | None = None,
    ) -> None:
        """Insert or update an issue/PR/ADR item and atomically refresh its FTS5 row."""
        repo = _validate_repo_full_name(repo_full_name)
        item_num = _validate_pr_number(item_number)
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError("kind must be a non-empty string")
        norm_kind = kind.strip().lower()
        if norm_kind not in VALID_ITEM_KINDS:
            valid = ", ".join(sorted(VALID_ITEM_KINDS))
            raise ValueError(f"Unsupported item kind {kind!r}; expected one of: {valid}")
        if not isinstance(state, str) or not state.strip():
            raise ValueError("state must be a non-empty string")
        norm_state = state.strip().lower()
        if not isinstance(title, str):
            raise ValueError("title must be a string")
        if not isinstance(summary, str):
            raise ValueError("summary must be a string")
        ts = updated_at.strip() if isinstance(updated_at, str) and updated_at.strip() else _utc_now_iso()

        with self._store._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO issue_index (
                    repo_full_name, item_number, kind, state, title, summary, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (repo_full_name, kind, item_number) DO UPDATE SET
                    state = excluded.state,
                    title = excluded.title,
                    summary = excluded.summary,
                    updated_at = excluded.updated_at
                """,
                (repo, item_num, norm_kind, norm_state, title, summary, ts),
            )
            if getattr(self._store, "fts_available", True):
                try:
                    conn.execute(
                        """
                        DELETE FROM issue_fts
                        WHERE repo_full_name = ? AND kind = ? AND item_number = ?
                        """,
                        (repo, norm_kind, item_num),
                    )
                    conn.execute(
                        """
                        INSERT INTO issue_fts (
                            repo_full_name, kind, item_number, title, summary
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (repo, norm_kind, item_num, title, summary),
                    )
                except sqlite3.OperationalError:
                    pass

    def find_overlapping_open_prs(
        self,
        repo_full_name: str,
        active_files: Sequence[str],
        *,
        exclude_pr_number: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return open PRs touching any path in ``active_files``, sorted by ``pr_number``."""
        repo = _validate_repo_full_name(repo_full_name)
        excl_pr: int | None = (
            _validate_pr_number(exclude_pr_number) if exclude_pr_number is not None else None
        )
        safe_files = sorted(
            {
                p
                for p in active_files
                if isinstance(p, str) and is_safe_repo_relpath(p)
            }
        )
        if not safe_files:
            return []

        grouped: dict[int, dict[str, Any]] = {}
        with self._store._read_tx() as conn:
            for offset in range(0, len(safe_files), _SQL_BATCH_SIZE):
                chunk = safe_files[offset : offset + _SQL_BATCH_SIZE]
                placeholders = ", ".join("?" for _ in chunk)
                params: list[Any] = [repo]
                exclude_clause = ""
                if excl_pr is not None:
                    exclude_clause = "AND p.pr_number != ? "
                    params.append(excl_pr)
                params.extend(chunk)
                rows = conn.execute(
                    f"""
                    SELECT p.pr_number, p.title, p.head_sha, p.updated_at, f.path
                    FROM pr_index AS p
                    JOIN pr_files AS f
                      ON f.repo_full_name = p.repo_full_name
                     AND f.pr_number = p.pr_number
                    WHERE p.repo_full_name = ?
                      AND p.state = 'open'
                      {exclude_clause}
                      AND f.path IN ({placeholders})
                    ORDER BY p.pr_number ASC, f.path ASC
                    """,
                    params,
                ).fetchall()
                for row in rows:
                    pr_num = int(row["pr_number"])
                    entry = grouped.get(pr_num)
                    if entry is None:
                        entry = {
                            "pr_number": pr_num,
                            "title": str(row["title"]),
                            "head_sha": str(row["head_sha"]),
                            "updated_at": str(row["updated_at"]),
                            "overlapping_files": set(),
                        }
                        grouped[pr_num] = entry
                    entry["overlapping_files"].add(str(row["path"]))

        results: list[dict[str, Any]] = []
        for pr_num in sorted(grouped):
            item = grouped[pr_num]
            item["overlapping_files"] = sorted(item["overlapping_files"])
            results.append(item)
        return results

    def search_related_items(
        self,
        repo_full_name: str,
        terms: Sequence[str] | str,
        *,
        limit: int = 5,
        exclude_pr_number: int | None = None,
    ) -> list[dict[str, Any]]:
        """Search indexed issues/PRs/ADRs using safe quoted FTS5 ``OR`` queries."""
        repo = _validate_repo_full_name(repo_full_name)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            return []
        excl_pr: int | None = (
            _validate_pr_number(exclude_pr_number) if exclude_pr_number is not None else None
        )
        if not getattr(self._store, "fts_available", True):
            return []
        fts_query = format_fts5_or_query(terms)
        if not fts_query:
            return []

        params: list[Any] = [fts_query, repo]
        exclude_clause = ""
        if excl_pr is not None:
            exclude_clause = "AND NOT (issue_fts.kind = 'pr' AND issue_fts.item_number = ?) "
            params.append(excl_pr)
        params.append(limit)

        try:
            with self._store._read_tx() as conn:
                rows = conn.execute(
                    f"""
                    SELECT idx.item_number, idx.kind, idx.state, idx.title, idx.summary, idx.updated_at
                    FROM issue_fts
                    JOIN issue_index AS idx
                      ON idx.repo_full_name = issue_fts.repo_full_name
                     AND idx.kind = issue_fts.kind
                     AND idx.item_number = issue_fts.item_number
                    WHERE issue_fts MATCH ?
                      AND issue_fts.repo_full_name = ?
                      {exclude_clause}
                    ORDER BY bm25(issue_fts) ASC, idx.updated_at DESC, idx.item_number ASC
                    LIMIT ?
                    """,
                    params,
                ).fetchall()
        except sqlite3.OperationalError:
            return []

        return [
            {
                "item_number": int(row["item_number"]),
                "kind": str(row["kind"]),
                "state": str(row["state"]),
                "title": str(row["title"]),
                "summary": str(row["summary"]),
                "updated_at": str(row["updated_at"]),
            }
            for row in rows
        ]

    def build_repo_activity_summary(
        self,
        repo_full_name: str,
        active_files: Sequence[str],
        *,
        repo_path: str | Path | None = None,
        base_sha: str | None = None,
        exclude_pr_number: int | None = None,
        search_terms: Sequence[str] | None = None,
        max_commits: int = 5,
        max_related_items: int = 5,
        max_bytes: int = MAX_REPO_ACTIVITY_BYTES,
    ) -> str:
        """Build a bounded, tag-fenced ``<untrusted_repo_activity>`` summary string."""
        return build_repo_activity_summary(
            repo_index=self,
            repo_full_name=repo_full_name,
            active_files=active_files,
            repo_path=repo_path,
            base_sha=base_sha,
            exclude_pr_number=exclude_pr_number,
            search_terms=search_terms,
            max_commits=max_commits,
            max_related_items=max_related_items,
            max_bytes=max_bytes,
        )


def build_repo_activity_summary(
    *,
    repo_index: RepoIndex | None = None,
    repo_full_name: str | None = None,
    active_files: Sequence[str] = (),
    repo_path: str | Path | None = None,
    base_sha: str | None = None,
    exclude_pr_number: int | None = None,
    search_terms: Sequence[str] | None = None,
    max_commits: int = 5,
    max_related_items: int = 5,
    max_bytes: int = MAX_REPO_ACTIVITY_BYTES,
) -> str:
    """Assemble bounded open-PR overlap, touched-file commits, and FTS5 matches."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= _TAG_OVERHEAD_BYTES:
        return ""

    sections: list[str] = []

    if repo_index is not None and repo_full_name and active_files:
        overlaps = repo_index.find_overlapping_open_prs(
            repo_full_name,
            active_files,
            exclude_pr_number=exclude_pr_number,
        )
        if overlaps:
            pr_lines = ["### Open Sibling PR Overlap"]
            for item in overlaps:
                files_str = ", ".join(
                    _sanitize_activity_inline(path, max_chars=160)
                    for path in item["overlapping_files"]
                )
                pr_lines.append(
                    f"- Open PR #{item['pr_number']} modifies overlapping files "
                    f"[{files_str}] (merge-order coordination hazard)."
                )
            sections.append("\n".join(pr_lines))

    if repo_path is not None and base_sha and active_files:
        try:
            commits = collect_touched_file_commits(
                repo_path,
                base_sha,
                active_files,
                max_commits=max_commits,
            )
        except (ValueError, OSError, subprocess.SubprocessError):
            commits = []
        if commits:
            commit_lines = ["### Recent Git History on Touched Files"]
            for line in commits:
                safe_line = _sanitize_activity_inline(line, max_chars=200)
                if safe_line:
                    commit_lines.append(f"- {safe_line}")
            if len(commit_lines) > 1:
                sections.append("\n".join(commit_lines))

    if repo_index is not None and repo_full_name:
        terms: Sequence[str] = (
            search_terms
            if search_terms is not None
            else extract_search_terms_from_files(active_files)
        )
        if terms:
            related = repo_index.search_related_items(
                repo_full_name,
                terms,
                limit=max_related_items,
                exclude_pr_number=exclude_pr_number,
            )
            if related:
                rel_lines = ["### Related Repository Items"]
                for item in related:
                    kind = _sanitize_activity_inline(item["kind"], max_chars=16)
                    state = _sanitize_activity_inline(item["state"], max_chars=24)
                    title = _sanitize_activity_inline(item["title"], max_chars=140)
                    summary = _sanitize_activity_inline(item["summary"], max_chars=200)
                    head = f"- [{kind} #{item['item_number']} ({state})] {title}"
                    if summary:
                        rel_lines.append(f"{head}: {summary}")
                    else:
                        rel_lines.append(head)
                sections.append("\n".join(rel_lines))

    if not sections:
        return ""

    return sanitize_and_bound_repo_activity("\n\n".join(sections), max_bytes=max_bytes)
