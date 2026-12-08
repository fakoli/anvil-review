"""Offline static hygiene checks for MkDocs docs and stylesheets."""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
STYLESHEETS_DIR = DOCS_DIR / "stylesheets"

_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_RAW_IMG_RE = re.compile(r"""<img\b[^>]*\bsrc=["']img/""", re.IGNORECASE)
_LIST_START_RE = re.compile(r"^(?:- |\* |\d+\. )")
_NON_PROSE_PREV_RE = re.compile(r"^(?:- |\* |\d+\. |#|>|<|\||```|~~~|<!--)")
_ANCHOR_LINK_RE = re.compile(r"\]\(([^)]+)\)")
_GRID_COLS_RE = re.compile(r"grid-template-columns\s*:\s*([^;]+);", re.IGNORECASE)
_MINMAX_RE = re.compile(r"minmax\([^()]*(?:\([^()]*\)[^()]*)*\)", re.IGNORECASE)
_BARE_FR_RE = re.compile(r"\b\d*(?:\.\d+)?fr\b", re.IGNORECASE)
_BOX_FRAME_CHARS_RE = re.compile(r"[┌┐┘╔╗╚╝═]")
_ASCII_BOX_BORDER_RE = re.compile(r"\+[-=]{3,}\+")


def _iter_docs_markdown() -> list[pathlib.Path]:
    return sorted(DOCS_DIR.rglob("*.md"))


def _strip_code_fences(lines: list[str]) -> list[tuple[int, str]]:
    """Yield `(1-based line number, line text)` pairs outside fenced code blocks."""
    kept: list[tuple[int, str]] = []
    in_fence = False
    for line_no, line in enumerate(lines, 1):
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append((line_no, line))
    return kept


def test_no_raw_html_relative_img_in_subpages() -> None:
    """Subpages must use Markdown images so MkDocs directory URLs rewrite `img/` paths."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        if rel == pathlib.Path("index.md"):
            continue
        lines = md_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in _strip_code_fences(lines):
            if _RAW_IMG_RE.search(line):
                violations.append(f"{rel}:{line_no}: {line.strip()}")
    assert not violations, "Raw <img src='img/...'> breaks MkDocs subpages:\n" + "\n".join(violations)


def test_no_collapsed_markdown_lists() -> None:
    """Python-Markdown requires a blank line before top-level lists after prose."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        lines = md_path.read_text(encoding="utf-8").splitlines()
        in_fence = False
        for line_no, line in enumerate(lines, 1):
            if _FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence or line_no == 1:
                continue
            if _LIST_START_RE.match(line):
                prev_raw = lines[line_no - 2]
                prev = prev_raw.strip()
                if (
                    prev
                    and not _NON_PROSE_PREV_RE.match(prev)
                    and not prev.endswith("-->")
                    and not prev_raw.startswith("  ")
                ):
                    violations.append(f"{rel}:{line_no}: {prev[:60]!r} -> {line[:60]!r}")
    assert not violations, "Missing blank line before Markdown list:\n" + "\n".join(violations)


def test_no_double_hyphen_internal_anchors() -> None:
    """MkDocs collapses punctuation into single hyphens; reject `#foo--bar` internal links."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        lines = md_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in _strip_code_fences(lines):
            for match in _ANCHOR_LINK_RE.finditer(line):
                target = match.group(1).strip()
                if target.startswith(("http://", "https://")) or "#" not in target:
                    continue
                fragment = target.split("#", 1)[1]
                if "--" in fragment:
                    violations.append(f"{rel}:{line_no}: #{fragment}")
    assert not violations, "Double-hyphen internal MkDocs anchors:\n" + "\n".join(violations)


def test_no_bare_fr_grid_columns_in_stylesheets() -> None:
    """Grid tracks with `fr` must be wrapped in `minmax(...)` so pre/code cannot blow out layout."""
    violations: list[str] = []
    for css_path in sorted(STYLESHEETS_DIR.glob("*.css")):
        css_text = css_path.read_text(encoding="utf-8")
        for match in _GRID_COLS_RE.finditer(css_text):
            declaration = match.group(1).strip()
            without_minmax = _MINMAX_RE.sub("", declaration)
            if _BARE_FR_RE.search(without_minmax):
                violations.append(f"{css_path.name}: {declaration}")
    assert not violations, "Bare fr grid tracks outside minmax():\n" + "\n".join(violations)


def test_no_ascii_box_frame_diagrams_in_docs() -> None:
    """Reject ASCII box-frame diagrams while keeping `├──`/`└──` directory trees valid."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        lines = md_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in enumerate(lines, 1):
            if _BOX_FRAME_CHARS_RE.search(line) or _ASCII_BOX_BORDER_RE.search(line):
                violations.append(f"{rel}:{line_no}: {line.strip()[:80]}")
    assert not violations, "ASCII box-frame diagram characters found in docs:\n" + "\n".join(violations)
