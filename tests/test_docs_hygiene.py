"""Offline static hygiene checks for MkDocs docs and stylesheets."""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
STYLESHEETS_DIR = DOCS_DIR / "stylesheets"
MKDOCS_CONFIG = REPO_ROOT / "mkdocs.yml"

_OPEN_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
_CLOSE_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*$")
_RAW_IMG_RE = re.compile(r"""<img\b[^>]*\bsrc=["']img/""", re.IGNORECASE)
_LIST_START_RE = re.compile(r"^(?:- |\* |\d+\. )")
_NON_PROSE_PREV_RE = re.compile(r"^(?:- |\* |\d+\. |#|>|<|\||<!--|[-*_]{3,}$)")
_BLOCK_BREAK_RE = re.compile(r"^(?:#|>|<|\||<!--|[-*_]{3,}$)")
_GRID_COLS_RE = re.compile(r"grid-template-columns\s*:\s*([^;]+);", re.IGNORECASE)
_MINMAX_RE = re.compile(r"minmax\([^()]*(?:\([^()]*\)[^()]*)*\)", re.IGNORECASE)
_BARE_FR_RE = re.compile(r"\b\d*(?:\.\d+)?fr\b", re.IGNORECASE)
_BOX_FRAME_CHARS_RE = re.compile(r"[┌┐┘╔╗╚╝═]")
_ASCII_BOX_BORDER_RE = re.compile(r"\+[-=]{3,}\+")


def _iter_docs_markdown() -> list[pathlib.Path]:
    return sorted(DOCS_DIR.rglob("*.md"))


def _strip_code_fences(lines: list[str]) -> list[tuple[int, str]]:
    """Return `(1-based line number, line text)` pairs outside CommonMark code fences."""
    kept: list[tuple[int, str]] = []
    open_char: str | None = None
    open_len = 0
    for line_no, line in enumerate(lines, 1):
        if open_char is None:
            match = _OPEN_FENCE_RE.match(line)
            if match:
                run, info = match.group(1), match.group(2)
                if not (run[0] == "`" and "`" in info):
                    open_char = run[0]
                    open_len = len(run)
                    continue
            kept.append((line_no, line))
            continue

        close_match = _CLOSE_FENCE_RE.match(line)
        if (
            close_match
            and close_match.group(1)[0] == open_char
            and len(close_match.group(1)) >= open_len
        ):
            open_char = None
            open_len = 0
    return kept


def _find_raw_html_relative_imgs(lines: list[str], *, filename: str) -> list[str]:
    violations: list[str] = []
    for line_no, line in _strip_code_fences(lines):
        if _RAW_IMG_RE.search(line):
            violations.append(f"{filename}:{line_no}: {line.strip()}")
    return violations


def _find_collapsed_markdown_lists(lines: list[str], *, filename: str) -> list[str]:
    violations: list[str] = []
    in_list = False
    prev_line_no = 0
    prev_raw = ""

    for line_no, line in _strip_code_fences(lines):
        if line_no != prev_line_no + 1:
            in_list = False

        stripped = line.strip()
        if not stripped:
            in_list = False
        elif _LIST_START_RE.match(line):
            prev_stripped = prev_raw.strip()
            if (
                not in_list
                and prev_line_no == line_no - 1
                and prev_stripped
                and not _NON_PROSE_PREV_RE.match(prev_stripped)
                and not prev_stripped.endswith("-->")
                and not prev_raw.startswith("  ")
            ):
                violations.append(
                    f"{filename}:{line_no}: {prev_stripped[:60]!r} -> {line[:60]!r}"
                )
            in_list = True
        elif in_list and (line.startswith((" ", "\t")) or not _BLOCK_BREAK_RE.match(stripped)):
            in_list = True
        else:
            in_list = False

        prev_line_no = line_no
        prev_raw = line
    return violations


def test_no_raw_html_relative_img_in_subpages() -> None:
    """Subpages must use Markdown images so MkDocs directory URLs rewrite `img/` paths."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        if rel == pathlib.Path("index.md"):
            continue
        lines = md_path.read_text(encoding="utf-8").splitlines()
        violations.extend(_find_raw_html_relative_imgs(lines, filename=str(rel)))
    assert not violations, "Raw <img src='img/...'> breaks MkDocs subpages:\n" + "\n".join(violations)


def test_no_collapsed_markdown_lists() -> None:
    """Python-Markdown requires a blank line before a new top-level list after prose."""
    violations: list[str] = []
    for md_path in _iter_docs_markdown():
        rel = md_path.relative_to(DOCS_DIR)
        lines = md_path.read_text(encoding="utf-8").splitlines()
        violations.extend(_find_collapsed_markdown_lists(lines, filename=str(rel)))
    assert not violations, "Missing blank line before Markdown list:\n" + "\n".join(violations)


def test_mkdocs_config_enables_strict_anchor_validation() -> None:
    """MkDocs anchor link validation must stay active so `mkdocs build --strict` checks real targets."""
    lines = MKDOCS_CONFIG.read_text(encoding="utf-8").splitlines()
    validation_indent: int | None = None
    links_indent: int | None = None
    anchors_setting: str | None = None

    for raw in lines:
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        token = stripped.strip()

        if validation_indent is None:
            if token == "validation:":
                validation_indent = indent
            continue
        if indent <= validation_indent:
            break
        if links_indent is None:
            if token == "links:":
                links_indent = indent
            continue
        if indent <= links_indent:
            break
        if token.startswith("anchors:"):
            anchors_setting = token.split(":", 1)[1].strip().strip("'\"")
            break

    assert anchors_setting == "warn", (
        f"Expected validation.links.anchors: warn in mkdocs.yml, found {anchors_setting!r}"
    )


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


def test_fence_tracker_respects_delimiter_and_length() -> None:
    """Nested or mismatched fences must not prematurely close an outer code block."""
    nested_three_backticks = [
        "````markdown",
        "```python",
        '<img src="img/example.png">',
        "```",
        '<img src="img/still-inside.png">',
        "````",
        '<img src="img/real-violation.png">',
    ]
    assert _find_raw_html_relative_imgs(nested_three_backticks, filename="doc.md") == [
        'doc.md:7: <img src="img/real-violation.png">'
    ]

    tilde_inside_backticks = [
        "```text",
        "~~~",
        "```",
        "",
        '<img src="img/after-fence.png">',
    ]
    assert _find_raw_html_relative_imgs(tilde_inside_backticks, filename="doc.md") == [
        'doc.md:5: <img src="img/after-fence.png">'
    ]


def test_collapsed_list_detector_allows_lazy_continuations() -> None:
    """Wrapped list items stay valid while new lists jammed against prose still fail."""
    wrapped_list = [
        "- First item",
        "continued text",
        "- Second item",
    ]
    assert _find_collapsed_markdown_lists(wrapped_list, filename="doc.md") == []

    collapsed_list = [
        "Prose lead-in:",
        "- First item",
    ]
    assert _find_collapsed_markdown_lists(collapsed_list, filename="doc.md") == [
        "doc.md:2: 'Prose lead-in:' -> '- First item'"
    ]
