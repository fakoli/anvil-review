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
_RAW_IMG_RE = re.compile(r"""<img\b[^>]*\bsrc\s*=\s*["']img/[^>]*>""", re.IGNORECASE)
_LIST_START_RE = re.compile(r"^\s{0,3}(?:[-*+] |\d+\. )")
_NON_PROSE_PREV_RE = re.compile(r"^(?:[-*+] |\d+\. |#|>|<|\||<!--|[-*_]{3,}$)")
_BLOCK_BREAK_RE = re.compile(r"^(?:#|>|<|\||<!--|[-*_]{3,}$)")
_GRID_COLS_RE = re.compile(r"grid-template-columns\s*:\s*([^;]+);", re.IGNORECASE)
_MINMAX_RE = re.compile(r"minmax\([^()]*(?:\([^()]*\)[^()]*)*\)", re.IGNORECASE)
_BARE_FR_RE = re.compile(r"\b\d*(?:\.\d+)?fr\b", re.IGNORECASE)
_BOX_FRAME_CHARS_RE = re.compile(r"[┌┐┘╔╗╚╝═]")
_ASCII_BOX_BORDER_RE = re.compile(r"\+[-=]{3,}\+")


def _iter_docs_markdown() -> list[pathlib.Path]:
    return sorted(DOCS_DIR.rglob("*.md"))


def _strip_code_fences(lines: list[str]) -> list[tuple[int, str]]:
    """Return `(1-based line number, line text)` pairs outside YAML frontmatter and code fences."""
    start_idx = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                start_idx = idx + 1
                break

    kept: list[tuple[int, str]] = []
    open_char: str | None = None
    open_len = 0
    for line_no in range(start_idx + 1, len(lines) + 1):
        line = lines[line_no - 1]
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


def _blank_inline_code_spans(text: str) -> str:
    """Replace CommonMark backtick code spans with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\":
            out.append(text[i : i + 2])
            i += 2
            continue
        if text[i] != "`":
            out.append(text[i])
            i += 1
            continue

        run_end = i
        while run_end < n and text[run_end] == "`":
            run_end += 1
        tick_len = run_end - i

        search = run_end
        close_start = -1
        while search < n:
            if text[search] == "`":
                c_end = search
                while c_end < n and text[c_end] == "`":
                    c_end += 1
                if c_end - search == tick_len:
                    close_start = search
                    close_end = c_end
                    break
                search = c_end
            else:
                search += 1

        if close_start != -1:
            span = text[i:close_end]
            out.append("".join("\n" if ch == "\n" else " " for ch in span))
            i = close_end
        else:
            out.append(text[i:run_end])
            i = run_end
    return "".join(out)


def _iter_non_code_paragraphs(lines: list[str]) -> list[tuple[int, str]]:
    """Yield `(start_line_no, block_text)` for contiguous prose/HTML blocks outside fenced and indented code."""
    blocks: list[tuple[int, str]] = []
    current_lines: list[str] = []
    block_start = 0
    prev_line_no = 0
    prev_blank = True
    in_list = False
    in_indented_code = False

    def _flush() -> None:
        nonlocal current_lines, block_start
        if current_lines:
            blocks.append((block_start, "\n".join(current_lines)))
            current_lines = []
            block_start = 0

    for line_no, line in _strip_code_fences(lines):
        if line_no != prev_line_no + 1:
            _flush()
            in_list = False
            in_indented_code = False
            prev_blank = True

        stripped = line.strip()
        is_indented = line.startswith(("    ", "\t"))

        if not stripped:
            _flush()
            in_list = False
            in_indented_code = False
            prev_blank = True
        elif in_indented_code and is_indented:
            pass
        elif not in_list and prev_blank and is_indented:
            _flush()
            in_indented_code = True
        else:
            in_indented_code = False
            if _LIST_START_RE.match(line):
                in_list = True
            elif in_list and (line.startswith((" ", "\t")) or not _BLOCK_BREAK_RE.match(stripped)):
                in_list = True
            else:
                in_list = False

            if not current_lines:
                block_start = line_no
            current_lines.append(line)
            prev_blank = False

        prev_line_no = line_no

    _flush()
    return blocks


def _find_raw_html_relative_imgs(lines: list[str], *, filename: str) -> list[str]:
    violations: list[str] = []
    for block_start, block_text in _iter_non_code_paragraphs(lines):
        sanitized = _blank_inline_code_spans(block_text)
        for match in _RAW_IMG_RE.finditer(sanitized):
            line_no = block_start + sanitized[: match.start()].count("\n")
            snippet = " ".join(match.group(0).split())
            violations.append(f"{filename}:{line_no}: {snippet}")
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
            ):
                violations.append(
                    f"{filename}:{line_no}: {prev_stripped[:60]!r} -> {stripped[:60]!r}"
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


def test_raw_image_scanner_ignores_code_and_catches_multiline_tags() -> None:
    """Inline code spans and indented code blocks pass while multiline <img> tags still fail."""
    code_examples = [
        'Use `<img src="img/example.png">` inside index.',
        "",
        '    <img src="img/indented-example.png">',
    ]
    assert _find_raw_html_relative_imgs(code_examples, filename="doc.md") == []

    multiline_img = [
        "<img",
        '  alt="Architecture diagram"',
        '  src="img/logo.svg">',
    ]
    assert _find_raw_html_relative_imgs(multiline_img, filename="doc.md") == [
        'doc.md:1: <img alt="Architecture diagram" src="img/logo.svg">'
    ]


def test_collapsed_list_detector_handles_markers_indent_and_continuations() -> None:
    """Wrapped lists stay valid while `+` and indented top-level lists after prose still fail."""
    wrapped_list = [
        "- First item",
        "continued text",
        "- Second item",
    ]
    assert _find_collapsed_markdown_lists(wrapped_list, filename="doc.md") == []

    nested_list = [
        "- Parent item",
        "  - Nested child",
    ]
    assert _find_collapsed_markdown_lists(nested_list, filename="doc.md") == []

    plus_collapsed = [
        "Prose:",
        "+ First item",
    ]
    assert _find_collapsed_markdown_lists(plus_collapsed, filename="doc.md") == [
        "doc.md:2: 'Prose:' -> '+ First item'"
    ]

    indented_collapsed = [
        "Prose:",
        "  - First item",
    ]
    assert _find_collapsed_markdown_lists(indented_collapsed, filename="doc.md") == [
        "doc.md:2: 'Prose:' -> '- First item'"
    ]
