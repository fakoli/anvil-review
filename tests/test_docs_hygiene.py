"""Offline static hygiene tests and rendered-HTML audit tests for MkDocs docs."""

from __future__ import annotations

import importlib.util
import logging
import pathlib
import re
from types import ModuleType, SimpleNamespace

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
STYLESHEETS_DIR = DOCS_DIR / "stylesheets"
MKDOCS_CONFIG = REPO_ROOT / "mkdocs.yml"
MKDOCS_HOOKS_PATH = REPO_ROOT / "scripts" / "mkdocs_hooks.py"

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_GRID_COLS_RE = re.compile(r"grid-template-columns\s*:\s*([^;]+);", re.IGNORECASE)
_MINMAX_RE = re.compile(r"minmax\([^()]*(?:\([^()]*\)[^()]*)*\)", re.IGNORECASE)
_BARE_FR_RE = re.compile(r"\b\d*(?:\.\d+)?fr\b", re.IGNORECASE)
_BOX_FRAME_CHARS_RE = re.compile(r"[┌┐┘╔╗╚╝═]")
_ASCII_BOX_BORDER_RE = re.compile(r"\+[-=]{3,}\+")


def _load_mkdocs_hooks() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mkdocs_hooks", MKDOCS_HOOKS_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_mkdocs_config_enables_strict_anchor_validation_and_hooks() -> None:
    """MkDocs anchor link validation and the HTML audit hook must remain enabled."""
    raw_lines = MKDOCS_CONFIG.read_text(encoding="utf-8").splitlines()
    validation_indent: int | None = None
    links_indent: int | None = None
    anchors_setting: str | None = None
    hooks_indent: int | None = None
    hooks_entries: list[str] = []

    for raw in raw_lines:
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        token = stripped.strip()

        if validation_indent is not None:
            if indent <= validation_indent:
                validation_indent = None
                links_indent = None
            elif links_indent is None:
                if token == "links:":
                    links_indent = indent
                continue
            elif indent <= links_indent:
                links_indent = None
            elif token.startswith("anchors:"):
                anchors_setting = token.split(":", 1)[1].strip().strip("'\"")
                continue

        if token == "validation:":
            validation_indent = indent
            continue

        if hooks_indent is not None:
            if indent <= hooks_indent:
                hooks_indent = None
            elif token.startswith("- "):
                hooks_entries.append(token[2:].strip().strip("'\""))
                continue

        if token == "hooks:":
            hooks_indent = indent

    assert anchors_setting == "warn", (
        f"Expected validation.links.anchors: warn in mkdocs.yml, found {anchors_setting!r}"
    )
    assert "scripts/mkdocs_hooks.py" in hooks_entries, (
        f"Expected scripts/mkdocs_hooks.py under hooks in mkdocs.yml, found {hooks_entries!r}"
    )


def test_no_bare_fr_grid_columns_in_stylesheets() -> None:
    """Grid tracks with `fr` must be wrapped in `minmax(...)` so pre/code cannot blow out layout."""
    violations: list[str] = []
    for css_path in sorted(STYLESHEETS_DIR.glob("*.css")):
        css_text = _CSS_COMMENT_RE.sub("", css_path.read_text(encoding="utf-8"))
        for match in _GRID_COLS_RE.finditer(css_text):
            declaration = match.group(1).strip()
            without_minmax = _MINMAX_RE.sub("", declaration)
            if _BARE_FR_RE.search(without_minmax):
                violations.append(f"{css_path.name}: {declaration}")
    assert not violations, "Bare fr grid tracks outside minmax():\n" + "\n".join(violations)


def test_no_ascii_box_frame_diagrams_in_docs() -> None:
    """Reject ASCII box-frame diagrams while keeping `├──`/`└──` directory trees valid."""
    violations: list[str] = []
    for md_path in sorted(DOCS_DIR.rglob("*.md")):
        rel = md_path.relative_to(DOCS_DIR)
        lines = md_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in enumerate(lines, 1):
            if _BOX_FRAME_CHARS_RE.search(line) or _ASCII_BOX_BORDER_RE.search(line):
                violations.append(f"{rel}:{line_no}: {line.strip()[:80]}")
    assert not violations, "ASCII box-frame diagram characters found in docs:\n" + "\n".join(violations)


def test_on_page_markdown_preserves_list_indented_fenced_code() -> None:
    """Parent-relative links inside 4-space-indented fenced blocks stay literal."""
    hooks = _load_mkdocs_hooks()
    source = (
        "- Example:\n\n"
        "    ```markdown\n"
        "    [Readme](../README.md)\n"
        "    ```\n\n"
        "[Live](../README.md)\n"
    )
    rewritten = hooks.on_page_markdown(source)
    assert "    [Readme](../README.md)" in rewritten
    assert "[Live](https://github.com/fakoli/anvil-review/blob/main/README.md)" in rewritten


def test_rendered_site_auditor_flags_broken_relative_images_and_accepts_valid_ones(
    tmp_path: pathlib.Path,
) -> None:
    """Rendered-HTML image audit catches broken subpage/escaped relative `<img>` URLs only."""
    hooks = _load_mkdocs_hooks()
    (tmp_path / "img").mkdir()
    (tmp_path / "img" / "logo.svg").write_text("<svg></svg>", encoding="utf-8")
    arch_dir = tmp_path / "architecture"
    arch_dir.mkdir()
    page = arch_dir / "index.html"

    valid_html = (
        '<img src="../img/logo.svg">'
        '<img src="https://example.test/x.png">'
        '<img src="data:image/png;base64,AA==">'
        '<img src="/anvil-review/img/logo.svg">'
        '<code>&lt;img src="img/example.png"&gt;</code>'
    )
    page.write_text(valid_html, encoding="utf-8")
    assert hooks.audit_rendered_site_images(tmp_path) == []

    broken_html = (
        '<img src="img/logo.svg">'
        '<img src="../../outside.png">'
        '<img src="../img/lo&amp;#103;o.svg">'
    )
    page.write_text(broken_html, encoding="utf-8")
    issues = hooks.audit_rendered_site_images(tmp_path)
    assert issues == [
        "architecture/index.html: broken relative image src='img/logo.svg'",
        "architecture/index.html: broken relative image src='../../outside.png'",
        "architecture/index.html: broken relative image src='../img/lo&#103;o.svg'",
    ]


def test_collapsed_list_auditor_handles_code_spans_entities_and_escaped_markers() -> None:
    """Collapsed-list audit skips inline children, entities, and escaped markers while catching collapses."""
    hooks = _load_mkdocs_hooks()

    valid_html = (
        "<ul><li>First</li><li>Second</li></ul>"
        "<pre><code>Example:\n- option</code></pre>"
        "<p>Use <code>Example:\n- option</code> here.</p>"
        "<p>Flags:\n<code>--strict</code> - Abort on warnings.</p>"
        "<p>Intro:\n&#45; entity hyphen</p>"
        "<p>Intro:\n<strong>- literal</strong></p>"
        "<p>Intro:\n<em>- literal</em></p>"
        '<p>Intro:\n<a href="#x">- literal</a></p>'
        '<p>Icon:\n<img src="x.svg"> - caption</p>'
    )
    assert hooks.audit_page_collapsed_lists(valid_html, page_label="index.md") == []

    escaped_cases = [
        ("Intro:\n\\- literal hyphen", "<p>Intro:\n- literal hyphen</p>"),
        ("Intro:\n\\* literal star", "<p>Intro:\n* literal star</p>"),
        ("Intro:\n\\+ literal plus", "<p>Intro:\n+ literal plus</p>"),
        ("Intro:\n1\\. literal number", "<p>Intro:\n1. literal number</p>"),
    ]
    for raw_md, rendered_html in escaped_cases:
        assert (
            hooks.audit_page_collapsed_lists(
                rendered_html, page_markdown=raw_md, page_label="guide.md"
            )
            == []
        )

    mixed_md = "Intro:\n\\- literal hyphen\n\nReal:\n- collapsed item"
    mixed_html = "<p>Intro:\n- literal hyphen</p>\n<p>Real:\n- collapsed item</p>"
    mixed_issues = hooks.audit_page_collapsed_lists(
        mixed_html, page_markdown=mixed_md, page_label="guide.md"
    )
    assert mixed_issues == [
        "guide.md: collapsed Markdown list inside <p>: 'Real: - collapsed item'"
    ]

    collapsed_html = (
        "<p><strong>Requirements:</strong>\n- First item</p>"
        "<p>Prose:\n+ First item</p>"
        "<p>Steps:\n1. First</p>"
        "<p><code>--strict</code>\n- Next bullet</p>"
        "<p>Intro:\n- <strong>bold</strong> item</p>"
        '<p>Icon:<img src="x.svg">\n- collapsed after void tag</p>'
    )
    issues = hooks.audit_page_collapsed_lists(collapsed_html, page_label="index.md")
    assert len(issues) == 6
    assert all("collapsed Markdown list inside <p>" in item for item in issues)


def test_hooks_log_warnings_for_page_and_site_issues(
    tmp_path: pathlib.Path, caplog: object
) -> None:
    """`on_page_content` and `on_post_build` log warnings so `--strict` fails on violations."""
    hooks = _load_mkdocs_hooks()

    (tmp_path / "architecture").mkdir()
    (tmp_path / "architecture" / "index.html").write_text(
        '<img src="img/missing.png">', encoding="utf-8"
    )
    with caplog.at_level(logging.WARNING, logger="mkdocs.hooks"):
        hooks.on_post_build({"site_dir": str(tmp_path)})
    assert any("img/missing.png" in record.getMessage() for record in caplog.records)

    caplog.clear()
    escaped_html = "<p>Intro:\n- literal item</p>"
    with caplog.at_level(logging.WARNING, logger="mkdocs.hooks"):
        returned = hooks.on_page_content(
            escaped_html,
            page=SimpleNamespace(markdown="Intro:\n\\- literal item", file=SimpleNamespace(src_uri="guide.md")),
            config={},
        )
    assert returned == escaped_html
    assert not caplog.records

    collapsed_html = "<p>Intro:\n- collapsed item</p>"
    with caplog.at_level(logging.WARNING, logger="mkdocs.hooks"):
        returned = hooks.on_page_content(
            collapsed_html,
            page=SimpleNamespace(markdown="Intro:\n- collapsed item", file=SimpleNamespace(src_uri="guide.md")),
            config={},
        )
    assert returned == collapsed_html
    assert any("guide.md" in record.getMessage() for record in caplog.records)
