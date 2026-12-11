"""Offline static hygiene tests and rendered-HTML audit tests for MkDocs docs."""

from __future__ import annotations

import importlib.util
import logging
import pathlib
import re
import sys
from types import ModuleType, SimpleNamespace

import pytest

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


def test_on_page_markdown_handles_superfences_backtick_titles_and_inline_code() -> None:
    """Preserve links inside list-indented and backtick-titled fences while keeping inline spans open."""
    hooks = _load_mkdocs_hooks()

    list_indented = (
        "- Example:\n\n"
        "    ```markdown\n"
        "    [Readme](../README.md)\n"
        "    ```\n\n"
        "[Live](../README.md)\n"
    )
    rewritten = hooks.on_page_markdown(list_indented)
    assert "    [Readme](../README.md)" in rewritten
    assert "[Live](https://github.com/fakoli/anvil-review/blob/main/README.md)" in rewritten

    backtick_title = (
        '```text title="a`b"\n'
        "[Readme](../README.md)\n"
        "```\n\n"
        "[Live](../README.md)\n"
    )
    rewritten_title = hooks.on_page_markdown(backtick_title)
    assert "[Readme](../README.md)" in rewritten_title
    assert "[Live](https://github.com/fakoli/anvil-review/blob/main/README.md)" in rewritten_title

    inline_ticks = "```inline``` [Live](../README.md)\n"
    rewritten_inline = hooks.on_page_markdown(inline_ticks)
    assert (
        rewritten_inline
        == "```inline``` [Live](https://github.com/fakoli/anvil-review/blob/main/README.md)\n"
    )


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
        '<img src="">'
        '<img src="#missing">'
        '<img src="?v=1">'
        '<img alt="missing src">'
    )
    page.write_text(broken_html, encoding="utf-8")
    issues = hooks.audit_rendered_site_images(tmp_path)
    assert issues == [
        "architecture/index.html: broken relative image src='img/logo.svg'",
        "architecture/index.html: broken relative image src='../../outside.png'",
        "architecture/index.html: broken relative image src='../img/lo&#103;o.svg'",
        "architecture/index.html: broken relative image src=''",
        "architecture/index.html: broken relative image src='#missing'",
        "architecture/index.html: broken relative image src='?v=1'",
        "architecture/index.html: broken relative image src=''",
    ]


def test_collapsed_list_auditor_handles_inline_children_and_entities() -> None:
    """Collapsed-list audit skips inline children and entities while catching real collapses."""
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


def test_escaped_marker_sanitizer_and_fail_closed_renderer_requirement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Escaped marker sanitization stays occurrence-exact and fails closed without `markdown`."""
    hooks = _load_mkdocs_hooks()

    sanitized, has_escaped = hooks._replace_escaped_list_markers("Literal:\n\\- item\n\nReal:\n- item")
    assert has_escaped is True
    assert sanitized == "Literal:\nANVIL_ESCAPED_LIST_MARKER item\n\nReal:\n- item"

    sanitized_span, has_span_escaped = hooks._replace_escaped_list_markers(
        "```inline\ncode```\n\nIntro:\n\\- literal"
    )
    assert has_span_escaped is True
    assert sanitized_span == "```inline\ncode```\n\nIntro:\nANVIL_ESCAPED_LIST_MARKER literal"

    sanitized_interrupted, has_interrupted_escaped = hooks._replace_escaped_list_markers(
        "    ```\n\nLiteral:\n\\- item\n\n    ```"
    )
    assert has_interrupted_escaped is True
    assert (
        sanitized_interrupted
        == "    ```\n\nLiteral:\nANVIL_ESCAPED_LIST_MARKER item\n\n    ```"
    )

    monkeypatch.setitem(sys.modules, "markdown", None)
    with pytest.raises(RuntimeError, match="Python-Markdown"):
        hooks.audit_page_collapsed_lists(
            "<p>Literal:\n- item</p>",
            page_markdown="Literal:\n\\- item",
            page_label="guide.md",
        )


def test_collapsed_list_auditor_escaped_markers_with_markdown() -> None:
    """With `markdown` installed, escaped markers never suppress later genuinely collapsed lists."""
    md_lib = pytest.importorskip("markdown")
    hooks = _load_mkdocs_hooks()
    md = md_lib.Markdown()

    for raw_md in (
        "Intro:\n\\- literal hyphen",
        "Intro:\n\\- **literal**",
        "Intro:\n\\* star",
        "Intro:\n\\+ plus",
        "Intro:\n1\\. num",
    ):
        md.reset()
        rendered_html = md.convert(raw_md)
        assert (
            hooks.audit_page_collapsed_lists(
                rendered_html, page_markdown=raw_md, page_label="guide.md"
            )
            == []
        )

    mixed_md = "Literal:\n\\- item\n\nReal:\n- item"
    md.reset()
    mixed_html = md.convert(mixed_md)
    mixed_issues = hooks.audit_page_collapsed_lists(
        mixed_html, page_markdown=mixed_md, page_label="guide.md"
    )
    assert mixed_issues == [
        "guide.md: collapsed Markdown list inside <p>: 'Real: - item'"
    ]


def test_collapsed_list_auditor_escaped_markers_with_superfences() -> None:
    """SuperFences assertions run only when `pymdownx.superfences` is also installed."""
    md_lib = pytest.importorskip("markdown")
    pytest.importorskip("pymdownx.superfences")
    hooks = _load_mkdocs_hooks()

    sf_cfg = {"markdown_extensions": ["pymdownx.superfences"], "mdx_configs": {}}
    sf_md = md_lib.Markdown(extensions=["pymdownx.superfences"])
    for sample in (
        "```inline\ncode```\n\nIntro:\n\\- literal",
        "    ```\n\nLiteral:\n\\- item\n\n    ```",
    ):
        sf_md.reset()
        rendered_html = sf_md.convert(sample)
        assert (
            hooks.audit_page_collapsed_lists(
                rendered_html, page_markdown=sample, page_label="guide.md", config=sf_cfg
            )
            == []
        )


def test_hooks_log_warnings_for_page_and_site_issues(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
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
    collapsed_html = "<p>Intro:\n- collapsed item</p>"
    with caplog.at_level(logging.WARNING, logger="mkdocs.hooks"):
        returned = hooks.on_page_content(
            collapsed_html,
            page=SimpleNamespace(markdown="Intro:\n- collapsed item", file=SimpleNamespace(src_uri="guide.md")),
            config={},
        )
    assert returned == collapsed_html
    assert any("guide.md" in record.getMessage() for record in caplog.records)


def test_pages_preserves_case_file_download_urls(tmp_path: pathlib.Path) -> None:
    """A PR's case and per-round judge links survive a fresh Pages build."""
    hooks = _load_mkdocs_hooks()
    hooks.on_post_build({"site_dir": str(tmp_path)})
    case_pages = list((tmp_path / "cases").glob("*/case.html"))
    assert case_pages
    for case_page in case_pages:
        judge_paths = re.findall(r'href="(rounds/round-\d+/verifier_judge\.md)"', case_page.read_text())
        assert judge_paths
        for judge_path in judge_paths:
            assert (case_page.parent / judge_path).is_file()
