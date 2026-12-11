"""MkDocs hooks for Anvil Review documentation and landing page builds.

Rewrites repo-relative parent links in Markdown pages (for example ``../README.md``
or ``../benchmarks/corpus.json``) into canonical GitHub URLs outside fenced code
blocks so shared docs work both on GitHub and inside strict MkDocs builds, and
audits rendered pages/HTML for collapsed Markdown lists and broken relative images.
"""

from __future__ import annotations

import logging
import pathlib
import re
import shutil
from collections.abc import Iterator, Mapping
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

_LOG = logging.getLogger("mkdocs.hooks")
_REPO_BLOB_BASE = "https://github.com/fakoli/anvil-review/blob/main/"
_OPEN_FENCE_RE = re.compile(r"^(`{3,}|~{3,})(.*)$")
_CLOSE_FENCE_RE = re.compile(r"^(`{3,}|~{3,})\s*$")
_QUOTED_SEGMENT_RE = re.compile(r'"[^"]*"|\'[^\']*\'')
_REL_PARENT_LINK_RE = re.compile(r"\]\(\.\./([^)\s#]+(?:#[^)\s]*)?)\)")
_COLLAPSED_LIST_LINE_RE = re.compile(r"^\s*(?:[-*+] |\d+\. )")
_ESCAPED_LIST_LINE_RE = re.compile(
    r"^(\s*(?:>\s*)*)(?:\\([-*+])|(\d+)\\\.)(?=\s|$)(.*)$"
)
_ESCAPED_MARKER_PLACEHOLDER = "ANVIL_ESCAPED_LIST_MARKER"
_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _RenderedHtmlAuditor(HTMLParser):
    """Collect relative image sources and collapsed Markdown list snippets from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.relative_imgs: list[str] = []
        self.collapsed_lists: list[str] = []
        self._p_chunks: list[list[str]] = []
        self._p_child_depths: list[int] = []

    def _flush_paragraph(self) -> None:
        chunks = self._p_chunks.pop()
        self._p_child_depths.pop()
        text = "".join(chunks)
        lines = text.splitlines()
        snippet = " ".join(text.split())[:120]
        for line in lines[1:]:
            if _COLLAPSED_LIST_LINE_RE.match(line):
                self.collapsed_lists.append(snippet)
                break

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "img":
            src = dict(attrs).get("src")
            self.relative_imgs.append("" if src is None else src.strip())
            if self._p_chunks:
                self._p_chunks[-1].append("x")
        elif tag == "p":
            self._p_chunks.append([])
            self._p_child_depths.append(0)
        elif self._p_chunks:
            if tag in _VOID_TAGS:
                self._p_chunks[-1].append("x")
            else:
                self._p_child_depths[-1] += 1

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "p" and self._p_chunks:
            self._flush_paragraph()
        elif (
            self._p_child_depths
            and tag not in _VOID_TAGS
            and self._p_child_depths[-1] > 0
        ):
            self._p_child_depths[-1] -= 1

    def handle_data(self, data: str) -> None:
        if not self._p_chunks:
            return
        if self._p_child_depths[-1] == 0:
            self._p_chunks[-1].append(data)
        elif data:
            self._p_chunks[-1].append("x" + ("\nx" * data.count("\n")))

    def handle_charref(self, name: str) -> None:
        del name
        if self._p_chunks:
            self._p_chunks[-1].append("x")

    def handle_entityref(self, name: str) -> None:
        del name
        if self._p_chunks:
            self._p_chunks[-1].append("x")

    def close(self) -> None:
        super().close()
        while self._p_chunks:
            self._flush_paragraph()


def _iter_lines_with_fence_state(text: str) -> Iterator[tuple[str, bool]]:
    """Yield `(line_with_ending, in_fence)` matching SuperFences block boundaries."""
    lines = text.splitlines(keepends=True)
    n = len(lines)
    idx = 0
    while idx < n:
        line = lines[idx]
        expanded = line.rstrip("\r\n").expandtabs(4)
        stripped = expanded.lstrip(" ")
        indent = len(expanded) - len(stripped)

        match = _OPEN_FENCE_RE.match(stripped)
        if match:
            run, info = match.group(1), match.group(2)
            unquoted_info = _QUOTED_SEGMENT_RE.sub("", info)
            if not (run[0] == "`" and "`" in unquoted_info):
                close_idx = -1
                for j in range(idx + 1, n):
                    cand_exp = lines[j].rstrip("\r\n").expandtabs(4)
                    cand_stripped = cand_exp.lstrip(" ")
                    cand_indent = len(cand_exp) - len(cand_stripped)
                    if cand_stripped and cand_indent < indent:
                        break
                    close_match = _CLOSE_FENCE_RE.match(cand_stripped)
                    if (
                        close_match
                        and close_match.group(1) == run
                        and cand_indent == indent
                    ):
                        close_idx = j
                        break
                if close_idx != -1:
                    for k in range(idx, close_idx + 1):
                        yield lines[k], True
                    idx = close_idx + 1
                    continue

        yield line, False
        idx += 1


def _rewrite_line(line: str) -> str:
    return _REL_PARENT_LINK_RE.sub(
        lambda m: f"]({_REPO_BLOB_BASE}{m.group(1)})",
        line,
    )


def on_page_markdown(markdown: str, **kwargs: object) -> str:
    """Rewrite ``../<path>`` Markdown links to GitHub blob URLs outside fences."""
    del kwargs
    return "".join(
        line if in_fence else _rewrite_line(line)
        for line, in_fence in _iter_lines_with_fence_state(markdown)
    )


def _replace_escaped_list_markers(page_markdown: str) -> tuple[str, bool]:
    """Neutralize intentionally escaped list markers (`\\-`, `\\*`, `\\+`, `1\\.`) for auditing."""
    has_escaped = False
    out: list[str] = []

    for line, in_fence in _iter_lines_with_fence_state(page_markdown):
        if in_fence:
            out.append(line)
            continue

        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        match = _ESCAPED_LIST_LINE_RE.match(body)
        if not match:
            out.append(line)
            continue

        prefix, _bullet, _number, rest = match.groups()
        has_escaped = True
        out.append(f"{prefix}{_ESCAPED_MARKER_PLACEHOLDER}{rest}{ending}")

    return "".join(out), has_escaped


def audit_page_collapsed_lists(
    html: str,
    *,
    page_markdown: str | None = None,
    page_label: str = "<page>",
    config: Mapping[str, object] | None = None,
) -> list[str]:
    """Audit rendered page HTML for collapsed Markdown lists inside `<p>` elements."""
    auditor = _RenderedHtmlAuditor()
    auditor.feed(html)
    auditor.close()

    findings = auditor.collapsed_lists
    if not findings:
        return []

    if page_markdown is not None:
        sanitized_md, has_escaped = _replace_escaped_list_markers(page_markdown)
        if has_escaped:
            try:
                import markdown as md_lib  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "Python-Markdown ('markdown') is required to audit pages containing "
                    "escaped list markers."
                ) from exc

            if config and config.get("markdown_extensions") is not None:
                md = md_lib.Markdown(
                    extensions=list(config["markdown_extensions"]),  # type: ignore[arg-type]
                    extension_configs=dict(config.get("mdx_configs") or {}),  # type: ignore[arg-type]
                )
            else:
                md = md_lib.Markdown()
            re_rendered = md.convert(sanitized_md)
            re_auditor = _RenderedHtmlAuditor()
            re_auditor.feed(re_rendered)
            re_auditor.close()
            findings = re_auditor.collapsed_lists

    return [
        f"{page_label}: collapsed Markdown list inside <p>: {snippet!r}"
        for snippet in findings
    ]


def audit_rendered_html_images(
    html: str, *, html_path: pathlib.Path, site_dir: pathlib.Path
) -> list[str]:
    """Audit one rendered HTML file for broken relative `<img>` targets."""
    auditor = _RenderedHtmlAuditor()
    auditor.feed(html)
    auditor.close()

    site_root = site_dir.resolve()
    resolved_html = html_path.resolve()
    page_dir = resolved_html.parent
    rel_page = resolved_html.relative_to(site_root)
    issues: list[str] = []

    for src in auditor.relative_imgs:
        if not src:
            issues.append(f"{rel_page}: broken relative image src={src!r}")
            continue
        parsed = urlsplit(src)
        if parsed.scheme or parsed.netloc or parsed.path.startswith("/"):
            continue
        if not parsed.path:
            issues.append(f"{rel_page}: broken relative image src={src!r}")
            continue
        target = (page_dir / unquote(parsed.path)).resolve()
        if not (target.is_relative_to(site_root) and target.is_file()):
            issues.append(f"{rel_page}: broken relative image src={src!r}")

    return issues


def audit_rendered_site_images(site_dir: pathlib.Path) -> list[str]:
    """Audit all rendered HTML files under ``site_dir`` for broken relative images."""
    issues: list[str] = []
    for html_file in sorted(site_dir.rglob("*.html")):
        html = html_file.read_text(encoding="utf-8")
        issues.extend(audit_rendered_html_images(html, html_path=html_file, site_dir=site_dir))
    return issues


def on_page_content(
    html: str, *, page: object, config: Mapping[str, object], **kwargs: object
) -> str:
    """Audit converted page HTML for collapsed Markdown lists using raw ``page.markdown``."""
    del kwargs
    page_markdown = getattr(page, "markdown", None)
    page_file = getattr(page, "file", None)
    page_label = getattr(page_file, "src_uri", None) or "<page>"
    for issue in audit_page_collapsed_lists(
        html,
        page_markdown=page_markdown if isinstance(page_markdown, str) else None,
        page_label=str(page_label),
        config=config,
    ):
        _LOG.warning("Docs hygiene check failed: %s", issue)
    return html


def on_post_build(config: Mapping[str, object], **kwargs: object) -> None:
    """Warn via ``mkdocs.hooks`` logger so ``mkdocs build --strict`` fails on broken images."""
    del kwargs
    site_dir = pathlib.Path(str(config["site_dir"]))
    # Keep renderer URLs intact, including the Markdown report downloads.
    archive = pathlib.Path(__file__).resolve().parents[1] / "published-cases"
    shutil.copytree(archive, site_dir / "cases", dirs_exist_ok=True)
    for issue in audit_rendered_site_images(site_dir):
        _LOG.warning("Docs hygiene check failed: %s", issue)
