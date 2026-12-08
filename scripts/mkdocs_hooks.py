"""MkDocs hooks for Anvil Review documentation and landing page builds.

Rewrites repo-relative parent links in Markdown pages (for example ``../README.md``
or ``../benchmarks/corpus.json``) into canonical GitHub URLs outside fenced code
blocks so shared docs work both on GitHub and inside strict MkDocs builds, and
audits the rendered HTML site for broken relative images and collapsed lists.
"""

from __future__ import annotations

import logging
import pathlib
import re
from html.parser import HTMLParser
from typing import Mapping
from urllib.parse import unquote, urlsplit

_LOG = logging.getLogger("mkdocs.hooks")
_REPO_BLOB_BASE = "https://github.com/fakoli/anvil-review/blob/main/"
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_REL_PARENT_LINK_RE = re.compile(r"\]\(\.\./([^)\s#]+(?:#[^)\s]*)?)\)")
_COLLAPSED_LIST_LINE_RE = re.compile(r"^\s*(?:[-*+] |\d+\. )")


class _RenderedHtmlAuditor(HTMLParser):
    """Collect relative image sources and collapsed Markdown list paragraphs from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.relative_imgs: list[str] = []
        self.collapsed_lists: list[str] = []
        self._p_stack: list[list[str]] = []
        self._code_depth = 0

    def _flush_paragraph(self) -> None:
        chunks = self._p_stack.pop()
        text = "".join(chunks)
        lines = text.splitlines()
        for line in lines[1:]:
            if _COLLAPSED_LIST_LINE_RE.match(line):
                self.collapsed_lists.append(" ".join(text.split())[:120])
                break

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "img":
            src = dict(attrs).get("src")
            if src:
                self.relative_imgs.append(src.strip())
        elif tag == "p":
            self._p_stack.append([])
        elif tag in ("code", "pre"):
            self._code_depth += 1

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "p" and self._p_stack:
            self._flush_paragraph()
        elif tag in ("code", "pre") and self._code_depth > 0:
            self._code_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._p_stack:
            return
        if self._code_depth == 0:
            self._p_stack[-1].append(data)
        elif data:
            self._p_stack[-1].append("x" + ("\nx" * data.count("\n")))

    def close(self) -> None:
        super().close()
        while self._p_stack:
            self._flush_paragraph()


def _rewrite_line(line: str) -> str:
    return _REL_PARENT_LINK_RE.sub(
        lambda m: f"]({_REPO_BLOB_BASE}{m.group(1)})",
        line,
    )


def on_page_markdown(markdown: str, **kwargs: object) -> str:
    """Rewrite ``../<path>`` Markdown links to GitHub blob URLs outside fences."""
    del kwargs
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in markdown.splitlines(keepends=True):
        stripped = line.lstrip()
        match = _FENCE_RE.match(stripped)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            out.append(line)
            continue

        out.append(line if in_fence else _rewrite_line(line))

    return "".join(out)


def audit_rendered_html(
    html: str, *, html_path: pathlib.Path, site_dir: pathlib.Path
) -> list[str]:
    """Audit one rendered HTML file for broken relative images and collapsed lists."""
    auditor = _RenderedHtmlAuditor()
    auditor.feed(html)
    auditor.close()

    site_root = site_dir.resolve()
    resolved_html = html_path.resolve()
    page_dir = resolved_html.parent
    rel_page = resolved_html.relative_to(site_root)
    issues: list[str] = []

    for src in auditor.relative_imgs:
        parsed = urlsplit(src)
        if parsed.scheme or parsed.netloc or not parsed.path or parsed.path.startswith("/"):
            continue
        target = (page_dir / unquote(parsed.path)).resolve()
        if not (target.is_relative_to(site_root) and target.is_file()):
            issues.append(f"{rel_page}: broken relative image src={src!r}")

    for snippet in auditor.collapsed_lists:
        issues.append(f"{rel_page}: collapsed Markdown list inside <p>: {snippet!r}")

    return issues


def audit_rendered_site(site_dir: pathlib.Path) -> list[str]:
    """Audit all rendered HTML files under ``site_dir``."""
    issues: list[str] = []
    for html_file in sorted(site_dir.rglob("*.html")):
        html = html_file.read_text(encoding="utf-8")
        issues.extend(audit_rendered_html(html, html_path=html_file, site_dir=site_dir))
    return issues


def on_post_build(config: Mapping[str, object], **kwargs: object) -> None:
    """Warn via ``mkdocs.hooks`` logger so ``mkdocs build --strict`` fails on HTML issues."""
    del kwargs
    site_dir = config["site_dir"]
    for issue in audit_rendered_site(pathlib.Path(str(site_dir))):
        _LOG.warning("Docs hygiene check failed: %s", issue)
