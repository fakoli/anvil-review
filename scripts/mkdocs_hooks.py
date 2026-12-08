"""MkDocs hooks for Anvil Review documentation and landing page builds.

Rewrites repo-relative parent links in Markdown pages (for example ``../README.md``
or ``../benchmarks/corpus.json``) into canonical GitHub URLs outside fenced code
blocks so shared docs work both on GitHub and inside strict MkDocs builds.
"""

from __future__ import annotations

import re

_REPO_BLOB_BASE = "https://github.com/fakoli/anvil-review/blob/main/"
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_REL_PARENT_LINK_RE = re.compile(r"\]\(\.\./([^)\s#]+(?:#[^)\s]*)?)\)")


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
