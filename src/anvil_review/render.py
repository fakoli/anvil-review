"""Cleanroom static HTML, Markdown, and PR comment publisher for Case Files."""

from __future__ import annotations

from collections.abc import Mapping
import html
from pathlib import Path
import re
from typing import Any
import urllib.parse

from .case_store import (
    _atomic_write_text,
    _resolve_contained_path,
    _validate_stage_name,
    case_lock,
)
from .models import CaseRecord, ReviewSummary, RoundRecord, STAGE_ORDER
from .pricing import format_cost_usd
from .redact import redact_data, redact_text
from .verify import DroppedFinding, Finding, SEVERITY_RANK, VerificationReport


_STAGE_TITLES: dict[str, str] = {
    "charter_gate": "Charter & Scope Gate",
    "explorer": "Explorer / Amendment Dossier",
    "value_charter": "Value & Charter Analysis",
    "subtraction": "Subtraction & Simplicity",
    "contracts_hygiene": "Contracts & Hygiene",
    "simplicity_scope": "Simplicity & Scope",
    "contracts_simplicity": "Contracts & Simplicity",
    "correctness_invariants": "Code Correctness & Invariants",
    "contracts_gates": "Contracts, Docs & Gates",
    "code_correctness": "Code Correctness & Invariants",
    "evidence_provenance": "Evidence & Claim Provenance",
    "verifier_judge": "Skeptical Verification Judge",
    "verification_plan": "Post-Approve Verification Plan",
}

_SAFE_LANG_RE = re.compile(r"^[A-Za-z0-9_+-]{1,32}$")
_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.*)$")
_UL_RE = re.compile(r"^( *)([-*+])\s+(.*)$")
_OL_RE = re.compile(r"^( *)(\d{1,9})\.\s+(.*)$")
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]+")
_RAW_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BACKSLASH_ESCAPABLE = frozenset("\\`*_{}[]()<>#+-.!|~")

_CSS = """
:root {
  color-scheme: light dark;
  --bg: #0f1419;
  --card: #161d26;
  --card-alt: #1b2430;
  --fg: #e6edf3;
  --muted: #8b949e;
  --border: #2a3542;
  --accent: #f0883e;
  --info: #58a6ff;
  --ok: #3fb950;
  --warn: #d29922;
  --bad: #f85149;
  --code-bg: #0b1016;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fa;
    --card: #ffffff;
    --card-alt: #f8fafc;
    --fg: #1f2328;
    --muted: #59636e;
    --border: #d0d7de;
    --accent: #bc4c00;
    --info: #0969da;
    --ok: #1a7f37;
    --warn: #9a6700;
    --bad: #cf222e;
    --code-bg: #f0f3f6;
  }
}
* { box-sizing: border-box; }
body {
  font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  line-height: 1.55;
  max-width: 1060px;
  margin: 2rem auto;
  padding: 0 1.25rem;
  background: var(--bg);
  color: var(--fg);
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
hr { border: 0; border-top: 1px solid var(--border); margin: 1.25rem 0; }
blockquote {
  margin: 0.75rem 0;
  padding: 0.35rem 0.9rem;
  border-left: 3px solid var(--accent);
  background: var(--card-alt);
  color: var(--muted);
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.15rem 1.3rem;
  margin-bottom: 1.25rem;
}
.round-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.5rem;
}
.round-header h2 { margin: 0 0.35rem 0 0; }
.badge-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  align-items: center;
  margin: 0.4rem 0;
}
.badge, .pill {
  display: inline-block;
  padding: 0.14rem 0.55rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--card-alt);
}
.badge.ok, .pill.ok { color: var(--ok); border-color: var(--ok); }
.badge.warn, .pill.warn { color: var(--warn); border-color: var(--warn); }
.badge.bad, .pill.bad { color: var(--bad); border-color: var(--bad); }
.badge.info, .pill.info { color: var(--info); border-color: var(--info); }
.badge.muted, .pill.muted { color: var(--muted); border-color: var(--border); }
.banner {
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 8px;
  padding: 0.65rem 0.9rem;
  margin: 0.75rem 0;
  background: var(--card-alt);
}
.banner.ok { border-left-color: var(--ok); }
.banner.warn { border-left-color: var(--warn); }
.banner.bad { border-left-color: var(--bad); }
.banner.info { border-left-color: var(--info); }
.meta { color: var(--muted); font-size: 0.9rem; }
.counts-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.65rem 1.1rem;
  margin: 0.75rem 0;
  padding: 0.6rem 0.85rem;
  background: var(--card-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 0.92rem;
}
.finding-section { margin-top: 1.1rem; }
.finding-section h3 { margin-bottom: 0.6rem; }
.finding-card {
  background: var(--card-alt);
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 8px;
  padding: 0.85rem 1rem;
  margin-bottom: 0.75rem;
}
.finding-card.sev-blocker { border-left-color: var(--bad); }
.finding-card.sev-should_fix { border-left-color: var(--warn); }
.finding-card.sev-subtract { border-left-color: var(--info); }
.finding-card.sev-nit { border-left-color: var(--muted); }
.finding-title { font-weight: 650; font-size: 1rem; margin: 0.35rem 0; }
.finding-citation { font-size: 0.88rem; color: var(--muted); margin-bottom: 0.45rem; }
.finding-fields { margin: 0.5rem 0 0; font-size: 0.92rem; }
.finding-fields p { margin: 0.3rem 0; }
details.audit-details {
  margin-top: 0.9rem;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.65rem 0.9rem;
  background: var(--card-alt);
}
details.audit-details summary {
  cursor: pointer;
  font-weight: 600;
}
.dropped-item {
  border-top: 1px solid var(--border);
  padding: 0.5rem 0;
  font-size: 0.9rem;
}
pre, code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.88em;
}
pre {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.85rem;
  overflow-x: auto;
}
code {
  background: var(--code-bg);
  padding: 0.1rem 0.3rem;
  border-radius: 4px;
}
pre code { background: transparent; padding: 0; }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; }
th, td { text-align: left; padding: 0.5rem 0.65rem; border-bottom: 1px solid var(--border); }
th.align-center, td.align-center { text-align: center; }
th.align-right, td.align-right { text-align: right; }
th.align-left, td.align-left { text-align: left; }
""".strip() + "\n"


def _sanitize_link_url(raw_url: str) -> str | None:
    """Allow only safe ``https://``, ``http://``, ``#fragment``, or same-case relative paths."""
    if not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate:
        return None
    if candidate.startswith("<") and candidate.endswith(">"):
        candidate = candidate[1:-1].strip()
        if not candidate or "<" in candidate or ">" in candidate:
            return None
    if _RAW_CONTROL_RE.search(candidate) or "\\" in candidate:
        return None
    if any(ch.isspace() for ch in candidate):
        return None

    # Inspect decoded and whitespace-collapsed string to block obfuscated schemes
    # such as `jav&#x09;ascript:`, `j a v a s c r i p t:`, `%6aavascript:`.
    decoded = html.unescape(urllib.parse.unquote(candidate))
    collapsed = _CONTROL_OR_WS_RE.sub("", decoded).lower()
    if not collapsed:
        return None

    # Any ':' before '/', '?', '#' indicates a scheme prefix.
    first_delim = len(collapsed)
    for sep in ("/", "?", "#"):
        idx = collapsed.find(sep)
        if idx != -1 and idx < first_delim:
            first_delim = idx
    colon_idx = collapsed.find(":")
    if colon_idx != -1 and colon_idx < first_delim:
        scheme = collapsed[:colon_idx]
        if scheme not in {"http", "https"}:
            return None
        parsed = urllib.parse.urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            return None
        return redact_text(candidate)

    if candidate.startswith("//") or candidate.startswith("/"):
        return None
    if candidate.startswith("#"):
        return redact_text(candidate)

    path_only = candidate.split("#", 1)[0].split("?", 1)[0]
    if not path_only:
        return None
    decoded_path = html.unescape(urllib.parse.unquote(path_only))
    if (
        not decoded_path
        or _RAW_CONTROL_RE.search(decoded_path)
        or "\\" in decoded_path
        or decoded_path.startswith("/")
    ):
        return None
    if any(seg in {"", ".."} for seg in path_only.split("/")):
        return None
    if any(seg in {"", ".."} for seg in decoded_path.split("/")):
        return None
    return redact_text(candidate)


def _sanitize_public_base_url(public_base_url: str | None) -> str | None:
    """Validate and normalize an external ``http://`` or ``https://`` base URL."""
    if not isinstance(public_base_url, str):
        return None
    cleaned = public_base_url.strip()
    if not cleaned:
        return None
    if (
        _RAW_CONTROL_RE.search(cleaned)
        or any(ch.isspace() for ch in cleaned)
        or "\\" in cleaned
        or ")" in cleaned
    ):
        return None
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment:
        return None
    norm_path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc}{norm_path}"


def _is_backslash_escaped(text: str, index: int) -> bool:
    """Return True if ``text[index]`` is preceded by an odd number of backslashes."""
    slashes = 0
    j = index - 1
    while j >= 0 and text[j] == "\\":
        slashes += 1
        j -= 1
    return (slashes % 2) == 1


def _build_link_and_paren_maps(text: str) -> tuple[dict[int, int], dict[int, int]]:
    """Compute matching ``[`` -> ``]`` and ``(`` -> ``)`` indices in O(N) time."""
    if "[" not in text or "](" not in text:
        return {}, {}
    link_map: dict[int, int] = {}
    paren_map: dict[int, int] = {}
    bracket_stack: list[int] = []
    paren_stack: list[int] = []
    exhausted_ticks: set[int] = set()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "`":
            tick_len = 1
            while i + tick_len < n and text[i + tick_len] == "`":
                tick_len += 1
            if tick_len not in exhausted_ticks:
                close = text.find("`" * tick_len, i + tick_len)
                while close != -1 and close + tick_len < n and text[close + tick_len] == "`":
                    while close < n and text[close] == "`":
                        close += 1
                    close = text.find("`" * tick_len, close)
                if close != -1:
                    i = close + tick_len
                    continue
                exhausted_ticks.add(tick_len)
            i += tick_len
            continue
        if ch in "\r\n":
            paren_stack.clear()
        elif ch == "[":
            bracket_stack.append(i)
        elif ch == "]" and bracket_stack:
            open_idx = bracket_stack.pop()
            if i + 1 < n and text[i + 1] == "(":
                link_map[open_idx] = i
        elif ch == "(":
            paren_stack.append(i)
        elif ch == ")" and paren_stack:
            open_p = paren_stack.pop()
            paren_map[open_p] = i
        i += 1
    return link_map, paren_map


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _find_closing_emphasis(
    text: str,
    start: int,
    marker: str,
    *,
    underscore_boundary: bool,
) -> int:
    """Find a valid closing emphasis marker cleanly without backtracking."""
    mlen = len(marker)
    pos = start
    n = len(text)
    while pos < n:
        idx = text.find(marker, pos)
        if idx == -1:
            return -1
        if _is_backslash_escaped(text, idx):
            pos = idx + mlen
            continue
        # Skip unescaped inline code spans while searching for closing emphasis.
        scan_bt = pos
        skipped_code = False
        while scan_bt < idx:
            backtick = text.find("`", scan_bt, idx)
            if backtick == -1:
                break
            if _is_backslash_escaped(text, backtick):
                scan_bt = backtick + 1
                continue
            tick_len = 1
            while backtick + tick_len < n and text[backtick + tick_len] == "`":
                tick_len += 1
            code_end = text.find("`" * tick_len, backtick + tick_len)
            while (
                code_end != -1
                and code_end + tick_len < n
                and text[code_end + tick_len] == "`"
            ):
                while code_end < n and text[code_end] == "`":
                    code_end += 1
                code_end = text.find("`" * tick_len, code_end)
            if code_end != -1:
                pos = code_end + tick_len
                skipped_code = True
                break
            scan_bt = backtick + tick_len
        if skipped_code:
            continue
        if idx == start:
            return -1
        if underscore_boundary:
            after_idx = idx + mlen
            if after_idx < n and _is_word_char(text[after_idx]):
                pos = idx + mlen
                continue
        if marker == "*" and idx + 1 < n and text[idx + 1] == "*":
            # Don't split a '**' run with single '*'.
            pos = idx + 2
            continue
        return idx
    return -1


def _inline_html(text: str, *, _depth: int = 0) -> str:
    """Render inline Markdown spans safely in strict O(N) time with zero raw HTML."""
    if not text:
        return ""
    if _depth >= 8:
        return html.escape(text, quote=True)

    link_map, paren_map = _build_link_and_paren_maps(text)
    out: list[str] = []
    n = len(text)
    pos = 0
    exhausted_ticks: set[int] = set()
    exhausted_markers: set[str] = set()
    last_gt = text.rfind(">")
    cached_next_gt = -1
    skip_autolink_lt_until = -1

    while pos < n:
        ch = text[pos]

        # Backslash escape for punctuation
        if ch == "\\" and pos + 1 < n and text[pos + 1] in _BACKSLASH_ESCAPABLE:
            out.append(html.escape(text[pos + 1], quote=True))
            pos += 2
            continue

        # Inline code span
        if ch == "`":
            tick_len = 1
            while pos + tick_len < n and text[pos + tick_len] == "`":
                tick_len += 1
            if tick_len not in exhausted_ticks:
                close = text.find("`" * tick_len, pos + tick_len)
                # Ensure exact backtick run match
                while close != -1 and close + tick_len < n and text[close + tick_len] == "`":
                    while close < n and text[close] == "`":
                        close += 1
                    close = text.find("`" * tick_len, close)
                if close == -1:
                    exhausted_ticks.add(tick_len)
                else:
                    inner = text[pos + tick_len : close]
                    if (
                        len(inner) >= 2
                        and inner.startswith(" ")
                        and inner.endswith(" ")
                        and inner.strip()
                    ):
                        inner = inner[1:-1]
                    out.append(f"<code>{html.escape(inner, quote=True)}</code>")
                    pos = close + tick_len
                    continue
            out.append("`" * tick_len)
            pos += tick_len
            continue

        # Markdown link [label](url)
        if ch == "[" and pos in link_map:
            close_bracket = link_map[pos]
            open_paren = close_bracket + 1
            close_paren = paren_map.get(open_paren, -1)
            if close_paren != -1:
                raw_label = text[pos + 1 : close_bracket]
                raw_url = text[open_paren + 1 : close_paren]
                rendered_label = _inline_html(raw_label, _depth=_depth + 1)
                safe_url = _sanitize_link_url(raw_url)
                if safe_url is not None:
                    rel_attr = (
                        ' rel="noopener noreferrer"'
                        if safe_url.lower().startswith(("http://", "https://"))
                        else ""
                    )
                    out.append(
                        f'<a href="{html.escape(safe_url, quote=True)}"{rel_attr}>'
                        f"{rendered_label}</a>"
                    )
                else:
                    out.append(rendered_label)
                pos = close_paren + 1
                continue

        # Safe angle-bracket autolink <https://...> / <http://...>
        if (
            ch == "<"
            and pos + 1 <= last_gt
            and pos >= skip_autolink_lt_until
            and text[pos + 1 : pos + 9].lower().startswith(("http://", "https://"))
        ):
            if cached_next_gt <= pos:
                cached_next_gt = text.find(">", pos + 1)
            if cached_next_gt != -1 and cached_next_gt - pos <= 2048:
                inner_lt = text.rfind("<", pos + 1, cached_next_gt)
                if inner_lt != -1:
                    skip_autolink_lt_until = inner_lt
                else:
                    inner = text[pos + 1 : cached_next_gt]
                    safe_url = _sanitize_link_url(inner)
                    if safe_url is not None:
                        esc = html.escape(safe_url, quote=True)
                        out.append(
                            f'<a href="{esc}" rel="noopener noreferrer">{esc}</a>'
                        )
                        pos = cached_next_gt + 1
                        continue

        # Strong (**...** or __...__)
        if text.startswith("**", pos) and "**" not in exhausted_markers:
            close = _find_closing_emphasis(
                text, pos + 2, "**", underscore_boundary=False
            )
            if close == -1:
                exhausted_markers.add("**")
            else:
                inner = text[pos + 2 : close]
                out.append(f"<strong>{_inline_html(inner, _depth=_depth + 1)}</strong>")
                pos = close + 2
                continue

        if text.startswith("__", pos) and "__" not in exhausted_markers:
            if pos == 0 or not _is_word_char(text[pos - 1]):
                close = _find_closing_emphasis(
                    text, pos + 2, "__", underscore_boundary=True
                )
                if close == -1:
                    exhausted_markers.add("__")
                else:
                    inner = text[pos + 2 : close]
                    out.append(f"<strong>{_inline_html(inner, _depth=_depth + 1)}</strong>")
                    pos = close + 2
                    continue

        # Emphasis (*...* or _..._)
        if ch == "*" and not text.startswith("**", pos) and "*" not in exhausted_markers:
            close = _find_closing_emphasis(
                text, pos + 1, "*", underscore_boundary=False
            )
            if close == -1:
                exhausted_markers.add("*")
            else:
                inner = text[pos + 1 : close]
                out.append(f"<em>{_inline_html(inner, _depth=_depth + 1)}</em>")
                pos = close + 1
                continue

        if ch == "_" and not text.startswith("__", pos) and "_" not in exhausted_markers:
            if pos == 0 or not _is_word_char(text[pos - 1]):
                close = _find_closing_emphasis(
                    text, pos + 1, "_", underscore_boundary=True
                )
                if close == -1:
                    exhausted_markers.add("_")
                else:
                    inner = text[pos + 1 : close]
                    out.append(f"<em>{_inline_html(inner, _depth=_depth + 1)}</em>")
                    pos = close + 1
                    continue

        out.append(html.escape(ch, quote=True))
        pos += 1

    return "".join(out)


def _split_table_row(line: str) -> list[str]:
    """Split a Markdown pipe-table row on unescaped ``|`` in O(N) time."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not _is_backslash_escaped(s, len(s) - 1):
        s = s[:-1]

    cells: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(s)
    in_ticks = False
    tick_len = 0
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n and s[i + 1] in {"\\", "|"}:
            buf.append("|" if s[i + 1] == "|" else "\\\\")
            i += 2
            continue
        if ch == "`":
            run = 1
            while i + run < n and s[i + run] == "`":
                run += 1
            if not in_ticks:
                in_ticks = True
                tick_len = run
            elif run == tick_len:
                in_ticks = False
                tick_len = 0
            buf.append("`" * run)
            i += run
            continue
        if ch == "|" and not in_ticks:
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def _parse_table_alignments(sep_line: str) -> list[str] | None:
    """Return alignment classes if ``sep_line`` is a valid Markdown table divider."""
    if "|" not in sep_line:
        return None
    raw_cells = _split_table_row(sep_line)
    if not raw_cells:
        return None
    alignments: list[str] = []
    for cell in raw_cells:
        c = cell.strip()
        if not c:
            return None
        left = c.startswith(":")
        right = c.endswith(":")
        core = c[1 if left else 0 : len(c) - (1 if right else 0)]
        if not core or any(ch != "-" for ch in core):
            return None
        if left and right:
            alignments.append("align-center")
        elif right:
            alignments.append("align-right")
        else:
            alignments.append("align-left")
    return alignments


def _is_horizontal_rule(stripped: str) -> bool:
    compact = stripped.replace(" ", "").replace("\t", "")
    if len(compact) < 3:
        return False
    return all(ch == "-" for ch in compact) or all(ch == "*" for ch in compact) or all(
        ch == "_" for ch in compact
    )


def _markdown_to_html_lines(lines: list[str], *, depth: int = 0) -> str:
    if depth >= 8:
        escaped = html.escape("\n".join(lines), quote=True)
        return f"<pre><code>{escaped}</code></pre>" if escaped else ""

    out: list[str] = []
    n = len(lines)
    i = 0
    list_stack: list[list[Any]] = []
    para_lines: list[str] = []

    def flush_para() -> None:
        if para_lines:
            joined = " ".join(part.strip() for part in para_lines)
            out.append(f"<p>{_inline_html(joined)}</p>")
            para_lines.clear()

    def close_lists_to(target_indent: int = -1, target_tag: str | None = None) -> None:
        while list_stack:
            top_indent, top_tag, li_open = list_stack[-1]
            if top_indent > target_indent or (
                top_indent == target_indent
                and target_tag is not None
                and top_tag != target_tag
            ):
                if li_open:
                    if out and out[-1].startswith("<li>") and not out[-1].endswith("</li>"):
                        out[-1] += "</li>"
                    else:
                        out.append("</li>")
                out.append(f"</{top_tag}>")
                list_stack.pop()
            else:
                break

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Fenced code block (3+ backticks or tildes)
        fence_m = _FENCE_RE.match(line)
        if fence_m:
            flush_para()
            close_lists_to(-1)
            fence_str = fence_m.group(1)
            fence_char = fence_str[0]
            fence_len = len(fence_str)
            info = fence_m.group(2).strip().split()[0] if fence_m.group(2).strip() else ""
            code_lines: list[str] = []
            i += 1
            while i < n:
                close_cand = lines[i].strip()
                if (
                    len(close_cand) >= fence_len
                    and all(c == fence_char for c in close_cand)
                ):
                    i += 1
                    break
                code_lines.append(lines[i])
                i += 1
            code_body = html.escape("\n".join(code_lines), quote=True)
            if info and _SAFE_LANG_RE.fullmatch(info):
                out.append(f'<pre><code class="language-{info}">{code_body}</code></pre>')
            else:
                out.append(f"<pre><code>{code_body}</code></pre>")
            continue

        if not stripped:
            flush_para()
            close_lists_to(-1)
            i += 1
            continue

        # Blockquote
        if stripped.startswith(">"):
            flush_para()
            close_lists_to(-1)
            quote_lines: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                q_line = lines[i].lstrip()
                if q_line.startswith("> "):
                    quote_lines.append(q_line[2:])
                elif q_line.startswith(">"):
                    quote_lines.append(q_line[1:])
                i += 1
            inner_html = _markdown_to_html_lines(quote_lines, depth=depth + 1)
            out.append(f"<blockquote>{inner_html}</blockquote>")
            continue

        # Pipe table (header row + separator row)
        if "|" in line and i + 1 < n:
            alignments = _parse_table_alignments(lines[i + 1])
            if alignments is not None:
                flush_para()
                close_lists_to(-1)
                headers = _split_table_row(line)
                col_count = max(len(headers), len(alignments))
                while len(headers) < col_count:
                    headers.append("")
                while len(alignments) < col_count:
                    alignments.append("align-left")

                th_cells = "".join(
                    f'<th class="{alignments[idx]}">{_inline_html(headers[idx])}</th>'
                    for idx in range(col_count)
                )
                body_rows: list[str] = []
                i += 2
                while i < n:
                    row_line = lines[i]
                    row_stripped = row_line.strip()
                    if (
                        not row_stripped
                        or "|" not in row_line
                        or _FENCE_RE.match(row_line)
                        or _HEADING_RE.match(row_line)
                        or row_stripped.startswith(">")
                    ):
                        break
                    cells = _split_table_row(row_line)
                    while len(cells) < col_count:
                        cells.append("")
                    td_html = "".join(
                        f'<td class="{alignments[idx]}">{_inline_html(cells[idx])}</td>'
                        for idx in range(col_count)
                    )
                    body_rows.append(f"<tr>{td_html}</tr>")
                    i += 1
                tbody = f"<tbody>{''.join(body_rows)}</tbody>" if body_rows else "<tbody></tbody>"
                out.append(
                    '<div class="table-scroll" tabindex="0" role="region" aria-label="Report table">'
                    f"<table><thead><tr>{th_cells}</tr></thead>{tbody}</table></div>"
                )
                continue

        # Heading (#..######)
        heading_m = _HEADING_RE.match(line)
        if heading_m:
            flush_para()
            close_lists_to(-1)
            lvl = len(heading_m.group(1))
            out.append(f"<h{lvl}>{_inline_html(heading_m.group(2).strip())}</h{lvl}>")
            i += 1
            continue

        # Horizontal rule
        if _is_horizontal_rule(stripped):
            flush_para()
            close_lists_to(-1)
            out.append("<hr>")
            i += 1
            continue

        # Unordered or ordered list item
        ul_m = _UL_RE.match(line)
        ol_m = _OL_RE.match(line) if ul_m is None else None
        if ul_m is not None or ol_m is not None:
            flush_para()
            if ul_m is not None:
                indent = len(ul_m.group(1))
                tag = "ul"
                item_text = ul_m.group(3)
            else:
                assert ol_m is not None
                indent = len(ol_m.group(1))
                tag = "ol"
                item_text = ol_m.group(3)

            close_lists_to(indent, tag)
            if not list_stack or list_stack[-1][0] < indent:
                out.append(f"<{tag}>")
                list_stack.append([indent, tag, False])
            elif list_stack[-1][2]:
                if out and out[-1].startswith("<li>") and not out[-1].endswith("</li>"):
                    out[-1] += "</li>"
                else:
                    out.append("</li>")
                list_stack[-1][2] = False
            out.append(f"<li>{_inline_html(item_text)}")
            list_stack[-1][2] = True
            i += 1
            continue

        close_lists_to(-1)
        para_lines.append(stripped)
        i += 1

    flush_para()
    close_lists_to(-1)
    return "\n".join(out)


def markdown_to_html(md_text: str) -> str:
    """Convert Markdown cleanly to escaped, zero-raw-HTML output in O(N) time."""
    if not isinstance(md_text, str):
        raise TypeError(f"markdown_to_html expects str, got {type(md_text).__name__}")
    return _markdown_to_html_lines(md_text.splitlines())


def _badge_class(rec: str) -> str:
    low = rec.lower()
    if "approve" in low:
        return "ok"
    if "changes" in low or "block" in low or "error" in low or "fail" in low:
        return "bad"
    return "warn"


def _status_badge_class(status: str) -> str:
    low = status.lower()
    if low == "completed":
        return "ok"
    if low in {"failed", "error"}:
        return "bad"
    if low in {"degraded", "skipped"}:
        return "warn"
    return "info"


def _severity_badge_class(severity: str) -> str:
    low = severity.lower()
    if low == "blocker":
        return "bad"
    if low == "should_fix":
        return "warn"
    if low == "subtract":
        return "info"
    return "muted"


def _lifecycle_badge_class(status: str) -> str:
    low = status.lower()
    if low == "new":
        return "info"
    if low == "persisting":
        return "warn"
    if low == "resolved":
        return "ok"
    if low == "suppressed":
        return "muted"
    return "muted"


def _page_shell(title: str, body_html: str, *, css_href: str) -> str:
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(title, quote=True)} · Anvil Review</title>\n"
        f'<link rel="stylesheet" href="{html.escape(css_href, quote=True)}">\n'
        f"</head>\n<body>\n{body_html}\n</body>\n</html>\n"
    )


def _parse_verification_report(
    raw: Mapping[str, Any] | None,
) -> VerificationReport | None:
    if not isinstance(raw, Mapping):
        return None
    try:
        return VerificationReport.from_dict(raw)
    except (KeyError, TypeError, ValueError):
        return None


def _effective_counts(
    round_rec: RoundRecord,
    report: VerificationReport | None,
) -> dict[str, int]:
    s = round_rec.summary
    if report is not None:
        c = report.counts
        dropped_det = int(c.get("dropped_deterministic", len(report.dropped_deterministic)))
        dropped_judge = int(
            c.get(
                "dropped_judge",
                report.dropped_judge_count or len(report.dropped_judge),
            )
        )
        dropped_total = int(c.get("dropped", dropped_det + dropped_judge))
        return {
            "blockers": int(c.get("blockers", s.blockers)),
            "should_fix": int(c.get("should_fix", s.should_fix)),
            "subtract": int(c.get("subtract", s.subtract)),
            "nits": int(c.get("nits", s.nits)),
            "verified": int(c.get("verified", len(report.verified_findings))),
            "suppressed": int(c.get("suppressed", len(report.suppressed_findings))),
            "resolved": int(c.get("resolved", len(report.resolved_findings))),
            "inline_selected": int(c.get("inline_selected", len(report.inline_findings))),
            "dropped_deterministic": dropped_det,
            "dropped_judge": dropped_judge,
            "dropped": dropped_total,
        }
    return {
        "blockers": s.blockers,
        "should_fix": s.should_fix,
        "subtract": s.subtract,
        "nits": s.nits,
        "verified": s.verified,
        "suppressed": s.suppressed,
        "resolved": s.resolved,
        "inline_selected": s.inline_selected,
        "dropped_deterministic": s.dropped_deterministic,
        "dropped_judge": s.dropped_judge,
        "dropped": s.dropped,
    }


def _format_citation(path: str, line_start: int | None, line_end: int | None, side: str) -> str:
    if line_start is None:
        base = path or "(unlocated)"
    elif line_end is not None and line_end != line_start:
        base = f"{path}:{line_start}-{line_end}"
    else:
        base = f"{path}:{line_start}"
    return f"{base} ({side})" if side else base


def _render_finding_card_html(finding: Finding) -> str:
    sev_cls = _severity_badge_class(finding.severity)
    life_cls = _lifecycle_badge_class(finding.status)
    citation = _format_citation(
        finding.path, finding.line_start, finding.line_end, finding.side
    )
    inline_badge = ""
    if finding.status not in {"resolved", "suppressed"}:
        if finding.inline_selected:
            inline_badge = '<span class="pill ok">inline-selected</span>'
        elif finding.inline_eligible:
            inline_badge = '<span class="pill info">inline-eligible</span>'
        else:
            inline_badge = '<span class="pill muted">off-hunk</span>'

    suppression_badge = ""
    if finding.suppression_rule:
        suppression_badge = (
            f'<span class="pill muted">rule: '
            f"{html.escape(finding.suppression_rule, quote=True)}</span>"
        )

    stage_pills = "".join(
        f'<span class="pill">{html.escape(st, quote=True)}</span>'
        for st in finding.source_stages
    )

    contract_ref = _sanitize_contract_ref_inline(finding.contract_ref)
    contract_html = (
        f"<p><strong>Contract ref:</strong> "
        f"<code>{html.escape(contract_ref, quote=True)}</code></p>"
        if contract_ref
        else ""
    )

    fields_html = (
        f'<div class="finding-fields">'
        f"<p><strong>Evidence:</strong> {_inline_html(finding.evidence)}</p>"
        f"<p><strong>Why it matters:</strong> {_inline_html(finding.why_it_matters)}</p>"
        f"<p><strong>Suggested fix:</strong> {_inline_html(finding.suggested_fix)}</p>"
        f"<p><strong>Verification proof:</strong> {_inline_html(finding.verification_proof)}</p>"
        f"{contract_html}"
        f"<p><strong>Fingerprint:</strong> <code>{html.escape(finding.fingerprint or '(none)', quote=True)}</code></p>"
        f"</div>"
    )
    return (
        f'<article class="finding-card sev-{html.escape(finding.severity, quote=True)}">'
        f'<div class="badge-row">'
        f'<span class="badge {sev_cls}">{html.escape(finding.severity, quote=True)}</span>'
        f'<span class="badge {life_cls}">{html.escape(finding.status, quote=True)}</span>'
        f"{inline_badge}{suppression_badge}"
        f'<span class="pill">{html.escape(finding.category, quote=True)}</span>'
        f'<span class="meta"><code>{html.escape(finding.finding_id, quote=True)}</code></span>'
        f"{stage_pills}"
        f"</div>"
        f'<div class="finding-title">{html.escape(finding.title, quote=True)}</div>'
        f'<div class="finding-citation"><code>{html.escape(citation, quote=True)}</code></div>'
        f"{fields_html}"
        f"</article>"
    )


def _render_dropped_list_html(items: list[DroppedFinding], *, empty_text: str) -> str:
    if not items:
        return f'<p class="meta">{html.escape(empty_text, quote=True)}</p>'
    parts: list[str] = []
    for item in items:
        citation = _format_citation(item.path, item.line_start, item.line_end, item.side)
        stages = item.source_stages or ([item.source_stage] if item.source_stage else [])
        meta_bits = [
            f"<code>{html.escape(item.finding_id, quote=True)}</code>" if item.finding_id else "",
            f'<span class="pill muted">{html.escape(item.severity, quote=True)}</span>' if item.severity else "",
            *(f'<span class="pill">{html.escape(s, quote=True)}</span>' for s in stages),
        ]
        meta_html = " ".join(bit for bit in meta_bits if bit)
        title_txt = item.title or "(untitled)"
        reason_txt = item.reason or "unspecified"
        parts.append(
            f'<div class="dropped-item">'
            f'<div class="badge-row">{meta_html} '
            f'<code>{html.escape(citation, quote=True)}</code></div>'
            f"<div><strong>{html.escape(title_txt, quote=True)}</strong> — "
            f"{_inline_html(reason_txt)}</div>"
            f"</div>"
        )
    return "\n".join(parts)


def _render_dropped_audit_html(
    round_rec: RoundRecord,
    report: VerificationReport | None,
    counts: dict[str, int],
) -> str:
    total_dropped = counts["dropped"]
    if report is None:
        notes_items = "".join(
            f"<li>{_inline_html(n)}</li>" for n in round_rec.notes
        )
        notes_block = f"<ul>{notes_items}</ul>" if notes_items else ""
        fallback_msg = (
            f"No verification report recorded (round {round_rec.status})."
            if round_rec.status in {"skipped", "failed"}
            else "Legacy round without structured verification_report; "
            "judge and deterministic drop breakdown is unavailable."
        )
        return (
            f'<details class="audit-details">'
            f"<summary>Dropped on verification ({total_dropped})</summary>"
            f'<p class="meta">{html.escape(fallback_msg, quote=True)}</p>'
            f"{notes_block}"
            f"</details>"
        )

    dj_count = counts["dropped_judge"]
    dd_count = counts["dropped_deterministic"]
    notes_all = [*report.notes]
    for n in round_rec.notes:
        if n not in notes_all:
            notes_all.append(n)
    notes_html = ""
    if notes_all:
        notes_li = "".join(f"<li>{_inline_html(n)}</li>" for n in notes_all)
        notes_html = f"<p><strong>Judge &amp; Verification Notes:</strong></p><ul>{notes_li}</ul>"

    judge_html = _render_dropped_list_html(
        report.dropped_judge,
        empty_text=f"Judge reported {dj_count} dropped claim(s); no structured items recorded."
        if dj_count
        else "No LLM-dropped judge claims.",
    )
    det_html = _render_dropped_list_html(
        report.dropped_deterministic,
        empty_text="No deterministically dropped claims.",
    )
    return (
        f'<details class="audit-details">'
        f"<summary>Dropped on verification ({total_dropped}: {dj_count} judge, "
        f"{dd_count} deterministic)</summary>"
        f"<h4>LLM-Dropped Judge Claims ({dj_count})</h4>"
        f"{judge_html}"
        f"{notes_html}"
        f"<h4>Deterministically Dropped Claims ({dd_count})</h4>"
        f"{det_html}"
        f"</details>"
    )


def _collapse_single_line(text: str, *, max_len: int = 180) -> str:
    collapsed = " ".join(redact_text(text).split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 1].rstrip() + "…"


def _inline_code_text(text: str, *, max_len: int = 180) -> str:
    return _collapse_single_line(text, max_len=max_len).replace("`", "")


def _sanitize_contract_ref_inline(contract_ref: str | None, *, max_len: int = 240) -> str:
    if not isinstance(contract_ref, str):
        return ""
    cleaned = _RAW_CONTROL_RE.sub("", " ".join(redact_text(contract_ref).split())).strip()
    if not cleaned:
        return ""
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def _sanitize_contract_ref_md(contract_ref: str | None, *, max_len: int = 240) -> str:
    cleaned = _sanitize_contract_ref_inline(contract_ref, max_len=max_len)
    if not cleaned:
        return ""
    return cleaned.replace("`", "").replace("<", "").replace(">", "")


def _sanitize_marker_id(case_id: str) -> str:
    # Prevent HTML comment breakout while preserving standard case IDs verbatim.
    cleaned = redact_text(case_id).replace("\r", "").replace("\n", "")
    cleaned = cleaned.replace("<", "").replace(">", "")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned


def _normalize_report_relpath(raw_relpath: str) -> str | None:
    """Validate and normalize a case-relative artifact path, rejecting traversal/schemes."""
    if not isinstance(raw_relpath, str):
        return None
    rel = raw_relpath.strip()
    if (
        not rel
        or _RAW_CONTROL_RE.search(rel)
        or "\\" in rel
        or ":" in rel
        or rel.startswith("/")
    ):
        return None
    parts = rel.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return "/".join(parts)


def _judge_report_relpath(
    round_rec: RoundRecord,
    *,
    case_dir: Path | None = None,
) -> str | None:
    art = round_rec.stages.get("verifier_judge")
    if art is None:
        return None
    rel = _normalize_report_relpath(art.report_relpath)
    if rel is None:
        return None
    if case_dir is not None:
        try:
            target = _resolve_contained_path(case_dir, rel)
        except ValueError:
            return None
        if not target.is_file():
            return None
        rel_posix = target.relative_to(case_dir).as_posix()
        if _normalize_report_relpath(rel_posix) is None or _sanitize_link_url(rel_posix) is None:
            return None
        return rel_posix
    if _sanitize_link_url(rel) is None:
        return None
    return rel


def _is_host_delegated_round(rnd: RoundRecord) -> bool:
    receipt = rnd.sandbox_receipt or {}
    return (
        rnd.execution_mode in {"host", "mixed"}
        or any(art.harness == "host" for art in rnd.stages.values())
        or receipt.get("teardown_status") == "host_attested"
        or bool(receipt.get("host_attested_stages"))
    )


def _extract_charter_gate_info(rnd: RoundRecord) -> dict[str, Any] | None:
    if rnd.status_reason != "charter_gate_stopped":
        return None
    raw_vr = rnd.verification_report
    raw_cg = raw_vr.get("charter_gate") if isinstance(raw_vr, Mapping) else None
    cg = raw_cg if isinstance(raw_cg, Mapping) else {}
    summary_md = str(cg.get("summary_markdown") or "")
    if not summary_md and isinstance(raw_vr, Mapping):
        summary_md = str(raw_vr.get("summary_markdown") or "")
    split_recs = [
        str(x).strip()
        for x in (cg.get("split_recommendations") or [])
        if isinstance(x, str) and x.strip()
    ]
    contract_refs = [
        str(x).strip()
        for x in (cg.get("contract_refs") or [])
        if isinstance(x, str) and x.strip()
    ]
    subsystems = [
        str(x).strip()
        for x in (cg.get("subsystems_touched") or [])
        if isinstance(x, str) and x.strip()
    ]
    return {
        "summary_markdown": summary_md.strip(),
        "split_recommendations": split_recs,
        "contract_refs": contract_refs,
        "subsystems_touched": subsystems,
        "scope_aligned": cg.get("scope_aligned"),
        "bundled_unrelated_work": cg.get("bundled_unrelated_work"),
    }


def _escape_markdown_html(text: str) -> str:
    """Escape angle brackets so untrusted text in Markdown cannot inject raw HTML."""
    return text.replace("<", "&lt;").replace(">", "&gt;")


def _extract_security_audit(rnd: RoundRecord) -> dict[str, Any] | None:
    raw = rnd.diff_summary.get("security_audit") if isinstance(rnd.diff_summary, Mapping) else None
    if not isinstance(raw, Mapping):
        return None
    raw_count = raw.get("neutralized_markers_count", 0)
    neutralized = (
        int(raw_count)
        if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count >= 0
        else 0
    )
    return {
        "base_sha_policy_isolated": bool(raw.get("base_sha_policy_isolated", True)),
        "pr_body_blind_code_isolated": bool(raw.get("pr_body_blind_code_isolated", True)),
        "repo_activity_fenced": bool(raw.get("repo_activity_fenced", False)),
        "neutralized_markers_count": neutralized,
    }


def _format_security_audit_text(audit: Mapping[str, Any]) -> str:
    base_iso = "yes" if audit.get("base_sha_policy_isolated") else "no"
    blind_iso = "yes" if audit.get("pr_body_blind_code_isolated") else "no"
    fenced = "yes" if audit.get("repo_activity_fenced") else "no"
    neutralized = int(audit.get("neutralized_markers_count", 0))
    return (
        f"base_sha policy isolated (`{base_iso}`) · "
        f"blind code stages (`pr_body` excluded: `{blind_iso}`) · "
        f"repo activity fenced (`{fenced}`) · "
        f"neutralized markers: `{neutralized}`"
    )


def _extract_verification_plan_info(rnd: RoundRecord) -> dict[str, Any] | None:
    raw_vr = rnd.verification_report
    raw_vp = raw_vr.get("verification_plan") if isinstance(raw_vr, Mapping) else None
    if not isinstance(raw_vp, Mapping):
        return None

    def _str_list(key: str) -> list[str]:
        val = raw_vp.get(key)
        if not isinstance(val, list):
            return []
        return [str(x).strip() for x in val if isinstance(x, str) and x.strip()]

    return {
        "summary": str(raw_vp.get("summary") or "").strip(),
        "ab_configurations": _str_list("ab_configurations"),
        "repo_commands": _str_list("repo_commands"),
        "observability_metrics": _str_list("observability_metrics"),
        "referenced_files": _str_list("referenced_files"),
        "stop_criteria": _str_list("stop_criteria"),
    }


def _render_verification_plan_html(vp: Mapping[str, Any]) -> str:
    parts = [
        '<section class="finding-section">',
        "<h3>Post-Approve Verification Plan</h3>",
        '<div class="card">',
    ]
    summary = str(vp.get("summary") or "").strip()
    if summary:
        parts.append(markdown_to_html(summary))
    sections = (
        ("ab_configurations", "A/B Configurations", False),
        ("repo_commands", "Repository Commands", True),
        ("observability_metrics", "Observability Metrics", True),
        ("referenced_files", "Verified Referenced Files", True),
        ("stop_criteria", "Stop / Do-Not-Run Criteria", False),
    )
    for key, heading, is_code in sections:
        items = vp.get(key) or []
        if not items:
            continue
        li_items = "".join(
            f"<li><code>{html.escape(str(item), quote=True)}</code></li>"
            if is_code
            else f"<li>{_inline_html(str(item))}</li>"
            for item in items
        )
        parts.append(f"<p><strong>{html.escape(heading, quote=True)}:</strong></p><ul>{li_items}</ul>")
    parts.append("</div></section>")
    return "".join(parts)


def _render_verification_plan_md_lines(vp: Mapping[str, Any], *, compact: bool = False) -> list[str]:
    out = ["", "### Post-Approve Verification Plan"]
    summary = str(vp.get("summary") or "").strip()
    if summary:
        if compact:
            out.append(_escape_markdown_html(_collapse_single_line(summary, max_len=280)))
        else:
            out.extend([_escape_markdown_html(summary), ""])
    limit = 5 if compact else None
    sections = (
        ("ab_configurations", "A/B Configurations", False),
        ("repo_commands", "Repository Commands", True),
        ("observability_metrics", "Observability Metrics", True),
        ("referenced_files", "Verified Referenced Files", True),
        ("stop_criteria", "Stop / Do-Not-Run Criteria", False),
    )
    for key, heading, is_code in sections:
        items = list(vp.get(key) or [])
        if limit is not None:
            items = items[:limit]
        if not items:
            continue
        out.append(f"- **{heading}:**")
        for item in items:
            if is_code:
                out.append(f"  - `{_inline_code_text(str(item), max_len=160)}`")
            else:
                out.append(
                    f"  - {_escape_markdown_html(_collapse_single_line(str(item), max_len=240))}"
                )
    return out


def _render_charter_gate_banner_html(charter_info: Mapping[str, Any]) -> str:
    parts = [
        '<div class="banner info">',
        "<strong>Charter &amp; Scope Gate stopped review before Stage 1/2/3</strong> "
        "(recommendation: <code>Comment</code>, status_reason: <code>charter_gate_stopped</code>).",
    ]
    summary_md = str(charter_info.get("summary_markdown") or "").strip()
    if summary_md:
        parts.append(markdown_to_html(summary_md))
    subsystems = charter_info.get("subsystems_touched") or []
    if subsystems:
        sub_html = ", ".join(
            f"<code>{html.escape(str(s), quote=True)}</code>" for s in subsystems
        )
        parts.append(f"<p><strong>Subsystems touched:</strong> {sub_html}</p>")
    split_recs = charter_info.get("split_recommendations") or []
    if split_recs:
        rec_items = "".join(
            f"<li>{_inline_html(str(item))}</li>" for item in split_recs
        )
        parts.append(f"<p><strong>Split recommendations:</strong></p><ul>{rec_items}</ul>")
    contract_refs = charter_info.get("contract_refs") or []
    if contract_refs:
        ref_items = "".join(
            f"<li><code>{html.escape(str(ref), quote=True)}</code></li>"
            for ref in contract_refs
        )
        parts.append(
            f"<p><strong>Verified base-SHA contract refs:</strong></p><ul>{ref_items}</ul>"
        )
    parts.append("</div>")
    return "".join(parts)


def format_pr_comment(
    case: CaseRecord,
    round_rec: RoundRecord | None = None,
    judge_md: str = "",
    *,
    latest_round: RoundRecord | None = None,
    public_base_url: str | None = None,
    case_dir: str | Path | None = None,
) -> str:
    """Format a compact, living PR comment with optional absolute Case File links."""
    del judge_md  # Never dump raw stage/judge transcripts into PR comments.
    redacted_case = CaseRecord.from_dict(redact_data(case.to_dict()))
    target_round = latest_round if latest_round is not None else round_rec
    if target_round is not None:
        target_round = RoundRecord.from_dict(redact_data(target_round.to_dict()))
    elif redacted_case.rounds:
        target_round = redacted_case.rounds[-1]

    marker_id = _sanitize_marker_id(redacted_case.case_id)
    marker = f"<!-- anvil-review:case={marker_id} -->"
    base_url = _sanitize_public_base_url(public_base_url)
    safe_case_segment = redacted_case.case_id.strip()
    valid_case_url_id = bool(safe_case_segment) and safe_case_segment not in {".", ".."}
    encoded_case = urllib.parse.quote(redacted_case.case_id, safe="")
    display_case_id = _inline_code_text(redacted_case.case_id)
    root_path = Path(case_dir).resolve() if case_dir is not None else None

    if target_round is None:
        lines = [
            marker,
            "## Anvil Review",
            "",
            f"- **Case:** `{display_case_id}` · No completed rounds.",
        ]
        if base_url is not None and valid_case_url_id:
            case_url = f"{base_url}/cases/{encoded_case}/case.html"
            lines.append(f"- **Case File:** [Open Case File]({case_url})")
        return "\n".join(lines) + "\n"

    report = _parse_verification_report(target_round.verification_report)
    counts = _effective_counts(target_round, report)
    rec = _inline_code_text(
        report.recommendation if report is not None else target_round.summary.recommendation
    )
    status = _inline_code_text(target_round.status)
    tier = _inline_code_text(target_round.resolved_tier)
    harness = _inline_code_text(target_round.harness)
    head_short = _inline_code_text(target_round.head_sha[:12])
    base_short = _inline_code_text(target_round.base_sha[:12])

    lines = [
        marker,
        f"## Anvil Review — Round {target_round.round_number}",
        "",
        f"- **Verdict:** `{rec}` · **Status:** `{status}` · **Tier:** `{tier}` · "
        f"**Head:** `{head_short}` · **Base:** `{base_short}` · "
        f"**Harness:** `{harness}`",
        f"- **Blockers:** {counts['blockers']} · **Should Fix:** {counts['should_fix']} · "
        f"**Subtract / Simplify:** {counts['subtract']} · **Nits:** {counts['nits']} · "
        f"**Suppressed:** {counts['suppressed']} · **Resolved:** {counts['resolved']} · "
        f"**Dropped on verification:** {counts['dropped']} "
        f"(judge: {counts['dropped_judge']}, deterministic: {counts['dropped_deterministic']})",
    ]

    if _is_host_delegated_round(target_round):
        lines.append(
            "- **Execution notice:** Host-delegated review (operator-attested) "
            f"(`execution_mode={_inline_code_text(target_round.execution_mode)}`)"
        )

    security_audit = _extract_security_audit(target_round)
    if security_audit is not None:
        lines.append(
            f"- **Untrusted-Content Audit:** {_format_security_audit_text(security_audit)}"
        )

    pr_cost_summary = (
        target_round.cost_summary
        if isinstance(target_round.cost_summary, Mapping)
        else {}
    )
    pr_cost_val = target_round.cost_usd
    pr_cost_cap = pr_cost_summary.get("max_cost_usd")
    if pr_cost_val is not None or pr_cost_cap is not None:
        cap_part = (
            f" (cap `{format_cost_usd(pr_cost_cap)}`"
            f"{' · EXCEEDED' if pr_cost_summary.get('cap_exceeded') else ''})"
            if pr_cost_cap is not None
            else ""
        )
        lines.append(f"- **Review Cost:** `{format_cost_usd(pr_cost_val)}`{cap_part}")

    charter_info = _extract_charter_gate_info(target_round)
    if charter_info is not None:
        lines.append(
            "- **Charter & Scope Gate:** Stopped before Stage 1/2/3 "
            "(`charter_gate_stopped`) · **Recommendation:** `Comment`"
        )
    elif target_round.status in {"skipped", "degraded", "failed"} or target_round.status_reason:
        reason = _collapse_single_line(
            target_round.status_reason or f"Round ended with status={status}", max_len=200
        )
        lines.append(f"- **Round notice ({status}):** {reason}")

    if base_url is not None and valid_case_url_id:
        case_url = f"{base_url}/cases/{encoded_case}/case.html"
        judge_rel = _judge_report_relpath(target_round, case_dir=root_path)
        if judge_rel is not None and target_round.status not in {"skipped", "failed"}:
            encoded_rel = "/".join(
                urllib.parse.quote(part, safe="") for part in judge_rel.split("/")
            )
            judge_url = f"{base_url}/cases/{encoded_case}/{encoded_rel}"
            lines.append(
                f"- **Reports:** [Open Case File]({case_url}) · "
                f"[Latest Judge Report]({judge_url})"
            )
        else:
            lines.append(f"- **Reports:** [Open Case File]({case_url})")
    else:
        lines.append(
            f"- **Case File:** `{display_case_id}` (Round {target_round.round_number})"
        )

    # Up to 5 concise key-takeaway bullets from top verified findings.
    if charter_info is not None:
        lines.extend(["", "### Charter & Scope Gate"])
        if charter_info["summary_markdown"]:
            lines.append(
                _escape_markdown_html(
                    _collapse_single_line(charter_info["summary_markdown"], max_len=280)
                )
            )
        if charter_info["subsystems_touched"]:
            subs = ", ".join(
                f"`{_inline_code_text(s, max_len=60)}`"
                for s in charter_info["subsystems_touched"][:8]
            )
            lines.append(f"- **Subsystems touched:** {subs}")
        if charter_info["split_recommendations"]:
            lines.append("- **Split recommendations:**")
            for item in charter_info["split_recommendations"][:5]:
                lines.append(
                    f"  - {_escape_markdown_html(_collapse_single_line(item, max_len=160))}"
                )
        if charter_info["contract_refs"]:
            refs = ", ".join(
                f"`{_inline_code_text(ref, max_len=120)}`"
                for ref in charter_info["contract_refs"][:8]
            )
            lines.append(f"- **Verified base-SHA contract refs:** {refs}")
    elif report is not None and report.verified_findings:
        ordered_findings = sorted(
            report.verified_findings,
            key=lambda f: (
                -SEVERITY_RANK.get(f.severity, -1),
                f.path,
                f.line_start,
                f.finding_id,
            ),
        )[:5]
        lines.extend(["", "### Key Takeaways"])
        for f in ordered_findings:
            span = (
                f"{f.line_start}"
                if f.line_start == f.line_end
                else f"{f.line_start}-{f.line_end}"
            )
            sev_s = _inline_code_text(f.severity)
            st_s = _inline_code_text(f.status)
            path_s = _inline_code_text(f.path)
            title_s = _collapse_single_line(f.title, max_len=100)
            why_s = _collapse_single_line(f.why_it_matters, max_len=120)
            detail = f"{title_s} — {why_s}" if why_s else title_s
            contract_s = _sanitize_contract_ref_md(f.contract_ref)
            contract_suffix = f" (contract: `{contract_s}`)" if contract_s else ""
            lines.append(
                f"- **[`{sev_s}` · `{st_s}`] `{path_s}:{span}`:** {detail}{contract_suffix}"
            )
    elif report is not None and report.summary_markdown.strip():
        lines.extend(
            ["", "### Summary", _collapse_single_line(report.summary_markdown, max_len=280)]
        )

    vp_info = _extract_verification_plan_info(target_round)
    if vp_info is not None:
        lines.extend(_render_verification_plan_md_lines(vp_info, compact=True))

    return "\n".join(lines) + "\n"


def _render_round_md_lines(
    rnd: RoundRecord,
    report: VerificationReport | None,
    counts: dict[str, int],
    stage_links: list[str],
) -> list[str]:
    rec = report.recommendation if report is not None else rnd.summary.recommendation
    out = [
        f"## Round {rnd.round_number} (`{rnd.head_sha[:12]}`)",
        "",
        f"- **Recommendation:** {rec}",
        f"- **Status:** `{rnd.status}` · **Tier:** `{rnd.resolved_tier}` (requested `{rnd.review_tier}`) · "
        f"**Sandbox:** `{rnd.sandbox_backend}`",
    ]
    if _is_host_delegated_round(rnd):
        out.append(
            "> **Host-delegated review (operator-attested):** "
            f"execution_mode=`{rnd.execution_mode}`"
        )
        out.append("")
    if rnd.status_reason:
        out.append(f"- **Status reason:** {rnd.status_reason}")
    if rnd.sandbox_receipt:
        custody = bool(rnd.sandbox_receipt.get("custody_verified", False))
        teardown = str(rnd.sandbox_receipt.get("teardown_status", "unknown"))
        out.append(f"- **Sandbox receipt:** custody_verified={custody}, teardown_status={teardown}")
    if rnd.policy_warnings:
        out.append(f"- **Policy warnings:** {'; '.join(rnd.policy_warnings)}")
    security_audit = _extract_security_audit(rnd)
    if security_audit is not None:
        out.append(f"- **Untrusted-Content Audit:** {_format_security_audit_text(security_audit)}")
    if isinstance(rnd.diff_summary, Mapping) and (
        "adjudicator_independent" in rnd.diff_summary
        or "convergence_guard_active" in rnd.diff_summary
    ):
        adj_val = "independent" if rnd.diff_summary.get("adjudicator_independent") else "same-model"
        cg_val = "active" if rnd.diff_summary.get("convergence_guard_active") else "inactive"
        out.append(f"- **Adjudication:** `{adj_val}` · **Convergence Guard:** `{cg_val}`")
    md_cost_summary = rnd.cost_summary if isinstance(rnd.cost_summary, Mapping) else {}
    md_cost_cap = md_cost_summary.get("max_cost_usd")
    if rnd.cost_usd is not None or md_cost_cap is not None:
        cap_part = (
            f" / cap `{format_cost_usd(md_cost_cap)}`"
            f"{' (EXCEEDED)' if md_cost_summary.get('cap_exceeded') else ''}"
            if md_cost_cap is not None
            else ""
        )
        out.append(f"- **Cost:** `{format_cost_usd(rnd.cost_usd)}`{cap_part}")
    out.append(
        f"- **Counts:** blockers={counts['blockers']}, should_fix={counts['should_fix']}, "
        f"subtract={counts['subtract']}, nits={counts['nits']}, verified={counts['verified']}, "
        f"suppressed={counts['suppressed']}, resolved={counts['resolved']}, "
        f"dropped={counts['dropped']} "
        f"(judge={counts['dropped_judge']}, deterministic={counts['dropped_deterministic']})"
    )
    out.append("")

    charter_info = _extract_charter_gate_info(rnd)
    if charter_info is not None:
        out.extend(
            [
                "> **Charter & Scope Gate (stopped early):** "
                "Recommendation=`Comment` · Status=`"
                + rnd.status
                + "` (`charter_gate_stopped`)",
                "",
                "### Charter & Scope Gate",
            ]
        )
        if charter_info["summary_markdown"]:
            out.extend([_escape_markdown_html(charter_info["summary_markdown"]), ""])
        if charter_info["subsystems_touched"]:
            subs = ", ".join(
                f"`{_inline_code_text(s, max_len=80)}`"
                for s in charter_info["subsystems_touched"]
            )
            out.append(f"- **Subsystems touched:** {subs}")
        if charter_info["split_recommendations"]:
            out.append("- **Split recommendations:**")
            for item in charter_info["split_recommendations"]:
                out.append(
                    f"  - {_escape_markdown_html(_collapse_single_line(item, max_len=240))}"
                )
        if charter_info["contract_refs"]:
            refs = ", ".join(
                f"`{_inline_code_text(ref, max_len=160)}`"
                for ref in charter_info["contract_refs"]
            )
            out.append(f"- **Verified base-SHA contract refs:** {refs}")
        out.append("")

    if report is not None:
        if report.summary_markdown.strip() and charter_info is None:
            out.extend([report.summary_markdown.strip(), ""])
        out.append("### Verified Findings")
        if not report.verified_findings:
            out.append("None.")
        else:
            for f in report.verified_findings:
                cit = _format_citation(f.path, f.line_start, f.line_end, f.side)
                stages = ", ".join(f.source_stages) if f.source_stages else "none"
                out.append(
                    f"- **[{f.severity} / {f.status}] `{cit}`** {f.title} "
                    f"(id=`{f.finding_id}`, fp=`{f.fingerprint}`, stages={stages})"
                )
                out.append(f"  - Evidence: {f.evidence}")
                out.append(f"  - Why it matters: {f.why_it_matters}")
                out.append(f"  - Suggested fix: {f.suggested_fix}")
                out.append(f"  - Verification proof: {f.verification_proof}")
                contract_s = _sanitize_contract_ref_md(f.contract_ref)
                if contract_s:
                    out.append(f"  - Contract ref: `{contract_s}`")
        out.append("")

        if report.suppressed_findings:
            out.append("### Suppressed Findings")
            for f in report.suppressed_findings:
                cit = _format_citation(f.path, f.line_start, f.line_end, f.side)
                out.append(f"- `[suppressed]` `{cit}` {f.title} (rule={f.suppression_rule or 'policy'})")
            out.append("")

        if report.resolved_findings:
            out.append("### Resolved Findings")
            for f in report.resolved_findings:
                cit = _format_citation(f.path, f.line_start, f.line_end, f.side)
                out.append(f"- `[resolved]` `{cit}` {f.title}")
            out.append("")

        out.append(
            f"### Dropped on verification "
            f"(judge={counts['dropped_judge']}, deterministic={counts['dropped_deterministic']})"
        )
        if not report.dropped_judge and not report.dropped_deterministic:
            out.append("None.")
        else:
            for item in report.dropped_judge:
                cit = _format_citation(item.path, item.line_start, item.line_end, item.side)
                out.append(f"- [judge] `{cit}` {item.title or '(untitled)'} — {item.reason}")
            for item in report.dropped_deterministic:
                cit = _format_citation(item.path, item.line_start, item.line_end, item.side)
                out.append(f"- [deterministic] `{cit}` {item.title or '(untitled)'} — {item.reason}")
        out.append("")

    if stage_links:
        out.append("### Stage Reports")
        out.extend(stage_links)
        out.append("")
    vp_info = _extract_verification_plan_info(rnd)
    if vp_info is not None:
        out.extend(_render_verification_plan_md_lines(vp_info, compact=False))
        out.append("")
    return out


def render_case_bundle(
    case_dir: str | Path,
    case: CaseRecord,
    *,
    public_base_url: str | None = None,
    export_dir: Path | None = None,
) -> dict[str, str]:
    """Render static HTML/CSS/Markdown Case File, stage pages, and ``pr-comment.md``."""
    root = Path(case_dir).resolve()
    output_root = export_dir.resolve() if export_dir is not None else root
    redacted_case = CaseRecord.from_dict(redact_data(case.to_dict()))

    with case_lock(root):
        style_path = _resolve_contained_path(output_root, "assets/style.css")
        _atomic_write_text(style_path, _CSS)

        rounds_html: list[str] = []
        case_md_lines = [
            f"# Anvil Review Case File: {redacted_case.title}",
            "",
            f"- **Case ID:** `{redacted_case.case_id}`",
            f"- **Repository:** `{redacted_case.repo}`",
            f"- **Base ref:** `{redacted_case.base_ref}`",
            f"- **Created:** `{redacted_case.created_at}`",
            "",
        ]

        latest_judge_md = ""
        for rnd in redacted_case.rounds:
            report = _parse_verification_report(rnd.verification_report)
            counts = _effective_counts(rnd, report)
            rec = report.recommendation if report is not None else rnd.summary.recommendation
            rec_cls = _badge_class(rec)
            status_cls = _status_badge_class(rnd.status)

            rows_html: list[str] = []
            stage_md_links: list[str] = []

            ordered = [st for st in STAGE_ORDER if st in rnd.stages] + [
                st for st in rnd.stages if st not in STAGE_ORDER
            ]
            for st in ordered:
                art = rnd.stages[st]
                safe_stage = _validate_stage_name(st)
                md_body = ""
                source_exists = False
                source_rel = ""
                norm_rel = _normalize_report_relpath(art.report_relpath)
                if export_dir is not None and art.report_relpath:
                    expected = f"rounds/round-{rnd.round_number:02d}/{safe_stage}.md"
                    if art.report_relpath != expected or (root / expected).resolve() != root / expected:
                        raise ValueError("Cannot publish a noncanonical or symlinked stage report.")
                if norm_rel is not None:
                    try:
                        src_md_path = _resolve_contained_path(root, norm_rel)
                    except ValueError:
                        src_md_path = None
                    if src_md_path is not None and src_md_path.is_file():
                        md_body = redact_text(src_md_path.read_text(encoding="utf-8"))
                        if export_dir is not None:
                            _atomic_write_text(_resolve_contained_path(output_root, norm_rel), md_body)
                        rel_parts = src_md_path.relative_to(root).parts
                        rel_posix = "/".join(rel_parts)
                        if (
                            _normalize_report_relpath(rel_posix) is not None
                            and _sanitize_link_url(rel_posix) is not None
                        ):
                            source_exists = True
                            source_rel = "/".join(
                                urllib.parse.quote(p, safe="") for p in rel_parts
                            )
                if st == "verifier_judge":
                    latest_judge_md = md_body

                stage_slug = f"round-{rnd.round_number:02d}-{safe_stage}"
                stage_md_rel = f"reports/{stage_slug}.md"
                stage_html_rel = f"reports/{stage_slug}.html"
                _atomic_write_text(
                    _resolve_contained_path(output_root, stage_md_rel),
                    md_body if md_body else "*(Report artifact unavailable.)*\n",
                )

                stage_title = _STAGE_TITLES.get(st, st)
                eff_model = art.resolved_model or art.model
                model_meta_html = (
                    f' · Model <code>{html.escape(eff_model, quote=True)}</code>'
                    if eff_model
                    else ""
                )
                effort_meta_html = (
                    f' · Effort <code>{html.escape(art.effort, quote=True)}</code>'
                    if art.effort
                    else ""
                )
                page_body = (
                    '<p><a href="../case.html">&larr; Back to Case File</a></p>\n'
                    f'<div class="card"><h1>{html.escape(stage_title, quote=True)}</h1>\n'
                    f'<p class="meta">Round {rnd.round_number} · Head '
                    f'<code>{html.escape(rnd.head_sha[:12], quote=True)}</code> · Harness '
                    f'<code>{html.escape(art.harness, quote=True)}</code>'
                    f"{model_meta_html}{effort_meta_html} · Exit {art.exit_code} · "
                    f"{art.duration_s:.2f}s</p></div>\n"
                    f'<div class="card">{markdown_to_html(md_body)}</div>'
                )
                _atomic_write_text(
                    _resolve_contained_path(output_root, stage_html_rel),
                    _page_shell(
                        f"Round {rnd.round_number} {stage_title}",
                        page_body,
                        css_href="../assets/style.css",
                    ),
                )

                status_txt = "OK" if art.exit_code == 0 else f"ERR ({art.exit_code})"
                link_parts = [
                    f'<a href="{html.escape(stage_html_rel, quote=True)}">HTML</a>',
                    f'<a href="{html.escape(stage_md_rel, quote=True)}">MD</a>',
                ]
                md_link_parts = [
                    f"[HTML]({stage_html_rel})",
                    f"[MD]({stage_md_rel})",
                ]
                if source_exists and source_rel:
                    link_parts.append(
                        f'<a href="{html.escape(source_rel, quote=True)}">Raw</a>'
                    )
                    md_link_parts.append(f"[Raw]({source_rel})")

                model_cell_html = (
                    f'<code>{html.escape(eff_model, quote=True)}</code>'
                    + (
                        f' <span class="meta">({html.escape(art.effort, quote=True)})</span>'
                        if art.effort
                        else ""
                    )
                    if eff_model
                    else (
                        f'<span class="meta">effort={html.escape(art.effort, quote=True)}</span>'
                        if art.effort
                        else "—"
                    )
                )
                md_model_parts = [f"`{art.harness}`"]
                if eff_model:
                    md_model_parts.append(f"`{eff_model}`")
                if art.effort:
                    md_model_parts.append(f"effort=`{art.effort}`")
                stage_cost_val = art.telemetry.cost_usd if art.telemetry is not None else None
                stage_cost_src = art.telemetry.cost_source if art.telemetry is not None else None
                stage_cost_html = (
                    f'{html.escape(format_cost_usd(stage_cost_val), quote=True)}'
                    + (
                        f' <span class="meta">({html.escape(stage_cost_src, quote=True)})</span>'
                        if stage_cost_src
                        else ""
                    )
                    if stage_cost_val is not None
                    else "—"
                )
                md_model_parts.append(f"{art.duration_s:.2f}s")
                if stage_cost_val is not None:
                    src_tag = f" {stage_cost_src}" if stage_cost_src else ""
                    md_model_parts.append(f"{format_cost_usd(stage_cost_val)}{src_tag}")

                rows_html.append(
                    f"<tr><td>{html.escape(stage_title, quote=True)}</td>"
                    f"<td><code>{html.escape(art.harness, quote=True)}</code></td>"
                    f"<td>{model_cell_html}</td>"
                    f"<td>{html.escape(status_txt, quote=True)}</td>"
                    f"<td>{art.duration_s:.2f}s</td>"
                    f"<td>{stage_cost_html}</td>"
                    f"<td>{' · '.join(link_parts)}</td></tr>"
                )
                stage_md_links.append(
                    f"- **{stage_title}** ({', '.join(md_model_parts)}): "
                    f"{' · '.join(md_link_parts)}"
                )

            case_md_lines.extend(_render_round_md_lines(rnd, report, counts, stage_md_links))

            # Round metadata, sandbox receipt, policy warnings, findings & dropped audit
            receipt = rnd.sandbox_receipt or {}
            is_host_delegated = _is_host_delegated_round(rnd)
            custody_val = receipt.get("custody_verified")
            teardown_val = str(receipt.get("teardown_status", "not_applicable"))
            if is_host_delegated and custody_val is False:
                custody_txt = "host-attested (unverified)"
                custody_cls = "warn"
            else:
                custody_txt = (
                    "verified" if custody_val is True else ("unverified" if custody_val is False else "n/a")
                )
                custody_cls = "ok" if custody_val is True else ("bad" if custody_val is False else "muted")

            host_banner_html = ""
            if is_host_delegated:
                attested_stages = receipt.get("host_attested_stages")
                if isinstance(attested_stages, list) and attested_stages:
                    stages_txt = ", ".join(str(s) for s in attested_stages)
                    stages_suffix = f"; host stages: <code>{html.escape(stages_txt, quote=True)}</code>"
                else:
                    stages_suffix = ""
                host_banner_html = (
                    '<div class="banner info">'
                    "<strong>Host-delegated review (operator-attested):</strong> "
                    f"execution_mode=<code>{html.escape(rnd.execution_mode, quote=True)}</code>"
                    f"{stages_suffix}."
                    "</div>"
                )

            charter_info = _extract_charter_gate_info(rnd)
            charter_banner_html = (
                _render_charter_gate_banner_html(charter_info)
                if charter_info is not None
                else ""
            )

            banner_html = ""
            custody_failure = (not is_host_delegated) and custody_val is False
            if (
                rnd.status in {"degraded", "failed", "skipped"}
                or (rnd.status_reason and charter_info is None)
                or custody_failure
            ):
                banner_cls = (
                    "bad"
                    if (rnd.status == "failed" or custody_failure)
                    else ("warn" if rnd.status == "degraded" else "info")
                )
                reason_msg = (
                    "Sandbox custody verification failed."
                    if (custody_failure and charter_info is not None)
                    else (rnd.status_reason or f"Round status: {rnd.status}")
                )
                banner_html = (
                    f'<div class="banner {banner_cls}">'
                    f"<strong>Round {html.escape(rnd.status.upper(), quote=True)}:</strong> "
                    f"{_inline_html(reason_msg)}"
                    f"</div>"
                )

            warnings_html = ""
            if rnd.policy_warnings:
                warn_items = "".join(
                    f"<li>{_inline_html(w)}</li>" for w in rnd.policy_warnings
                )
                warnings_html = (
                    '<div class="banner warn"><strong>Policy Warnings:</strong>'
                    f"<ul>{warn_items}</ul></div>"
                )

            counts_html = (
                '<div class="counts-bar">'
                f"<span><strong>Blockers:</strong> {counts['blockers']}</span>"
                f"<span><strong>Should Fix:</strong> {counts['should_fix']}</span>"
                f"<span><strong>Subtract:</strong> {counts['subtract']}</span>"
                f"<span><strong>Nits:</strong> {counts['nits']}</span>"
                f"<span><strong>Verified:</strong> {counts['verified']}</span>"
                f"<span><strong>Suppressed:</strong> {counts['suppressed']}</span>"
                f"<span><strong>Resolved:</strong> {counts['resolved']}</span>"
                f"<span><strong>Inline:</strong> {counts['inline_selected']}</span>"
                f"<span><strong>Dropped:</strong> {counts['dropped']}</span>"
                "</div>"
            )

            findings_html = ""
            if report is not None:
                summary_block = (
                    f'<div class="card">{markdown_to_html(report.summary_markdown)}</div>'
                    if report.summary_markdown.strip() and charter_info is None
                    else ""
                )
                verified_cards = (
                    "\n".join(_render_finding_card_html(f) for f in report.verified_findings)
                    if report.verified_findings
                    else '<p class="meta">No verified findings in this round.</p>'
                )
                suppressed_cards = (
                    "\n".join(_render_finding_card_html(f) for f in report.suppressed_findings)
                    if report.suppressed_findings
                    else '<p class="meta">No suppressed findings.</p>'
                )
                resolved_cards = (
                    "\n".join(_render_finding_card_html(f) for f in report.resolved_findings)
                    if report.resolved_findings
                    else '<p class="meta">No resolved findings from prior rounds.</p>'
                )
                findings_html = (
                    f"{summary_block}"
                    f'<section class="finding-section">'
                    f"<h3>Verified Findings ({len(report.verified_findings)})</h3>"
                    f"{verified_cards}</section>"
                    f'<section class="finding-section">'
                    f"<h3>Suppressed Findings ({len(report.suppressed_findings)})</h3>"
                    f"{suppressed_cards}</section>"
                    f'<section class="finding-section">'
                    f"<h3>Resolved Findings ({len(report.resolved_findings)})</h3>"
                    f"{resolved_cards}</section>"
                )

            dropped_html = _render_dropped_audit_html(rnd, report, counts)
            vp_info = _extract_verification_plan_info(rnd)
            vp_html = _render_verification_plan_html(vp_info) if vp_info is not None else ""
            security_audit = _extract_security_audit(rnd)
            audit_badge_html = ""
            audit_line_html = ""
            if security_audit is not None:
                neut_count = int(security_audit["neutralized_markers_count"])
                audit_cls = "warn" if neut_count > 0 else "ok"
                audit_badge_html = (
                    f'<span class="badge {audit_cls}">'
                    f"audit: base_sha+blind · neutralized={neut_count}</span>"
                )
                audit_line_html = (
                    '<div class="banner info">'
                    "<strong>Untrusted-Content Audit:</strong> "
                    f"base-SHA policy isolated (<code>{'yes' if security_audit['base_sha_policy_isolated'] else 'no'}</code>) · "
                    f"blind code stages / <code>pr_body</code> excluded (<code>{'yes' if security_audit['pr_body_blind_code_isolated'] else 'no'}</code>) · "
                    f"repo activity fenced (<code>{'yes' if security_audit['repo_activity_fenced'] else 'no'}</code>) · "
                    f"neutralized markers: <code>{neut_count}</code>"
                    "</div>"
                )
            stages_table = (
                '<div class="table-scroll" role="region" aria-label="Review stages" tabindex="0">'
                "<table><thead><tr><th>Stage</th><th>Harness</th><th>Model</th><th>Status</th>"
                "<th>Duration</th><th>Cost</th><th>Report</th></tr></thead>"
                f"<tbody>{''.join(rows_html)}</tbody></table></div>"
                if rows_html
                else '<p class="meta">No stages executed in this round.</p>'
            )

            cost_badge_html = ""
            rnd_cost_summary = rnd.cost_summary if isinstance(rnd.cost_summary, Mapping) else {}
            rnd_cost_cap = rnd_cost_summary.get("max_cost_usd")
            if rnd.cost_usd is not None or rnd_cost_cap is not None:
                cap_exceeded = bool(rnd_cost_summary.get("cap_exceeded"))
                cost_cls = "bad" if cap_exceeded else "muted"
                cap_txt = (
                    f" / {format_cost_usd(rnd_cost_cap)}"
                    + (" EXCEEDED" if cap_exceeded else "")
                    if rnd_cost_cap is not None
                    else ""
                )
                cost_badge_html = (
                    f'<span class="badge {cost_cls}">'
                    f"cost: {html.escape(format_cost_usd(rnd.cost_usd) + cap_txt, quote=True)}"
                    f"</span>"
                )

            rounds_html.append(
                f'<div class="card">'
                f'<div class="round-header">'
                f"<h2>Round {rnd.round_number}</h2>"
                f'<span class="badge {rec_cls}">{html.escape(rec, quote=True)}</span>'
                f'<span class="badge {status_cls}">status: {html.escape(rnd.status, quote=True)}</span>'
                f'<span class="badge info">tier: {html.escape(rnd.resolved_tier, quote=True)}</span>'
                f'<span class="badge muted">sandbox: {html.escape(rnd.sandbox_backend, quote=True)}</span>'
                f'<span class="badge {custody_cls}">custody: {html.escape(custody_txt, quote=True)}</span>'
                f'<span class="badge muted">teardown: {html.escape(teardown_val, quote=True)}</span>'
                + (
                    (
                        f'<span class="badge {"ok" if rnd.diff_summary.get("adjudicator_independent") else "warn"}">'
                        f'adjudicator: {"independent" if rnd.diff_summary.get("adjudicator_independent") else "same-model"}'
                        f"</span>"
                    )
                    if isinstance(rnd.diff_summary, Mapping)
                    and "adjudicator_independent" in rnd.diff_summary
                    else ""
                )
                + f"{audit_badge_html}{cost_badge_html}"
                f"</div>"
                f'<p class="meta">Head <code>{html.escape(rnd.head_sha[:12], quote=True)}</code> · '
                f'Base <code>{html.escape(rnd.base_sha[:12], quote=True)}</code> · '
                f'Harness <code>{html.escape(rnd.harness, quote=True)}</code> · '
                f'Mode <code>{html.escape(rnd.execution_mode, quote=True)}</code> · '
                f'Delta <code>{html.escape(rnd.delta_mode, quote=True)}</code> · '
                f"{html.escape(rnd.created_at, quote=True)}</p>"
                f"{audit_line_html}{host_banner_html}{charter_banner_html}{banner_html}{warnings_html}{counts_html}{findings_html}{vp_html}{dropped_html}{stages_table}"
                f"</div>"
            )

        case_html_body = (
            f'<div class="card"><h1>Anvil Review · {html.escape(redacted_case.title, quote=True)}</h1>\n'
            f'<p class="meta">Case <code>{html.escape(redacted_case.case_id, quote=True)}</code> · '
            f'Repository <code>{html.escape(redacted_case.repo, quote=True)}</code> · '
            f'Base <code>{html.escape(redacted_case.base_ref, quote=True)}</code> · '
            f"Created {html.escape(redacted_case.created_at, quote=True)}</p></div>\n"
            + ("\n".join(reversed(rounds_html)) if rounds_html else '<div class="card"><p class="meta">No rounds recorded.</p></div>')
        )
        case_html_path = _resolve_contained_path(output_root, "case.html")
        _atomic_write_text(
            case_html_path,
            _page_shell(
                redacted_case.title,
                case_html_body,
                css_href="assets/style.css",
            ),
        )

        case_md_path = _resolve_contained_path(output_root, "case.md")
        _atomic_write_text(case_md_path, "\n".join(case_md_lines))

        pr_comment_path = _resolve_contained_path(output_root, "pr-comment.md")
        pr_comment_text = format_pr_comment(
            redacted_case,
            redacted_case.rounds[-1] if redacted_case.rounds else None,
            latest_judge_md,
            latest_round=redacted_case.rounds[-1] if redacted_case.rounds else None,
            public_base_url=public_base_url,
            case_dir=root,
        )
        _atomic_write_text(pr_comment_path, pr_comment_text)

    return {
        "case_html": str(case_html_path),
        "case_md": str(case_md_path),
        "pr_comment_md": str(pr_comment_path),
        "style_css": str(style_path),
    }


render_case_files = render_case_bundle
