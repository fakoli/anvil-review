"""Cleanroom static HTML, Markdown, and PR comment publisher for Case Files."""

from __future__ import annotations

import html
from pathlib import Path
import re

from .models import CaseRecord, RoundRecord, STAGE_ORDER


_STAGE_TITLES: dict[str, str] = {
    "explorer": "Explorer / Amendment Dossier",
    "value_charter": "Value & Charter Analysis",
    "subtraction": "Subtraction & Simplicity",
    "contracts_gates": "Contracts, Docs & Gates",
    "code_correctness": "Code Correctness & Invariants",
    "verifier_judge": "Skeptical Verification Judge",
}

_CSS = """
:root { color-scheme: light dark; --bg: #0f1419; --card: #161d26; --fg: #e6edf3;
  --muted: #8b949e; --border: #2a3542; --accent: #f0883e; --ok: #3fb950;
  --warn: #d29922; --bad: #f85149; --code-bg: #0b1016; }
@media (prefers-color-scheme: light) {
  :root { --bg: #f6f8fa; --card: #ffffff; --fg: #1f2328; --muted: #59636e;
    --border: #d0d7de; --accent: #bc4c00; --ok: #1a7f37; --warn: #9a6700;
    --bad: #cf222e; --code-bg: #f0f3f6; }
}
body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; line-height: 1.55;
  max-width: 980px; margin: 2rem auto; padding: 0 1.25rem; background: var(--bg); color: var(--fg); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px;
  padding: 1.1rem 1.25rem; margin-bottom: 1.25rem; }
.badge { display: inline-block; padding: 0.15rem 0.55rem; border-radius: 999px;
  font-size: 0.82rem; font-weight: 600; border: 1px solid var(--border); }
.badge.ok { color: var(--ok); border-color: var(--ok); }
.badge.warn { color: var(--warn); border-color: var(--warn); }
.badge.bad { color: var(--bad); border-color: var(--bad); }
.meta { color: var(--muted); font-size: 0.9rem; }
pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }
pre { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
  padding: 0.85rem; overflow-x: auto; }
code { background: var(--code-bg); padding: 0.1rem 0.3rem; border-radius: 4px; }
pre code { background: transparent; padding: 0; }
table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; }
th, td { text-align: left; padding: 0.5rem 0.65rem; border-bottom: 1px solid var(--border); }
""".strip()


def _inline_html(text: str) -> str:
    escaped = html.escape(text, quote=True)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def markdown_to_html(md_text: str) -> str:
    """Convert Markdown subset cleanly to escaped HTML without third-party libs."""
    lines = md_text.splitlines()
    out: list[str] = []
    in_code = False
    code_lines: list[str] = []
    in_list = False

    def close_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    for line in lines:
        if line.strip().startswith("```"):
            close_list()
            if in_code:
                out.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
                code_lines = []
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue

        stripped = line.strip()
        if not stripped:
            close_list()
            continue

        heading = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if heading:
            close_list()
            lvl = len(heading.group(1))
            out.append(f"<h{lvl}>{_inline_html(heading.group(2))}</h{lvl}>")
            continue

        bullet = re.match(r"^[-*]\s+(.*)$", stripped)
        if bullet:
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_inline_html(bullet.group(1))}</li>")
            continue

        close_list()
        out.append(f"<p>{_inline_html(stripped)}</p>")

    if in_code:
        out.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
    close_list()
    return "\n".join(out)


def _badge_class(rec: str) -> str:
    low = rec.lower()
    if "approve" in low:
        return "ok"
    if "changes" in low or "block" in low:
        return "bad"
    return "warn"


def _page_shell(title: str, body_html: str) -> str:
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>{html.escape(title)} · Anvil Review</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n{body_html}\n</body>\n</html>\n"
    )


def format_pr_comment(case: CaseRecord, round_rec: RoundRecord, judge_md: str) -> str:
    """Format a compact PR comment linking to local/static Case File reports."""
    s = round_rec.summary
    counts = (
        f"**Blockers:** {s.blockers} · **Should Fix:** {s.should_fix} · "
        f"**Subtract / Simplify:** {s.subtract} · **Nits:** {s.nits} · "
        f"**Dropped on verification:** {s.dropped}"
    )
    body = (
        f"## Anvil Review — Round {round_rec.round_number}\n"
        f"[Case File](case.html) · "
        f"[Full Judge Report](reports/round-{round_rec.round_number:02d}-verifier_judge.html) · "
        f"[Markdown](reports/round-{round_rec.round_number:02d}-verifier_judge.md)\n\n"
        f"- **Head:** `{round_rec.head_sha[:12]}` · **Base:** `{round_rec.base_sha[:12]}` · "
        f"**Harness:** `{round_rec.harness}`\n"
        f"- {counts}\n\n"
        f"{judge_md.strip()}\n"
    )
    return body


def render_case_bundle(case_dir: str | Path, case: CaseRecord) -> dict[str, str]:
    """Render static HTML & Markdown Case File, report pages, and ``pr-comment.md``."""
    root = Path(case_dir).resolve()
    reports_dir = root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    rounds_html: list[str] = []
    case_md_lines = [
        f"# Anvil Review Case File: {case.title}",
        "",
        f"- **Case ID:** `{case.case_id}`",
        f"- **Repository:** `{case.repo}`",
        f"- **Base ref:** `{case.base_ref}`",
        f"- **Created:** `{case.created_at}`",
        "",
    ]

    latest_judge_md = ""
    for rnd in case.rounds:
        s = rnd.summary
        rec_cls = _badge_class(s.recommendation)
        rows_html: list[str] = []
        case_md_lines.extend(
            [
                f"## Round {rnd.round_number} (`{rnd.head_sha[:12]}`)",
                "",
                f"- **Recommendation:** {s.recommendation}",
                f"- **Counts:** blockers={s.blockers}, should_fix={s.should_fix}, "
                f"subtract={s.subtract}, nits={s.nits}, dropped={s.dropped}",
                "",
            ]
        )

        ordered = [st for st in STAGE_ORDER if st in rnd.stages]
        for st in ordered:
            art = rnd.stages[st]
            src_md_path = root / art.report_relpath
            md_body = (
                src_md_path.read_text(encoding="utf-8") if src_md_path.exists() else ""
            )
            if st == "verifier_judge":
                latest_judge_md = md_body
            stage_slug = f"round-{rnd.round_number:02d}-{st}"
            (reports_dir / f"{stage_slug}.md").write_text(md_body, encoding="utf-8")

            stage_title = _STAGE_TITLES.get(st, st)
            page_body = (
                f"<p><a href=\"../case.html\">&larr; Back to Case File</a></p>\n"
                f"<div class=\"card\"><h1>{html.escape(stage_title)}</h1>\n"
                f"<p class=\"meta\">Round {rnd.round_number} · Head "
                f"<code>{html.escape(rnd.head_sha[:12])}</code> · Harness "
                f"<code>{html.escape(art.harness)}</code> · Exit {art.exit_code} · "
                f"{art.duration_s:.2f}s</p></div>\n"
                f"<div class=\"card\">{markdown_to_html(md_body)}</div>"
            )
            (reports_dir / f"{stage_slug}.html").write_text(
                _page_shell(f"Round {rnd.round_number} {stage_title}", page_body),
                encoding="utf-8",
            )
            status_txt = "OK" if art.exit_code == 0 else f"ERR ({art.exit_code})"
            rows_html.append(
                f"<tr><td>{html.escape(stage_title)}</td>"
                f"<td><code>{html.escape(art.harness)}</code></td>"
                f"<td>{html.escape(status_txt)}</td>"
                f"<td>{art.duration_s:.2f}s</td>"
                f"<td><a href=\"reports/{stage_slug}.html\">HTML</a> · "
                f"<a href=\"reports/{stage_slug}.md\">MD</a></td></tr>"
            )
            case_md_lines.append(
                f"- **{stage_title}** (`{art.harness}`, {art.duration_s:.2f}s): "
                f"[HTML](reports/{stage_slug}.html) · [MD](reports/{stage_slug}.md)"
            )

        case_md_lines.append("")
        rounds_html.append(
            f"<div class=\"card\">"
            f"<h2>Round {rnd.round_number} "
            f"<span class=\"badge {rec_cls}\">{html.escape(s.recommendation)}</span></h2>"
            f"<p class=\"meta\">Head <code>{html.escape(rnd.head_sha[:12])}</code> · "
            f"Base <code>{html.escape(rnd.base_sha[:12])}</code> · "
            f"Harness <code>{html.escape(rnd.harness)}</code> · "
            f"{html.escape(rnd.created_at)}</p>"
            f"<p><strong>Blockers:</strong> {s.blockers} · "
            f"<strong>Should Fix:</strong> {s.should_fix} · "
            f"<strong>Subtract:</strong> {s.subtract} · "
            f"<strong>Nits:</strong> {s.nits} · "
            f"<strong>Dropped:</strong> {s.dropped}</p>"
            f"<table><thead><tr><th>Stage</th><th>Harness</th><th>Status</th>"
            f"<th>Duration</th><th>Report</th></tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody></table></div>"
        )

    case_html_body = (
        f"<div class=\"card\"><h1>Anvil Review · {html.escape(case.title)}</h1>\n"
        f"<p class=\"meta\">Case <code>{html.escape(case.case_id)}</code> · "
        f"Base <code>{html.escape(case.base_ref)}</code> · "
        f"Created {html.escape(case.created_at)}</p></div>\n"
        + "\n".join(reversed(rounds_html))
    )
    case_html_path = root / "case.html"
    case_html_path.write_text(
        _page_shell(case.title, case_html_body), encoding="utf-8"
    )

    case_md_path = root / "case.md"
    case_md_path.write_text("\n".join(case_md_lines), encoding="utf-8")

    pr_comment_path = root / "pr-comment.md"
    if case.rounds:
        pr_comment_path.write_text(
            format_pr_comment(case, case.rounds[-1], latest_judge_md),
            encoding="utf-8",
        )
    else:
        pr_comment_path.write_text("No completed rounds.\n", encoding="utf-8")

    return {
        "case_html": str(case_html_path),
        "case_md": str(case_md_path),
        "pr_comment_md": str(pr_comment_path),
    }
