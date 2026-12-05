"""Tests for static Case File HTML/Markdown rendering and escaping."""

from __future__ import annotations

from pathlib import Path
import re

from anvil_review.case_store import save_round_artifact
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord, StageArtifact
from anvil_review.render import render_case_bundle


def test_render_case_bundle_links_and_xss_escaping(tmp_path: Path) -> None:
    case_dir = tmp_path / "case"
    rel_exp, _ = save_round_artifact(
        case_dir, 1, "explorer", "# Dossier\n- Tested `<script>alert(1)</script>` payload.\n"
    )
    rel_judge, _ = save_round_artifact(
        case_dir,
        1,
        "verifier_judge",
        "### Recommendation: Approve\n\n## Blockers\nNone.\n",
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T10:00:00+00:00",
        base_sha="aaaaaaaaaaaa1111",
        head_sha="bbbbbbbbbbbb2222",
        prior_head_sha=None,
        harness="claude",
        stages={
            "explorer": StageArtifact("explorer", "claude", "opus", 0, 1.2, rel_exp),
            "verifier_judge": StageArtifact(
                "verifier_judge", "claude", "opus", 0, 2.4, rel_judge
            ),
        },
        summary=ReviewSummary("Approve", 0, 0, 0, 0, 1),
    )
    case = CaseRecord(
        case_id="case-123",
        title="Fix <bad> & check invariants",
        repo="/tmp/demo",
        base_ref="main",
        created_at="2026-12-05T10:00:00+00:00",
        rounds=[rnd],
    )
    outs = render_case_bundle(case_dir, case)

    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in case_html
    assert "Fix &lt;bad&gt; &amp; check invariants" in case_html

    # Every relative href in case.html must exist on disk
    for href in re.findall(r'href="(reports/[^"]+)"', case_html):
        assert (case_dir / href).exists(), f"missing rendered link target: {href}"

    exp_html = (case_dir / "reports/round-01-explorer.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in exp_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in exp_html

    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")
    assert "## Anvil Review — Round 1" in pr_comment
    assert "**Dropped on verification:** 1" in pr_comment
