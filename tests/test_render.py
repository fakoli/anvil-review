"""Tests for static Case File HTML/Markdown rendering, XSS defense, and PR comments."""

from __future__ import annotations

from pathlib import Path
import re
import time

import pytest

from anvil_review.case_store import save_round_artifact
from anvil_review.models import (
    CaseRecord,
    ReviewSummary,
    RoundRecord,
    STAGE_ORDER,
    StageArtifact,
)
from anvil_review.render import (
    format_pr_comment,
    markdown_to_html,
    render_case_bundle,
    render_case_files,
)
from anvil_review.verify import DroppedFinding, Finding, VerificationReport


def _assert_strict_csp_html(doc: str) -> None:
    assert re.search(r"(?i)<script\b", doc) is None
    assert re.search(r"(?i)<style\b", doc) is None
    assert re.search(r"(?i)\sstyle\s*=", doc) is None
    assert re.search(r"(?i)<[^>]*\bon[a-z]+\s*=", doc) is None
    assert re.search(
        r'(?i)href\s*=\s*["\']?\s*(?:javascript|data|vbscript)\s*:', doc
    ) is None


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
    assert render_case_files is render_case_bundle
    assert Path(outs["style_css"]).is_file()
    assert (case_dir / "assets/style.css").is_file()

    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    _assert_strict_csp_html(case_html)
    assert '<link rel="stylesheet" href="assets/style.css">' in case_html
    assert "<script>alert(1)</script>" not in case_html
    assert "Fix &lt;bad&gt; &amp; check invariants" in case_html

    # Every local href in case.html must exist on disk inside case_dir
    resolved_case_dir = case_dir.resolve()
    hrefs = re.findall(r'href="([^"]+)"', case_html)
    assert hrefs
    for href in hrefs:
        assert not href.startswith(("http://", "https://", "/", "//"))
        target = (resolved_case_dir / href).resolve()
        assert target.is_relative_to(resolved_case_dir)
        assert target.exists(), f"missing rendered link target: {href}"

    exp_html = (case_dir / "reports/round-01-explorer.html").read_text(encoding="utf-8")
    _assert_strict_csp_html(exp_html)
    assert '<link rel="stylesheet" href="../assets/style.css">' in exp_html
    assert "<script>alert(1)</script>" not in exp_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in exp_html

    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")
    assert "<!-- anvil-review:case=case-123 -->" in pr_comment
    assert "## Anvil Review — Round 1" in pr_comment
    assert "**Dropped on verification:** 1" in pr_comment
    assert "(case.html)" not in pr_comment
    assert "(reports/" not in pr_comment


def test_markdown_to_html_constructs_and_xss_defense() -> None:
    md = "\n".join(
        [
            "# Heading 1 <script>alert(1)</script>",
            "###### Heading 6 **bold** and *italic* and `foo_bar_baz`",
            "",
            "> Quote <img src=x onerror=alert(1)>",
            "> [bad](javascript:alert(1))",
            "",
            "| Col A | Col B | Col C |",
            "| :--- | :---: | ---: |",
            "| **v1** | <svg onload=alert(1)> | [ok](https://example.com/a?x=1&y=2) |",
            "| `x\\|y` | [tab](jav&#x09;ascript:alert(1)) | [ws](j a v a s c r i p t:alert(1)) |",
            "",
            "1. First item <script>evil()</script>",
            "2. Second item [pct](%6a%61%76%61%73%63%72%69%70%74:alert(1))",
            "   - Nested bullet [data](data:text/html,<script>1</script>)",
            "   - Nested traversal [esc](../../etc/passwd)",
            "",
            "- Safe local [report](reports/round-01-explorer.html)",
            "- Safe autolink <https://example.com/docs>",
            "- Unsafe autolink <javascript:alert(1)>",
            "- Word underscores foo_bar_baz remain intact",
            "",
            "---",
            "",
            "````markdown",
            "```html",
            "<script>alert('nested')</script>",
            "```",
            "````",
        ]
    )
    rendered = markdown_to_html(md)
    _assert_strict_csp_html(rendered)

    assert "<h1>Heading 1 &lt;script&gt;alert(1)&lt;/script&gt;</h1>" in rendered
    assert "<h6>Heading 6 <strong>bold</strong> and <em>italic</em> and <code>foo_bar_baz</code></h6>" in rendered
    assert "<blockquote>" in rendered
    assert "<table><thead><tr>" in rendered
    assert 'class="align-center"' in rendered
    assert 'class="align-right"' in rendered
    assert "<code>x|y</code>" in rendered
    assert "<ol>" in rendered
    assert "<ul>" in rendered
    assert "<hr>" in rendered
    assert "foo_bar_baz remain intact" in rendered
    assert "<em>bar</em>" not in rendered
    assert 'href="https://example.com/a?x=1&amp;y=2"' in rendered
    assert 'href="reports/round-01-explorer.html"' in rendered
    assert 'href="https://example.com/docs"' in rendered
    assert "&lt;javascript:alert(1)&gt;" in rendered
    assert "vbscript:" not in rendered.lower()
    assert "data:text/html" not in rendered.lower()
    assert "../../etc/passwd" not in rendered
    assert '<pre><code class="language-markdown">```html' in rendered


def test_markdown_to_html_linear_time_on_adversarial_inputs() -> None:
    adversarial_cases = [
        "*" * 40000,
        "_" * 40000,
        "[" * 40000 + "](https://example.com)",
        "`" * 40000,
        "[a](" * 10000,
        "<http://" * 10000 + ">",
        "| a " * 10000,
    ]
    for payload in adversarial_cases:
        start = time.monotonic()
        out = markdown_to_html(payload)
        elapsed = time.monotonic() - start
        assert elapsed < 0.2, f"slow render ({elapsed:.3f}s) for payload prefix {payload[:20]!r}"
        assert isinstance(out, str)


def test_render_structured_finding_cards_lifecycle_and_dropped_audit(
    tmp_path: Path,
) -> None:
    case_dir = tmp_path / "case-structured"
    rel_exp, _ = save_round_artifact(
        case_dir, 1, "explorer", "# Explorer\nRAW_EXPLORER_DOSSIER_DO_NOT_LEAK\n"
    )
    rel_judge, _ = save_round_artifact(
        case_dir, 1, "verifier_judge", "# Judge\nSummary markdown.\n"
    )

    f_blocker = Finding(
        finding_id="F1",
        severity="blocker",
        category="security",
        path="src/auth.py",
        line_start=42,
        line_end=47,
        side="RIGHT",
        title="Missing signature <script>check</script>",
        evidence="HMAC skipped on `webhook`",
        why_it_matters="Allows forged payloads",
        suggested_fix="Call `hmac.compare_digest`",
        verification_proof="Inspected src/auth.py:42-47",
        source_stages=["contracts_hygiene", "correctness_invariants"],
        fingerprint="fp-blocker-1",
        status="new",
        inline_eligible=True,
        inline_selected=True,
    )
    f_persisting = Finding(
        finding_id="F2",
        severity="should_fix",
        category="correctness",
        path="src/worker.py",
        line_start=10,
        line_end=15,
        side="RIGHT",
        title="Unbounded queue growth",
        evidence="No maxsize set",
        why_it_matters="Memory exhaustion under load",
        suggested_fix="Bound queue size",
        verification_proof="Checked worker.py:10-15",
        source_stages=["correctness_invariants"],
        fingerprint="fp-persist-2",
        status="persisting",
        inline_eligible=False,
        inline_selected=False,
    )
    f_suppressed = Finding(
        finding_id="F3",
        severity="nit",
        category="style",
        path="src/legacy.py",
        line_start=5,
        line_end=5,
        side="RIGHT",
        title="Old naming convention",
        evidence="CamelCase helper",
        why_it_matters="Minor inconsistency",
        suggested_fix="Rename helper",
        verification_proof="Checked legacy.py:5",
        source_stages=["contracts_hygiene"],
        fingerprint="fp-supp-3",
        status="suppressed",
        suppression_rule="path_glob=src/legacy.py",
    )
    f_resolved = Finding(
        finding_id="F4",
        severity="subtract",
        category="simplicity",
        path="src/util.py",
        line_start=8,
        line_end=12,
        side="LEFT",
        title="Dead wrapper removed",
        evidence="Unused helper",
        why_it_matters="Extra indirection",
        suggested_fix="Delete wrapper",
        verification_proof="Verified removed",
        source_stages=["subtraction"],
        fingerprint="fp-res-4",
        status="resolved",
    )
    d_judge = DroppedFinding(
        title="Speculative race condition",
        path="src/auth.py",
        line_start=99,
        severity="should_fix",
        finding_id="DJ1",
        source_stage="correctness_invariants",
        source_stages=["correctness_invariants"],
        reason="Judge found lock already held by caller.",
    )
    d_det = DroppedFinding(
        title="Hallucinated file <img onerror=alert(1)>",
        path="src/nonexistent.py",
        line_start=12,
        line_end=14,
        side="RIGHT",
        severity="blocker",
        finding_id="DD1",
        source_stages=["contracts_hygiene"],
        reason="missing_path_at_head",
    )

    report = VerificationReport(
        recommendation="Changes Requested",
        summary_markdown="Verified 2 findings; downgraded due to degraded run.",
        verified_findings=[f_blocker, f_persisting],
        inline_findings=[f_blocker],
        suppressed_findings=[f_suppressed],
        resolved_findings=[f_resolved],
        dropped_deterministic=[d_det],
        dropped_judge=[d_judge],
        dropped_judge_count=1,
        counts={
            "blockers": 1,
            "should_fix": 1,
            "subtract": 0,
            "nits": 0,
            "verified": 2,
            "suppressed": 1,
            "resolved": 1,
            "inline_selected": 1,
            "dropped_deterministic": 1,
            "dropped_judge": 1,
            "dropped": 2,
        },
        notes=["Judge dropped DJ1 as unverified."],
    )

    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T11:00:00+00:00",
        base_sha="111111111111",
        head_sha="222222222222",
        prior_head_sha="000000000000",
        harness="claude",
        stages={
            "explorer": StageArtifact("explorer", "claude", "opus", 0, 1.1, rel_exp),
            "verifier_judge": StageArtifact(
                "verifier_judge", "claude", "opus", 0, 2.2, rel_judge
            ),
        },
        summary=ReviewSummary(
            recommendation="Changes Requested",
            blockers=1,
            should_fix=1,
            subtract=0,
            nits=0,
            dropped=2,
            verified=2,
            suppressed=1,
            resolved=1,
            inline_selected=1,
            dropped_deterministic=1,
            dropped_judge=1,
        ),
        status="degraded",
        tier="deep",
        review_tier="auto",
        sandbox_backend="openshell",
        status_reason="Specialist timeout during Stage 2",
        sandbox_receipt={
            "backend": "openshell",
            "custody_verified": False,
            "teardown_status": "failed",
        },
        policy_warnings=["High-risk auth path modified"],
        verification_report=report.to_dict(),
    )
    case = CaseRecord(
        case_id="case-struct-1",
        title="Harden auth",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T11:00:00+00:00",
        rounds=[rnd],
    )
    outs = render_case_bundle(
        case_dir, case, public_base_url="https://reviews.example.com/static/"
    )

    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    _assert_strict_csp_html(case_html)
    assert "status: degraded" in case_html
    assert "tier: deep" in case_html
    assert "sandbox: openshell" in case_html
    assert "custody: unverified" in case_html
    assert "teardown: failed" in case_html
    assert "Specialist timeout during Stage 2" in case_html
    assert "High-risk auth path modified" in case_html

    assert "Verified Findings (2)" in case_html
    assert "Suppressed Findings (1)" in case_html
    assert "Resolved Findings (1)" in case_html
    assert "src/auth.py:42-47 (RIGHT)" in case_html
    assert "inline-selected" in case_html
    assert "off-hunk" in case_html
    assert "fp-blocker-1" in case_html
    assert "path_glob=src/legacy.py" in case_html
    assert "contracts_hygiene" in case_html
    assert "correctness_invariants" in case_html
    assert "<details class=\"audit-details\">" in case_html
    assert "Dropped on verification (2: 1 judge, 1 deterministic)" in case_html
    assert "Judge found lock already held by caller." in case_html
    assert "missing_path_at_head" in case_html
    assert "Judge dropped DJ1 as unverified." in case_html

    # Missing report_relpath must not produce broken href
    rnd_missing = RoundRecord(
        round_number=1,
        created_at="2026-12-05T11:00:00+00:00",
        base_sha="111",
        head_sha="222",
        prior_head_sha=None,
        harness="claude",
        stages={"explorer": StageArtifact("explorer", "claude", None, 0, 0.5, "rounds/round-01/missing.md")},
        summary=ReviewSummary(),
    )
    case_missing_dir = tmp_path / "case-missing-art"
    outs_missing = render_case_bundle(
        case_missing_dir,
        CaseRecord("c-miss", "Miss", "org/repo", "main", "2026-12-05T11:00:00+00:00", [rnd_missing]),
    )
    miss_html = Path(outs_missing["case_html"]).read_text(encoding="utf-8")
    for href in re.findall(r'href="([^"]+)"', miss_html):
        assert (case_missing_dir / href).exists(), f"dangling href: {href}"

    # Compact PR comment assertions
    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")
    assert "<!-- anvil-review:case=case-struct-1 -->" in pr_comment
    assert "RAW_EXPLORER_DOSSIER_DO_NOT_LEAK" not in pr_comment
    assert "https://reviews.example.com/static/cases/case-struct-1/case.html" in pr_comment
    assert (
        "https://reviews.example.com/static/cases/case-struct-1/rounds/round-01/verifier_judge.md"
        in pr_comment
    )
    assert "### Key Takeaways" in pr_comment
    assert "`src/auth.py:42-47`" in pr_comment
    assert "**Status:** `degraded`" in pr_comment

    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    assert "### Verified Findings" in case_md
    assert "### Dropped on verification (judge=1, deterministic=1)" in case_md


def test_format_pr_comment_public_url_sanitization_and_skip_failed(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-url"
    rel_judge, _ = save_round_artifact(case_dir, 1, "verifier_judge", "# Judge\n")
    findings = [
        Finding(
            finding_id=f"F{i}",
            severity="should_fix" if i < 6 else "nit",
            category="correctness",
            path=f"src/f{i}.py",
            line_start=i + 1,
            line_end=i + 1,
            side="RIGHT",
            title=f"Issue {i}",
            evidence="ev",
            why_it_matters="why",
            suggested_fix="fix",
            verification_proof="proof",
            source_stages=["correctness_invariants"],
        )
        for i in range(7)
    ]
    report = VerificationReport(
        recommendation="Comment",
        verified_findings=findings,
        counts={"should_fix": 6, "nits": 1, "verified": 7},
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T12:00:00+00:00",
        base_sha="aaaa",
        head_sha="bbbb",
        prior_head_sha=None,
        harness="codex",
        stages={"verifier_judge": StageArtifact("verifier_judge", "codex", None, 0, 1.0, rel_judge)},
        summary=ReviewSummary("Comment", 0, 6, 0, 1, 0),
        status="completed",
        tier="standard",
        verification_report=report.to_dict(),
    )
    case = CaseRecord(
        case_id="case/with spaces",
        title="URL test",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T12:00:00+00:00",
        rounds=[rnd],
    )

    # Valid base URL properly URL-encodes case_id and caps takeaway bullets to 5
    comment_pub = format_pr_comment(
        case,
        latest_round=rnd,
        public_base_url="https://host.example.com/subpath/",
        case_dir=case_dir,
    )
    assert (
        "https://host.example.com/subpath/cases/case%2Fwith%20spaces/case.html"
        in comment_pub
    )
    assert (
        "https://host.example.com/subpath/cases/case%2Fwith%20spaces/rounds/round-01/verifier_judge.md"
        in comment_pub
    )
    takeaway_lines = [
        ln for ln in comment_pub.splitlines() if ln.startswith("- **[`")
    ]
    assert len(takeaway_lines) == 5

    # Unsafe or empty public_base_url is omitted with zero broken relative links
    for bad_url in (None, "", "javascript:alert(1)", "data:text/html,x", "https://u:p@host.com"):
        comment_no_pub = format_pr_comment(
            case, latest_round=rnd, public_base_url=bad_url, case_dir=case_dir
        )
        assert "javascript:" not in comment_no_pub.lower()
        assert "data:" not in comment_no_pub.lower()
        assert "u:p@" not in comment_no_pub
        assert "(case.html)" not in comment_no_pub
        assert "(reports/" not in comment_no_pub
        assert "`case/with spaces`" in comment_no_pub

    # Skipped round omits judge report URL even when public_base_url is set
    skip_rnd = RoundRecord(
        round_number=2,
        created_at="2026-12-05T12:05:00+00:00",
        base_sha="aaaa",
        head_sha="cccc",
        prior_head_sha="bbbb",
        harness="codex",
        stages={},
        summary=ReviewSummary("Comment"),
        status="skipped",
        tier="skip",
        status_reason="lockfile_or_generated_only",
    )
    skip_comment = format_pr_comment(
        case,
        latest_round=skip_rnd,
        public_base_url="https://host.example.com",
        case_dir=case_dir,
    )
    assert "https://host.example.com/cases/case%2Fwith%20spaces/case.html" in skip_comment
    assert "verifier_judge.md" not in skip_comment
    assert "lockfile_or_generated_only" in skip_comment


def test_render_redacts_secrets_from_html_md_and_pr_comment(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-secrets"
    gh_pat = "ghp_" + "RenderSecret1234567890"
    aws_key = "AKIA" + "RENDER1234567890"
    bearer = "bearer_render_secret_987654"
    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "SUPER_SECRET_PEM_BODY_LINE\n"
        "-----END PRIVATE KEY-----"
    )
    rel_exp, _ = save_round_artifact(
        case_dir, 1, "explorer", f"# Explorer\nSaw {gh_pat}\n"
    )
    f = Finding(
        finding_id="F1",
        severity="blocker",
        category="security",
        path="src/s.py",
        line_start=1,
        line_end=2,
        side="RIGHT",
        title=f"Leaked {aws_key}",
        evidence=f"Authorization: Bearer {bearer}",
        why_it_matters=f"Contains {pem}",
        suggested_fix="Remove secret",
        verification_proof="Inspected file",
        source_stages=["contracts_hygiene"],
    )
    rep = VerificationReport(
        recommendation="Changes Requested",
        summary_markdown=f"Found {gh_pat}",
        verified_findings=[f],
        counts={"blockers": 1, "verified": 1},
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T12:10:00+00:00",
        base_sha="aaaa",
        head_sha="bbbb",
        prior_head_sha=None,
        harness="claude",
        stages={"explorer": StageArtifact("explorer", "claude", None, 0, 0.2, rel_exp)},
        summary=ReviewSummary("Changes Requested", blockers=1, verified=1),
        verification_report=rep.to_dict(),
        sandbox_receipt={"backend": "local", "custody_verified": True, "note": bearer},
    )
    case = CaseRecord(
        case_id="case-sec",
        title=f"PR with {gh_pat}",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T12:10:00+00:00",
        rounds=[rnd],
    )
    outs = render_case_bundle(case_dir, case)
    for key in ("case_html", "case_md", "pr_comment_md"):
        content = Path(outs[key]).read_text(encoding="utf-8")
        for secret in (gh_pat, aws_key, bearer, "SUPER_SECRET_PEM_BODY_LINE"):
            assert secret not in content
    exp_html = (case_dir / "reports/round-01-explorer.html").read_text(encoding="utf-8")
    assert gh_pat not in exp_html


def test_markdown_backslash_escapes_percent_traversal_and_nested_lists() -> None:
    md = "\n".join(
        [
            "| H1 | H2 |",
            "| --- | --- |",
            "| foo \\\\| bar |",
            "| x | y \\\\|",
            "",
            "*foo\\\\* and *bar \\` baz*",
            "",
            "1. First",
            "2. Second",
            "   - Nested A",
            "   - Nested B",
            "3. Third",
            "",
            "[pct-dot](%2e%2e/secret) [pct-nested](reports/%2e%2e/%2e%2e/secret) "
            "[pct-slash](%2fetc%2fpasswd) [upper](HTTPS://example.com/Path)",
        ]
    )
    rendered = markdown_to_html(md)
    _assert_strict_csp_html(rendered)

    assert "<td>foo \\</td>" in rendered or "foo \\" in rendered
    assert "<td>y \\</td>" in rendered or "y \\" in rendered
    assert "<em>foo\\</em>" in rendered
    assert "<em>bar ` baz</em>" in rendered
    assert (
        "<li>Second<ul><li>Nested A</li><li>Nested B</li></ul></li><li>Third</li>"
        in rendered.replace("\n", "")
    )
    assert "%2e%2e" not in rendered.lower()
    assert "%2fetc" not in rendered.lower()
    assert '<a href="HTTPS://example.com/Path" rel="noopener noreferrer">upper</a>' in rendered


def test_raw_link_normalization_marker_sanitization_and_failed_round_comment(
    tmp_path: Path,
) -> None:
    # 1. Unsafe report_relpath values (traversal, javascript:, spaces) never leak as Raw/judge links
    case_dir = tmp_path / "case-unsafe-rel"
    (case_dir / "case.json").parent.mkdir(parents=True, exist_ok=True)
    (case_dir / "case.json").write_text("{}", encoding="utf-8")
    rounds_dir = case_dir / "rounds" / "round-01"
    rounds_dir.mkdir(parents=True, exist_ok=True)
    (rounds_dir / "my report.md").write_text("# Space report\n", encoding="utf-8")
    (rounds_dir / "javascript:alert(1)").write_text("# JS name\n", encoding="utf-8")

    rnd_unsafe = RoundRecord(
        round_number=1,
        created_at="2026-12-05T12:20:00+00:00",
        base_sha="aaaa",
        head_sha="bbbb",
        prior_head_sha=None,
        harness="claude",
        stages={
            "explorer": StageArtifact("explorer", "claude", None, 0, 0.1, "rounds/round-01/../../case.json"),
            "subtraction": StageArtifact("subtraction", "claude", None, 0, 0.1, "rounds/round-01/javascript:alert(1)"),
            "verifier_judge": StageArtifact("verifier_judge", "claude", None, 0, 0.1, "rounds/round-01/my report.md"),
        },
        summary=ReviewSummary("Comment"),
    )
    case_unsafe = CaseRecord(
        case_id="a---b",
        title="Unsafe paths",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T12:20:00+00:00",
        rounds=[rnd_unsafe],
    )
    outs = render_case_bundle(
        case_dir, case_unsafe, public_base_url="https://reviews.example.com"
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    _assert_strict_csp_html(case_html)
    assert "case.json" not in case_html
    assert "javascript:alert" not in case_html
    assert "my%20report.md" not in case_html
    assert ">Raw<" not in case_html

    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")
    assert "<!-- anvil-review:case=a-b -->" in pr_comment
    assert "--" not in pr_comment.splitlines()[0].removeprefix("<!-- ").removesuffix(" -->")
    assert "my%20report.md" not in pr_comment
    assert "verifier_judge" not in pr_comment

    # 2. Failed round PR comment, '..' / newline / backtick case_id, and ')' in public_base_url
    failed_rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T12:25:00+00:00",
        base_sha="aaaa",
        head_sha="bbbb",
        prior_head_sha=None,
        harness="codex",
        stages={"verifier_judge": StageArtifact("verifier_judge", "codex", None, 1, 0.5, "rounds/round-01/verifier_judge.md")},
        summary=ReviewSummary("Error"),
        status="failed",
        tier="standard",
        status_reason="Judge timed out after 300s",
    )
    (case_dir / "rounds/round-01/verifier_judge.md").write_text("# Error\n", encoding="utf-8")
    failed_case = CaseRecord(
        case_id="case-failed",
        title="Failed round",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T12:25:00+00:00",
        rounds=[failed_rnd],
    )
    outs_failed = render_case_bundle(
        case_dir, failed_case, public_base_url="https://reviews.example.com"
    )
    failed_html = Path(outs_failed["case_html"]).read_text(encoding="utf-8")
    assert "Legacy round without structured verification_report" not in failed_html
    assert "No verification report recorded (round failed)." in failed_html
    failed_comment = Path(outs_failed["pr_comment_md"]).read_text(encoding="utf-8")
    assert "https://reviews.example.com/cases/case-failed/case.html" in failed_comment
    assert "verifier_judge.md" not in failed_comment
    assert "Judge timed out after 300s" in failed_comment

    dotdot_case = CaseRecord("..", "DotDot", "org/repo", "main", "2026-12-05T12:25:00+00:00", [failed_rnd])
    dotdot_comment = format_pr_comment(
        dotdot_case, latest_round=failed_rnd, public_base_url="https://reviews.example.com"
    )
    assert "/cases/../case.html" not in dotdot_comment
    assert "https://reviews.example.com" not in dotdot_comment

    bad_paren_comment = format_pr_comment(
        failed_case, latest_round=failed_rnd, public_base_url="https://reviews.example.com/a)b"
    )
    assert "https://reviews.example.com/a)b" not in bad_paren_comment

    nl_case = CaseRecord("c\n`bad`", "NL", "org/repo", "main", "2026-12-05T12:25:00+00:00", [failed_rnd])
    nl_comment = format_pr_comment(nl_case, latest_round=failed_rnd)
    assert "`c bad`" in nl_comment


def test_suppressed_resolved_omit_off_hunk_and_dropped_judge_count_fallback(
    tmp_path: Path,
) -> None:
    case_dir = tmp_path / "case-nits"
    f_supp = Finding(
        finding_id="FS1",
        severity="nit",
        category="style",
        path="src/a.py",
        line_start=1,
        line_end=1,
        side="RIGHT",
        title="Suppressed item",
        evidence="e",
        why_it_matters="w",
        suggested_fix="s",
        verification_proof="p",
        status="suppressed",
        suppression_rule="severity=nit",
    )
    f_res = Finding(
        finding_id="FR1",
        severity="should_fix",
        category="correctness",
        path="src/b.py",
        line_start=2,
        line_end=2,
        side="RIGHT",
        title="Resolved item",
        evidence="e",
        why_it_matters="w",
        suggested_fix="s",
        verification_proof="p",
        status="resolved",
    )
    rep = VerificationReport(
        recommendation="Approve",
        suppressed_findings=[f_supp],
        resolved_findings=[f_res],
        dropped_judge=[DroppedFinding(title="Claim", reason="Unproven")],
        dropped_judge_count=0,
        counts={},
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-05T12:30:00+00:00",
        base_sha="aaa",
        head_sha="bbb",
        prior_head_sha=None,
        harness="claude",
        summary=ReviewSummary("Approve"),
        verification_report=rep.to_dict(),
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-nits", "Nits", "org/repo", "main", "2026-12-05T12:30:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    assert "off-hunk" not in case_html
    assert "Dropped on verification (1: 1 judge, 0 deterministic)" in case_html


def test_render_surfaces_stage_model_and_effort_with_html_escaping(tmp_path: Path) -> None:
    from anvil_review.render import render_case_bundle

    case_dir = tmp_path / "case-models"
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-06T00:00:00+00:00",
        base_sha="1111aaaa",
        head_sha="2222bbbb",
        prior_head_sha=None,
        harness="claude",
        stage_harnesses={"verifier_judge": "codex"},
        stage_models={"verifier_judge": "gpt-<judge>"},
        stage_efforts={"verifier_judge": "high"},
        stages={
            "verifier_judge": StageArtifact(
                stage="verifier_judge",
                harness="codex",
                model="gpt-alias",
                resolved_model="gpt-<judge>",
                effort="high",
                exit_code=0,
                duration_s=1.25,
                report_relpath="rounds/round-01/verifier_judge.md",
            ),
        },
        summary=ReviewSummary(recommendation="Approve"),
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-models", "Models", "org/repo", "main", "2026-12-06T00:00:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    assert "<th>Model</th>" in case_html
    assert "gpt-&lt;judge&gt;" in case_html
    assert "(high)" in case_html

    stage_html = (case_dir / "reports" / "round-01-verifier_judge.html").read_text(encoding="utf-8")
    _assert_strict_csp_html(stage_html)
    assert "Model <code>gpt-&lt;judge&gt;</code>" in stage_html
    assert "Effort <code>high</code>" in stage_html

    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    assert "`gpt-<judge>`" in case_md
    assert "effort=`high`" in case_md


def test_render_host_delegated_banner_without_false_custody_failure(tmp_path: Path) -> None:
    from anvil_review.render import render_case_bundle

    case_dir = tmp_path / "case-host-banner"
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-07T00:00:00+00:00",
        base_sha="1111aaaa",
        head_sha="2222bbbb",
        prior_head_sha=None,
        harness="host",
        stage_harnesses={"verifier_judge": "host"},
        stage_models={"verifier_judge": "host-attested:claude-opus-5-5"},
        stages={
            "verifier_judge": StageArtifact(
                stage="verifier_judge",
                harness="host",
                model="claude-opus-5-5",
                resolved_model="host-attested:claude-opus-5-5",
                exit_code=0,
                duration_s=0.4,
                report_relpath="rounds/round-01/verifier_judge.md",
                prompt_sha256="abc123",
            ),
        },
        summary=ReviewSummary(recommendation="Approve"),
        status="completed",
        execution_mode="host",
        sandbox_receipt={
            "backend": "local",
            "custody_verified": False,
            "teardown_status": "host_attested",
            "host_attested_stages": ["verifier_judge"],
            "stages": {},
        },
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-host", "Host Review", "org/repo", "main", "2026-12-07T00:00:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")

    _assert_strict_csp_html(case_html)
    assert "Host-delegated review (operator-attested)" in case_html
    assert '<div class="banner bad">' not in case_html
    assert "host-attested (unverified)" in case_html
    assert "teardown: host_attested" in case_html
    assert "Host-delegated review (operator-attested)" in case_md
    assert "Host-delegated review (operator-attested)" in pr_comment


def test_render_verified_contract_ref_and_injection_escaping(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-contract-ref"
    f_plain = Finding(
        finding_id="F1",
        severity="blocker",
        category="contracts",
        path="src/auth.py",
        line_start=10,
        line_end=12,
        side="RIGHT",
        title="Missing base-SHA check",
        evidence="Loaded from head",
        why_it_matters="Breaks blind policy boundary",
        suggested_fix="Read from base_sha",
        verification_proof="Inspected src/auth.py:10-12",
        source_stages=["contracts_hygiene"],
        fingerprint="fp-c1",
        status="new",
        inline_eligible=True,
        inline_selected=True,
        contract_ref="docs/contracts.md#3-blind-separation-of-duties",
    )
    f_injected = Finding(
        finding_id="F2",
        severity="should_fix",
        category="contracts",
        path="src/worker.py",
        line_start=20,
        line_end=20,
        side="RIGHT",
        title="Anchor injection check",
        evidence="Test escaping",
        why_it_matters="Avoid XSS/Markdown injection",
        suggested_fix="Escape output",
        verification_proof="Inspected src/worker.py:20",
        source_stages=["contracts_hygiene"],
        fingerprint="fp-c2",
        status="new",
        contract_ref="docs/contracts.md#<script>alert(1)</script>`\n## Injected",
    )
    f_empty = Finding(
        finding_id="F3",
        severity="nit",
        category="style",
        path="src/util.py",
        line_start=1,
        line_end=1,
        side="RIGHT",
        title="No contract ref",
        evidence="Minor nit",
        why_it_matters="Readability",
        suggested_fix="Rename",
        verification_proof="Inspected src/util.py:1",
        source_stages=["subtraction"],
        fingerprint="fp-c3",
        status="new",
        contract_ref="   ",
    )

    report = VerificationReport(
        recommendation="Changes Requested",
        summary_markdown="Summary",
        verified_findings=[f_plain, f_injected, f_empty],
        inline_findings=[f_plain],
        counts={"blockers": 1, "should_fix": 1, "subtract": 0, "nits": 1, "verified": 3},
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-07T00:00:00+00:00",
        base_sha="1111aaaa",
        head_sha="2222bbbb",
        prior_head_sha=None,
        harness="claude",
        summary=ReviewSummary(recommendation="Changes Requested", blockers=1, should_fix=1, nits=1, verified=3),
        status="completed",
        verification_report=report.to_dict(),
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-ref", "Contract Ref", "org/repo", "main", "2026-12-07T00:00:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")

    _assert_strict_csp_html(case_html)
    assert "<strong>Contract ref:</strong> <code>docs/contracts.md#3-blind-separation-of-duties</code>" in case_html
    assert "<script>" not in case_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in case_html
    assert case_html.count("<strong>Contract ref:</strong>") == 2

    assert "  - Contract ref: `docs/contracts.md#3-blind-separation-of-duties`" in case_md
    assert "<script>" not in case_md
    assert "\n## Injected" not in case_md
    assert case_md.count("Contract ref:") == 2

    assert "(contract: `docs/contracts.md#3-blind-separation-of-duties`)" in pr_comment
    assert "<script>" not in pr_comment
    assert "\n## Injected" not in pr_comment
    assert pr_comment.count("(contract:") == 2


def test_render_charter_gate_stopped_banner_and_xss_escaping(tmp_path: Path) -> None:
    assert STAGE_ORDER[0] == "charter_gate"
    case_dir = tmp_path / "case-charter-stop"
    rel_cg, _ = save_round_artifact(
        case_dir,
        1,
        "charter_gate",
        "### Stage 0.5 Charter & Scope Gate\n\n- Action: `stop`\n",
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-07T12:00:00+00:00",
        base_sha="1111aaaa1111",
        head_sha="2222bbbb2222",
        prior_head_sha=None,
        harness="claude",
        stages={
            "charter_gate": StageArtifact(
                stage="charter_gate",
                harness="claude",
                model="claude-test",
                exit_code=0,
                duration_s=0.5,
                report_relpath=rel_cg,
            ),
        },
        summary=ReviewSummary(recommendation="Comment"),
        status="completed",
        status_reason="charter_gate_stopped",
        verification_report={
            "schema_version": "1.0",
            "recommendation": "Comment",
            "summary_markdown": "Out of scope <script>alert(1)</script> refactor.",
            "verified_findings": [],
            "inline_findings": [],
            "suppressed_findings": [],
            "resolved_findings": [],
            "dropped_deterministic": [],
            "dropped_judge": [],
            "dropped_judge_count": 0,
            "counts": {"blockers": 0, "should_fix": 0, "subtract": 0, "nits": 0, "dropped": 0},
            "notes": ["Stage 0.5 charter_gate stopped review before Stage 1/2/3."],
            "parse_mode": "charter_gate",
            "charter_gate": {
                "schema_version": "1.0",
                "action": "stop",
                "scope_aligned": False,
                "bundled_unrelated_work": True,
                "subsystems_touched": ["auth", "billing<x>"],
                "summary_markdown": "Out of scope <script>alert(1)</script> refactor.",
                "split_recommendations": [
                    "Split `billing` changes into a separate PR <img src=x onerror=alert(1)>",
                ],
                "contract_refs": ["docs/CHARTER.md", "docs/AUTH_CONTRACT.md"],
            },
        },
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-cg", "Charter Stop", "org/repo", "main", "2026-12-07T12:00:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")

    _assert_strict_csp_html(case_html)
    assert "Charter &amp; Scope Gate" in case_html
    assert "charter_gate_stopped" in case_html
    assert "<code>Comment</code>" in case_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in case_html
    assert "Split <code>billing</code> changes into a separate PR" in case_html
    assert "<code>docs/CHARTER.md</code>" in case_html
    assert "<code>docs/AUTH_CONTRACT.md</code>" in case_html
    assert "billing&lt;x&gt;" in case_html

    assert "Charter & Scope Gate" in case_md
    assert "charter_gate_stopped" in case_md
    assert "Split `billing` changes into a separate PR" in case_md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in case_md
    assert "<img " not in case_md
    assert "`docs/CHARTER.md`" in case_md

    assert "Charter & Scope Gate" in pr_comment
    assert "charter_gate_stopped" in pr_comment
    assert "**Verdict:** `Comment`" in pr_comment
    assert "`docs/CHARTER.md`" in pr_comment
    assert "Split `billing` changes into a separate PR" in pr_comment
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in pr_comment
    assert "<img " not in pr_comment


def test_render_untrusted_content_audit_and_verification_plan(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-m12-render"
    rel_vp, _ = save_round_artifact(
        case_dir,
        1,
        "verification_plan",
        "### Stage 3.5 Post-Approve Verification Plan\n\nRun pytest.\n",
    )
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-07T12:00:00+00:00",
        base_sha="aaaa1111bbbb2222",
        head_sha="cccc3333dddd4444",
        prior_head_sha=None,
        harness="claude",
        stages={
            "verification_plan": StageArtifact(
                stage="verification_plan",
                harness="claude",
                model="claude-test",
                exit_code=0,
                duration_s=0.4,
                report_relpath=rel_vp,
            ),
        },
        summary=ReviewSummary(recommendation="Approve"),
        status="completed",
        diff_summary={
            "security_audit": {
                "base_sha_policy_isolated": True,
                "pr_body_blind_code_isolated": True,
                "repo_activity_fenced": True,
                "neutralized_markers_count": 3,
            },
        },
        verification_report={
            "schema_version": "1.0",
            "recommendation": "Approve",
            "summary_markdown": "Clean change.",
            "verified_findings": [],
            "inline_findings": [],
            "suppressed_findings": [],
            "resolved_findings": [],
            "dropped_deterministic": [],
            "dropped_judge": [],
            "dropped_judge_count": 0,
            "counts": {"blockers": 0, "should_fix": 0, "subtract": 0, "nits": 0, "dropped": 0},
            "notes": [],
            "verification_plan": {
                "schema_version": "1.0",
                "summary": "Verify throughput <script>alert(1)</script> on single GPU.",
                "ab_configurations": ["baseline (batch=1) vs candidate (batch=4)"],
                "repo_commands": ["pytest -q tests/test_router.py"],
                "observability_metrics": ["ttft_p95_ms", "kv_cache_hit_ratio"],
                "referenced_files": ["src/router.py", "tests/test_router.py"],
                "stop_criteria": ["Stop immediately if OOM or p95 latency > 500ms <img src=x>"],
            },
        },
    )
    outs = render_case_bundle(
        case_dir,
        CaseRecord("c-m12", "M12 Render", "org/repo", "main", "2026-12-07T12:00:00+00:00", [rnd]),
    )
    case_html = Path(outs["case_html"]).read_text(encoding="utf-8")
    case_md = Path(outs["case_md"]).read_text(encoding="utf-8")
    pr_comment = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")

    _assert_strict_csp_html(case_html)
    for rendered in (case_html, case_md, pr_comment):
        assert "Untrusted-Content Audit" in rendered
        assert "3" in rendered
        assert "Post-Approve Verification Plan" in rendered
        assert "pytest -q tests/test_router.py" in rendered
        assert "ttft_p95_ms" in rendered
        assert "src/router.py" in rendered
        assert "<script>" not in rendered
        assert "<img " not in rendered
    assert "neutralized=3" in case_html
    assert "`pr_body` excluded: `yes`" in case_md
    assert "`pr_body` excluded: `yes`" in pr_comment

