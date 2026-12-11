"""Tests for GitHubReviewPublisher Check Runs, living PR comments, and inline reviews."""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.abc
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from anvil_review.case_store import save_case
from anvil_review.github_client import GitHubAPIError, GitHubAppClient, HTTPResponse
from anvil_review.github_publisher import (
    GitHubReviewPublisher,
    VALID_CHECK_CONCLUSIONS,
    map_check_run_conclusion,
    select_inline_findings,
)
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord, StageArtifact
from anvil_review.policy import RepoPolicy
from anvil_review.queue_store import QueueStore, ReviewJob
from anvil_review.verify import Finding, VerificationReport


def _make_fake_github_transport(
    *,
    fail_inline_status: int | None = None,
    stale_comment_ids: set[int] | None = None,
    stale_check_run_ids: set[int] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Build an in-memory stateful GitHub REST API transport for publisher tests."""
    state: dict[str, Any] = {
        "calls": [],
        "check_runs": {},
        "next_check_run_id": 100,
        "issue_comments": [],
        "next_comment_id": 500,
        "pr_reviews": [],
        "next_review_id": 900,
        "fail_inline_status": fail_inline_status,
        "stale_comment_ids": set(stale_comment_ids or ()),
        "stale_check_run_ids": set(stale_check_run_ids or ()),
    }

    def transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del headers
        payload = json.loads(body.decode("utf-8")) if body else None
        state["calls"].append((method, url, payload))

        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps(
                    {
                        "token": "ghs_test_installation_token_0001",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }
                ).encode("utf-8"),
            )

        if method == "POST" and url.endswith("/check-runs"):
            cid = state["next_check_run_id"]
            state["next_check_run_id"] += 1
            record = {"id": cid, "app": {"id": 42}, **(payload or {})}
            state["check_runs"][cid] = record
            return HTTPResponse(201, {}, json.dumps(record).encode("utf-8"))

        m_list_cr = re.search(r"/commits/([^/?]+)/check-runs(?:\?(.*))?$", url)
        if method == "GET" and m_list_cr:
            import urllib.parse

            params = urllib.parse.parse_qs(m_list_cr.group(2) or "")
            want_name = params.get("check_name", [None])[0]
            want_app_id = int(params["app_id"][0]) if "app_id" in params else None
            filter_mode = params.get("filter", ["latest"])[0]
            runs = list(state["check_runs"].values())
            if want_name is not None:
                runs = [r for r in runs if r.get("name") == want_name]
            if want_app_id is not None:
                runs = [
                    r
                    for r in runs
                    if isinstance(r.get("app"), dict) and r["app"].get("id") == want_app_id
                ]
            if filter_mode == "latest":
                latest_by_name: dict[Any, dict[str, Any]] = {}
                for r in sorted(runs, key=lambda item: int(item.get("id", 0))):
                    latest_by_name[r.get("name")] = r
                runs = list(latest_by_name.values())
            return HTTPResponse(
                200,
                {},
                json.dumps({"total_count": len(runs), "check_runs": runs}).encode("utf-8"),
            )

        m_cr = re.search(r"/check-runs/(\d+)$", url)
        if method == "PATCH" and m_cr:
            cid = int(m_cr.group(1))
            if cid in state["stale_check_run_ids"] or cid not in state["check_runs"]:
                return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))
            state["check_runs"][cid].update(payload or {})
            return HTTPResponse(200, {}, json.dumps(state["check_runs"][cid]).encode("utf-8"))

        m_list_ic = re.search(r"/issues/(\d+)/comments\?per_page=(\d+)&page=(\d+)$", url)
        if method == "GET" and m_list_ic:
            per_page = int(m_list_ic.group(2))
            page = int(m_list_ic.group(3))
            start = (page - 1) * per_page
            end = start + per_page
            slice_items = state["issue_comments"][start:end]
            return HTTPResponse(200, {}, json.dumps(slice_items).encode("utf-8"))

        if method == "POST" and re.search(r"/issues/\d+/comments$", url):
            cid = state["next_comment_id"]
            state["next_comment_id"] += 1
            record = {"id": cid, "body": (payload or {}).get("body", "")}
            state["issue_comments"].append(record)
            return HTTPResponse(201, {}, json.dumps(record).encode("utf-8"))

        m_ic = re.search(r"/issues/comments/(\d+)$", url)
        if method == "PATCH" and m_ic:
            cid = int(m_ic.group(1))
            if cid in state["stale_comment_ids"]:
                return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))
            for item in state["issue_comments"]:
                if item["id"] == cid:
                    item["body"] = (payload or {}).get("body", "")
                    return HTTPResponse(200, {}, json.dumps(item).encode("utf-8"))
            return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))

        if method == "POST" and re.search(r"/pulls/\d+/reviews$", url):
            fail_status = state["fail_inline_status"]
            if fail_status is not None:
                return HTTPResponse(
                    fail_status,
                    {},
                    json.dumps(
                        {
                            "message": f"Validation Failed ({fail_status})",
                            "errors": [{"message": "line could not be resolved"}],
                        }
                    ).encode("utf-8"),
                )
            rid = state["next_review_id"]
            state["next_review_id"] += 1
            record = {"id": rid, **(payload or {})}
            state["pr_reviews"].append(record)
            return HTTPResponse(200, {}, json.dumps(record).encode("utf-8"))

        return HTTPResponse(404, {}, json.dumps({"message": f"Unhandled {method} {url}"}).encode("utf-8"))

    return transport, state


def _make_client(monkeypatch: pytest.MonkeyPatch, transport: Any) -> GitHubAppClient:
    monkeypatch.setattr(
        "anvil_review.github_client.generate_app_jwt",
        lambda app_id, pem, now=None, ttl_s=540: "eyJtest.eyJclaims.sig",
    )
    return GitHubAppClient(
        app_id="42",
        private_key_pem="FAKE-PEM-NOT-REAL",
        transport=transport,
        max_retries=0,
    )


def _make_job(
    store: QueueStore,
    *,
    repo: str = "acme/widget",
    pr_number: int = 17,
    head_sha: str = "deadbeef00001111222233334444555566667777",
    installation_id: int = 999,
) -> ReviewJob:
    job, _ = store.enqueue_job(
        repo_full_name=repo,
        pr_number=pr_number,
        head_sha=head_sha,
        base_ref="main",
        action_reason="pull_request.opened",
        payload={"installation": {"id": installation_id}},
    )
    return job


def _make_finding(
    fid: str,
    *,
    severity: str = "blocker",
    path: str = "src/app.py",
    line_start: int = 10,
    line_end: int = 10,
    side: str = "RIGHT",
    inline_eligible: bool = True,
    status: str = "new",
    title: str | None = None,
    evidence: str = "Verified in diff",
    suggested_fix: str = "Fix the issue",
) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        category="correctness",
        path=path,
        line_start=line_start,
        line_end=line_end,
        side=side,
        title=title or f"Finding {fid}",
        evidence=evidence,
        why_it_matters="Matters for safety",
        suggested_fix=suggested_fix,
        verification_proof="Checked against head_sha",
        source_stages=["code_correctness"],
        inline_eligible=inline_eligible,
        status=status,
    )


def test_github_publisher_imports_cleanly_without_cryptography() -> None:
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    script = """
import importlib
import importlib.abc
import sys

class BlockCrypto(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "cryptography" or fullname.startswith("cryptography."):
            raise ModuleNotFoundError("blocked")
        return None

sys.modules["cryptography"] = None
sys.meta_path.insert(0, BlockCrypto())
importlib.import_module("anvil_review.github_publisher")
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_check_run_transitions_idempotent_update_and_details_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(
        client,
        store,
        public_base_url="https://reviews.example.test/static/",
        time_fn=lambda: datetime(2026, 12, 5, 14, 0, 0, tzinfo=timezone.utc),
    )

    job = _make_job(store)
    q_res = pub.on_queued(job)
    p_res = pub.on_in_progress(job)
    c_res = pub.on_completed(
        job,
        {
            "status": "completed",
            "round_number": 1,
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )

    assert q_res["check_run_id"] == p_res["check_run_id"] == c_res["check_run_id"]
    assert len(state["check_runs"]) == 1
    cr = state["check_runs"][q_res["check_run_id"]]
    assert cr["status"] == "completed"
    assert cr["conclusion"] == "success"
    expected_url = f"https://reviews.example.test/static/cases/{c_res['case_id']}/case.html"
    assert cr["details_url"] == expected_url
    assert c_res["details_url"] == expected_url

    cr_posts = [c for c in state["calls"] if c[0] == "POST" and c[1].endswith("/check-runs")]
    cr_patches = [c for c in state["calls"] if c[0] == "PATCH" and "/check-runs/" in c[1]]
    assert len(cr_posts) == 1
    assert len(cr_patches) == 2
    store.close()


def test_check_run_created_when_completed_called_directly_and_stale_404_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, public_base_url="https://reviews.example.test")

    job = _make_job(store)
    res1 = pub.on_completed(
        job,
        {
            "case_id": "case-direct",
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
        },
        details_url="https://custom.example.test/cases/case-direct/case.html?round=1",
    )
    assert res1["conclusion"] == "neutral"
    assert res1["details_url"] == "https://custom.example.test/cases/case-direct/case.html?round=1"
    assert len(state["check_runs"]) == 1

    # Simulate stale cached check_run_id returning 404 -> creates fresh check run
    state["stale_check_run_ids"].add(res1["check_run_id"])
    res2 = pub.on_failed(job, "worker crashed")
    assert res2["conclusion"] == "failure"
    assert res2["check_run_id"] != res1["check_run_id"]
    assert len(state["check_runs"]) == 2
    store.close()


@pytest.mark.parametrize(
    ("result", "expected_conclusion"),
    [
        ({"status": "completed", "summary": {"recommendation": "Approve", "blockers": 0}}, "success"),
        ({"status": "completed", "summary": {"recommendation": "Changes Requested", "blockers": 0}}, "action_required"),
        ({"status": "completed", "summary": {"recommendation": "Approve", "blockers": 1}}, "action_required"),
        ({"status": "completed", "summary": {"recommendation": "Comment", "blockers": 0}}, "neutral"),
        ({"status": "degraded", "summary": {"recommendation": "Approve", "blockers": 0}}, "neutral"),
        ({"status": "degraded", "summary": {"recommendation": "Comment", "blockers": 1}}, "action_required"),
        ({"status": "skipped", "summary": {"recommendation": "Comment", "blockers": 0}}, "neutral"),
        ({"status": "failed", "summary": {"recommendation": "Error", "blockers": 0}}, "failure"),
        ({"status": "completed", "summary": {"recommendation": "Error", "blockers": 0}}, "failure"),
    ],
)
def test_conclusion_mapping_matrix(result: dict[str, Any], expected_conclusion: str) -> None:
    assert map_check_run_conclusion(result) == expected_conclusion


def test_unsafe_details_url_and_public_base_url_are_omitted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, public_base_url="javascript:alert(1)")

    job = _make_job(store)
    res = pub.on_queued(job, details_url="https://user:pass@evil.example.test/case")
    assert res["details_url"] is None
    cr = state["check_runs"][res["check_run_id"]]
    assert "details_url" not in cr
    store.close()


def test_living_summary_comment_round1_creates_and_round2_updates_in_place(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(
        client,
        store,
        public_base_url="https://reviews.example.test",
    )

    job1 = _make_job(store, head_sha="aaaa1111")
    r1 = pub.on_completed(
        job1,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Changes Requested", "blockers": 1},
        },
    )
    assert r1["comment_action"] == "created"
    assert len(state["issue_comments"]) == 1
    case_id, saved_cid = store.get_or_create_pr_case("acme/widget", 17)
    assert saved_cid == r1["comment_id"]
    assert f"<!-- anvil-review:case={case_id} -->" in state["issue_comments"][0]["body"]

    # Round 2 on a new commit updates the same comment in place
    job2 = _make_job(store, head_sha="bbbb2222")
    r2 = pub.on_completed(
        job2,
        {
            "round_number": 2,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert r2["comment_action"] == "updated"
    assert r2["comment_id"] == r1["comment_id"]
    assert len(state["issue_comments"]) == 1
    body_r2 = state["issue_comments"][0]["body"]
    assert "Round 2" in body_r2
    assert "Approve" in body_r2
    assert f"https://reviews.example.test/cases/{case_id}/case.html" in body_r2
    store.close()


def test_living_comment_discovery_via_list_issue_comments_and_404_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, max_comment_pages=5)

    case_id, living_id = store.get_or_create_pr_case("acme/widget", 17)
    assert living_id is None

    # Seed 105 comments across 2 pages so pagination must reach page 2
    for idx in range(1, 105):
        state["issue_comments"].append({"id": idx, "body": f"unrelated comment {idx}"})
    state["issue_comments"].append(
        {"id": 777, "body": f"<!-- anvil-review:case={case_id} -->\nOld Round 1"}
    )

    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 2,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert res["comment_action"] == "updated"
    assert res["comment_id"] == 777
    assert store.get_or_create_pr_case("acme/widget", 17)[1] == 777
    assert len(state["issue_comments"]) == 105

    # Now make comment 777 return 404 (deleted externally) -> recreates & updates store
    state["stale_comment_ids"].add(777)
    state["issue_comments"] = [c for c in state["issue_comments"] if c["id"] != 777]
    job_r3 = _make_job(store, head_sha="cccc3333")
    res3 = pub.on_completed(
        job_r3,
        {
            "round_number": 3,
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
        },
    )
    assert res3["comment_action"] == "created"
    assert res3["comment_id"] != 777
    assert store.get_or_create_pr_case("acme/widget", 17)[1] == res3["comment_id"]
    store.close()


def test_living_comment_uses_case_dir_case_json_when_present(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    case_id, _ = store.get_or_create_pr_case("acme/widget", 17)

    case_dir = tmp_path / "cases" / case_id
    judge_rel = "rounds/round-01/verifier_judge.md"
    (case_dir / "rounds" / "round-01").mkdir(parents=True, exist_ok=True)
    (case_dir / judge_rel).write_text("# Judge\n", encoding="utf-8")
    case_rec = CaseRecord(
        case_id=case_id,
        title="PR #17",
        repo="acme/widget",
        base_ref="main",
        created_at="2026-12-05T12:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-05T12:01:00+00:00",
                base_sha="00001111",
                head_sha="deadbeef00001111222233334444555566667777",
                prior_head_sha=None,
                harness="codex",
                stages={
                    "verifier_judge": StageArtifact(
                        stage="verifier_judge",
                        harness="codex",
                        model=None,
                        exit_code=0,
                        duration_s=1.0,
                        report_relpath=judge_rel,
                    )
                },
                summary=ReviewSummary(recommendation="Approve"),
            )
        ],
    )
    save_case(case_dir, case_rec)

    pub = GitHubReviewPublisher(
        client,
        store,
        cases_root=tmp_path / "cases",
        public_base_url="https://reviews.example.test",
    )
    job = _make_job(store)
    pub.on_completed(
        job,
        {
            "case_id": case_id,
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )

    body = state["issue_comments"][0]["body"]
    assert f"https://reviews.example.test/cases/{case_id}/case.html" in body
    assert f"https://reviews.example.test/cases/{case_id}/rounds/round-01/verifier_judge.md" in body
    store.close()


def test_inline_comments_filter_prioritize_cap_and_format(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, public_base_url="https://reviews.example.test")

    findings = [
        _make_finding("F-SUB", severity="subtract", line_start=2, line_end=2),
        _make_finding("F-NIT", severity="nit", line_start=3, line_end=3),
        _make_finding("F-OFFHUNK", severity="blocker", line_start=4, line_end=4, inline_eligible=False),
        _make_finding("F-RES", severity="blocker", line_start=5, line_end=5, status="resolved"),
        _make_finding("F-SUP", severity="should_fix", line_start=6, line_end=6, status="suppressed"),
        _make_finding("F-SF-1", severity="should_fix", path="a.py", line_start=10, line_end=10),
        _make_finding("F-SF-2", severity="should_fix", path="b.py", line_start=20, line_end=20),
        _make_finding("F-SF-3", severity="should_fix", path="c.py", line_start=30, line_end=30),
        _make_finding("F-SF-4", severity="should_fix", path="d.py", line_start=40, line_end=40),
        _make_finding("F-BLK-2", severity="blocker", path="z.py", line_start=50, line_end=55),
        _make_finding("F-BLK-1", severity="blocker", path="m.py", line_start=12, line_end=12),
    ]
    report = VerificationReport(
        recommendation="Changes Requested",
        verified_findings=findings,
        counts={"blockers": 3, "should_fix": 4, "subtract": 1, "nits": 1},
    )

    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Changes Requested", "blockers": 3, "should_fix": 4},
            "verification_report": report.to_dict(),
        },
    )

    assert res["inline_attempted"] == 5
    assert res["inline_posted"] == 5
    assert res["inline_fallback_used"] is False
    assert len(state["pr_reviews"]) == 1
    review = state["pr_reviews"][0]
    assert review["event"] == "COMMENT"
    assert review["commit_id"] == job.head_sha
    posted_comments = review["comments"]
    assert len(posted_comments) == 5

    # Must include the 2 active inline-eligible blockers first, then 3 should_fix
    posted_bodies = "\n".join(c["body"] for c in posted_comments)
    for excluded_id in ("F-SUB", "F-NIT", "F-OFFHUNK", "F-RES", "F-SUP", "F-SF-4"):
        assert excluded_id not in posted_bodies

    assert "F-BLK-1" in posted_comments[0]["body"]
    assert "F-BLK-2" in posted_comments[1]["body"]
    assert "start_line" not in posted_comments[0]  # single line
    assert posted_comments[1]["start_line"] == 50
    assert posted_comments[1]["line"] == 55
    assert posted_comments[1]["start_side"] == "RIGHT"
    assert posted_comments[1]["side"] == "RIGHT"
    store.close()


def test_inline_comments_skipped_when_none_eligible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    report = VerificationReport(
        recommendation="Comment",
        verified_findings=[
            _make_finding("F-NIT", severity="nit", line_start=5, line_end=5),
            _make_finding("F-SUB", severity="subtract", line_start=6, line_end=6),
            _make_finding("F-OFF", severity="blocker", inline_eligible=False, line_start=7, line_end=7),
        ],
    )
    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
            "verification_report": report.to_dict(),
        },
    )
    assert res["inline_attempted"] == 0
    assert res["inline_posted"] == 0
    assert state["pr_reviews"] == []
    assert len(state["issue_comments"]) == 1
    assert len(state["check_runs"]) == 1
    store.close()


def test_http_422_inline_review_falls_back_gracefully_to_summary_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport(fail_inline_status=422)
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, public_base_url="https://reviews.example.test")

    report = VerificationReport(
        recommendation="Changes Requested",
        verified_findings=[_make_finding("F-BLK", severity="blocker", line_start=12, line_end=12)],
        counts={"blockers": 1},
    )
    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Changes Requested", "blockers": 1},
            "verification_report": report.to_dict(),
        },
    )

    assert res["inline_attempted"] == 1
    assert res["inline_posted"] == 0
    assert res["inline_fallback_used"] is True
    assert res["warnings"]
    assert "422" in res["warnings"][0]
    assert len(state["issue_comments"]) == 1
    comment_body = state["issue_comments"][0]["body"]
    assert f"<!-- anvil-review:case={res['case_id']} -->" in comment_body
    assert "\n\n- **Inline review fallback:**" in comment_body
    assert "HTTP 422" in comment_body
    cr = state["check_runs"][res["check_run_id"]]
    assert cr["status"] == "completed"
    assert cr["conclusion"] == "action_required"
    store.close()


def test_non_422_inline_review_error_propagates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, _ = _make_fake_github_transport(fail_inline_status=500)
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    report = VerificationReport(
        recommendation="Changes Requested",
        verified_findings=[_make_finding("F-BLK", severity="blocker", line_start=12, line_end=12)],
        counts={"blockers": 1},
    )
    job = _make_job(store)
    with pytest.raises(GitHubAPIError) as exc_info:
        pub.on_completed(
            job,
            {
                "round_number": 1,
                "status": "completed",
                "summary": {"recommendation": "Changes Requested", "blockers": 1},
                "verification_report": report.to_dict(),
            },
        )
    assert exc_info.value.status_code == 500
    store.close()


def test_publisher_redacts_secrets_from_all_outbound_payloads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store, public_base_url="https://reviews.example.test")

    synthetic_ghp = "ghp_SyntheticSecretToken1234567890"
    synthetic_pat = "github_pat_SyntheticPatToken1234567890"
    synthetic_bearer = "Bearer super_secret_token_9999999999"

    finding = _make_finding(
        "F-SEC",
        severity="blocker",
        title=f"Leaked {synthetic_ghp}",
        evidence=f"Header {synthetic_bearer}",
        suggested_fix=f"Remove {synthetic_pat}",
    )
    report = VerificationReport(
        recommendation="Changes Requested",
        verified_findings=[finding],
        counts={"blockers": 1},
    )
    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 1,
            "status": "completed",
            "status_reason": f"Detail with {synthetic_ghp}",
            "summary": {"recommendation": "Changes Requested", "blockers": 1},
            "verification_report": report.to_dict(),
        },
    )
    fail_res = pub.on_failed(job, f"Crash token {synthetic_pat}")

    serialized = json.dumps(
        {
            "check_runs": state["check_runs"],
            "issue_comments": state["issue_comments"],
            "pr_reviews": state["pr_reviews"],
            "calls": state["calls"],
            "res": res,
            "fail_res": fail_res,
        }
    )
    for secret in ("ghp_SyntheticSecretToken1234567890", "github_pat_SyntheticPatToken1234567890", "super_secret_token_9999999999"):
        assert secret not in serialized
    store.close()


def test_on_failed_comment_behavior_and_max_inline_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    # Without prior living_comment_id or result, on_failed only updates Check Run
    job1 = _make_job(store, pr_number=31, head_sha="1111aaaa")
    fail1 = pub.on_failed(job1, "sandbox error")
    assert fail1["conclusion"] == "failure"
    assert fail1["comment_action"] == "skipped"
    assert state["issue_comments"] == []

    # Respects result['max_inline_comments'] override (e.g. 2)
    job2 = _make_job(store, pr_number=32, head_sha="2222bbbb")
    findings = [
        _make_finding(f"F-{i}", severity="blocker", path=f"f{i}.py", line_start=i + 1, line_end=i + 1)
        for i in range(4)
    ]
    res2 = pub.on_completed(
        job2,
        {
            "round_number": 1,
            "status": "completed",
            "max_inline_comments": 2,
            "summary": {"recommendation": "Changes Requested", "blockers": 4},
            "verification_report": VerificationReport(
                recommendation="Changes Requested",
                verified_findings=findings,
                counts={"blockers": 4},
            ).to_dict(),
        },
    )
    assert res2["inline_attempted"] == 2
    assert res2["inline_posted"] == 2
    assert len(state["issue_comments"]) == 1

    # Round 2 failure on PR #32 updates the existing living comment in place
    job2_r2 = _make_job(store, pr_number=32, head_sha="3333cccc")
    fail2 = pub.on_failed(job2_r2, "judge timed out")
    assert fail2["comment_action"] == "updated"
    assert fail2["comment_id"] == res2["comment_id"]
    assert len(state["issue_comments"]) == 1
    assert "judge timed out" in state["issue_comments"][0]["body"]
    store.close()


def test_resolve_case_dir_containment_and_candidate_selection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, _ = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    cases_root = tmp_path / "cases"
    cases_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "case.json").write_text("{}", encoding="utf-8")

    pub = GitHubReviewPublisher(client, store, cases_root=cases_root)

    for bad_id in ("../outside", "/etc", "..", ".", " case-1", "case-1 ", "a/b", "a\\b", "a\x00b", "a.b"):
        assert (
            pub._resolve_case_dir(
                bad_id,
                {
                    "case_dir": str(outside),
                    "outputs": {"case_html": str(outside / "case.html")},
                },
            )
            is None
        )

    # Symlink inside cases_root escaping outside is also rejected
    symlink_case = cases_root / "sym-case"
    symlink_case.symlink_to(outside, target_is_directory=True)
    assert pub._resolve_case_dir("sym-case") is None

    # Safe case_id ignores uncontained outputs/case_dir and stays inside cases_root
    safe_dir = pub._resolve_case_dir(
        "case-safe",
        {
            "case_dir": str(outside),
            "outputs": {"case_html": str(outside / "case.html")},
        },
    )
    assert safe_dir == (cases_root / "case-safe").resolve()

    # Without cases_root: rejects unexpected artifact filenames and prefers candidate with case.json
    pub_no_root = GitHubReviewPublisher(client, store)
    dir_no_case = tmp_path / "no_case"
    dir_no_case.mkdir()
    dir_with_case = tmp_path / "with_case"
    dir_with_case.mkdir()
    (dir_with_case / "case.json").write_text("{}", encoding="utf-8")

    assert (
        pub_no_root._resolve_case_dir(
            "case-1",
            {"outputs": {"case_html": str(dir_with_case / "evil.txt")}},
        )
        is None
    )
    resolved = pub_no_root._resolve_case_dir(
        "case-1",
        {
            "case_dir": str(dir_no_case),
            "outputs": {"pr_comment_md": str(dir_with_case / "pr-comment.md")},
        },
    )
    assert resolved == dir_with_case.resolve()
    store.close()


def test_round2_on_failed_does_not_overwrite_with_stale_round1_approve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    case_id, _ = store.get_or_create_pr_case("acme/widget", 17)
    cases_root = tmp_path / "cases"
    case_dir = cases_root / case_id
    head_r1 = "aaaa111100001111222233334444555566667777"
    head_r2 = "bbbb222200001111222233334444555566667777"

    case_rec = CaseRecord(
        case_id=case_id,
        title="PR #17",
        repo="acme/widget",
        base_ref="main",
        created_at="2026-12-05T12:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-05T12:01:00+00:00",
                base_sha="00001111",
                head_sha=head_r1,
                prior_head_sha=None,
                harness="codex",
                summary=ReviewSummary(recommendation="Approve", blockers=0),
                status="completed",
            )
        ],
    )
    save_case(case_dir, case_rec)

    pub = GitHubReviewPublisher(
        client,
        store,
        cases_root=cases_root,
        public_base_url="https://reviews.example.test",
    )
    job1 = _make_job(store, head_sha=head_r1)
    r1 = pub.on_completed(
        job1,
        {
            "case_id": case_id,
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert "Approve" in state["issue_comments"][0]["body"]

    # Case A: Round 2 fails with result=None (case.json still has Round 1 Approve)
    job2 = _make_job(store, head_sha=head_r2)
    fail_res = pub.on_failed(job2, "sandbox failed")
    assert fail_res["comment_id"] == r1["comment_id"]
    body_after_fail = state["issue_comments"][0]["body"]
    assert "sandbox failed" in body_after_fail
    assert "`Approve`" not in body_after_fail
    assert "`failed`" in body_after_fail

    # Case B: Round 2 fails with partial result before case.json was updated
    job3 = _make_job(store, head_sha="cccc333300001111222233334444555566667777")
    pub.on_failed(
        job3,
        "judge parse error",
        result={
            "case_id": case_id,
            "round_number": 2,
            "status": "failed",
            "status_reason": "judge parse error",
            "summary": {"recommendation": "Error", "blockers": 0},
        },
    )
    body_after_partial = state["issue_comments"][0]["body"]
    assert "Round 2" in body_after_partial
    assert "judge parse error" in body_after_partial
    assert "`Approve`" not in body_after_partial
    store.close()


def test_policy_max_inline_comments_and_zero_verified_no_unverified_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    findings = [
        _make_finding(f"F-{i}", severity="blocker", path=f"src/f{i}.py", line_start=i + 1, line_end=i + 1)
        for i in range(4)
    ]

    # 1. Policy RepoPolicy(base_sha=..., max_inline_comments=2) enforced
    job1 = _make_job(store, pr_number=41, head_sha="11110000")
    res1 = pub.on_completed(
        job1,
        {
            "round_number": 1,
            "status": "completed",
            "repo_policy": RepoPolicy(base_sha="00001111", max_inline_comments=2),
            "summary": {"recommendation": "Changes Requested", "blockers": 4},
            "verification_report": VerificationReport(
                recommendation="Changes Requested",
                verified_findings=findings,
                inline_findings=findings[:2],
                counts={"blockers": 4, "inline_selected": 2},
            ).to_dict(),
        },
    )
    assert res1["inline_attempted"] == 2
    assert res1["inline_posted"] == 2

    # 2. Policy max_inline_comments=0 suppresses inline comments even if verified_findings is non-empty
    job2 = _make_job(store, pr_number=42, head_sha="22220000")
    res2 = pub.on_completed(
        job2,
        {
            "round_number": 1,
            "status": "completed",
            "policy": RepoPolicy(base_sha="00001111", max_inline_comments=0),
            "summary": {"recommendation": "Changes Requested", "blockers": 4},
            "verification_report": VerificationReport(
                recommendation="Changes Requested",
                verified_findings=findings,
                inline_findings=[],
                counts={"blockers": 4, "inline_selected": 0},
            ).to_dict(),
        },
    )
    assert res2["inline_attempted"] == 0
    assert res2["inline_posted"] == 0

    # 3. 0 verified findings in VerificationReport NEVER falls back to unverified result["findings"]
    job3 = _make_job(store, pr_number=43, head_sha="33330000")
    res3 = pub.on_completed(
        job3,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
            "verification_report": VerificationReport(
                recommendation="Comment",
                verified_findings=[],
                inline_findings=[],
                counts={"blockers": 0, "inline_selected": 0},
            ).to_dict(),
            "findings": [f.to_dict() for f in findings],
        },
    )
    assert res3["inline_attempted"] == 0
    assert res3["inline_posted"] == 0

    # 4. report.counts["inline_selected"]=2 caps verified_findings even without explicit policy field
    job4 = _make_job(store, pr_number=44, head_sha="44440000")
    res4 = pub.on_completed(
        job4,
        {
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Changes Requested", "blockers": 4},
            "verification_report": VerificationReport(
                recommendation="Changes Requested",
                verified_findings=findings,
                inline_findings=[],
                counts={"blockers": 4, "inline_selected": 2},
            ).to_dict(),
        },
    )
    assert res4["inline_attempted"] == 2
    assert res4["inline_posted"] == 2
    assert len(state["pr_reviews"]) == 2  # job1 + job4

    with pytest.raises(ValueError):
        select_inline_findings(findings, max_inline_comments=True)  # type: ignore[arg-type]
    store.close()


def test_manual_rerun_gets_fresh_check_run_and_concurrent_same_job_is_atomic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()

    def slow_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        if method == "POST" and url.endswith("/check-runs"):
            time.sleep(0.02)
        return transport(method, url, headers, body)

    client = _make_client(monkeypatch, slow_transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    shared_sha = "deadbeef00001111222233334444555566667777"
    job1, _ = store.enqueue_job(
        "acme/widget",
        17,
        shared_sha,
        payload={"installation": {"id": 999}},
    )
    r1 = pub.on_completed(
        job1,
        {"status": "completed", "summary": {"recommendation": "Approve", "blockers": 0}},
    )

    # Manual rerun on the EXACT SAME head_sha gets a new job_id -> must create a new Check Run
    job2, _ = store.enqueue_job(
        "acme/widget",
        17,
        shared_sha,
        allow_rerun=True,
        payload={"installation": {"id": 999}},
    )
    assert job2.job_id != job1.job_id
    q2 = pub.on_queued(job2)
    assert q2["check_run_id"] != r1["check_run_id"]
    assert state["check_runs"][r1["check_run_id"]]["status"] == "completed"
    assert state["check_runs"][q2["check_run_id"]]["status"] == "queued"

    # Concurrent transitions on the SAME job3 create only 1 Check Run
    job3, _ = store.enqueue_job(
        "acme/widget",
        18,
        shared_sha,
        payload={"installation": {"id": 999}},
    )
    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []

    def run_queued() -> None:
        try:
            results.append(pub.on_queued(job3))
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def run_progress() -> None:
        try:
            results.append(pub.on_in_progress(job3))
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=run_queued)
    t2 = threading.Thread(target=run_progress)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert not errors
    assert len(results) == 2
    assert results[0]["check_run_id"] == results[1]["check_run_id"]
    store.close()


def test_human_comment_spoofing_skipped_marker_fallback_and_case_id_url_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(
        client,
        store,
        public_base_url="https://reviews.example.test",
    )

    pr_case_id, _ = store.get_or_create_pr_case("acme/widget", 17)
    # Human user quoting the hidden marker must be ignored
    state["issue_comments"].append(
        {
            "id": 901,
            "user": {"type": "User", "login": "outsider"},
            "body": f"Quoting <!-- anvil-review:case={pr_case_id} --> in discussion",
        }
    )
    # Bot comment with the marker should be matched
    state["issue_comments"].append(
        {
            "id": 902,
            "user": {"type": "Bot", "login": "anvil-review[bot]"},
            "body": f"<!-- anvil-review:case={pr_case_id} -->\nRound 1",
        }
    )

    job = _make_job(store)
    res = pub.on_completed(
        job,
        {
            "round_number": 2,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert res["comment_action"] == "updated"
    assert res["comment_id"] == 902
    assert "Quoting" in state["issue_comments"][0]["body"]

    # Secret in case_id is redacted before entering details_url; empty sanitized marker falls back to pr_case_id
    job2 = _make_job(store, pr_number=19)
    pr_case_19, _ = store.get_or_create_pr_case("acme/widget", 19)
    secret_case_id = "case-ghp_SyntheticCaseSecret1234567890"
    res2 = pub.on_completed(
        job2,
        {
            "case_id": secret_case_id,
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
        },
    )
    assert "ghp_SyntheticCaseSecret1234567890" not in str(res2["details_url"])
    assert "REDACTED" in str(res2["details_url"])

    # Empty-after-sanitization case_id ('<<<>>>') falls back cleanly to pr_case_id marker
    job3 = _make_job(store, pr_number=20)
    pr_case_20, _ = store.get_or_create_pr_case("acme/widget", 20)
    res3 = pub.on_completed(
        job3,
        {
            "case_id": "<<<>>>",
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Comment", "blockers": 0},
        },
    )
    posted_20 = [c for c in state["issue_comments"] if c["id"] == res3["comment_id"]][0]
    assert f"<!-- anvil-review:case={pr_case_20} -->" in posted_20["body"]
    store.close()


def test_on_interrupted_persisted_check_run_id_avoids_listing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "cancelled" in VALID_CHECK_CONCLUSIONS

    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub1 = GitHubReviewPublisher(client, store)

    job, _ = store.enqueue_job(
        "acme/widget",
        17,
        "deadbeef00001111222233334444555566667777",
        payload={"installation": {"id": 999}},
    )
    in_prog = pub1.on_in_progress(job)
    cr_id = in_prog["check_run_id"]
    assert store.get_job_check_run_id(job.job_id) == cr_id

    # Simulate process restart with a fresh GitHubReviewPublisher (empty in-memory cache)
    state["calls"].clear()
    claimed = store.claim_next_ready_job()
    assert claimed is not None
    recovered = store.fail_interrupted_jobs()
    assert len(recovered) == 1 and recovered[0].check_run_id == cr_id

    pub2 = GitHubReviewPublisher(_make_client(monkeypatch, transport), store)
    out = pub2.on_interrupted(recovered[0])
    assert out is not None
    assert out["conclusion"] == "cancelled"
    assert out["source"] == "persisted"
    assert out["closed_check_run_ids"] == [cr_id]

    # Fast path MUST NOT call GET .../check-runs
    get_cr_calls = [c for c in state["calls"] if c[0] == "GET" and "/check-runs" in c[1]]
    assert get_cr_calls == []

    updated_run = state["check_runs"][cr_id]
    assert updated_run["status"] == "completed"
    assert updated_run["conclusion"] == "cancelled"
    assert updated_run["output"]["title"] == "Review interrupted"
    assert updated_run["output"]["summary"] == (
        "Interrupted by a server restart. Comment `@anvil-review` to re-run."
    )
    store.close()


def test_on_interrupted_fallback_filters_strictly_and_never_touches_foreign_apps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)

    job = _make_job(store)
    # Seed 5 Check Runs directly in fake GitHub state (no persisted check_run_id):
    # 201: own app + matching external_id -> SHOULD close
    state["check_runs"][201] = {
        "id": 201,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": job.job_id,
        "app": {"id": 42},
    }
    # 202: own app + absent external_id -> SHOULD close
    state["check_runs"][202] = {
        "id": 202,
        "name": "Anvil Review",
        "status": "queued",
        "external_id": None,
        "app": {"id": 42},
    }
    # 203: own app + different job's external_id -> MUST NOT touch
    state["check_runs"][203] = {
        "id": 203,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": "other-job-id",
        "app": {"id": 42},
    }
    # 204: own app + matching external_id but already completed -> MUST NOT touch
    state["check_runs"][204] = {
        "id": 204,
        "name": "Anvil Review",
        "status": "completed",
        "conclusion": "success",
        "external_id": job.job_id,
        "app": {"id": 42},
    }
    # 205: FOREIGN app + absent external_id -> MUST NOT touch
    state["check_runs"][205] = {
        "id": 205,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": None,
        "app": {"id": 99999},
    }
    # 206: FOREIGN app even with colliding external_id -> MUST NOT touch
    state["check_runs"][206] = {
        "id": 206,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": job.job_id,
        "app": {"id": 99999},
    }

    res = pub.on_interrupted(job)
    assert res is not None
    assert res["source"] == "fallback"
    assert res["closed_check_run_ids"] == [201, 202]

    assert state["check_runs"][201]["status"] == "completed"
    assert state["check_runs"][201]["conclusion"] == "cancelled"
    assert state["check_runs"][202]["status"] == "completed"
    assert state["check_runs"][202]["conclusion"] == "cancelled"

    assert state["check_runs"][203]["status"] == "in_progress"
    assert state["check_runs"][204]["conclusion"] == "success"
    assert state["check_runs"][205]["status"] == "in_progress"
    assert state["check_runs"][206]["status"] == "in_progress"
    store.close()


def test_on_interrupted_catches_and_redacts_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def failing_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del headers, body
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": "ghs_tok", "expires_at": "2099-01-01T00:00:00Z"}).encode(
                    "utf-8"
                ),
            )
        return HTTPResponse(
            500,
            {},
            json.dumps({"message": "Internal error Bearer ghp_secret_token_999"}).encode("utf-8"),
        )

    client = _make_client(monkeypatch, failing_transport)
    store = QueueStore(tmp_path / "queue.db")
    pub = GitHubReviewPublisher(client, store)
    job = _make_job(store)
    store.set_job_check_run_id(job.job_id, 555)
    job.check_run_id = 555

    with caplog.at_level("WARNING"):
        result = pub.on_interrupted(job)
    assert result is not None
    assert result["status"] == "error"
    assert result["cleanup_complete"] is False
    assert "ghp_secret_token_999" not in str(result["error"])
    assert "REDACTED" in str(result["error"])
    assert any("Failed to close interrupted Check Run" in r.message for r in caplog.records)
    assert all("ghp_secret_token_999" not in r.message for r in caplog.records)
    assert any("REDACTED" in r.message for r in caplog.records)

    # HTTP 403 on persisted PATCH (e.g., GitHub rate limit) is retryable, NOT terminal
    def rate_limit_403_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del headers, body
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": "ghs_tok", "expires_at": "2099-01-01T00:00:00Z"}).encode(
                    "utf-8"
                ),
            )
        return HTTPResponse(
            403,
            {"Retry-After": "60", "X-RateLimit-Remaining": "0"},
            json.dumps({"message": "API rate limit exceeded"}).encode("utf-8"),
        )

    rl_pub = GitHubReviewPublisher(_make_client(monkeypatch, rate_limit_403_transport), store)
    rl_out = rl_pub.on_interrupted(job)
    assert rl_out["status"] == "error"
    assert rl_out["cleanup_complete"] is False

    # HTTP 403 on per-run fallback PATCH is retryable (in failed_check_run_ids, cleanup_complete=False)
    fb_403_job = _make_job(store, pr_number=58)

    def fallback_403_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del headers, body
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": "ghs_tok", "expires_at": "2099-01-01T00:00:00Z"}).encode(
                    "utf-8"
                ),
            )
        if method == "GET" and "/check-runs" in url:
            return HTTPResponse(
                200,
                {},
                json.dumps(
                    {
                        "total_count": 1,
                        "check_runs": [
                            {
                                "id": 701,
                                "name": "Anvil Review",
                                "status": "in_progress",
                                "external_id": fb_403_job.job_id,
                                "app": {"id": 42},
                            }
                        ],
                    }
                ).encode("utf-8"),
            )
        if method == "PATCH" and url.endswith("/check-runs/701"):
            return HTTPResponse(
                403,
                {},
                json.dumps({"message": "Secondary rate limit"}).encode("utf-8"),
            )
        return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))

    fb_403_pub = GitHubReviewPublisher(_make_client(monkeypatch, fallback_403_transport), store)
    fb_403_out = fb_403_pub.on_interrupted(fb_403_job)
    assert fb_403_out["failed_check_run_ids"] == [701]
    assert fb_403_out["cleanup_complete"] is False

    # Terminal HTTP 404/410/422 errors & invalid job ValueError set cleanup_complete=True so retries stop
    for status_code in (404, 410, 422):
        def terminal_transport(
            method: str,
            url: str,
            headers: dict[str, str],
            body: bytes | None,
            *,
            code: int = status_code,
        ) -> HTTPResponse:
            del headers, body
            if method == "POST" and url.endswith("/access_tokens"):
                return HTTPResponse(
                    201,
                    {},
                    json.dumps({"token": "ghs_tok", "expires_at": "2099-01-01T00:00:00Z"}).encode(
                        "utf-8"
                    ),
                )
            return HTTPResponse(
                code,
                {},
                json.dumps({"message": f"Terminal HTTP {code} Bearer ghp_term_secret"}).encode("utf-8"),
            )

        term_pub = GitHubReviewPublisher(_make_client(monkeypatch, terminal_transport), store)
        term_job = _make_job(store, pr_number=60 + status_code)
        caplog.clear()
        with caplog.at_level("WARNING"):
            term_out = term_pub.on_interrupted(term_job)
        assert term_out is not None
        assert term_out["status"] == "terminal_error"
        assert term_out["cleanup_complete"] is True
        assert "ghp_term_secret" not in str(term_out["error"])

    # Per-run fallback HTTP 410 with zero closed runs reports status="terminal_error", conclusion=None
    def fallback_410_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del headers, body
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": "ghs_tok", "expires_at": "2099-01-01T00:00:00Z"}).encode(
                    "utf-8"
                ),
            )
        if method == "GET" and "/check-runs" in url:
            return HTTPResponse(
                200,
                {},
                json.dumps(
                    {
                        "total_count": 1,
                        "check_runs": [
                            {
                                "id": 702,
                                "name": "Anvil Review",
                                "status": "in_progress",
                                "external_id": fb_403_job.job_id,
                                "app": {"id": 42},
                            }
                        ],
                    }
                ).encode("utf-8"),
            )
        if method == "PATCH" and url.endswith("/check-runs/702"):
            return HTTPResponse(410, {}, json.dumps({"message": "Gone"}).encode("utf-8"))
        return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))

    fb_410_pub = GitHubReviewPublisher(_make_client(monkeypatch, fallback_410_transport), store)
    fb_410_out = fb_410_pub.on_interrupted(fb_403_job)
    assert fb_410_out["status"] == "terminal_error"
    assert fb_410_out["conclusion"] is None
    assert fb_410_out["closed_check_run_ids"] == []
    assert fb_410_out["terminal_failed_check_run_ids"] == [702]
    assert fb_410_out["cleanup_complete"] is True

    # Missing installation_id raises ValueError inside on_interrupted -> terminal_error / cleanup_complete=True
    bad_job = _make_job(store, pr_number=99)
    bad_job.payload_json = "{}"
    bad_out = pub.on_interrupted(bad_job)
    assert bad_out is not None
    assert bad_out["status"] == "terminal_error"
    assert bad_out["cleanup_complete"] is True
    store.close()


def test_on_interrupted_edge_paths_cache_miss_404_fallback_non_numeric_app_and_partial_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    transport, state = _make_fake_github_transport()
    client = _make_client(monkeypatch, transport)
    store = QueueStore(tmp_path / "queue.db")
    pub1 = GitHubReviewPublisher(client, store)

    # 1. _publish_check_run consults QueueStore on cache miss across publisher instances
    job, _ = store.enqueue_job(
        "acme/widget",
        30,
        "aaaa1111bbbb2222cccc3333dddd4444eeee5555",
        payload={"installation": {"id": 999}},
    )
    q = pub1.on_queued(job)
    cr_id = q["check_run_id"]
    pub2 = GitHubReviewPublisher(_make_client(monkeypatch, transport), store)
    in_prog = pub2.on_in_progress(job)
    assert in_prog["check_run_id"] == cr_id
    post_count = sum(1 for c in state["calls"] if c[0] == "POST" and c[1].endswith("/check-runs"))
    assert post_count == 1

    # 2. on_interrupted reads QueueStore when job.check_run_id is None
    assert job.check_run_id is None
    out_from_db = pub2.on_interrupted(job)
    assert out_from_db is not None
    assert out_from_db["source"] == "persisted"
    assert out_from_db["closed_check_run_ids"] == [cr_id]
    assert not any(c[0] == "GET" and "/check-runs" in c[1] for c in state["calls"])

    # 3. Persisted ID returning HTTP 404 falls back to list_check_runs & continues past partial 500
    state["stale_check_run_ids"].add(cr_id)
    state["check_runs"][401] = {
        "id": 401,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": job.job_id,
        "app": {"id": 42},
    }
    state["check_runs"][402] = {
        "id": 402,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": None,
        "app": {"id": 42},
    }
    # Different check name from same app with external_id=None must be ignored client-side
    state["check_runs"][403] = {
        "id": 403,
        "name": "Other Check",
        "status": "in_progress",
        "external_id": None,
        "app": {"id": 42},
    }
    # Force PATCH 401 to fail with 500 while 402 succeeds
    def partial_fail_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        if method == "PATCH" and url.endswith("/check-runs/401"):
            return HTTPResponse(
                500,
                {},
                json.dumps({"message": "Transient error Bearer ghp_partial_secret_1"}).encode("utf-8"),
            )
        return transport(method, url, headers, body)

    pub_partial = GitHubReviewPublisher(_make_client(monkeypatch, partial_fail_transport), store)
    with caplog.at_level("WARNING"):
        out_404 = pub_partial.on_interrupted(job)
    assert out_404 is not None
    assert out_404["source"] == "fallback"
    assert out_404["closed_check_run_ids"] == [402]
    assert out_404["failed_check_run_ids"] == [401]
    assert out_404["cleanup_complete"] is False
    assert state["check_runs"][402]["conclusion"] == "cancelled"
    assert state["check_runs"][403]["status"] == "in_progress"
    assert all("ghp_partial_secret_1" not in r.message for r in caplog.records)

    # 3b. Two same-name runs on one commit: older orphan is found via filter=all even when newer run exists,
    #     and custom bot_mention appears in cancelled Check Run output
    job_multi_old = _make_job(store, pr_number=32, head_sha="deadbeef00001111222233334444555566669999")
    state["check_runs"].clear()
    state["check_runs"][610] = {
        "id": 610,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": job_multi_old.job_id,
        "app": {"id": 42},
    }
    state["check_runs"][620] = {
        "id": 620,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": "newer-other-job",
        "app": {"id": 42},
    }
    pub_custom_mention = GitHubReviewPublisher(
        _make_client(monkeypatch, transport),
        store,
        bot_mention="@custom-bot",
    )
    out_multi = pub_custom_mention.on_interrupted(job_multi_old)
    assert out_multi is not None
    assert out_multi["closed_check_run_ids"] == [610]
    assert out_multi["cleanup_complete"] is True
    assert state["check_runs"][610]["conclusion"] == "cancelled"
    assert "`@custom-bot`" in state["check_runs"][610]["output"]["summary"]
    assert state["check_runs"][620]["status"] == "in_progress"

    # 4. Non-numeric app_id -> own_app_id is None: skips external_id=None, closes exact external_id match
    slug_client = GitHubAppClient(
        app_id="non-numeric-app",
        private_key_pem="FAKE-PEM-NOT-REAL",
        transport=transport,
        max_retries=0,
    )
    job_slug = _make_job(store, pr_number=31)
    state["check_runs"].clear()
    state["check_runs"][501] = {
        "id": 501,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": job_slug.job_id,
        "app": {"id": 777},
    }
    state["check_runs"][502] = {
        "id": 502,
        "name": "Anvil Review",
        "status": "in_progress",
        "external_id": None,
        "app": {"id": 777},
    }
    pub_slug = GitHubReviewPublisher(slug_client, store)
    out_slug = pub_slug.on_interrupted(job_slug)
    assert out_slug is not None
    assert out_slug["source"] == "fallback"
    assert out_slug["closed_check_run_ids"] == [501]
    assert state["check_runs"][501]["conclusion"] == "cancelled"
    assert state["check_runs"][502]["status"] == "in_progress"
    list_urls = [c[1] for c in state["calls"] if c[0] == "GET" and "/check-runs" in c[1]]
    assert list_urls and "app_id=" not in list_urls[-1]
    store.close()


def test_format_inline_comment_body_includes_sanitized_contract_ref() -> None:
    from anvil_review.github_publisher import format_inline_comment_body

    f_with_ref = _make_finding("F1")
    f_with_ref.contract_ref = "docs/contracts.md#3-blind-separation-of-duties"
    body = format_inline_comment_body(f_with_ref)
    assert "**Contract ref:** `docs/contracts.md#3-blind-separation-of-duties`" in body

    f_injected = _make_finding("F2")
    f_injected.contract_ref = "docs/contracts.md#<script>bad</script>`\n## Break"
    body_inj = format_inline_comment_body(f_injected)
    assert "<script>" not in body_inj
    assert "\n## Break" not in body_inj
    assert "&lt;" not in body_inj
    assert "**Contract ref:** `docs/contracts.md#scriptbad/script ## Break`" in body_inj

    f_empty = _make_finding("F3")
    f_empty.contract_ref = "   "
    assert "**Contract ref:**" not in format_inline_comment_body(f_empty)


def test_format_inline_comment_body_embeds_sanitized_finding_marker() -> None:
    from anvil_review.github_publisher import format_inline_comment_body

    f_fp = _make_finding("F10")
    f_fp.fingerprint = "deadbeef0123456789abcdef01234567"
    body = format_inline_comment_body(f_fp)
    assert body.startswith("<!-- anvil-review:finding=deadbeef0123456789abcdef01234567 -->\n")

    f_dirty = _make_finding("F11")
    f_dirty.fingerprint = "fp<script>\n-->evil--id\x00"
    dirty_body = format_inline_comment_body(f_dirty)
    first_line = dirty_body.splitlines()[0]
    assert first_line == "<!-- anvil-review:finding=fpscript-evil-id -->"

    f_no_fp = _make_finding("F12")
    f_no_fp.fingerprint = ""
    assert "anvil-review:finding=" not in format_inline_comment_body(f_no_fp)

    f_ws_fp = _make_finding("F13")
    f_ws_fp.fingerprint = "<>\n"
    assert "anvil-review:finding=" not in format_inline_comment_body(f_ws_fp)


def test_publish_review_comment_reply_redacts_bounds_and_handles_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_replies: list[dict[str, Any]] = []
    fail_mode = {"fail": False}

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        del headers
        payload = json.loads(body.decode("utf-8")) if body else None
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps(
                    {
                        "token": "ghs_tok_pub_reply",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and "/pulls/comments/" in url:
            if fail_mode["fail"]:
                return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))
            return HTTPResponse(
                200,
                {},
                json.dumps({"id": 701, "body": "<!-- anvil-review:finding=fp-701 -->"}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/pulls/17/comments/701/replies"):
            if fail_mode["fail"]:
                return HTTPResponse(422, {}, json.dumps({"message": "Validation Failed"}).encode("utf-8"))
            seen_replies.append(dict(payload or {}))
            return HTTPResponse(
                201,
                {},
                json.dumps({"id": 801, "body": (payload or {}).get("body", "")}).encode("utf-8"),
            )
        return HTTPResponse(404, {}, json.dumps({"message": "Unhandled"}).encode("utf-8"))

    store = QueueStore(tmp_path / "q.sqlite3")
    try:
        client = _make_client(monkeypatch, transport)
        pub = GitHubReviewPublisher(client, store)
        job = _make_job(store)

        parent = pub.get_pull_request_review_comment(job, comment_id=701)
        assert parent is not None and parent["id"] == 701

        secret_body = ("Bearer ghp_supersecrettoken12345 " + ("x" * 70_000)).strip()
        res = pub.publish_review_comment_reply(job, comment_id=701, body=secret_body)
        assert res["status"] == "published"
        assert res["reply_id"] == 801
        assert len(seen_replies) == 1
        posted = seen_replies[0]["body"]
        assert "ghp_supersecrettoken12345" not in posted
        assert len(posted) <= 60_000

        fail_mode["fail"] = True
        assert pub.get_pull_request_review_comment(job, comment_id=701) is None
        err_res = pub.publish_review_comment_reply(job, comment_id=701, body="ok")
        assert err_res["status"] == "error"
        assert err_res["reply_id"] is None

        bad_id_res = pub.publish_review_comment_reply(job, comment_id=0, body="ok")
        assert bad_id_res["status"] == "error"
        empty_res = pub.publish_review_comment_reply(job, comment_id=701, body="   ")
        assert empty_res["status"] == "error"
    finally:
        store.close()


def test_add_issue_labels_and_publisher_non_fatal_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    label_requests: list[tuple[str, str, Any]] = []
    fail_labels = False

    base_transport, state = _make_fake_github_transport()

    def wrapping_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        if method == "POST" and url.endswith("/labels"):
            payload = json.loads(body.decode("utf-8")) if body else None
            label_requests.append((method, url, payload))
            if fail_labels:
                return HTTPResponse(422, {}, json.dumps({"message": "Label error"}).encode("utf-8"))
            return HTTPResponse(
                200,
                {},
                json.dumps(
                    [{"name": "preexisting"}, *({"name": l} for l in (payload or {}).get("labels", []))]
                ).encode("utf-8"),
            )
        return base_transport(method, url, headers, body)

    client = _make_client(monkeypatch, wrapping_transport)

    # Direct add_issue_labels validation checks
    with pytest.raises(ValueError, match="non-empty"):
        client.add_issue_labels(999, "acme/widget", 17, labels=[])
    with pytest.raises(ValueError, match="control"):
        client.add_issue_labels(999, "acme/widget", 17, labels=["bad\nlabel"])
    with pytest.raises(ValueError, match="length <= 50"):
        client.add_issue_labels(999, "acme/widget", 17, labels=["x" * 51])

    store = QueueStore(tmp_path / "queue-labels.db")
    pub = GitHubReviewPublisher(client, store)
    job = _make_job(store)

    res_ok = pub.on_completed(
        job,
        {
            "round_number": 1,
            "status": "completed",
            "diff_summary": {"labels": ["docs", "security"]},
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert res_ok["labels_applied"] == ["docs", "security"]
    assert res_ok["warnings"] == []
    assert len(label_requests) == 1
    assert label_requests[0][1].endswith("/repos/acme/widget/issues/17/labels")
    assert label_requests[0][2] == {"labels": ["docs", "security"]}

    # Label API failure must NOT fail Check Run or summary comment publishing.
    fail_labels = True
    job2 = _make_job(store, pr_number=18)
    res_fail = pub.on_completed(
        job2,
        {
            "round_number": 1,
            "status": "completed",
            "labels": ["security"],
            "summary": {"recommendation": "Approve", "blockers": 0},
        },
    )
    assert res_fail["status"] == "completed"
    assert res_fail["conclusion"] == "success"
    assert res_fail["check_run_id"] is not None
    assert res_fail["comment_id"] is not None
    assert res_fail["labels_applied"] == []
    assert any("Failed to apply PR labels" in w for w in res_fail["warnings"])
    store.close()


def test_remote_upload_failure_does_not_advertise_unpublished_round(tmp_path, monkeypatch):
    transport, state = _make_fake_github_transport()
    store = QueueStore(tmp_path / "queue.db")
    url = "https://reports.example.test"
    try:
        publisher = GitHubReviewPublisher(
            _make_client(monkeypatch, transport), store, public_base_url=url, defer_case_links=True
        )
        job = _make_job(store)
        publisher.on_queued(job)
        publisher.on_in_progress(job)
        publisher.on_failed(job, "Case File upload failed", result={"status": "completed"})
        payloads = json.dumps(state["calls"])
        assert url not in payloads
        assert "Case File upload failed" in payloads
        assert all(check["conclusion"] == "failure" for check in state["check_runs"].values())
    finally:
        store.close()
