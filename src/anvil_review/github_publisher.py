"""Decoupled GitHub App PR publisher for Check Runs, living comments, and inline reviews."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import logging
from pathlib import Path
import threading
from typing import Any, Callable
import urllib.parse

from .case_store import load_case, load_round_record
from .github_client import GitHubAPIError, GitHubAppClient
from .models import CaseRecord, ReviewSummary, RoundRecord
from .queue_store import QueueStore, ReviewJob
from .redact import redact_data, redact_text
from .render import _sanitize_contract_ref_md, format_pr_comment
from .verify import (
    DEFAULT_MAX_INLINE_COMMENTS,
    Finding,
    INLINE_ELIGIBLE_SEVERITIES,
    SEVERITY_RANK,
    VALID_SIDES,
    VerificationReport,
)


VALID_CHECK_CONCLUSIONS: frozenset[str] = frozenset(
    {"success", "action_required", "neutral", "failure", "cancelled"}
)
_TERMINAL_CLEANUP_HTTP_STATUSES: frozenset[int] = frozenset({404, 410, 422})

_LOGGER = logging.getLogger(__name__)
_INTERRUPTED_CHECK_TITLE = "Review interrupted"
_INTERRUPTED_CHECK_SUMMARY_TEMPLATE = (
    "Interrupted by a server restart. Comment `{bot_mention}` to re-run."
)

_MAX_CHECK_TITLE_CHARS = 255
_MAX_CHECK_SUMMARY_CHARS = 60000
_MAX_INLINE_BODY_CHARS = 60000
_MAX_CACHED_CHECK_RUNS = 1024
_EXPECTED_OUTPUT_FILENAMES: frozenset[str] = frozenset(
    {"case.html", "pr-comment.md", "case.md"}
)


def _utc_now_iso(time_fn: Callable[[], datetime] | None = None) -> str:
    now = time_fn() if time_fn is not None else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _non_empty_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return stripped
    return None


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bound_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3].rstrip() + "..."


def _sanitize_marker_id(case_id: str) -> str:
    cleaned = redact_text(case_id).replace("\r", "").replace("\n", "")
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    cleaned = cleaned.replace("<", "").replace(">", "")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned


def _build_finding_marker(fingerprint: str) -> str | None:
    if not isinstance(fingerprint, str):
        return None
    sanitized = _sanitize_marker_id(fingerprint).strip()
    if not sanitized:
        return None
    return f"<!-- anvil-review:finding={sanitized} -->"


def _build_case_marker(
    case_id: str,
    *,
    fallback_case_id: str | None = None,
) -> str:
    sanitized = _sanitize_marker_id(case_id).strip()
    if not sanitized and fallback_case_id is not None:
        sanitized = _sanitize_marker_id(fallback_case_id).strip()
    if not sanitized:
        raise ValueError("case_id produces an empty comment marker after sanitization")
    return f"<!-- anvil-review:case={sanitized} -->"


def _validate_http_url(
    raw_url: str | None,
    *,
    is_base_url: bool = False,
    for_markdown_link: bool = False,
) -> str | None:
    """Validate and normalize an ``http://`` or ``https://`` URL without userinfo or control chars."""
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if "\\" in cleaned or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        return None
    if (is_base_url or for_markdown_link) and (")" in cleaned or "(" in cleaned):
        return None
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if is_base_url and (parsed.query or parsed.fragment):
        return None
    return redact_text(cleaned)


def _derive_case_details_url(public_base_url: str | None, case_id: str) -> str | None:
    base = _validate_http_url(public_base_url, is_base_url=True)
    if base is None:
        return None
    redacted_id = redact_text(case_id)
    segment = redacted_id.strip()
    if not segment or segment in {".", ".."}:
        return None
    encoded_case = urllib.parse.quote(redacted_id, safe="")
    return f"{base.rstrip('/')}/cases/{encoded_case}/case.html"


def _is_safe_case_id_segment(case_id: str) -> bool:
    if not isinstance(case_id, str) or not case_id:
        return False
    if case_id != case_id.strip():
        return False
    if any(ch in case_id for ch in ("/", "\\", "\x00", ".")):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in case_id):
        return False
    return True


def _resolve_job_repo(job: ReviewJob | Any) -> str:
    repo = getattr(job, "repo_full_name", None) or getattr(job, "repo", None)
    if not isinstance(repo, str) or not repo.strip():
        raise ValueError("ReviewJob must include a non-empty repo_full_name")
    return repo.strip()


def _resolve_job_pr_number(job: ReviewJob | Any) -> int:
    pr_num = getattr(job, "pr_number", None)
    if not _is_strict_int(pr_num) or pr_num <= 0:
        raise ValueError(f"ReviewJob pr_number must be a positive integer, got {pr_num!r}")
    return pr_num


def _resolve_job_head_sha(job: ReviewJob | Any) -> str:
    head_sha = getattr(job, "head_sha", None)
    if not isinstance(head_sha, str) or not head_sha.strip():
        raise ValueError("ReviewJob must include a non-empty head_sha")
    return head_sha.strip()


def _resolve_installation_id(
    job: ReviewJob | Any,
    *,
    result: Mapping[str, Any] | None = None,
    default_installation_id: int | None = None,
) -> int:
    candidates: list[Any] = [getattr(job, "installation_id", None)]
    payload = getattr(job, "payload", None)
    if isinstance(payload, Mapping):
        installation = payload.get("installation")
        if isinstance(installation, Mapping):
            candidates.append(installation.get("id"))
        candidates.append(payload.get("installation_id"))
    if result is not None:
        candidates.append(result.get("installation_id"))
    candidates.append(default_installation_id)

    for candidate in candidates:
        if _is_strict_int(candidate) and candidate > 0:
            return candidate
    raise ValueError(
        "Cannot determine positive GitHub installation_id from job payload or publisher settings"
    )


def _extract_verification_report(
    result: Mapping[str, Any],
    *,
    case_dir: Path | None = None,
) -> VerificationReport | None:
    raw_report = result.get("verification_report")
    if isinstance(raw_report, VerificationReport):
        return raw_report
    if isinstance(raw_report, Mapping):
        try:
            return VerificationReport.from_dict(raw_report)
        except (KeyError, TypeError, ValueError):
            pass

    if case_dir is not None and _is_strict_int(result.get("round_number")):
        try:
            rnd = load_round_record(case_dir, int(result["round_number"]))
        except (FileNotFoundError, OSError, ValueError):
            rnd = None
        if rnd is not None and isinstance(rnd.verification_report, Mapping):
            try:
                return VerificationReport.from_dict(rnd.verification_report)
            except (KeyError, TypeError, ValueError):
                pass
    return None


def _coerce_finding(item: Any) -> Finding | None:
    if isinstance(item, Finding):
        return item
    if isinstance(item, Mapping):
        try:
            return Finding.from_dict(item)
        except (KeyError, TypeError, ValueError):
            return None
    return None


def _extract_candidate_findings(
    result: Mapping[str, Any],
    report: VerificationReport | None,
) -> list[Finding]:
    if report is not None:
        if report.inline_findings:
            return list(report.inline_findings)
        if "inline_selected" in report.counts:
            raw_sel = report.counts["inline_selected"]
            if _is_strict_int(raw_sel) and raw_sel == 0:
                return []
        if report.verified_findings:
            return list(report.verified_findings)
        return []

    for key in ("verified_findings", "findings"):
        raw_items = result.get(key)
        if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)):
            parsed: list[Finding] = []
            for item in raw_items:
                finding = _coerce_finding(item)
                if finding is not None:
                    parsed.append(finding)
            if parsed:
                return parsed
    return []


def _extract_summary_fields(
    result: Mapping[str, Any],
    report: VerificationReport | None,
) -> tuple[str, str, dict[str, int]]:
    round_status = str(
        result.get("round_status") or result.get("status") or "completed"
    ).strip().lower()

    raw_summary = result.get("summary")
    summary_map = raw_summary if isinstance(raw_summary, Mapping) else {}
    report_counts = report.counts if report is not None else {}

    recommendation = (
        _non_empty_str(summary_map.get("recommendation"))
        or (report.recommendation if report is not None and report.recommendation else None)
        or _non_empty_str(result.get("recommendation"))
        or "Comment"
    )

    def _count_int(name: str, default: int = 0) -> int:
        for source in (summary_map, report_counts):
            val = source.get(name)
            if _is_strict_int(val) and val >= 0:
                return int(val)
        return default

    blockers = _count_int("blockers")
    if blockers == 0 and report is not None and "blockers" not in summary_map and "blockers" not in report_counts:
        blockers = sum(
            1
            for f in report.verified_findings
            if f.severity == "blocker" and f.status not in {"resolved", "suppressed"}
        )

    counts = {
        "blockers": blockers,
        "should_fix": _count_int("should_fix"),
        "subtract": _count_int("subtract"),
        "nits": _count_int("nits"),
        "suppressed": _count_int("suppressed"),
        "resolved": _count_int("resolved"),
        "dropped": _count_int("dropped"),
    }
    return round_status, recommendation, counts


def map_check_run_conclusion(
    result: Mapping[str, Any],
    *,
    report: VerificationReport | None = None,
) -> str:
    """Map review round status, recommendation, and blocker counts to a Check Run conclusion."""
    round_status, recommendation, counts = _extract_summary_fields(result, report)

    if round_status == "failed" or recommendation == "Error":
        return "failure"
    if round_status == "skipped":
        return "neutral"
    if counts["blockers"] > 0 or recommendation == "Changes Requested":
        return "action_required"
    if round_status == "degraded":
        return "neutral"
    if recommendation == "Approve":
        return "success"
    return "neutral"


def select_inline_findings(
    findings: Sequence[Finding],
    *,
    max_inline_comments: int = DEFAULT_MAX_INLINE_COMMENTS,
) -> list[Finding]:
    """Filter and order verified ``blocker``/``should_fix`` hunk findings up to the budget."""
    if not _is_strict_int(max_inline_comments):
        raise ValueError("max_inline_comments must be an integer, not bool")
    budget = max(0, max_inline_comments)
    if budget == 0:
        return []

    eligible: list[Finding] = []
    for finding in findings:
        if not finding.inline_eligible:
            continue
        if finding.severity not in INLINE_ELIGIBLE_SEVERITIES:
            continue
        if finding.status in {"resolved", "suppressed"}:
            continue
        if not finding.path or not finding.path.strip():
            continue
        if finding.side not in VALID_SIDES:
            continue
        if (
            not _is_strict_int(finding.line_start)
            or not _is_strict_int(finding.line_end)
            or finding.line_start < 1
            or finding.line_end < finding.line_start
        ):
            continue
        eligible.append(finding)

    eligible.sort(
        key=lambda f: (
            -SEVERITY_RANK[f.severity],
            f.path,
            f.line_start,
            f.line_end,
            f.finding_id,
        )
    )
    return eligible[:budget]


def format_inline_comment_body(
    finding: Finding,
    *,
    details_url: str | None = None,
) -> str:
    """Format a concise, redacted inline Pull Request review comment."""
    sev = redact_text(finding.severity).strip()
    fid = redact_text(finding.finding_id).strip()
    title = redact_text(finding.title).strip()
    evidence = redact_text(finding.evidence).strip()
    suggested_fix = redact_text(finding.suggested_fix).strip()
    contract_ref = _sanitize_contract_ref_md(finding.contract_ref)

    header = f"**[{sev}]** `{fid}`: {title}" if fid else f"**[{sev}]** {title}"
    parts = [header]
    if evidence:
        parts.append(f"**Evidence:** {evidence}")
    if suggested_fix:
        parts.append(f"**Suggested fix:** {suggested_fix}")
    if contract_ref:
        parts.append(f"**Contract ref:** `{contract_ref}`")
    safe_url = _validate_http_url(details_url, for_markdown_link=True)
    if safe_url is not None:
        parts.append(f"[View Case File]({safe_url})")
    body = redact_text("\n\n".join(parts))
    marker = _build_finding_marker(finding.fingerprint)
    if marker is not None:
        body = f"{marker}\n{body}"
    return _bound_text(body, _MAX_INLINE_BODY_CHARS)


def _to_github_inline_comment(
    finding: Finding,
    *,
    details_url: str | None = None,
) -> dict[str, Any]:
    comment: dict[str, Any] = {
        "path": finding.path.strip(),
        "line": finding.line_end,
        "side": finding.side,
        "body": format_inline_comment_body(finding, details_url=details_url),
    }
    if finding.line_end > finding.line_start:
        comment["start_line"] = finding.line_start
        comment["start_side"] = finding.side
    return comment


class GitHubReviewPublisher:
    """Publishes Check Runs, living PR summary comments, and bounded inline reviews."""

    def __init__(
        self,
        client: GitHubAppClient,
        queue_store: QueueStore,
        *,
        case_dir: str | Path | None = None,
        cases_root: str | Path | None = None,
        public_base_url: str | None = None,
        defer_case_links: bool = False,
        check_name: str = "Anvil Review",
        bot_mention: str = "@anvil-review",
        max_inline_comments: int = DEFAULT_MAX_INLINE_COMMENTS,
        max_comment_pages: int = 10,
        default_installation_id: int | None = None,
        time_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._client = client
        self._queue_store = queue_store
        self._case_dir = Path(case_dir).resolve() if case_dir is not None else None
        self._cases_root = Path(cases_root).resolve() if cases_root is not None else None
        self._public_base_url = _validate_http_url(public_base_url, is_base_url=True)
        self._defer_case_links = defer_case_links
        self._check_name = check_name.strip() or "Anvil Review"
        cleaned_mention = bot_mention.strip() if isinstance(bot_mention, str) else ""
        self._bot_mention = redact_text(cleaned_mention) if cleaned_mention else "@anvil-review"
        if _is_strict_int(max_inline_comments) and max_inline_comments >= 0:
            self._max_inline_comments = int(max_inline_comments)
        else:
            self._max_inline_comments = DEFAULT_MAX_INLINE_COMMENTS
        self._max_comment_pages = max(1, int(max_comment_pages))
        self._default_installation_id = default_installation_id
        self._time_fn = time_fn
        self._lock = threading.Lock()
        self._check_runs: dict[tuple[Any, ...], int] = {}
        self._check_run_locks: dict[tuple[Any, ...], threading.Lock] = {}

    @staticmethod
    def _check_run_cache_key(
        job_id: str | None,
        repo: str,
        pr_number: int,
        head_sha: str,
    ) -> tuple[Any, ...]:
        if job_id:
            return ("job", job_id)
        return ("head", repo, pr_number, head_sha)

    def _get_check_run_key_lock(self, cache_key: tuple[Any, ...]) -> threading.Lock:
        with self._lock:
            key_lock = self._check_run_locks.get(cache_key)
            if key_lock is None:
                key_lock = threading.Lock()
                self._check_run_locks[cache_key] = key_lock
                if len(self._check_run_locks) > _MAX_CACHED_CHECK_RUNS:
                    for existing_key in list(self._check_run_locks):
                        if existing_key == cache_key:
                            continue
                        candidate_lock = self._check_run_locks[existing_key]
                        if not candidate_lock.locked():
                            self._check_run_locks.pop(existing_key, None)
                        if len(self._check_run_locks) <= _MAX_CACHED_CHECK_RUNS:
                            break
            return key_lock

    def _get_cached_check_run_id(self, cache_key: tuple[Any, ...]) -> int | None:
        with self._lock:
            return self._check_runs.get(cache_key)

    def _cache_check_run_id(self, cache_key: tuple[Any, ...], check_run_id: int) -> None:
        with self._lock:
            self._check_runs.pop(cache_key, None)
            self._check_runs[cache_key] = check_run_id
            while len(self._check_runs) > _MAX_CACHED_CHECK_RUNS:
                oldest_key = next(iter(self._check_runs))
                self._check_runs.pop(oldest_key, None)

    def _clear_cached_check_run_id(self, cache_key: tuple[Any, ...]) -> None:
        with self._lock:
            self._check_runs.pop(cache_key, None)

    def _persist_job_check_run_id(self, job_id: str | None, check_run_id: int) -> None:
        cleaned_job_id = _non_empty_str(job_id)
        if cleaned_job_id is None:
            return
        try:
            self._queue_store.set_job_check_run_id(cleaned_job_id, check_run_id)
        except Exception as exc:
            _LOGGER.warning(
                "Failed to persist check_run_id for job: %s",
                redact_text(str(exc)),
            )

    def _load_persisted_check_run_id(self, job_id: str | None) -> int | None:
        cleaned_job_id = _non_empty_str(job_id)
        if cleaned_job_id is None:
            return None
        try:
            persisted = self._queue_store.get_job_check_run_id(cleaned_job_id)
        except Exception as exc:
            _LOGGER.warning(
                "Failed to read persisted check_run_id for job: %s",
                redact_text(str(exc)),
            )
            return None
        if _is_strict_int(persisted) and persisted > 0:
            return persisted
        return None

    def _resolve_details_url(self, details_url: str | None, case_id: str) -> str | None:
        explicit = _validate_http_url(details_url)
        if explicit is not None:
            return explicit
        return _derive_case_details_url(self._public_base_url, case_id)

    def _is_within_cases_root(self, candidate: Path) -> bool:
        if self._cases_root is None:
            return False
        resolved = candidate.resolve()
        return resolved.is_relative_to(self._cases_root) and resolved != self._cases_root

    def _collect_result_case_dir_candidates(
        self,
        result: Mapping[str, Any] | None,
    ) -> list[Path]:
        if result is None:
            return []
        candidates: list[Path] = []
        raw_case_dir = result.get("case_dir")
        if isinstance(raw_case_dir, (str, Path)):
            raw_str = str(raw_case_dir)
            if raw_str.strip() and "\x00" not in raw_str:
                candidates.append(Path(raw_str).resolve())

        outputs = result.get("outputs")
        if isinstance(outputs, Mapping):
            for key in ("case_html", "pr_comment_md", "case_md"):
                raw_path = outputs.get(key)
                if isinstance(raw_path, str) and raw_path.strip() and "\x00" not in raw_path:
                    artifact_path = Path(raw_path)
                    if artifact_path.name in _EXPECTED_OUTPUT_FILENAMES:
                        candidates.append(artifact_path.resolve().parent)

        deduped: list[Path] = []
        for cand in candidates:
            if cand not in deduped:
                deduped.append(cand)
        return deduped

    def _resolve_case_dir(
        self,
        case_id: str,
        result: Mapping[str, Any] | None = None,
    ) -> Path | None:
        if self._case_dir is not None:
            return self._case_dir

        result_candidates = self._collect_result_case_dir_candidates(result)

        if self._cases_root is not None:
            if not _is_safe_case_id_segment(case_id):
                return None
            primary = (self._cases_root / case_id).resolve()
            if not self._is_within_cases_root(primary):
                return None
            contained_candidates = [
                cand for cand in result_candidates if self._is_within_cases_root(cand)
            ]
            if (primary / "case.json").is_file():
                return primary
            for cand in contained_candidates:
                if (cand / "case.json").is_file():
                    return cand
            return primary

        for cand in result_candidates:
            if (cand / "case.json").is_file():
                return cand
        return result_candidates[0] if result_candidates else None

    def _publish_check_run(
        self,
        *,
        installation_id: int,
        repo: str,
        pr_number: int,
        head_sha: str,
        job_id: str | None,
        status: str,
        title: str,
        summary: str,
        conclusion: str | None = None,
        details_url: str | None = None,
    ) -> int:
        if conclusion is not None and conclusion not in VALID_CHECK_CONCLUSIONS:
            raise ValueError(f"Unsupported GitHub Check Run conclusion: {conclusion!r}")

        safe_title = _bound_text(redact_text(title), _MAX_CHECK_TITLE_CHARS)
        safe_summary = _bound_text(redact_text(summary), _MAX_CHECK_SUMMARY_CHARS)
        output = {"title": safe_title, "summary": safe_summary}
        now_iso = _utc_now_iso(self._time_fn)

        cache_key = self._check_run_cache_key(job_id, repo, pr_number, head_sha)
        key_lock = self._get_check_run_key_lock(cache_key)
        with key_lock:
            cached_id = self._get_cached_check_run_id(cache_key)
            if cached_id is None and job_id:
                cached_id = self._load_persisted_check_run_id(job_id)
            if cached_id is not None:
                try:
                    resp = self._client.update_check_run(
                        installation_id,
                        repo,
                        cached_id,
                        status=status,
                        conclusion=conclusion,
                        details_url=details_url,
                        external_id=job_id,
                        output=output,
                        completed_at=now_iso if status == "completed" else None,
                    )
                    resolved_id = (
                        int(resp["id"])
                        if (
                            isinstance(resp, Mapping)
                            and _is_strict_int(resp.get("id"))
                            and int(resp["id"]) > 0
                        )
                        else cached_id
                    )
                    self._cache_check_run_id(cache_key, resolved_id)
                    self._persist_job_check_run_id(job_id, resolved_id)
                    return resolved_id
                except GitHubAPIError as exc:
                    if exc.status_code != 404:
                        raise
                    self._clear_cached_check_run_id(cache_key)

            created = self._client.create_check_run(
                installation_id,
                repo,
                name=self._check_name,
                head_sha=head_sha,
                status=status,
                conclusion=conclusion,
                details_url=details_url,
                external_id=job_id,
                output=output,
                started_at=now_iso,
                completed_at=now_iso if status == "completed" else None,
            )
            if (
                not isinstance(created, Mapping)
                or not _is_strict_int(created.get("id"))
                or int(created["id"]) <= 0
            ):
                raise GitHubAPIError(
                    502, "GitHub Check Run creation response missing valid integer 'id'"
                )
            new_id = int(created["id"])
            self._cache_check_run_id(cache_key, new_id)
            self._persist_job_check_run_id(job_id, new_id)
            return new_id

    def _build_synthetic_case_and_round(
        self,
        job: ReviewJob | Any,
        *,
        repo: str,
        pr_number: int,
        head_sha: str,
        case_id: str,
        result: Mapping[str, Any],
        report: VerificationReport | None,
    ) -> tuple[CaseRecord, RoundRecord]:
        base_ref = str(getattr(job, "base_ref", "") or "main")
        base_sha = str(result.get("base_sha") or base_ref)
        round_status, recommendation, counts = _extract_summary_fields(result, report)

        summary = (
            report.to_review_summary()
            if report is not None
            else ReviewSummary(
                recommendation=recommendation,
                blockers=counts["blockers"],
                should_fix=counts["should_fix"],
                subtract=counts["subtract"],
                nits=counts["nits"],
                dropped=counts["dropped"],
                suppressed=counts["suppressed"],
                resolved=counts["resolved"],
            )
        )
        if recommendation and summary.recommendation != recommendation:
            summary.recommendation = recommendation

        round_num = int(result["round_number"]) if _is_strict_int(result.get("round_number")) else 1
        created_at = str(result.get("created_at") or _utc_now_iso(self._time_fn))
        harness = str(result.get("harness") or "anvil-review")
        tier = str(result.get("resolved_tier") or result.get("tier") or "standard")
        review_tier = str(result.get("review_tier") or "auto")
        status_reason = str(result.get("status_reason") or "")
        notes = [str(n) for n in (result.get("notes") or [])]

        vreport_dict = report.to_dict() if report is not None else None
        round_rec = RoundRecord(
            round_number=round_num,
            created_at=created_at,
            base_sha=base_sha,
            head_sha=head_sha,
            prior_head_sha=_non_empty_str(result.get("prior_head_sha")),
            harness=harness,
            summary=summary,
            status=round_status,
            tier=tier,
            review_tier=review_tier,
            status_reason=status_reason,
            verification_report=vreport_dict,
            notes=notes,
        )
        case_rec = CaseRecord(
            case_id=case_id,
            title=str(result.get("title") or f"Review {repo} PR #{pr_number}"),
            repo=repo,
            base_ref=base_ref,
            created_at=created_at,
            rounds=[round_rec],
        )
        return case_rec, round_rec

    def _render_summary_comment_body(
        self,
        job: ReviewJob | Any,
        *,
        repo: str,
        pr_number: int,
        head_sha: str,
        case_id: str,
        fallback_case_id: str | None = None,
        result: Mapping[str, Any],
        report: VerificationReport | None,
        case_dir: Path | None,
        details_url: str | None,
        inline_fallback_used: bool,
        prefer_case_file: bool = True,
    ) -> str:
        marker = _build_case_marker(case_id, fallback_case_id=fallback_case_id)
        expected_round_status, _, _ = _extract_summary_fields(result, report)
        expected_round = (
            int(result["round_number"])
            if _is_strict_int(result.get("round_number"))
            else None
        )
        body: str | None = None

        if prefer_case_file and case_dir is not None and (case_dir / "case.json").is_file():
            try:
                loaded_case = load_case(case_dir)
                target_round: RoundRecord | None = (
                    loaded_case.rounds[-1] if loaded_case.rounds else None
                )
                if (
                    loaded_case.case_id == case_id
                    and target_round is not None
                    and target_round.status == expected_round_status
                    and (expected_round is None or target_round.round_number == expected_round)
                    and target_round.head_sha == head_sha
                ):
                    body = format_pr_comment(
                        loaded_case,
                        target_round,
                        latest_round=target_round,
                        public_base_url=self._public_base_url,
                        case_dir=case_dir,
                    )
            except (FileNotFoundError, OSError, ValueError):
                body = None

        if body is None:
            raw_override = result.get("pr_comment_markdown") or result.get("pr_comment")
            if isinstance(raw_override, str) and raw_override.strip():
                text = raw_override.strip()
                if marker not in text:
                    text = f"{marker}\n{text}"
                body = text + "\n"

        if body is None:
            case_rec, round_rec = self._build_synthetic_case_and_round(
                job,
                repo=repo,
                pr_number=pr_number,
                head_sha=head_sha,
                case_id=case_id,
                result=result,
                report=report,
            )
            body = format_pr_comment(
                case_rec,
                round_rec,
                latest_round=round_rec,
                public_base_url=self._public_base_url,
                case_dir=case_dir,
            )
            if marker not in body:
                body = f"{marker}\n{body}"

        if self._public_base_url is None and details_url is not None:
            safe_details = _validate_http_url(details_url, for_markdown_link=True)
            if safe_details is not None and safe_details not in body:
                body = body.rstrip() + f"\n\n- **Case File Link:** [Open Case File]({safe_details})\n"

        if inline_fallback_used:
            body = (
                body.rstrip()
                + "\n\n- **Inline review fallback:** Inline comments could not be anchored on the diff "
                "(HTTP 422); all verified findings are summarized above and in the Case File.\n"
            )

        return redact_text(body)

    def _find_existing_comment_id(
        self,
        *,
        installation_id: int,
        repo: str,
        pr_number: int,
        markers: Sequence[str],
    ) -> int | None:
        per_page = 100
        for page in range(1, self._max_comment_pages + 1):
            comments = self._client.list_issue_comments(
                installation_id,
                repo,
                pr_number,
                per_page=per_page,
                page=page,
            )
            if not isinstance(comments, list) or not comments:
                break
            for item in comments:
                if not isinstance(item, Mapping):
                    continue
                user = item.get("user")
                if isinstance(user, Mapping):
                    user_type = str(user.get("type") or "").strip().lower()
                    via_app = item.get("performed_via_github_app")
                    if user_type == "user" and not via_app:
                        continue
                body = str(item.get("body") or "")
                if any(marker in body for marker in markers):
                    cid = item.get("id")
                    if _is_strict_int(cid) and cid > 0:
                        return int(cid)
            if len(comments) < per_page:
                break
        return None

    def _upsert_living_comment(
        self,
        *,
        installation_id: int,
        repo: str,
        pr_number: int,
        head_sha: str,
        living_comment_id: int | None,
        markers: Sequence[str],
        body: str,
    ) -> tuple[int, str]:
        safe_body = redact_text(body)

        if living_comment_id is not None:
            try:
                self._client.update_issue_comment(
                    installation_id,
                    repo,
                    living_comment_id,
                    body=safe_body,
                )
                self._queue_store.set_living_comment_id(
                    repo, pr_number, living_comment_id, head_sha=head_sha
                )
                return living_comment_id, "updated"
            except GitHubAPIError as exc:
                if exc.status_code != 404:
                    raise

        discovered_id = self._find_existing_comment_id(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            markers=markers,
        )
        if discovered_id is not None:
            try:
                self._client.update_issue_comment(
                    installation_id,
                    repo,
                    discovered_id,
                    body=safe_body,
                )
                self._queue_store.set_living_comment_id(
                    repo, pr_number, discovered_id, head_sha=head_sha
                )
                return discovered_id, "updated"
            except GitHubAPIError as exc:
                if exc.status_code != 404:
                    raise

        created = self._client.create_issue_comment(
            installation_id,
            repo,
            pr_number,
            body=safe_body,
        )
        if (
            not isinstance(created, Mapping)
            or not _is_strict_int(created.get("id"))
            or int(created["id"]) <= 0
        ):
            raise GitHubAPIError(
                502, "GitHub issue comment creation response missing valid integer 'id'"
            )
        new_id = int(created["id"])
        self._queue_store.set_living_comment_id(
            repo, pr_number, new_id, head_sha=head_sha
        )
        return new_id, "created"

    def on_queued(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Publish a ``queued`` GitHub Check Run for ``job``."""
        repo = _resolve_job_repo(job)
        pr_number = _resolve_job_pr_number(job)
        head_sha = _resolve_job_head_sha(job)
        installation_id = _resolve_installation_id(
            job, default_installation_id=self._default_installation_id
        )
        job_id = _non_empty_str(getattr(job, "job_id", None))
        case_id, _ = self._queue_store.get_or_create_pr_case(repo, pr_number)
        resolved_details_url = (
            None if self._defer_case_links else self._resolve_details_url(details_url, case_id)
        )

        summary_lines = [
            f"Review queued for `{repo}` PR #{pr_number} (`{head_sha[:12]}`).",
            f"Case ID: `{case_id}`",
        ]
        action_reason = _non_empty_str(getattr(job, "action_reason", None))
        if action_reason:
            summary_lines.append(f"Trigger: `{action_reason}`")

        check_run_id = self._publish_check_run(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            job_id=job_id,
            status="queued",
            title=f"Queued review for PR #{pr_number}",
            summary="\n".join(summary_lines),
            details_url=resolved_details_url,
        )
        return redact_data(
            {
                "status": "queued",
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "case_id": case_id,
                "check_run_id": check_run_id,
                "details_url": resolved_details_url,
            }
        )

    def on_in_progress(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Update or create an ``in_progress`` GitHub Check Run for ``job``."""
        repo = _resolve_job_repo(job)
        pr_number = _resolve_job_pr_number(job)
        head_sha = _resolve_job_head_sha(job)
        installation_id = _resolve_installation_id(
            job, default_installation_id=self._default_installation_id
        )
        job_id = _non_empty_str(getattr(job, "job_id", None))
        case_id, _ = self._queue_store.get_or_create_pr_case(repo, pr_number)
        resolved_details_url = (
            None if self._defer_case_links else self._resolve_details_url(details_url, case_id)
        )

        summary = (
            f"Running adversarial review for `{repo}` PR #{pr_number} (`{head_sha[:12]}`).\n"
            f"Case ID: `{case_id}`"
        )
        check_run_id = self._publish_check_run(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            job_id=job_id,
            status="in_progress",
            title=f"Review in progress for PR #{pr_number}",
            summary=summary,
            details_url=resolved_details_url,
        )
        return redact_data(
            {
                "status": "in_progress",
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "case_id": case_id,
                "check_run_id": check_run_id,
                "details_url": resolved_details_url,
            }
        )

    def _resolve_max_inline_comments(
        self,
        result: Mapping[str, Any],
        report: VerificationReport | None,
    ) -> int:
        raw_max_inline = result.get("max_inline_comments")
        if _is_strict_int(raw_max_inline) and raw_max_inline >= 0:
            return int(raw_max_inline)

        for key in ("policy", "repo_policy"):
            pol = result.get(key)
            if pol is None:
                continue
            pol_val = (
                pol.get("max_inline_comments")
                if isinstance(pol, Mapping)
                else getattr(pol, "max_inline_comments", None)
            )
            if _is_strict_int(pol_val) and pol_val >= 0:
                return int(pol_val)

        if report is not None and "inline_selected" in report.counts:
            sel_val = report.counts["inline_selected"]
            if _is_strict_int(sel_val) and sel_val >= 0:
                return min(self._max_inline_comments, int(sel_val))

        return self._max_inline_comments

    def on_completed(
        self,
        job: ReviewJob,
        result: Mapping[str, Any],
        *,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Publish final Check Run, living summary comment, and bounded inline review."""
        repo = _resolve_job_repo(job)
        pr_number = _resolve_job_pr_number(job)
        head_sha = _resolve_job_head_sha(job)
        installation_id = _resolve_installation_id(
            job, result=result, default_installation_id=self._default_installation_id
        )
        job_id = _non_empty_str(getattr(job, "job_id", None))

        pr_case_id, living_comment_id = self._queue_store.get_or_create_pr_case(repo, pr_number)
        case_id = _non_empty_str(result.get("case_id")) or pr_case_id
        resolved_details_url = self._resolve_details_url(details_url, case_id)
        case_dir = self._resolve_case_dir(case_id, result)
        report = _extract_verification_report(result, case_dir=case_dir)

        round_status, recommendation, counts = _extract_summary_fields(result, report)
        conclusion = map_check_run_conclusion(result, report=report)
        max_inline = self._resolve_max_inline_comments(result, report)

        inline_findings: list[Finding] = []
        if round_status not in {"failed", "skipped"}:
            candidates = _extract_candidate_findings(result, report)
            inline_findings = select_inline_findings(
                candidates, max_inline_comments=max_inline
            )
        inline_payloads = [
            _to_github_inline_comment(f, details_url=resolved_details_url)
            for f in inline_findings
        ]

        inline_posted = 0
        inline_fallback_used = False
        review_id: int | None = None
        warnings: list[str] = []

        if inline_payloads:
            try:
                review_resp = self._client.create_pull_request_review(
                    installation_id,
                    repo,
                    pr_number,
                    commit_id=head_sha,
                    event="COMMENT",
                    comments=inline_payloads,
                )
                inline_posted = len(inline_payloads)
                if isinstance(review_resp, Mapping) and _is_strict_int(review_resp.get("id")):
                    review_id = int(review_resp["id"])
            except GitHubAPIError as exc:
                if exc.status_code != 422:
                    raise
                inline_fallback_used = True
                warnings.append(
                    redact_text(
                        f"Inline PR review fell back to summary-only after GitHub HTTP 422: {exc.message}"
                    )
                )

        markers = [_build_case_marker(case_id, fallback_case_id=pr_case_id)]
        if pr_case_id != case_id:
            pr_marker = _build_case_marker(pr_case_id)
            if pr_marker not in markers:
                markers.append(pr_marker)

        comment_body = self._render_summary_comment_body(
            job,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            case_id=case_id,
            fallback_case_id=pr_case_id,
            result=result,
            report=report,
            case_dir=case_dir,
            details_url=resolved_details_url,
            inline_fallback_used=inline_fallback_used,
            prefer_case_file=True,
        )
        comment_id, comment_action = self._upsert_living_comment(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            living_comment_id=living_comment_id,
            markers=markers,
            body=comment_body,
        )

        check_summary_lines = [
            f"Recommendation: **{recommendation}** (round status: `{round_status}`, conclusion: `{conclusion}`).",
            (
                f"Blockers: {counts['blockers']} | Should fix: {counts['should_fix']} | "
                f"Subtract: {counts['subtract']} | Nits: {counts['nits']} | "
                f"Suppressed: {counts['suppressed']} | Resolved: {counts['resolved']} | "
                f"Dropped: {counts['dropped']}"
            ),
            f"Case ID: `{case_id}`",
        ]
        if inline_fallback_used:
            check_summary_lines.append(
                "Note: Inline review comments returned HTTP 422; summary-only fallback applied."
            )
        status_reason = _non_empty_str(result.get("status_reason"))
        if status_reason:
            check_summary_lines.append(f"Reason: {status_reason}")

        check_run_id = self._publish_check_run(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            job_id=job_id,
            status="completed",
            conclusion=conclusion,
            title=f"{recommendation} ({round_status})",
            summary="\n\n".join(check_summary_lines),
            details_url=resolved_details_url,
        )

        raw_labels: Any = None
        diff_summary = result.get("diff_summary")
        if isinstance(diff_summary, Mapping) and diff_summary.get("labels"):
            raw_labels = diff_summary.get("labels")
        elif result.get("labels"):
            raw_labels = result.get("labels")
        labels_to_apply = (
            list(raw_labels)
            if isinstance(raw_labels, Sequence) and not isinstance(raw_labels, (str, bytes))
            else []
        )

        labels_applied: list[str] = []
        if labels_to_apply:
            try:
                applied_resp = self._client.add_issue_labels(
                    installation_id,
                    repo,
                    pr_number,
                    labels=labels_to_apply,
                )
                ordered_requested = list(
                    dict.fromkeys(
                        item.strip()
                        for item in labels_to_apply
                        if isinstance(item, str) and item.strip()
                    )
                )
                requested_set = set(ordered_requested)
                if isinstance(applied_resp, Sequence) and not isinstance(applied_resp, (str, bytes)):
                    labels_applied = list(
                        dict.fromkeys(
                            entry["name"]
                            for entry in applied_resp
                            if isinstance(entry, Mapping)
                            and isinstance(entry.get("name"), str)
                            and entry["name"] in requested_set
                        )
                    )
                if not labels_applied:
                    labels_applied = ordered_requested
            except Exception as exc:
                warn_msg = redact_text(
                    f"Failed to apply PR labels {labels_to_apply!r} on {repo}#{pr_number}: "
                    f"{type(exc).__name__}: {exc}"
                )
                _LOGGER.warning("%s", warn_msg)
                warnings.append(warn_msg)

        return redact_data(
            {
                "status": "completed",
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "case_id": case_id,
                "check_run_id": check_run_id,
                "conclusion": conclusion,
                "details_url": resolved_details_url,
                "comment_id": comment_id,
                "comment_action": comment_action,
                "inline_attempted": len(inline_payloads),
                "inline_posted": inline_posted,
                "inline_fallback_used": inline_fallback_used,
                "review_id": review_id,
                "labels_applied": labels_applied,
                "warnings": warnings,
            }
        )

    def on_failed(
        self,
        job: ReviewJob,
        error: str,
        *,
        result: Mapping[str, Any] | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        """Mark the GitHub Check Run as ``failure`` and update any existing living comment."""
        repo = _resolve_job_repo(job)
        pr_number = _resolve_job_pr_number(job)
        head_sha = _resolve_job_head_sha(job)
        installation_id = _resolve_installation_id(
            job, result=result, default_installation_id=self._default_installation_id
        )
        job_id = _non_empty_str(getattr(job, "job_id", None))

        pr_case_id, living_comment_id = self._queue_store.get_or_create_pr_case(repo, pr_number)
        case_id = (
            _non_empty_str(result.get("case_id")) if result is not None else None
        ) or pr_case_id
        resolved_details_url = (
            None if self._defer_case_links else self._resolve_details_url(details_url, case_id)
        )
        redacted_error = redact_text(str(error or "Review execution failed."))

        check_summary_lines = [
            f"Review failed for `{repo}` PR #{pr_number} (`{head_sha[:12]}`).",
            f"Error: {redacted_error}",
            f"Case ID: `{case_id}`",
        ]
        check_run_id = self._publish_check_run(
            installation_id=installation_id,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            job_id=job_id,
            status="completed",
            conclusion="failure",
            title=f"Review failed for PR #{pr_number}",
            summary="\n\n".join(check_summary_lines),
            details_url=resolved_details_url,
        )

        comment_id: int | None = living_comment_id
        comment_action = "skipped"
        if result is not None or living_comment_id is not None:
            if self._defer_case_links:
                comment_body = f"{_build_case_marker(case_id, fallback_case_id=pr_case_id)}\n" + "\n\n".join(check_summary_lines)
            else:
                effective_result: dict[str, Any] = dict(result) if result is not None else {}
                effective_result.setdefault("status", "failed")
                effective_result.setdefault("round_status", "failed")
                effective_result.setdefault("status_reason", redacted_error)
                effective_result.setdefault("summary", {"recommendation": "Error"})
                case_dir = self._resolve_case_dir(case_id, effective_result)
                report = _extract_verification_report(effective_result, case_dir=case_dir)
                comment_body = self._render_summary_comment_body(
                    job,
                    repo=repo,
                    pr_number=pr_number,
                    head_sha=head_sha,
                    case_id=case_id,
                    fallback_case_id=pr_case_id,
                    result=effective_result,
                    report=report,
                    case_dir=case_dir,
                    details_url=resolved_details_url,
                    inline_fallback_used=False,
                    prefer_case_file=(result is not None),
                )
            markers = [_build_case_marker(case_id, fallback_case_id=pr_case_id)]
            if pr_case_id != case_id:
                pr_marker = _build_case_marker(pr_case_id)
                if pr_marker not in markers:
                    markers.append(pr_marker)
            comment_id, comment_action = self._upsert_living_comment(
                installation_id=installation_id,
                repo=repo,
                pr_number=pr_number,
                head_sha=head_sha,
                living_comment_id=living_comment_id,
                markers=markers,
                body=comment_body,
            )

        return redact_data(
            {
                "status": "failed",
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha,
                "case_id": case_id,
                "check_run_id": check_run_id,
                "conclusion": "failure",
                "details_url": resolved_details_url,
                "comment_id": comment_id,
                "comment_action": comment_action,
                "error": redacted_error,
            }
        )

    def on_interrupted(
        self,
        job: ReviewJob,
    ) -> dict[str, Any]:
        """Close orphaned Check Runs as ``cancelled`` after server restart.

        Never raises: catches any API/lookup failure, logs a redacted warning,
        and always returns a dictionary containing boolean ``cleanup_complete``.
        """
        try:
            repo = _resolve_job_repo(job)
            pr_number = _resolve_job_pr_number(job)
            head_sha = _resolve_job_head_sha(job)
            installation_id = _resolve_installation_id(
                job, default_installation_id=self._default_installation_id
            )
            job_id = _non_empty_str(getattr(job, "job_id", None))
            now_iso = _utc_now_iso(self._time_fn)
            output = {
                "title": _bound_text(redact_text(_INTERRUPTED_CHECK_TITLE), _MAX_CHECK_TITLE_CHARS),
                "summary": _bound_text(
                    redact_text(
                        _INTERRUPTED_CHECK_SUMMARY_TEMPLATE.format(
                            bot_mention=self._bot_mention
                        )
                    ),
                    _MAX_CHECK_SUMMARY_CHARS,
                ),
            }

            cache_key = self._check_run_cache_key(job_id, repo, pr_number, head_sha)
            key_lock = self._get_check_run_key_lock(cache_key)
            with key_lock:
                raw_job_cr_id = getattr(job, "check_run_id", None)
                persisted_id: int | None = (
                    raw_job_cr_id
                    if _is_strict_int(raw_job_cr_id) and raw_job_cr_id > 0
                    else self._load_persisted_check_run_id(job_id)
                )
                if persisted_id is None and job_id is not None:
                    persisted_id = self._get_cached_check_run_id(cache_key)

                if persisted_id is not None:
                    try:
                        self._client.update_check_run(
                            installation_id,
                            repo,
                            persisted_id,
                            status="completed",
                            conclusion="cancelled",
                            external_id=job_id,
                            output=output,
                            completed_at=now_iso,
                        )
                        self._clear_cached_check_run_id(cache_key)
                        return redact_data(
                            {
                                "status": "completed",
                                "conclusion": "cancelled",
                                "repo": repo,
                                "pr_number": pr_number,
                                "head_sha": head_sha,
                                "closed_check_run_ids": [persisted_id],
                                "failed_check_run_ids": [],
                                "cleanup_complete": True,
                                "source": "persisted",
                            }
                        )
                    except GitHubAPIError as exc:
                        if exc.status_code != 404:
                            raise

                own_app_id = self._client.numeric_app_id
                runs = self._client.list_check_runs(
                    installation_id,
                    repo,
                    head_sha,
                    check_name=self._check_name,
                    app_id=own_app_id,
                    filter_mode="all",
                )
                matched_ids: list[int] = []
                seen_ids: set[int] = set()
                for run in runs:
                    if not isinstance(run, Mapping):
                        continue
                    run_id = run.get("id")
                    if not _is_strict_int(run_id) or run_id <= 0:
                        continue
                    if run_id in seen_ids:
                        continue
                    if str(run.get("status") or "").strip().lower() == "completed":
                        continue
                    run_name = _non_empty_str(run.get("name"))
                    if run_name is not None and run_name != self._check_name:
                        continue

                    app_obj = run.get("app")
                    run_app_id = app_obj.get("id") if isinstance(app_obj, Mapping) else None
                    if own_app_id is not None and (
                        not _is_strict_int(run_app_id) or run_app_id != own_app_id
                    ):
                        continue

                    run_external_id = _non_empty_str(run.get("external_id"))
                    if run_external_id is not None and run_external_id != job_id:
                        continue
                    if run_external_id is None and own_app_id is None:
                        continue

                    seen_ids.add(run_id)
                    matched_ids.append(run_id)

                closed_ids: list[int] = []
                failed_ids: list[int] = []
                terminal_failed_ids: list[int] = []
                for run_id in matched_ids:
                    try:
                        self._client.update_check_run(
                            installation_id,
                            repo,
                            run_id,
                            status="completed",
                            conclusion="cancelled",
                            external_id=job_id,
                            output=output,
                            completed_at=now_iso,
                        )
                        closed_ids.append(run_id)
                    except GitHubAPIError as exc:
                        if exc.status_code in _TERMINAL_CLEANUP_HTTP_STATUSES:
                            terminal_failed_ids.append(run_id)
                            _LOGGER.warning(
                                "Terminal failure closing orphaned Check Run %s: %s",
                                run_id,
                                redact_text(str(exc)),
                            )
                        else:
                            failed_ids.append(run_id)
                            _LOGGER.warning(
                                "Failed to cancel orphaned Check Run %s: %s",
                                run_id,
                                redact_text(str(exc)),
                            )
                    except Exception as exc:
                        failed_ids.append(run_id)
                        _LOGGER.warning(
                            "Failed to cancel orphaned Check Run %s: %s",
                            run_id,
                            redact_text(str(exc)),
                        )
                self._clear_cached_check_run_id(cache_key)
                result_status = (
                    "terminal_error"
                    if (not closed_ids and not failed_ids and terminal_failed_ids)
                    else "completed"
                )
                result_conclusion = None if result_status == "terminal_error" else "cancelled"
                return redact_data(
                    {
                        "status": result_status,
                        "conclusion": result_conclusion,
                        "repo": repo,
                        "pr_number": pr_number,
                        "head_sha": head_sha,
                        "closed_check_run_ids": closed_ids,
                        "failed_check_run_ids": failed_ids,
                        "terminal_failed_check_run_ids": terminal_failed_ids,
                        "cleanup_complete": len(failed_ids) == 0,
                        "source": "fallback",
                    }
                )
        except ValueError as exc:
            redacted_err = redact_text(str(exc))
            _LOGGER.warning(
                "Failed to close interrupted Check Run (terminal): %s",
                redacted_err,
            )
            return redact_data(
                {
                    "status": "terminal_error",
                    "cleanup_complete": True,
                    "error": redacted_err,
                }
            )
        except GitHubAPIError as exc:
            redacted_err = redact_text(str(exc))
            terminal = exc.status_code in _TERMINAL_CLEANUP_HTTP_STATUSES
            _LOGGER.warning(
                "Failed to close interrupted Check Run%s: %s",
                " (terminal)" if terminal else "",
                redacted_err,
            )
            return redact_data(
                {
                    "status": "terminal_error" if terminal else "error",
                    "cleanup_complete": terminal,
                    "error": redacted_err,
                }
            )
        except Exception as exc:
            redacted_err = redact_text(str(exc))
            _LOGGER.warning(
                "Failed to close interrupted Check Run: %s",
                redacted_err,
            )
            return redact_data(
                {
                    "status": "error",
                    "cleanup_complete": False,
                    "error": redacted_err,
                }
            )

    def get_pull_request_review_comment(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
    ) -> dict[str, Any] | None:
        """Fetch a pull request review comment via the GitHub App client."""
        try:
            repo = _resolve_job_repo(job)
            installation_id = _resolve_installation_id(
                job, default_installation_id=self._default_installation_id
            )
            if not _is_strict_int(comment_id) or comment_id <= 0:
                raise ValueError(f"comment_id must be a positive integer, got {comment_id!r}")
            resp = self._client.get_pull_request_review_comment(
                installation_id,
                repo,
                comment_id,
            )
            return dict(resp) if isinstance(resp, Mapping) else None
        except Exception as exc:
            _LOGGER.warning(
                "Failed to fetch PR review comment %s: %s",
                comment_id,
                redact_text(str(exc)),
            )
            return None

    def publish_review_comment_reply(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
        body: str,
    ) -> dict[str, Any]:
        """Post a redacted, bounded reply to a PR review comment thread."""
        try:
            repo = _resolve_job_repo(job)
            pr_number = _resolve_job_pr_number(job)
            installation_id = _resolve_installation_id(
                job, default_installation_id=self._default_installation_id
            )
            if not _is_strict_int(comment_id) or comment_id <= 0:
                raise ValueError(f"comment_id must be a positive integer, got {comment_id!r}")
            safe_body = _bound_text(redact_text(str(body or "")).strip(), _MAX_INLINE_BODY_CHARS)
            if not safe_body:
                raise ValueError("Review comment reply body must be non-empty")

            resp = self._client.create_pull_request_review_comment_reply(
                installation_id,
                repo,
                pr_number,
                comment_id,
                body=safe_body,
            )
            reply_id = (
                int(resp["id"])
                if isinstance(resp, Mapping) and _is_strict_int(resp.get("id")) and int(resp["id"]) > 0
                else None
            )
            return redact_data(
                {
                    "status": "published",
                    "repo": repo,
                    "pr_number": pr_number,
                    "comment_id": comment_id,
                    "reply_id": reply_id,
                    "body": safe_body,
                }
            )
        except Exception as exc:
            redacted_err = redact_text(str(exc))
            _LOGGER.warning(
                "Failed to publish PR review comment reply for comment %s: %s",
                comment_id,
                redacted_err,
            )
            return redact_data(
                {
                    "status": "error",
                    "repo": getattr(job, "repo_full_name", None),
                    "pr_number": getattr(job, "pr_number", None),
                    "comment_id": comment_id,
                    "reply_id": None,
                    "error": redacted_err,
                }
            )
