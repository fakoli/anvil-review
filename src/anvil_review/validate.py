"""Deterministic zero-LLM validation suite for corpora, receipts, comparisons, and Case Files."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from pathlib import Path
import subprocess
from typing import Any

from .eval_harness import (
    CorpusManifest,
    EvalConfigError,
    TARGET_CLEAN_FPR_PCT,
    TARGET_PRECISION_PCT,
    TARGET_RECALL_PCT,
    TARGET_STANDARD_P50_S,
    load_corpus_manifest,
)
from .redact import redact_text


VALIDATE_SCHEMA_VERSION = "1.0"


def _add_check(
    checks: list[dict[str, Any]],
    *,
    check_id: str,
    name: str,
    passed: bool,
    detail: str,
) -> None:
    checks.append(
        {
            "id": check_id,
            "name": name,
            "passed": bool(passed),
            "detail": redact_text(detail),
        }
    )


def _finalize_report(
    *,
    target_kind: str,
    target_path: str,
    checks: list[dict[str, Any]],
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    passed_count = sum(1 for c in checks if c["passed"])
    failed_count = len(checks) - passed_count
    return {
        "schema_version": VALIDATE_SCHEMA_VERSION,
        "ok": failed_count == 0 and bool(checks),
        "target_kind": target_kind,
        "target_path": target_path,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "checks": checks,
        "metadata": dict(metadata or {}),
    }


def _load_json_object(path: str | Path, *, label: str) -> tuple[Path, dict[str, Any] | None, str | None]:
    resolved = Path(path).resolve()
    if not resolved.is_file():
        return resolved, None, f"{label} file not found"
    try:
        parsed = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return resolved, None, f"Failed to parse {label} JSON: {exc}"
    if not isinstance(parsed, dict):
        return resolved, None, f"{label} JSON root must be an object"
    return resolved, parsed, None


def _git_check(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=15,
    )


def validate_corpus_manifest(
    manifest_path: str | Path,
    *,
    min_defect_prs: int = 15,
    min_clean_prs: int = 5,
    check_repos: bool = False,
) -> dict[str, Any]:
    """Validate corpus manifest integrity, class balance, overlap, and optional repo cleanliness."""
    resolved = Path(manifest_path).resolve()
    checks: list[dict[str, Any]] = []
    manifest: CorpusManifest | None = None
    try:
        manifest = load_corpus_manifest(resolved)
        _add_check(
            checks,
            check_id="manifest_parse",
            name="Corpus manifest loads and computes digest",
            passed=True,
            detail=f"corpus_id={manifest.corpus_id} version={manifest.version} digest={manifest.corpus_digest[:12]}",
        )
    except EvalConfigError as exc:
        _add_check(
            checks,
            check_id="manifest_parse",
            name="Corpus manifest loads and computes digest",
            passed=False,
            detail=str(exc),
        )
        return _finalize_report(
            target_kind="corpus_manifest",
            target_path=resolved.name,
            checks=checks,
        )

    _add_check(
        checks,
        check_id="defect_pr_count",
        name=f"Defect PR count >= {min_defect_prs}",
        passed=manifest.defect_pr_count >= min_defect_prs,
        detail=f"observed defect_pr_count={manifest.defect_pr_count}",
    )
    _add_check(
        checks,
        check_id="clean_control_count",
        name=f"Clean control PR count >= {min_clean_prs}",
        passed=manifest.clean_control_count >= min_clean_prs,
        detail=f"observed clean_control_count={manifest.clean_control_count}",
    )

    defect_keys = {
        (c.repo_path or "", c.base_ref, c.head_ref)
        for c in manifest.cases
        if not c.is_clean_control
    }
    clean_keys = {
        (c.repo_path or "", c.base_ref, c.head_ref)
        for c in manifest.cases
        if c.is_clean_control
    }
    overlap = sorted(defect_keys & clean_keys)
    _add_check(
        checks,
        check_id="defect_clean_disjoint",
        name="Defect and clean control PR targets are disjoint",
        passed=not overlap,
        detail="No overlap" if not overlap else f"Overlapping keys: {overlap[:3]}",
    )

    if check_repos:
        repo_errors: list[str] = []
        leak_errors: list[str] = []
        for case in manifest.cases:
            raw_repo = case.repo_path
            if not raw_repo:
                continue
            repo_dir = Path(raw_repo)
            if not repo_dir.is_absolute():
                repo_dir = (resolved.parent / repo_dir).resolve()
            if not repo_dir.exists():
                repo_errors.append(f"{case.case_id}: missing repo")
                continue
            for ref_name in (case.base_ref, case.head_ref):
                res = _git_check(repo_dir, ["rev-parse", "--verify", f"{ref_name}^{{commit}}"])
                if res.returncode != 0:
                    repo_errors.append(f"{case.case_id}: unresolved ref {ref_name!r}")
            fix_sha = case.metadata.get("fix_sha") if isinstance(case.metadata, Mapping) else None
            if isinstance(fix_sha, str) and fix_sha.strip():
                anc = _git_check(
                    repo_dir,
                    ["merge-base", "--is-ancestor", fix_sha.strip(), case.head_ref],
                )
                if anc.returncode == 0:
                    leak_errors.append(f"{case.case_id}: fix_sha is ancestor of head_ref")
                refs = _git_check(
                    repo_dir,
                    ["for-each-ref", f"--contains={fix_sha.strip()}"],
                )
                if refs.returncode == 0 and refs.stdout.strip():
                    leak_errors.append(f"{case.case_id}: fix_sha reachable from refs")
        _add_check(
            checks,
            check_id="repo_refs_resolvable",
            name="All local corpus repo paths and refs resolve",
            passed=not repo_errors,
            detail="All checked refs resolved" if not repo_errors else "; ".join(repo_errors[:5]),
        )
        _add_check(
            checks,
            check_id="fix_sha_cleanroom",
            name="No annotated fix_sha leaked into head_ref or refs",
            passed=not leak_errors,
            detail="No fix_sha leakage detected" if not leak_errors else "; ".join(leak_errors[:5]),
        )

    return _finalize_report(
        target_kind="corpus_manifest",
        target_path=resolved.name,
        checks=checks,
        metadata=manifest.summary_dict(),
    )


def validate_eval_receipt(
    receipt_path: str | Path,
    *,
    manifest_path: str | Path | None = None,
    profile: str | None = None,
    min_precision_pct: int = TARGET_PRECISION_PCT,
    min_recall_pct: int = TARGET_RECALL_PCT,
    max_clean_fpr_pct: int = TARGET_CLEAN_FPR_PCT,
    max_p50_latency_s: int = TARGET_STANDARD_P50_S,
    allow_simulated: bool = False,
    allow_non_independent: bool = False,
    max_failed_cases: int = 0,
    max_adjudication_errors: int = 0,
) -> dict[str, Any]:
    """Validate an evaluation or ablation receipt JSON against deterministic quality gates."""
    resolved, payload, err = _load_json_object(receipt_path, label="Eval receipt")
    checks: list[dict[str, Any]] = []
    if err is not None or payload is None:
        _add_check(checks, check_id="receipt_parse", name="Eval receipt parses as JSON object", passed=False, detail=err or "Invalid receipt")
        return _finalize_report(target_kind="eval_receipt", target_path=resolved.name, checks=checks)

    _add_check(checks, check_id="receipt_parse", name="Eval receipt parses as JSON object", passed=True, detail="Valid JSON object")
    _add_check(
        checks,
        check_id="schema_version",
        name="schema_version == '1.0'",
        passed=payload.get("schema_version") == "1.0",
        detail=f"schema_version={payload.get('schema_version')!r}",
    )

    status = str(payload.get("status") or "")
    status_ok = status in {"measured", "mock", "simulated"} if allow_simulated else status == "measured"
    _add_check(
        checks,
        check_id="status_measured",
        name="Receipt status satisfies authenticity rule",
        passed=status_ok,
        detail=f"status={status!r} allow_simulated={allow_simulated}",
    )

    indep = payload.get("independent_judge") is True
    _add_check(
        checks,
        check_id="independent_judge",
        name="Independent non-self judge enforced",
        passed=indep or allow_non_independent,
        detail=f"independent_judge={payload.get('independent_judge')!r}",
    )

    corpus_info = payload.get("corpus") if isinstance(payload.get("corpus"), Mapping) else {}
    digest = str(corpus_info.get("digest") or "")
    digest_ok = bool(digest)
    digest_detail = f"digest={digest[:12]}" if digest else "missing corpus.digest"
    if manifest_path is not None and digest:
        try:
            manifest = load_corpus_manifest(manifest_path)
            digest_ok = digest == manifest.corpus_digest
            digest_detail = f"receipt={digest[:12]} manifest={manifest.corpus_digest[:12]}"
        except EvalConfigError as exc:
            digest_ok = False
            digest_detail = str(exc)
    _add_check(
        checks,
        check_id="corpus_digest",
        name="Corpus digest is present and matches manifest",
        passed=digest_ok,
        detail=digest_detail,
    )

    target_summary: Mapping[str, Any] | None = None
    if profile is not None:
        profiles = payload.get("profiles")
        if isinstance(profiles, Mapping) and profile in profiles and isinstance(profiles[profile], Mapping):
            target_summary = profiles[profile].get("selected_profile")
        elif isinstance(payload.get("selected_profile"), Mapping) and payload["selected_profile"].get("profile") == profile:
            target_summary = payload["selected_profile"]
    else:
        raw_sel = payload.get("selected_profile")
        if isinstance(raw_sel, Mapping):
            target_summary = raw_sel

    if not isinstance(target_summary, Mapping):
        _add_check(
            checks,
            check_id="target_profile_present",
            name="Evaluated profile metrics present",
            passed=False,
            detail=f"Could not resolve profile={profile or 'selected_profile'!r}",
        )
        return _finalize_report(target_kind="eval_receipt", target_path=resolved.name, checks=checks)

    _add_check(
        checks,
        check_id="target_profile_present",
        name="Evaluated profile metrics present",
        passed=True,
        detail=f"profile={target_summary.get('profile')!r}",
    )

    prec = int(target_summary.get("precision_pct", -1))
    rec = int(target_summary.get("recall_pct", -1))
    fpr = int(target_summary.get("clean_pr_fpr_pct", 101))
    p50 = int(target_summary.get("p50_latency_s", 1_000_000))
    failed_cases = int(target_summary.get("failed_cases", 0))
    adj_errs = target_summary.get("adjudication_errors") or []
    adj_err_count = len(adj_errs) if isinstance(adj_errs, list) else int(adj_errs or 0)

    _add_check(checks, check_id="precision_pct", name=f"precision_pct >= {min_precision_pct}", passed=prec >= min_precision_pct, detail=f"observed={prec}%")
    _add_check(checks, check_id="recall_pct", name=f"recall_pct >= {min_recall_pct}", passed=rec >= min_recall_pct, detail=f"observed={rec}%")
    _add_check(checks, check_id="clean_pr_fpr_pct", name=f"clean_pr_fpr_pct <= {max_clean_fpr_pct}", passed=fpr <= max_clean_fpr_pct, detail=f"observed={fpr}%")
    _add_check(checks, check_id="p50_latency_s", name=f"p50_latency_s <= {max_p50_latency_s}", passed=p50 <= max_p50_latency_s, detail=f"observed={p50}s")
    _add_check(checks, check_id="failed_cases", name=f"failed_cases <= {max_failed_cases}", passed=failed_cases <= max_failed_cases, detail=f"observed={failed_cases}")
    _add_check(checks, check_id="adjudication_errors", name=f"adjudication_errors <= {max_adjudication_errors}", passed=adj_err_count <= max_adjudication_errors, detail=f"observed={adj_err_count}")

    return _finalize_report(
        target_kind="eval_receipt",
        target_path=resolved.name,
        checks=checks,
        metadata={
            "profile": target_summary.get("profile"),
            "precision_pct": prec,
            "recall_pct": rec,
            "clean_pr_fpr_pct": fpr,
            "p50_latency_s": p50,
        },
    )


def validate_comparison_receipt(
    receipt_path: str | Path,
    *,
    candidate: str | None = None,
    min_precision_pct: int = TARGET_PRECISION_PCT,
    min_recall_pct: int = TARGET_RECALL_PCT,
    max_clean_fpr_pct: int = TARGET_CLEAN_FPR_PCT,
    max_p50_latency_s: int = TARGET_STANDARD_P50_S,
    require_no_degraded: bool = True,
    require_winner: bool = False,
) -> dict[str, Any]:
    """Validate a diff or corpus model-comparison receipt JSON deterministically."""
    resolved, payload, err = _load_json_object(receipt_path, label="Comparison receipt")
    checks: list[dict[str, Any]] = []
    if err is not None or payload is None:
        _add_check(checks, check_id="comparison_parse", name="Comparison receipt parses as JSON object", passed=False, detail=err or "Invalid receipt")
        return _finalize_report(target_kind="comparison_receipt", target_path=resolved.name, checks=checks)

    _add_check(checks, check_id="comparison_parse", name="Comparison receipt parses as JSON object", passed=True, detail="Valid JSON object")
    kind = payload.get("kind")
    _add_check(
        checks,
        check_id="kind_valid",
        name="Comparison kind is diff_comparison or corpus_comparison",
        passed=kind in {"diff_comparison", "corpus_comparison"},
        detail=f"kind={kind!r}",
    )
    _add_check(
        checks,
        check_id="schema_version",
        name="schema_version == '1.0'",
        passed=payload.get("schema_version") == "1.0",
        detail=f"schema_version={payload.get('schema_version')!r}",
    )

    candidates = payload.get("candidates")
    cand_list = [c for c in candidates if isinstance(c, Mapping)] if isinstance(candidates, list) else []
    cand_names = [str(c.get("name") or "") for c in cand_list]
    _add_check(
        checks,
        check_id="candidate_count",
        name="At least 2 distinct candidates evaluated",
        passed=len(cand_list) >= 2 and len(set(cand_names)) == len(cand_names),
        detail=f"candidates={cand_names}",
    )

    baseline = str(payload.get("baseline") or "")
    _add_check(
        checks,
        check_id="baseline_valid",
        name="Baseline candidate present",
        passed=bool(baseline) and baseline in cand_names,
        detail=f"baseline={baseline!r}",
    )

    decision = payload.get("decision") if isinstance(payload.get("decision"), Mapping) else {}
    if kind == "diff_comparison":
        target = payload.get("target") if isinstance(payload.get("target"), Mapping) else {}
        _add_check(
            checks,
            check_id="shared_target",
            name="Shared diff base_sha and head_sha recorded",
            passed=bool(target.get("base_sha")) and bool(target.get("head_sha")),
            detail=f"base={str(target.get('base_sha') or '')[:12]} head={str(target.get('head_sha') or '')[:12]}",
        )
        degraded = [c.get("name") for c in cand_list if c.get("degraded")]
        _add_check(
            checks,
            check_id="no_degraded",
            name="All candidates completed without degradation",
            passed=(not degraded) if require_no_degraded else True,
            detail="All completed cleanly" if not degraded else f"degraded={degraded}",
        )
        adj = payload.get("adjudication") if isinstance(payload.get("adjudication"), Mapping) else {}
        adj_errs = adj.get("errors") or []
        _add_check(
            checks,
            check_id="adjudication_errors",
            name="No cross-family adjudication errors",
            passed=not adj_errs,
            detail=f"errors={len(adj_errs)}",
        )
    elif kind == "corpus_comparison":
        corpus = payload.get("corpus") if isinstance(payload.get("corpus"), Mapping) else {}
        _add_check(
            checks,
            check_id="shared_corpus",
            name="Shared frozen corpus digest recorded",
            passed=bool(corpus.get("digest")),
            detail=f"digest={str(corpus.get('digest') or '')[:12]}",
        )
        degraded = [c.get("name") for c in cand_list if int(c.get("degraded_cases", 0)) > 0 or int(c.get("failed_cases", 0)) > 0]
        _add_check(
            checks,
            check_id="no_degraded",
            name="All candidates ran without degraded or failed corpus cases",
            passed=(not degraded) if require_no_degraded else True,
            detail="All clean" if not degraded else f"degraded_or_failed={degraded}",
        )

        target_name = candidate or decision.get("recommended_candidate")
        target_row = next((c for c in cand_list if c.get("name") == target_name), None)
        if require_winner or candidate is not None:
            _add_check(
                checks,
                check_id="winner_selected",
                name="Target or winning candidate exists",
                passed=target_row is not None,
                detail=f"target={target_name!r}",
            )
        if target_row is not None:
            prec = int(target_row.get("precision_pct", -1))
            rec = int(target_row.get("recall_pct", -1))
            fpr = int(target_row.get("clean_pr_fpr_pct", 101))
            p50 = int(target_row.get("p50_latency_s", 1_000_000))
            _add_check(checks, check_id="precision_pct", name=f"Target precision_pct >= {min_precision_pct}", passed=prec >= min_precision_pct, detail=f"{target_name}: {prec}%")
            _add_check(checks, check_id="recall_pct", name=f"Target recall_pct >= {min_recall_pct}", passed=rec >= min_recall_pct, detail=f"{target_name}: {rec}%")
            _add_check(checks, check_id="clean_pr_fpr_pct", name=f"Target clean_pr_fpr_pct <= {max_clean_fpr_pct}", passed=fpr <= max_clean_fpr_pct, detail=f"{target_name}: {fpr}%")
            _add_check(checks, check_id="p50_latency_s", name=f"Target p50_latency_s <= {max_p50_latency_s}", passed=p50 <= max_p50_latency_s, detail=f"{target_name}: {p50}s")

    return _finalize_report(
        target_kind="comparison_receipt",
        target_path=resolved.name,
        checks=checks,
        metadata={"kind": kind, "baseline": baseline, "decision": decision},
    )


def _is_host_round_dict(round_obj: Mapping[str, Any] | None) -> bool:
    if not isinstance(round_obj, Mapping):
        return False
    exec_mode = str(round_obj.get("execution_mode") or "cli")
    if exec_mode in {"host", "mixed"}:
        return True
    if str(round_obj.get("harness") or "") == "host":
        return True
    stage_harnesses = round_obj.get("stage_harnesses")
    if isinstance(stage_harnesses, Mapping) and any(
        str(v) == "host" for v in stage_harnesses.values()
    ):
        return True
    stages = round_obj.get("stages")
    if isinstance(stages, Mapping) and any(
        isinstance(v, Mapping) and str(v.get("harness") or "") == "host"
        for v in stages.values()
    ):
        return True
    receipt = round_obj.get("sandbox_receipt")
    if isinstance(receipt, Mapping):
        if receipt.get("teardown_status") == "host_attested":
            return True
        if receipt.get("host_attested_stages"):
            return True
    return False


def validate_case_dir(
    case_dir: str | Path,
    *,
    require_completed: bool = True,
    check_redaction: bool = True,
    allow_host_delegated: bool = False,
) -> dict[str, Any]:
    """Validate rendered Case File bundle, round custody receipt, and secret redaction."""
    root = Path(case_dir).resolve()
    checks: list[dict[str, Any]] = []
    if not root.is_dir():
        _add_check(checks, check_id="case_dir_exists", name="Case directory exists", passed=False, detail="Directory not found")
        return _finalize_report(target_kind="case_dir", target_path=root.name, checks=checks)
    _add_check(checks, check_id="case_dir_exists", name="Case directory exists", passed=True, detail="Exists")

    required_files = ("case.json", "case.html", "case.md", "pr-comment.md", "assets/style.css")
    missing = [rel for rel in required_files if not (root / rel).is_file()]
    _add_check(
        checks,
        check_id="bundle_files",
        name="All required rendered Case File artifacts exist",
        passed=not missing,
        detail="All present" if not missing else f"Missing: {missing}",
    )

    _, case_obj, case_err = _load_json_object(root / "case.json", label="case.json")
    _add_check(
        checks,
        check_id="case_json_valid",
        name="case.json parses cleanly",
        passed=case_err is None and isinstance(case_obj, dict) and bool(case_obj.get("rounds")),
        detail=case_err or f"rounds={len((case_obj or {}).get('rounds') or [])}",
    )

    latest_round_num = len((case_obj or {}).get("rounds") or [])
    round_path = root / "rounds" / f"round-{latest_round_num:02d}" / "round.json" if latest_round_num > 0 else root / "rounds" / "round-01" / "round.json"
    _, round_obj, round_err = _load_json_object(round_path, label="round.json")
    round_status = str((round_obj or {}).get("status") or "")
    exec_mode = str((round_obj or {}).get("execution_mode") or "cli")
    case_rounds = (case_obj or {}).get("rounds") if isinstance(case_obj, Mapping) else None
    latest_is_host = _is_host_round_dict(round_obj)
    any_host_round = latest_is_host or (
        isinstance(case_rounds, list) and any(_is_host_round_dict(r) for r in case_rounds)
    )
    receipt = (round_obj or {}).get("sandbox_receipt")

    if any_host_round:
        _add_check(
            checks,
            check_id="host_delegated",
            name="Host-delegated round explicitly allowed via --allow-host-delegated",
            passed=bool(allow_host_delegated),
            detail=(
                f"Allowed (execution_mode={exec_mode!r})"
                if allow_host_delegated
                else f"Host-delegated round (execution_mode={exec_mode!r}) requires --allow-host-delegated"
            ),
        )

    if latest_is_host and allow_host_delegated:
        if exec_mode == "host":
            custody_ok = (
                isinstance(receipt, Mapping)
                and receipt.get("custody_verified") is False
                and receipt.get("teardown_status") == "host_attested"
            )
            custody_name = "Latest round.json records honest host attestation"
        elif exec_mode == "mixed" or (latest_is_host and exec_mode == "cli"):
            stage_recs = (
                [v for v in (receipt.get("stages") or {}).values() if isinstance(v, Mapping)]
                if isinstance(receipt, Mapping) and isinstance(receipt.get("stages"), Mapping)
                else []
            )
            custody_ok = (
                isinstance(receipt, Mapping)
                and receipt.get("custody_verified") is False
                and receipt.get("teardown_status")
                not in {"failed", "teardown_failed", "timed_out", "cancelled"}
                and (
                    all(v.get("custody_verified") is True for v in stage_recs)
                    if stage_recs
                    else True
                )
            )
            custody_name = "Latest mixed round.json records honest host attestation and CLI custody"
        else:
            custody_ok = False
            custody_name = "Latest round.json has valid host execution_mode"
    else:
        custody_ok = bool(
            isinstance(receipt, Mapping)
            and receipt.get("custody_verified") is True
        )
        custody_name = "Latest round.json has custody_verified=True"

    _add_check(
        checks,
        check_id="round_custody",
        name=custody_name,
        passed=round_err is None and custody_ok,
        detail=round_err or f"round={latest_round_num} execution_mode={exec_mode!r} custody_verified={(receipt or {}).get('custody_verified') if isinstance(receipt, Mapping) else None}",
    )
    _add_check(
        checks,
        check_id="round_status",
        name="Latest round completed cleanly" if require_completed else "Latest round status present",
        passed=(round_status == "completed") if require_completed else bool(round_status),
        detail=f"status={round_status!r}",
    )

    if check_redaction:
        unredacted: list[str] = []
        for rel in ("case.json", "case.md", "pr-comment.md", "case.html"):
            fp = root / rel
            if fp.is_file():
                text = fp.read_text(encoding="utf-8", errors="replace")
                if redact_text(text) != text:
                    unredacted.append(rel)
        _add_check(
            checks,
            check_id="redaction_clean",
            name="Rendered outputs contain zero unredacted secrets",
            passed=not unredacted,
            detail="Clean" if not unredacted else f"Unredacted tokens found in: {unredacted}",
        )

    return _finalize_report(
        target_kind="case_dir",
        target_path=root.name,
        checks=checks,
        metadata={
            "round_number": latest_round_num,
            "round_status": round_status,
            "execution_mode": exec_mode,
        },
    )


def combine_validation_reports(reports: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Combine multiple validation scorecards into a single aggregate envelope."""
    items = [dict(r) for r in reports]
    passed_total = sum(int(r.get("passed_count", 0)) for r in items)
    failed_total = sum(int(r.get("failed_count", 0)) for r in items)
    return {
        "schema_version": VALIDATE_SCHEMA_VERSION,
        "ok": bool(items) and all(bool(r.get("ok")) for r in items),
        "target_count": len(items),
        "passed_count": passed_total,
        "failed_count": failed_total,
        "reports": items,
    }
