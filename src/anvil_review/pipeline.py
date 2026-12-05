"""Multi-stage parallel adversarial review pipeline orchestrator."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re

from .case_store import (
    load_or_create_case,
    read_prior_explorer,
    save_case,
    save_round_artifact,
    save_round_record,
    utc_now_iso,
)
from .git_context import collect_diff_context
from .harnesses import ReviewHarness, get_harness
from .models import (
    CaseRecord,
    ReviewSummary,
    RoundRecord,
    SPECIALIST_STAGES,
    StageArtifact,
)
from .prompts import build_stage_prompt
from .render import render_case_bundle


_SUMMARY_RE = re.compile(
    r"ANVIL_REVIEW_SUMMARY:\s*recommendation=(Approve|Changes Requested|Comment)\s+"
    r"blockers=(\d+)\s+should_fix=(\d+)\s+subtract=(\d+)\s+nits=(\d+)\s+dropped=(\d+)",
    re.IGNORECASE,
)


def parse_judge_summary(markdown_text: str) -> ReviewSummary:
    """Extract structured verdict counts from ``verifier_judge`` output."""
    match = _SUMMARY_RE.search(markdown_text)
    if match:
        raw_rec = match.group(1)
        norm_rec = (
            "Approve"
            if raw_rec.lower() == "approve"
            else ("Changes Requested" if "changes" in raw_rec.lower() else "Comment")
        )
        return ReviewSummary(
            recommendation=norm_rec,
            blockers=int(match.group(2)),
            should_fix=int(match.group(3)),
            subtract=int(match.group(4)),
            nits=int(match.group(5)),
            dropped=int(match.group(6)),
        )

    rec = "Comment"
    rec_m = re.search(
        r"###\s*Recommendation:\s*(Approve|Changes Requested|Comment)",
        markdown_text,
        re.IGNORECASE,
    )
    if rec_m:
        rec = rec_m.group(1).title()
        if rec.lower() == "changes requested":
            rec = "Changes Requested"

    def section_items(heading: str) -> int:
        pat = rf"##\s*{re.escape(heading)}\s*\n(.*?)(?=\n##\s|\nANVIL_REVIEW_SUMMARY|\Z)"
        sec = re.search(pat, markdown_text, re.DOTALL | re.IGNORECASE)
        if not sec:
            return 0
        body = sec.group(1).strip()
        if not body or body.lower() in {"none", "none."}:
            return 0
        items = re.findall(r"(?m)^(?:[-*]|\d+\.)\s+", body)
        return len(items)

    return ReviewSummary(
        recommendation=rec,
        blockers=section_items("Blockers"),
        should_fix=section_items("Should Fix"),
        subtract=section_items("Subtract / Simplify"),
        nits=section_items("Nits"),
        dropped=section_items("Dropped on verification"),
    )


def _resolve_stage_harness(
    stage: str,
    default_harness: str,
    overrides: dict[str, str],
    instances: dict[str, ReviewHarness],
) -> ReviewHarness:
    name = overrides.get(stage, default_harness)
    if name not in instances:
        instances[name] = get_harness(name)
    return instances[name]


def _run_stage(
    stage: str,
    harness: ReviewHarness,
    sys_prompt: str,
    user_prompt: str,
    repo: Path,
    timeout_s: int,
    model: str | None,
    effort: str | None,
) -> tuple[str, StageArtifact, str]:
    res = harness.run(
        prompt=user_prompt,
        system_prompt=sys_prompt,
        cwd=repo,
        timeout_s=timeout_s,
        model=model,
        effort=effort,
    )
    body = res.stdout or res.stderr or "(empty output)"
    if res.exit_code != 0 and res.stderr:
        body = f"> Stage exited with code {res.exit_code}.\n\n```\n{res.stderr}\n```\n\n{res.stdout}"
    artifact = StageArtifact(
        stage=stage,
        harness=res.harness,
        model=res.model,
        exit_code=res.exit_code,
        duration_s=res.duration_s,
        report_relpath="",
        stderr=res.stderr,
    )
    return stage, artifact, body


def run_review_pipeline(
    *,
    repo: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    out_dir: str | Path,
    harness_name: str = "claude",
    stage_harnesses: dict[str, str] | None = None,
    model: str | None = None,
    effort: str | None = None,
    title: str = "",
    timeout_s: int = 300,
    max_workers: int = 4,
    specialists: tuple[str, ...] = SPECIALIST_STAGES,
    harness_instances: dict[str, ReviewHarness] | None = None,
) -> dict[str, object]:
    """Run one complete 3-stage adversarial review round and render its Case File."""
    repo_path = Path(repo).resolve()
    case_path = Path(out_dir).resolve()
    overrides = dict(stage_harnesses or {})
    instances = dict(harness_instances or {})

    case: CaseRecord = load_or_create_case(
        case_path, repo=str(repo_path), base_ref=base_ref, title=title
    )
    round_number = len(case.rounds) + 1
    prior_head, prior_explorer = read_prior_explorer(case_path, case)
    diff_ctx = collect_diff_context(
        repo_path, base_ref, head_ref, prev_head=prior_head
    )

    stage_artifacts: dict[str, StageArtifact] = {}
    stage_texts: dict[str, str] = {}
    used_harnesses: dict[str, str] = {}

    # Stage 1: Explorer / Incremental Amendment
    exp_harness = _resolve_stage_harness("explorer", harness_name, overrides, instances)
    used_harnesses["explorer"] = exp_harness.name
    exp_sys, exp_user = build_stage_prompt(
        "explorer",
        diff_ctx,
        round_number=round_number,
        prior_explorer=prior_explorer,
        title=case.title,
    )
    _, exp_art, exp_text = _run_stage(
        "explorer", exp_harness, exp_sys, exp_user, repo_path, timeout_s, model, effort
    )
    rel, _ = save_round_artifact(case_path, round_number, "explorer", exp_text)
    exp_art.report_relpath = rel
    stage_artifacts["explorer"] = exp_art
    stage_texts["explorer"] = exp_text

    # Stage 2: Parallel Blind Specialists
    spec_outputs: dict[str, str] = {}
    if specialists:
        workers = max(1, min(max_workers, len(specialists)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = []
            for spec in specialists:
                h = _resolve_stage_harness(spec, harness_name, overrides, instances)
                used_harnesses[spec] = h.name
                s_sys, s_user = build_stage_prompt(
                    spec,
                    diff_ctx,
                    round_number=round_number,
                    explorer_dossier=exp_text,
                    title=case.title,
                )
                futures.append(
                    pool.submit(
                        _run_stage,
                        spec,
                        h,
                        s_sys,
                        s_user,
                        repo_path,
                        timeout_s,
                        model,
                        effort,
                    )
                )
            for fut in futures:
                spec_name, spec_art, spec_body = fut.result()
                s_rel, _ = save_round_artifact(
                    case_path, round_number, spec_name, spec_body
                )
                spec_art.report_relpath = s_rel
                stage_artifacts[spec_name] = spec_art
                stage_texts[spec_name] = spec_body
                spec_outputs[spec_name] = spec_body

    # Stage 3: Skeptical Verification Judge
    judge_harness = _resolve_stage_harness(
        "verifier_judge", harness_name, overrides, instances
    )
    used_harnesses["verifier_judge"] = judge_harness.name
    j_sys, j_user = build_stage_prompt(
        "verifier_judge",
        diff_ctx,
        round_number=round_number,
        explorer_dossier=exp_text,
        specialist_reports=spec_outputs,
        title=case.title,
    )
    _, j_art, j_text = _run_stage(
        "verifier_judge",
        judge_harness,
        j_sys,
        j_user,
        repo_path,
        timeout_s,
        model,
        effort,
    )
    j_rel, _ = save_round_artifact(case_path, round_number, "verifier_judge", j_text)
    j_art.report_relpath = j_rel
    stage_artifacts["verifier_judge"] = j_art
    stage_texts["verifier_judge"] = j_text

    summary = parse_judge_summary(j_text)
    round_record = RoundRecord(
        round_number=round_number,
        created_at=utc_now_iso(),
        base_sha=diff_ctx.base_sha,
        head_sha=diff_ctx.head_sha,
        prior_head_sha=prior_head,
        harness=harness_name,
        stage_harnesses=used_harnesses,
        stages=stage_artifacts,
        summary=summary,
    )
    case.rounds.append(round_record)
    save_round_record(case_path, round_record)
    save_case(case_path, case)
    rendered = render_case_bundle(case_path, case)

    return {
        "ok": True,
        "case_id": case.case_id,
        "round_number": round_number,
        "head_sha": diff_ctx.head_sha,
        "summary": round_record.to_dict()["summary"],
        "stages": {k: v.exit_code for k, v in stage_artifacts.items()},
        "outputs": rendered,
    }
