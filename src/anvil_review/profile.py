"""Zero-LLM execution telemetry and latency profiling helpers for Anvil Review."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from .case_store import load_case
from .eval_harness import compute_latency_percentiles
from .models import RoundRecord, SCHEMA_VERSION, STAGE_ORDER


_STAGE_ORDER_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(STAGE_ORDER)}


def _ordered_stage_names(stages: Mapping[str, Any]) -> list[str]:
    return sorted(
        stages,
        key=lambda name: (_STAGE_ORDER_INDEX.get(name, len(_STAGE_ORDER_INDEX)), name),
    )


def _sum_optional_ints(values: list[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def _sum_optional_floats(values: list[float | None]) -> float | None:
    present = [v for v in values if v is not None]
    return round(sum(present), 3) if present else None


def _compute_judge_efficiency(
    *,
    verified: int,
    dropped_judge: int,
    dropped_deterministic: int,
    suppressed: int,
) -> dict[str, Any]:
    denom = max(0, verified) + max(0, dropped_judge)
    ratio = round(dropped_judge / denom, 4) if denom > 0 else 0.0
    pct = round((100.0 * dropped_judge) / denom, 2) if denom > 0 else 0.0
    return {
        "verified": verified,
        "dropped_judge": dropped_judge,
        "dropped_deterministic": dropped_deterministic,
        "suppressed": suppressed,
        "total_dropped": max(0, dropped_judge) + max(0, dropped_deterministic) + max(0, suppressed),
        "judge_drop_ratio": ratio,
        "judge_drop_pct": pct,
    }


def _select_round(rounds: list[RoundRecord], round_number: int | None) -> RoundRecord:
    if round_number is None:
        return rounds[-1]
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number < 1:
        raise ValueError(f"round_number must be an integer >= 1, got {round_number!r}")
    for rnd in rounds:
        if rnd.round_number == round_number:
            return rnd
    available = ", ".join(str(r.round_number) for r in rounds)
    raise ValueError(f"Round {round_number} not found in Case File (available: {available})")


def profile_case_dir(
    case_dir: str | Path,
    *,
    round_number: int | None = None,
) -> dict[str, Any]:
    """Compute critical-path waterfall, cache efficiency, and stage breakdown for a Case File."""
    case_path = Path(case_dir).resolve()
    case = load_case(case_path)
    if not case.rounds:
        raise ValueError(f"Case File contains no rounds: {case_path}")
    rnd = _select_round(case.rounds, round_number)

    ordered_names = _ordered_stage_names(rnd.stages)
    stage_1_s = round(rnd.stages["explorer"].duration_s, 3) if "explorer" in rnd.stages else None
    stage_3_s = (
        round(rnd.stages["verifier_judge"].duration_s, 3)
        if "verifier_judge" in rnd.stages
        else None
    )
    specialist_names = [n for n in ordered_names if n not in {"explorer", "verifier_judge"}]
    stage_2_durations = {n: round(rnd.stages[n].duration_s, 3) for n in specialist_names}

    if specialist_names:
        stage_2_max_s = max(stage_2_durations.values())
        stage_2_min_s = min(stage_2_durations.values())
        stage_2_straggler = min(
            (-dur, name) for name, dur in stage_2_durations.items()
        )[1]
        stage_2_barrier_skew_s = (
            round(stage_2_max_s - stage_2_min_s, 3)
            if len(specialist_names) >= 2
            else 0.0
        )
    else:
        stage_2_max_s = None
        stage_2_min_s = None
        stage_2_straggler = None
        stage_2_barrier_skew_s = None

    stage_0_parts = (rnd.diff_collect_s, rnd.policy_load_s, rnd.context_pack_s)
    stage_0_total_s = (
        round(sum(x or 0.0 for x in stage_0_parts), 3)
        if any(x is not None for x in stage_0_parts)
        else None
    )
    stage_4_parts = (rnd.verify_s, rnd.render_s)
    stage_4_total_s = (
        round(sum(x or 0.0 for x in stage_4_parts), 3)
        if any(x is not None for x in stage_4_parts)
        else None
    )
    critical_path_s = round(
        (stage_0_total_s or 0.0)
        + (stage_1_s or 0.0)
        + (stage_2_max_s or 0.0)
        + (stage_3_s or 0.0)
        + (stage_4_total_s or 0.0),
        3,
    )
    sum_stage_durations_s = round(
        sum(rnd.stages[n].duration_s for n in ordered_names), 3
    )

    telemetries = [rnd.stages[n].telemetry for n in ordered_names]
    total_prompt_chars = sum(t.prompt_chars for t in telemetries if t is not None)
    total_output_chars = sum(t.output_chars for t in telemetries if t is not None)
    total_input_tokens = _sum_optional_ints([t.input_tokens if t else None for t in telemetries])
    total_cached_tokens = _sum_optional_ints(
        [t.cached_input_tokens if t else None for t in telemetries]
    )
    total_output_tokens = _sum_optional_ints([t.output_tokens if t else None for t in telemetries])
    cache_hit_rate_pct = (
        round((100.0 * total_cached_tokens) / total_input_tokens, 2)
        if total_input_tokens is not None
        and total_input_tokens > 0
        and total_cached_tokens is not None
        else None
    )

    stage_rows = []
    for name in ordered_names:
        art = rnd.stages[name]
        stage_rows.append(
            {
                "stage": art.stage,
                "harness": art.harness,
                "model": art.resolved_model or art.model,
                "effort": art.effort,
                "exit_code": art.exit_code,
                "duration_s": round(art.duration_s, 3),
                "telemetry": art.telemetry.to_dict() if art.telemetry is not None else None,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "target_kind": "case_dir",
        "target_path": case_path.name,
        "case_id": case.case_id,
        "round_number": rnd.round_number,
        "tier": rnd.tier,
        "status": rnd.status,
        "sandbox_backend": rnd.sandbox_backend,
        "waterfall": {
            "diff_collect_s": rnd.diff_collect_s,
            "policy_load_s": rnd.policy_load_s,
            "context_pack_s": rnd.context_pack_s,
            "stage_0_total_s": stage_0_total_s,
            "stage_1_s": stage_1_s,
            "stage_2_durations": stage_2_durations,
            "stage_2_max_s": stage_2_max_s,
            "stage_2_min_s": stage_2_min_s,
            "stage_2_straggler": stage_2_straggler,
            "stage_2_barrier_skew_s": stage_2_barrier_skew_s,
            "stage_3_s": stage_3_s,
            "verify_s": rnd.verify_s,
            "render_s": rnd.render_s,
            "stage_4_total_s": stage_4_total_s,
            "critical_path_s": critical_path_s,
            "sum_stage_durations_s": sum_stage_durations_s,
        },
        "tokens": {
            "total_prompt_chars": total_prompt_chars,
            "total_output_chars": total_output_chars,
            "total_input_tokens": total_input_tokens,
            "total_cached_input_tokens": total_cached_tokens,
            "total_output_tokens": total_output_tokens,
            "cache_hit_rate_pct": cache_hit_rate_pct,
            "total_turns": _sum_optional_ints([t.turn_count if t else None for t in telemetries]),
            "total_tool_calls": _sum_optional_ints(
                [t.tool_call_count if t else None for t in telemetries]
            ),
            "total_sandbox_setup_s": _sum_optional_floats(
                [t.sandbox_setup_s if t else None for t in telemetries]
            ),
            "total_sandbox_teardown_s": _sum_optional_floats(
                [t.sandbox_teardown_s if t else None for t in telemetries]
            ),
        },
        "judge_efficiency": _compute_judge_efficiency(
            verified=rnd.summary.verified,
            dropped_judge=rnd.summary.dropped_judge,
            dropped_deterministic=rnd.summary.dropped_deterministic,
            suppressed=rnd.summary.suppressed,
        ),
        "stages": stage_rows,
    }


def _summarize_eval_profile(
    profile_name: str,
    payload: Mapping[str, Any],
    *,
    top_n: int,
) -> dict[str, Any]:
    sel = payload.get("selected_profile")
    sel_map = sel if isinstance(sel, Mapping) else {}
    cases_raw = payload.get("cases")
    cases = [c for c in cases_raw if isinstance(c, Mapping)] if isinstance(cases_raw, list) else []

    all_latencies: list[float] = []
    defect_latencies: list[float] = []
    clean_latencies: list[float] = []
    dropped_judge = 0
    dropped_det = 0
    suppressed = 0
    total_predicted = 0
    total_stage_calls = 0
    failed_cases = 0
    skipped_cases = 0
    defect_count = 0
    clean_count = 0
    case_rows: list[dict[str, Any]] = []

    for c in cases:
        is_clean = bool(c.get("is_clean_control", False))
        if is_clean:
            clean_count += 1
        else:
            defect_count += 1
        status = str(c.get("status") or "")
        if status == "skipped":
            skipped_cases += 1
        elif status == "failed":
            failed_cases += 1

        lat = c.get("latency_s")
        lat_f = float(lat) if isinstance(lat, (int, float)) and not isinstance(lat, bool) else None
        if status != "skipped" and lat_f is not None:
            all_latencies.append(lat_f)
            if is_clean:
                clean_latencies.append(lat_f)
            else:
                defect_latencies.append(lat_f)

        st_calls = int(c.get("stage_calls") or 0)
        pred = int(c.get("predicted_count") or 0)
        dbs = c.get("dropped_by_stage")
        dbs_map = dbs if isinstance(dbs, Mapping) else {}
        dj = int(dbs_map.get("dropped_judge") or 0)
        dd = int(dbs_map.get("dropped_deterministic") or 0)
        sup = int(dbs_map.get("suppressed") or 0)

        total_stage_calls += st_calls
        total_predicted += pred
        dropped_judge += dj
        dropped_det += dd
        suppressed += sup

        if lat_f is not None:
            case_rows.append(
                {
                    "case_id": str(c.get("case_id") or ""),
                    "latency_s": round(lat_f, 3),
                    "is_clean_control": is_clean,
                    "status": status,
                    "stage_calls": st_calls,
                    "predicted_count": pred,
                    "dropped_judge": dj,
                }
            )

    if cases:
        p50_s, p95_s = compute_latency_percentiles(all_latencies)
        defect_p50_s, _ = compute_latency_percentiles(defect_latencies)
        clean_p50_s, _ = compute_latency_percentiles(clean_latencies)
        mean_s = round(sum(all_latencies) / len(all_latencies), 3) if all_latencies else 0.0
        max_s = round(max(all_latencies), 3) if all_latencies else 0.0
    else:
        p50_s = int(sel_map.get("p50_latency_s") or 0)
        p95_s = int(sel_map.get("p95_latency_s") or 0)
        defect_p50_s = p50_s
        clean_p50_s = p50_s
        mean_s = float(p50_s)
        max_s = float(p95_s)
        total_stage_calls = int(sel_map.get("stage_call_count") or 0)
        failed_cases = int(sel_map.get("failed_cases") or 0)
        skipped_cases = int(sel_map.get("skipped_cases") or 0)
        dbs = sel_map.get("dropped_by_stage")
        dbs_map = dbs if isinstance(dbs, Mapping) else {}
        dropped_judge = int(dbs_map.get("dropped_judge") or 0)
        dropped_det = int(dbs_map.get("dropped_deterministic") or 0)
        suppressed = int(dbs_map.get("suppressed") or 0)
        total_predicted = int(sel_map.get("tp") or 0) + int(sel_map.get("fp") or 0)

    sel_dbs = sel_map.get("dropped_by_stage")
    if isinstance(sel_dbs, Mapping) and not cases:
        dropped_judge = int(sel_dbs.get("dropped_judge") or dropped_judge)
    elif isinstance(sel_dbs, Mapping) and dropped_judge == 0:
        dropped_judge = int(sel_dbs.get("dropped_judge") or 0)
        dropped_det = int(sel_dbs.get("dropped_deterministic") or 0)
        suppressed = int(sel_dbs.get("suppressed") or 0)

    slowest_cases = sorted(
        case_rows,
        key=lambda row: (-float(row["latency_s"]), row["case_id"]),
    )[:top_n]

    avg_stage_calls = (
        round(total_stage_calls / len(cases), 2)
        if cases
        else float(sel_map.get("avg_stage_calls_per_case") or 0.0)
    )

    return {
        "profile": profile_name,
        "pipeline_tier": sel_map.get("pipeline_tier"),
        "harness": sel_map.get("harness"),
        "model": sel_map.get("model"),
        "case_count": len(cases),
        "defect_case_count": defect_count,
        "clean_case_count": clean_count,
        "failed_cases": failed_cases,
        "skipped_cases": skipped_cases,
        "p50_latency_s": p50_s,
        "p95_latency_s": p95_s,
        "defect_p50_latency_s": defect_p50_s,
        "clean_p50_latency_s": clean_p50_s,
        "mean_latency_s": mean_s,
        "max_latency_s": max_s,
        "stage_call_count": total_stage_calls,
        "avg_stage_calls_per_case": avg_stage_calls,
        "total_predicted": total_predicted,
        "judge_efficiency": _compute_judge_efficiency(
            verified=total_predicted,
            dropped_judge=dropped_judge,
            dropped_deterministic=dropped_det,
            suppressed=suppressed,
        ),
        "slowest_cases": slowest_cases,
    }


def profile_eval_receipt(
    receipt_path: str | Path,
    *,
    profile_name: str | None = None,
    top_n: int = 5,
) -> dict[str, Any]:
    """Summarize latency distribution, judge drop ratio, and slowest PRs from an eval receipt."""
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
        raise ValueError(f"top_n must be an integer >= 1, got {top_n!r}")
    path = Path(receipt_path).resolve()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Eval receipt root must be a JSON object: {path}")

    raw_profiles = raw.get("profiles")
    profiles_out: dict[str, dict[str, Any]] = {}
    if isinstance(raw_profiles, Mapping) and raw_profiles:
        if profile_name is not None:
            if profile_name not in raw_profiles:
                valid = ", ".join(sorted(str(k) for k in raw_profiles))
                raise ValueError(
                    f"Profile {profile_name!r} not found in {path.name}; available: {valid}"
                )
            entry = raw_profiles[profile_name]
            if not isinstance(entry, Mapping):
                raise ValueError(f"Invalid profile entry {profile_name!r} in {path}")
            profiles_out[profile_name] = _summarize_eval_profile(
                profile_name, entry, top_n=top_n
            )
        else:
            for name, entry in raw_profiles.items():
                if isinstance(entry, Mapping):
                    profiles_out[str(name)] = _summarize_eval_profile(
                        str(name), entry, top_n=top_n
                    )
    else:
        sel = raw.get("selected_profile")
        sel_name = str(sel.get("profile") or "default") if isinstance(sel, Mapping) else "default"
        if profile_name is not None and profile_name != sel_name:
            raise ValueError(
                f"Profile {profile_name!r} not found in {path.name}; available: {sel_name}"
            )
        profiles_out[sel_name] = _summarize_eval_profile(sel_name, raw, top_n=top_n)

    corpus = raw.get("corpus")
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "target_kind": "eval_receipt",
        "target_path": path.name,
        "status": raw.get("status"),
        "corpus": dict(corpus) if isinstance(corpus, Mapping) else {},
        "profiles": profiles_out,
    }


def _format_single_profile_text(report: Mapping[str, Any]) -> list[str]:
    kind = report.get("target_kind")
    lines: list[str] = []
    if kind == "case_dir":
        wf = report.get("waterfall") or {}
        tok = report.get("tokens") or {}
        je = report.get("judge_efficiency") or {}
        lines.append(
            f"Case Profile: {report.get('target_path')} (round {report.get('round_number')}, "
            f"tier={report.get('tier')}, status={report.get('status')})"
        )
        lines.append(
            f"  Critical path: {wf.get('critical_path_s')}s "
            f"(stage_0={wf.get('stage_0_total_s')}s, stage_1={wf.get('stage_1_s')}s, "
            f"stage_2_max={wf.get('stage_2_max_s')}s, stage_3={wf.get('stage_3_s')}s, "
            f"stage_4={wf.get('stage_4_total_s')}s)"
        )
        if wf.get("stage_2_straggler"):
            lines.append(
                f"  Stage 2 straggler: {wf.get('stage_2_straggler')} "
                f"(skew={wf.get('stage_2_barrier_skew_s')}s)"
            )
        lines.append(
            f"  Tokens/cache: prompt_chars={tok.get('total_prompt_chars')}, "
            f"output_chars={tok.get('total_output_chars')}, "
            f"in={tok.get('total_input_tokens')}, cached={tok.get('total_cached_input_tokens')}, "
            f"out={tok.get('total_output_tokens')}, cache_hit_rate={tok.get('cache_hit_rate_pct')}%"
        )
        lines.append(
            f"  Judge efficiency: verified={je.get('verified')}, "
            f"dropped_judge={je.get('dropped_judge')} ({je.get('judge_drop_pct')}%)"
        )
        return lines

    if kind == "eval_receipt":
        lines.append(f"Eval Receipt Profile: {report.get('target_path')}")
        profiles = report.get("profiles") or {}
        for pname, pdata in profiles.items():
            je = pdata.get("judge_efficiency") or {}
            lines.append(
                f"  [{pname}] cases={pdata.get('case_count')} p50={pdata.get('p50_latency_s')}s "
                f"p95={pdata.get('p95_latency_s')}s clean_p50={pdata.get('clean_p50_latency_s')}s "
                f"calls={pdata.get('stage_call_count')} "
                f"judge_drop={je.get('dropped_judge')} ({je.get('judge_drop_pct')}%)"
            )
            for slow in pdata.get("slowest_cases") or []:
                lines.append(
                    f"    - {slow.get('case_id')}: {slow.get('latency_s')}s "
                    f"(clean={slow.get('is_clean_control')}, calls={slow.get('stage_calls')}, "
                    f"dropped_judge={slow.get('dropped_judge')})"
                )
        return lines

    lines.append(json.dumps(dict(report), indent=2))
    return lines


def format_profile_text(report: Mapping[str, Any]) -> str:
    """Render a profile report or multi-target report bundle as concise plain text."""
    reports = report.get("reports")
    if isinstance(reports, list):
        chunks = ["\n".join(_format_single_profile_text(item)) for item in reports]
        return "\n\n".join(chunks)
    return "\n".join(_format_single_profile_text(report))
