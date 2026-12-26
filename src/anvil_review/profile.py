"""Zero-LLM execution telemetry and latency profiling helpers for Anvil Review."""

from __future__ import annotations

from collections.abc import Mapping
import json
import math
from pathlib import Path
import re
from typing import Any

from .case_store import read_case
from .eval_harness import compute_latency_percentiles
from .models import RoundRecord, SCHEMA_VERSION, STAGE_ORDER
from .pricing import (
    format_cost_usd,
    is_local_model,
    resolve_model_pricing,
    summarize_round_cost,
)


_STAGE_ORDER_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(STAGE_ORDER)}
_SINGLE_QUOTED_STAGE_RE = re.compile(r"'([a-z0-9_]+)'")
_PRE_TURN_STALL_GAP_S = 15.0
_HEURISTIC_STALL_MIN_DURATION_S = 180.0
_HEURISTIC_STALL_MAX_TPS = 15.0
_CACHE_STAMPEDE_MIN_SPECIALISTS = 3
_CACHE_STAMPEDE_MIN_INPUT_TOKENS = 20_000
_CACHE_STAMPEDE_MAX_HIT_RATIO = 0.05


def detect_case_regressions(rnd: RoundRecord) -> dict[str, Any]:
    """Detect zero-LLM execution regressions (MCP/CLI stalls, timeouts, cache stampedes)."""
    ordered_names = _ordered_stage_names(rnd.stages)
    items: list[dict[str, Any]] = []

    specialist_names = [
        n
        for n in ordered_names
        if n
        not in {
            "charter_gate",
            "explorer",
            "evidence_provenance",
            "verifier_judge",
            "verification_plan",
        }
    ]

    timed_out_stages: set[str] = set()
    for name in ordered_names:
        art = rnd.stages[name]
        tel = art.telemetry
        model_id = art.resolved_model or art.model
        model_label = model_id or "default"

        if art.exit_code == 124:
            timed_out_stages.add(name)
            items.append(
                {
                    "id": "stage_timeout",
                    "severity": "high",
                    "stage": name,
                    "summary": f"Stage {name} ({art.harness}/{model_label}) timed out (exit 124)",
                    "detail": f"duration_s={round(art.duration_s, 3)}",
                }
            )

        if tel is not None:
            if (
                tel.model_duration_s is not None
                and art.duration_s - tel.model_duration_s > _PRE_TURN_STALL_GAP_S
            ):
                gap_s = round(art.duration_s - tel.model_duration_s, 3)
                items.append(
                    {
                        "id": "pre_turn_stall",
                        "severity": "high",
                        "stage": name,
                        "summary": (
                            f"Stage {name} ({art.harness}/{model_label}) spent {gap_s}s "
                            "in pre-turn CLI/MCP startup overhead"
                        ),
                        "detail": (
                            f"duration_s={round(art.duration_s, 3)}, "
                            f"model_duration_s={tel.model_duration_s}, gap_s={gap_s}"
                        ),
                    }
                )
            elif (
                tel.model_duration_s is None
                and art.duration_s >= _HEURISTIC_STALL_MIN_DURATION_S
                and (tel.tool_call_count or 0) == 0
                and tel.output_tokens is not None
                and tel.output_tokens > 0
                and (tel.output_tokens / art.duration_s) < _HEURISTIC_STALL_MAX_TPS
            ):
                eff_tps = round(tel.output_tokens / art.duration_s, 2)
                items.append(
                    {
                        "id": "pre_turn_stall",
                        "severity": "high",
                        "stage": name,
                        "summary": (
                            f"Stage {name} ({art.harness}/{model_label}) ran {round(art.duration_s, 1)}s "
                            f"at {eff_tps} tok/s with 0 tool calls (likely CLI/MCP startup stall)"
                        ),
                        "detail": (
                            f"duration_s={round(art.duration_s, 3)}, "
                            f"output_tokens={tel.output_tokens}, effective_tok_per_s={eff_tps}"
                        ),
                    }
                )

        has_reported_cost = tel is not None and tel.cost_usd is not None
        if (
            art.harness not in {"mock", "host"}
            and not is_local_model(model_id, harness=art.harness)
            and not has_reported_cost
            and resolve_model_pricing(model_id, harness=art.harness) is None
        ):
            items.append(
                {
                    "id": "unpriced_cloud_stage",
                    "severity": "warning",
                    "stage": name,
                    "summary": (
                        f"Cloud stage {name} ({art.harness}/{model_label}) lacks a reference pricing rule"
                    ),
                    "detail": "max_cost_usd caps omit stages without pricing coverage",
                }
            )

    for note in rnd.notes:
        if "fell back from " not in note:
            continue
        match = _SINGLE_QUOTED_STAGE_RE.search(note)
        stage_name = match.group(1) if match else None
        is_timeout = "code 124" in note or "timed out" in note.lower()
        if is_timeout and stage_name is not None and stage_name in timed_out_stages:
            continue
        items.append(
            {
                "id": "stage_timeout" if is_timeout else "stage_fallback",
                "severity": "high" if is_timeout else "warning",
                "stage": stage_name,
                "summary": (
                    f"Stage {stage_name or 'unknown'} timed out before falling back"
                    if is_timeout
                    else f"Stage {stage_name or 'unknown'} fell back to secondary harness"
                ),
                "detail": note,
            }
        )

    by_target: dict[tuple[str, str | None], list[str]] = {}
    for name in specialist_names:
        art = rnd.stages[name]
        if art.exit_code != 0:
            continue
        by_target.setdefault((art.harness, art.resolved_model or art.model), []).append(name)

    for (h_name, m_name), group_stages in sorted(
        by_target.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")
    ):
        if len(group_stages) < _CACHE_STAMPEDE_MIN_SPECIALISTS:
            continue
        cold_members: list[str] = []
        for s_name in group_stages:
            tel = rnd.stages[s_name].telemetry
            if (
                tel is not None
                and tel.input_tokens is not None
                and tel.input_tokens >= _CACHE_STAMPEDE_MIN_INPUT_TOKENS
                and tel.cached_input_tokens is not None
                and (tel.cached_input_tokens / tel.input_tokens) < _CACHE_STAMPEDE_MAX_HIT_RATIO
            ):
                cold_members.append(s_name)
        if len(cold_members) >= _CACHE_STAMPEDE_MIN_SPECIALISTS:
            items.append(
                {
                    "id": "parallel_cold_cache_stampede",
                    "severity": "warning",
                    "stage": None,
                    "summary": (
                        f"{len(cold_members)} concurrent Stage 2 specialists on "
                        f"{h_name}/{m_name or 'default'} prefilled cold (<5% prefix cache reuse)"
                    ),
                    "detail": f"stages={', '.join(cold_members)}",
                }
            )

    high_count = sum(1 for item in items if item["severity"] == "high")
    warning_count = sum(1 for item in items if item["severity"] == "warning")
    return {
        "ok": len(items) == 0,
        "count": len(items),
        "high_count": high_count,
        "warning_count": warning_count,
        "items": items,
    }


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


def _coerce_nonneg_int(
    value: Any,
    *,
    field_name: str,
    default: int = 0,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Expected non-negative integer for {field_name}, got {type(value).__name__}"
        )
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(
                f"Expected non-negative integer for {field_name}, got {value!r}"
            )
        val = int(value)
    else:
        val = value
    if val < 0:
        raise ValueError(
            f"Expected non-negative integer for {field_name}, got {val!r}"
        )
    return val


def _coerce_nonneg_float(
    value: Any,
    *,
    field_name: str,
    default: float | None = None,
) -> float | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Expected non-negative number for {field_name}, got {type(value).__name__}"
        )
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(
            f"Expected non-negative finite number for {field_name}, got overflow"
        ) from exc
    if not math.isfinite(fval) or fval < 0.0:
        raise ValueError(
            f"Expected non-negative finite number for {field_name}, got {value!r}"
        )
    return fval


def _compute_judge_efficiency(
    *,
    verified: int,
    dropped_judge: int,
    dropped_deterministic: int,
    suppressed: int,
) -> dict[str, Any]:
    ver = max(0, verified)
    dj = max(0, dropped_judge)
    dd = max(0, dropped_deterministic)
    sup = max(0, suppressed)
    denom = ver + dj
    ratio = round(dj / denom, 4) if denom > 0 else 0.0
    pct = round((100.0 * dj) / denom, 2) if denom > 0 else 0.0
    return {
        "verified": ver,
        "dropped_judge": dj,
        "dropped_deterministic": dd,
        "suppressed": sup,
        "total_dropped": dj + dd,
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
    case = read_case(case_path)
    if not case.rounds:
        raise ValueError(f"Case File contains no rounds: {case_path}")
    rnd = _select_round(case.rounds, round_number)

    ordered_names = _ordered_stage_names(rnd.stages)
    stage_0_5_s = (
        round(rnd.stages["charter_gate"].duration_s, 3)
        if "charter_gate" in rnd.stages
        else None
    )
    stage_1_s = round(rnd.stages["explorer"].duration_s, 3) if "explorer" in rnd.stages else None
    stage_2_provenance_s = (
        round(rnd.stages["evidence_provenance"].duration_s, 3)
        if "evidence_provenance" in rnd.stages
        else None
    )
    stage_3_s = (
        round(rnd.stages["verifier_judge"].duration_s, 3)
        if "verifier_judge" in rnd.stages
        else None
    )
    def _stage_2_specialist_failed(art: StageArtifact) -> bool:
        if art.exit_code != 0:
            return True
        if art.telemetry is not None and art.telemetry.output_chars == 0:
            return True
        return False

    specialist_names = [
        n
        for n in ordered_names
        if n
        not in {
            "charter_gate",
            "explorer",
            "evidence_provenance",
            "verifier_judge",
            "verification_plan",
        }
    ]
    stage_2_durations = {n: round(rnd.stages[n].duration_s, 3) for n in specialist_names}
    completed_stage_2_durations = {
        n: stage_2_durations[n]
        for n in specialist_names
        if not _stage_2_specialist_failed(rnd.stages[n])
    }
    stage_2_failed = [
        n for n in specialist_names if _stage_2_specialist_failed(rnd.stages[n])
    ]

    stage_2_max_s = max(stage_2_durations.values()) if stage_2_durations else None
    if completed_stage_2_durations:
        completed_max_s = max(completed_stage_2_durations.values())
        stage_2_min_s = min(completed_stage_2_durations.values())
        stage_2_straggler = min(
            (-dur, name) for name, dur in completed_stage_2_durations.items()
        )[1]
        stage_2_barrier_skew_s = (
            round(completed_max_s - stage_2_min_s, 3)
            if len(completed_stage_2_durations) >= 2
            else 0.0
        )
    else:
        stage_2_min_s = None
        stage_2_straggler = None
        stage_2_barrier_skew_s = None

    stage_0_total_s = _sum_optional_floats(
        [rnd.diff_collect_s, rnd.policy_load_s, rnd.context_pack_s]
    )
    stage_4_total_s = _sum_optional_floats([rnd.verify_s, rnd.render_s])
    critical_path_s = round(
        (stage_0_total_s or 0.0)
        + (stage_0_5_s or 0.0)
        + (stage_1_s or 0.0)
        + (stage_2_max_s or 0.0)
        + (stage_2_provenance_s or 0.0)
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
    paired_input = 0
    paired_cached = 0
    for t in telemetries:
        if (
            t is not None
            and t.input_tokens is not None
            and t.input_tokens > 0
            and t.cached_input_tokens is not None
        ):
            paired_input += t.input_tokens
            paired_cached += min(t.cached_input_tokens, t.input_tokens)
    cache_hit_rate_pct = (
        round((100.0 * paired_cached) / paired_input, 2)
        if paired_input > 0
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

    cost_summary = (
        dict(rnd.cost_summary)
        if isinstance(rnd.cost_summary, Mapping)
        else summarize_round_cost(rnd.stages)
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
        "cost": {
            "total_cost_usd": cost_summary.get("total_cost_usd"),
            "extra_attempt_cost_usd": cost_summary.get("extra_attempt_cost_usd", 0.0),
            "known_stage_count": cost_summary.get("known_stage_count", 0),
            "unknown_stage_count": cost_summary.get("unknown_stage_count", 0),
            "by_source": cost_summary.get("by_source", {}),
            "max_cost_usd": cost_summary.get("max_cost_usd"),
            "cap_exceeded": bool(cost_summary.get("cap_exceeded", False)),
            "cap_skipped_stages": list(cost_summary.get("cap_skipped_stages") or ()),
        },
        "waterfall": {
            "diff_collect_s": rnd.diff_collect_s,
            "policy_load_s": rnd.policy_load_s,
            "context_pack_s": rnd.context_pack_s,
            "stage_0_total_s": stage_0_total_s,
            "stage_0_5_s": stage_0_5_s,
            "stage_1_s": stage_1_s,
            "stage_2_durations": stage_2_durations,
            "stage_2_max_s": stage_2_max_s,
            "stage_2_min_s": stage_2_min_s,
            "stage_2_straggler": stage_2_straggler,
            "stage_2_barrier_skew_s": stage_2_barrier_skew_s,
            "stage_2_failed": stage_2_failed,
            "stage_2_provenance_s": stage_2_provenance_s,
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
        "regressions": detect_case_regressions(rnd),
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
    if cases_raw is not None and not isinstance(cases_raw, list):
        raise ValueError(
            f"Expected list for {profile_name}.cases, got {type(cases_raw).__name__}"
        )
    cases = [c for c in cases_raw if isinstance(c, Mapping)] if isinstance(cases_raw, list) else []

    all_latencies: list[float] = []
    defect_latencies: list[float] = []
    clean_latencies: list[float] = []
    dropped_judge = 0
    dropped_det = 0
    suppressed = 0
    saw_case_dropped_by_stage = False
    total_predicted = 0
    total_stage_calls = 0
    failed_cases = 0
    skipped_cases = 0
    defect_count = 0
    clean_count = 0
    case_rows: list[dict[str, Any]] = []

    for idx, c in enumerate(cases):
        case_id = str(c.get("case_id") or "")
        case_label = f"{profile_name}.cases[{idx}]"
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

        lat_f = _coerce_nonneg_float(
            c.get("latency_s"),
            field_name=f"{case_label}.latency_s",
            default=None,
        )
        if status != "skipped" and lat_f is not None:
            all_latencies.append(lat_f)
            if is_clean:
                clean_latencies.append(lat_f)
            else:
                defect_latencies.append(lat_f)

        st_calls = _coerce_nonneg_int(
            c.get("stage_calls"),
            field_name=f"{case_label}.stage_calls",
            default=0,
        )
        pred = _coerce_nonneg_int(
            c.get("predicted_count"),
            field_name=f"{case_label}.predicted_count",
            default=0,
        )
        dbs = c.get("dropped_by_stage")
        if dbs is not None and not isinstance(dbs, Mapping):
            raise ValueError(
                f"Expected mapping for {case_label}.dropped_by_stage, got {type(dbs).__name__}"
            )
        if isinstance(dbs, Mapping):
            saw_case_dropped_by_stage = True
            dj = _coerce_nonneg_int(
                dbs.get("dropped_judge"),
                field_name=f"{case_label}.dropped_by_stage.dropped_judge",
                default=0,
            )
            dd = _coerce_nonneg_int(
                dbs.get("dropped_deterministic"),
                field_name=f"{case_label}.dropped_by_stage.dropped_deterministic",
                default=0,
            )
            sup = _coerce_nonneg_int(
                dbs.get("suppressed"),
                field_name=f"{case_label}.dropped_by_stage.suppressed",
                default=0,
            )
        else:
            dj = 0
            dd = 0
            sup = 0

        total_stage_calls += st_calls
        total_predicted += pred
        dropped_judge += dj
        dropped_det += dd
        suppressed += sup

        if status != "skipped" and lat_f is not None:
            case_rows.append(
                {
                    "case_id": case_id,
                    "latency_s": round(lat_f, 3),
                    "is_clean_control": is_clean,
                    "status": status,
                    "stage_calls": st_calls,
                    "predicted_count": pred,
                    "dropped_judge": dj,
                }
            )

    sel_dbs = sel_map.get("dropped_by_stage")
    if sel_dbs is not None and not isinstance(sel_dbs, Mapping):
        raise ValueError(
            f"Expected mapping for {profile_name}.selected_profile.dropped_by_stage, got {type(sel_dbs).__name__}"
        )

    p50_s: int | None
    p95_s: int | None
    defect_p50_s: int | None
    clean_p50_s: int | None
    mean_s: float | None
    max_s: float | None
    if cases:
        if all_latencies:
            p50_s, p95_s = compute_latency_percentiles(all_latencies)
            mean_s = round(sum(all_latencies) / len(all_latencies), 3)
            max_s = round(max(all_latencies), 3)
        else:
            p50_s = None
            p95_s = None
            mean_s = None
            max_s = None
        defect_p50_s = (
            compute_latency_percentiles(defect_latencies)[0] if defect_latencies else None
        )
        clean_p50_s = (
            compute_latency_percentiles(clean_latencies)[0] if clean_latencies else None
        )
        if not saw_case_dropped_by_stage and isinstance(sel_dbs, Mapping):
            dropped_judge = _coerce_nonneg_int(
                sel_dbs.get("dropped_judge"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.dropped_judge",
                default=0,
            )
            dropped_det = _coerce_nonneg_int(
                sel_dbs.get("dropped_deterministic"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.dropped_deterministic",
                default=0,
            )
            suppressed = _coerce_nonneg_int(
                sel_dbs.get("suppressed"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.suppressed",
                default=0,
            )
    else:
        p50_raw = _coerce_nonneg_float(
            sel_map.get("p50_latency_s"),
            field_name=f"{profile_name}.selected_profile.p50_latency_s",
            default=0.0,
        )
        p95_raw = _coerce_nonneg_float(
            sel_map.get("p95_latency_s"),
            field_name=f"{profile_name}.selected_profile.p95_latency_s",
            default=0.0,
        )
        p50_s = round(p50_raw or 0.0)
        p95_s = round(p95_raw or 0.0)
        defect_p50_s = None
        clean_p50_s = None
        mean_s = None
        max_s = None
        total_stage_calls = _coerce_nonneg_int(
            sel_map.get("stage_call_count"),
            field_name=f"{profile_name}.selected_profile.stage_call_count",
            default=0,
        )
        failed_cases = _coerce_nonneg_int(
            sel_map.get("failed_cases"),
            field_name=f"{profile_name}.selected_profile.failed_cases",
            default=0,
        )
        skipped_cases = _coerce_nonneg_int(
            sel_map.get("skipped_cases"),
            field_name=f"{profile_name}.selected_profile.skipped_cases",
            default=0,
        )
        if isinstance(sel_dbs, Mapping):
            dropped_judge = _coerce_nonneg_int(
                sel_dbs.get("dropped_judge"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.dropped_judge",
                default=0,
            )
            dropped_det = _coerce_nonneg_int(
                sel_dbs.get("dropped_deterministic"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.dropped_deterministic",
                default=0,
            )
            suppressed = _coerce_nonneg_int(
                sel_dbs.get("suppressed"),
                field_name=f"{profile_name}.selected_profile.dropped_by_stage.suppressed",
                default=0,
            )
        tp_val = _coerce_nonneg_int(
            sel_map.get("tp"),
            field_name=f"{profile_name}.selected_profile.tp",
            default=0,
        )
        if "raw_fp" in sel_map:
            total_predicted = tp_val + _coerce_nonneg_int(
                sel_map.get("raw_fp"),
                field_name=f"{profile_name}.selected_profile.raw_fp",
                default=0,
            )
        else:
            adj_val = _coerce_nonneg_int(
                sel_map.get("adjudicated_valid_extra"),
                field_name=f"{profile_name}.selected_profile.adjudicated_valid_extra",
                default=0,
            )
            fp_val = _coerce_nonneg_int(
                sel_map.get("fp"),
                field_name=f"{profile_name}.selected_profile.fp",
                default=0,
            )
            total_predicted = tp_val + adj_val + fp_val

    slowest_cases = sorted(
        case_rows,
        key=lambda row: (-float(row["latency_s"]), row["case_id"]),
    )[:top_n]

    avg_stage_calls = (
        round(total_stage_calls / len(cases), 2)
        if cases
        else (
            _coerce_nonneg_float(
                sel_map.get("avg_stage_calls_per_case"),
                field_name=f"{profile_name}.selected_profile.avg_stage_calls_per_case",
                default=0.0,
            )
            or 0.0
        )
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

    eval_reg_items: list[dict[str, Any]] = []
    for pname, pdata in profiles_out.items():
        fc = int(pdata.get("failed_cases") or 0)
        if fc > 0:
            eval_reg_items.append(
                {
                    "id": "eval_failed_cases",
                    "severity": "high",
                    "stage": pname,
                    "summary": f"Eval profile {pname} recorded {fc} failed case(s)",
                    "detail": f"failed_cases={fc}",
                }
            )
        p50_val = pdata.get("p50_latency_s")
        if isinstance(p50_val, (int, float)) and not isinstance(p50_val, bool) and p50_val > 360:
            eval_reg_items.append(
                {
                    "id": "eval_p50_latency_regression",
                    "severity": "high",
                    "stage": pname,
                    "summary": f"Eval profile {pname} p50 latency ({p50_val}s) exceeds 360s budget",
                    "detail": f"p50_latency_s={p50_val}",
                }
            )

    corpus = raw.get("corpus")
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "target_kind": "eval_receipt",
        "target_path": path.name,
        "status": raw.get("status"),
        "corpus": dict(corpus) if isinstance(corpus, Mapping) else {},
        "profiles": profiles_out,
        "regressions": {
            "ok": len(eval_reg_items) == 0,
            "count": len(eval_reg_items),
            "high_count": len(eval_reg_items),
            "warning_count": 0,
            "items": eval_reg_items,
        },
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
        stage_0_5_part = (
            f"stage_0_5={wf.get('stage_0_5_s')}s, "
            if wf.get("stage_0_5_s") is not None
            else ""
        )
        prov_part = (
            f"stage_2_provenance={wf.get('stage_2_provenance_s')}s, "
            if wf.get("stage_2_provenance_s") is not None
            else ""
        )
        lines.append(
            f"  Critical path: {wf.get('critical_path_s')}s "
            f"(stage_0={wf.get('stage_0_total_s')}s, {stage_0_5_part}stage_1={wf.get('stage_1_s')}s, "
            f"stage_2_max={wf.get('stage_2_max_s')}s, {prov_part}stage_3={wf.get('stage_3_s')}s, "
            f"stage_4={wf.get('stage_4_total_s')}s)"
        )
        failed_stage_2 = wf.get("stage_2_failed") or []
        failed_suffix = (
            f" (failed={', '.join(str(name) for name in failed_stage_2)})"
            if failed_stage_2
            else ""
        )
        if wf.get("stage_2_straggler"):
            lines.append(
                f"  Stage 2 straggler: {wf.get('stage_2_straggler')} "
                f"(skew={wf.get('stage_2_barrier_skew_s')}s){failed_suffix}"
            )
        elif failed_stage_2:
            lines.append(
                f"  Stage 2 failed: {', '.join(str(name) for name in failed_stage_2)}"
            )
        lines.append(
            f"  Tokens/cache: prompt_chars={tok.get('total_prompt_chars')}, "
            f"output_chars={tok.get('total_output_chars')}, "
            f"in={tok.get('total_input_tokens')}, cached={tok.get('total_cached_input_tokens')}, "
            f"out={tok.get('total_output_tokens')}, cache_hit_rate={tok.get('cache_hit_rate_pct')}%"
        )
        cost_info = report.get("cost") or {}
        cost_total = cost_info.get("total_cost_usd")
        cost_cap = cost_info.get("max_cost_usd")
        if cost_total is not None or cost_cap is not None:
            cap_str = (
                f", cap={format_cost_usd(cost_cap)}"
                f"{' [EXCEEDED]' if cost_info.get('cap_exceeded') else ''}"
                if cost_cap is not None
                else ""
            )
            lines.append(
                f"  Cost: total={format_cost_usd(cost_total)}{cap_str} "
                f"(known_stages={cost_info.get('known_stage_count', 0)}, "
                f"unknown_stages={cost_info.get('unknown_stage_count', 0)})"
            )
        lines.append(
            f"  Judge efficiency: verified={je.get('verified')}, "
            f"dropped_judge={je.get('dropped_judge')} ({je.get('judge_drop_pct')}%)"
        )
        reg = report.get("regressions")
        if isinstance(reg, Mapping) and int(reg.get("count") or 0) > 0:
            lines.append(
                f"  Regressions: {reg.get('count')} "
                f"(high={reg.get('high_count', 0)}, warning={reg.get('warning_count', 0)})"
            )
            for item in reg.get("items") or []:
                if isinstance(item, Mapping):
                    lines.append(
                        f"    - [{str(item.get('severity', 'warning')).upper()}] "
                        f"{item.get('id')}: {item.get('summary')}"
                    )
        return lines

    if kind == "eval_receipt":
        lines.append(f"Eval Receipt Profile: {report.get('target_path')}")
        profiles = report.get("profiles") or {}
        for pname, pdata in profiles.items():
            je = pdata.get("judge_efficiency") or {}
            p50_val = pdata.get("p50_latency_s")
            p95_val = pdata.get("p95_latency_s")
            clean_p50 = pdata.get("clean_p50_latency_s")
            p50_text = f"{p50_val}s" if p50_val is not None else "n/a"
            p95_text = f"{p95_val}s" if p95_val is not None else "n/a"
            clean_p50_text = f"{clean_p50}s" if clean_p50 is not None else "n/a"
            lines.append(
                f"  [{pname}] cases={pdata.get('case_count')} p50={p50_text} "
                f"p95={p95_text} clean_p50={clean_p50_text} "
                f"calls={pdata.get('stage_call_count')} "
                f"judge_drop={je.get('dropped_judge')} ({je.get('judge_drop_pct')}%)"
            )
            for slow in pdata.get("slowest_cases") or []:
                lines.append(
                    f"    - {slow.get('case_id')}: {slow.get('latency_s')}s "
                    f"(clean={slow.get('is_clean_control')}, calls={slow.get('stage_calls')}, "
                    f"dropped_judge={slow.get('dropped_judge')})"
                )
        reg = report.get("regressions")
        if isinstance(reg, Mapping) and int(reg.get("count") or 0) > 0:
            lines.append(
                f"  Regressions: {reg.get('count')} "
                f"(high={reg.get('high_count', 0)}, warning={reg.get('warning_count', 0)})"
            )
            for item in reg.get("items") or []:
                if isinstance(item, Mapping):
                    lines.append(
                        f"    - [{str(item.get('severity', 'warning')).upper()}] "
                        f"{item.get('id')}: {item.get('summary')}"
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
