"""Reference model pricing, per-stage USD cost estimation, and round cost summaries."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import math
from typing import Any

from .models import StageArtifact, StageTelemetry


COST_SOURCES: frozenset[str] = frozenset({"reported", "estimated", "local"})

_LOCAL_MODEL_PREFIXES: tuple[str, ...] = (
    "anvil/",
    "local/",
    "ollama/",
    "vllm/",
    "lmstudio/",
    "llama.cpp/",
    "llamacpp/",
)


@dataclass(frozen=True, slots=True)
class ModelPricing:
    """Reference per-1M-token USD pricing for a model family."""

    input_per_mtok: float
    cached_input_per_mtok: float
    output_per_mtok: float
    is_local: bool = False


# Reference USD per 1M tokens. Ordered from most specific to most general.
# Used only as an explicit "estimated" fallback when a CLI harness does not emit
# direct USD cost telemetry. Local models (anvil/*, local/*, ollama/*, mock)
# always resolve to $0.00 ("local").
_MODEL_PRICING_RULES: tuple[tuple[str, ModelPricing], ...] = (
    # Gemini / Antigravity families
    ("gemini-helium", ModelPricing(0.25, 0.0625, 1.50)),
    ("helium", ModelPricing(0.25, 0.0625, 1.50)),
    ("gemini-4-hydrogen", ModelPricing(0.50, 0.125, 3.00)),
    ("hydrogen", ModelPricing(0.50, 0.125, 3.00)),
    ("gemini-4-neon", ModelPricing(1.25, 0.3125, 10.00)),
    ("neon", ModelPricing(1.25, 0.3125, 10.00)),
    ("gemini-4-carbon", ModelPricing(2.50, 0.625, 15.00)),
    ("carbon", ModelPricing(2.50, 0.625, 15.00)),
    ("gemini-2.5-flash", ModelPricing(0.30, 0.075, 2.50)),
    ("gemini-3-flash", ModelPricing(0.30, 0.075, 2.50)),
    ("gemini-2.5-pro", ModelPricing(1.25, 0.3125, 10.00)),
    ("gemini-3-pro", ModelPricing(1.25, 0.3125, 10.00)),
    # OpenAI / Codex families (check nano/mini/luna/reserve before general gpt-5/gpt-6)
    ("gpt-6-nano", ModelPricing(0.10, 0.025, 0.40)),
    ("gpt-5-nano", ModelPricing(0.10, 0.025, 0.40)),
    ("gpt-6-mini", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-5-mini", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-4.1-mini", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-6-luna", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-5.6-luna", ModelPricing(0.40, 0.10, 1.60)),
    ("luna", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-reserve", ModelPricing(0.40, 0.10, 1.60)),
    ("gpt-6.3-astra", ModelPricing(2.50, 0.625, 15.00)),
    ("gpt-6-astra", ModelPricing(2.50, 0.625, 15.00)),
    ("gpt-5.6-terra", ModelPricing(2.00, 0.50, 12.00)),
    ("gpt-5.6-sol", ModelPricing(2.50, 0.625, 15.00)),
    ("gpt-6", ModelPricing(2.50, 0.625, 15.00)),
    ("gpt-5", ModelPricing(2.00, 0.50, 12.00)),
    ("o4-mini", ModelPricing(1.10, 0.275, 4.40)),
    ("o3-mini", ModelPricing(1.10, 0.275, 4.40)),
    ("o3", ModelPricing(2.00, 0.50, 8.00)),
    # Anthropic Claude families
    ("claude-haiku", ModelPricing(1.00, 0.10, 5.00)),
    ("haiku", ModelPricing(1.00, 0.10, 5.00)),
    ("claude-sonnet", ModelPricing(3.00, 0.30, 15.00)),
    ("sonnet", ModelPricing(3.00, 0.30, 15.00)),
    ("claude-opus", ModelPricing(15.00, 1.50, 75.00)),
    ("opus", ModelPricing(15.00, 1.50, 75.00)),
)


_GENERIC_FAMILY_PRICING_NEEDLES: frozenset[str] = frozenset({"gpt-6", "gpt-5"})


def is_local_model(model: str | None, harness: str | None = None) -> bool:
    """Return True when the harness/model executes locally at zero API cost."""
    norm_harness = (harness or "").strip().lower()
    if norm_harness == "mock":
        return True
    norm_model = (model or "").strip().lower()
    if not norm_model:
        return False
    if norm_model == "mock":
        return True
    return any(norm_model.startswith(prefix) for prefix in _LOCAL_MODEL_PREFIXES)


def resolve_model_pricing_match(
    model: str | None,
    *,
    harness: str | None = None,
) -> tuple[str | None, ModelPricing | None]:
    """Return ``(matched_rule_needle, ModelPricing)`` for ``model``/``harness``."""
    if is_local_model(model, harness=harness):
        return "local", ModelPricing(0.0, 0.0, 0.0, is_local=True)
    norm_model = (model or "").strip().lower()
    if not norm_model:
        return None, None
    # Strip optional provider prefix (e.g., "openai/gpt-6.3-astra" -> "gpt-6.3-astra").
    short_model = norm_model.split("/", 1)[-1] if "/" in norm_model else norm_model
    for needle, pricing in _MODEL_PRICING_RULES:
        if needle in norm_model or needle in short_model:
            return needle, pricing
    return None, None


def is_generic_pricing_match(
    model: str | None,
    *,
    harness: str | None = None,
) -> bool:
    """Return True when ``model`` only matched a generic family catch-all rule."""
    needle, _ = resolve_model_pricing_match(model, harness=harness)
    return needle in _GENERIC_FAMILY_PRICING_NEEDLES


def resolve_model_pricing(
    model: str | None,
    *,
    harness: str | None = None,
) -> ModelPricing | None:
    """Resolve reference USD pricing for ``model``/``harness``, or None if unknown."""
    _, pricing = resolve_model_pricing_match(model, harness=harness)
    return pricing


def estimate_stage_cost(
    telemetry: StageTelemetry | None,
    *,
    model: str | None,
    harness: str | None = None,
) -> tuple[float | None, str | None]:
    """Compute ``(cost_usd, cost_source)`` for one stage execution.

    Precedence:
    1. Direct USD cost reported by the CLI harness (``"reported"``).
    2. Local / self-hosted / mock model (``0.0``, ``"local"``).
    3. Token-based reference estimate (``"estimated"``) when token usage and a
       reference pricing rule are available.
    4. Unknown (``(None, None)``).
    """
    if (
        telemetry is not None
        and telemetry.cost_usd is not None
        and telemetry.cost_source == "reported"
        and math.isfinite(telemetry.cost_usd)
        and telemetry.cost_usd >= 0.0
    ):
        return round(float(telemetry.cost_usd), 6), "reported"

    pricing = resolve_model_pricing(model, harness=harness)
    if pricing is not None and pricing.is_local:
        return 0.0, "local"

    if telemetry is None or pricing is None:
        return None, None

    if telemetry.input_tokens is None and telemetry.output_tokens is None:
        return None, None

    total_in = max(0, int(telemetry.input_tokens or 0))
    cached_in = min(max(0, int(telemetry.cached_input_tokens or 0)), total_in)
    uncached_in = max(0, total_in - cached_in)
    out_tok = max(0, int(telemetry.output_tokens or 0))

    usd = (
        uncached_in * pricing.input_per_mtok
        + cached_in * pricing.cached_input_per_mtok
        + out_tok * pricing.output_per_mtok
    ) / 1_000_000.0
    if not math.isfinite(usd) or usd < 0.0:
        return None, None
    return round(usd, 6), "estimated"


def format_cost_usd(cost_usd: float | None) -> str:
    """Format a USD cost compactly for CLI, Markdown, and HTML display."""
    if cost_usd is None or not math.isfinite(cost_usd):
        return "n/a"
    if cost_usd == 0.0:
        return "$0.00"
    return f"${cost_usd:.4f}"


def summarize_round_cost(
    stages: Mapping[str, StageArtifact],
    *,
    extra_attempt_costs: Sequence[tuple[str, float, str]] = (),
    max_cost_usd: float | None = None,
    cap_exceeded: bool = False,
    cap_skipped_stages: Sequence[str] = (),
) -> dict[str, Any]:
    """Aggregate per-stage and round total USD cost with optional budget cap metadata."""
    total_cost = 0.0
    known_stages = 0
    unknown_stages = 0
    by_source: dict[str, float] = {}
    by_stage: dict[str, dict[str, Any]] = {}

    for stage_name, art in stages.items():
        tel = art.telemetry
        c_usd = tel.cost_usd if tel is not None else None
        c_src = tel.cost_source if tel is not None else None
        if c_usd is None:
            c_usd, c_src = estimate_stage_cost(
                tel,
                model=art.resolved_model or art.model,
                harness=art.harness,
            )
        entry: dict[str, Any] = {
            "harness": art.harness,
            "model": art.resolved_model or art.model,
            "cost_usd": round(c_usd, 6) if c_usd is not None else None,
            "cost_source": c_src,
        }
        by_stage[stage_name] = entry
        if c_usd is not None and math.isfinite(c_usd) and c_usd >= 0.0:
            total_cost += c_usd
            known_stages += 1
            src_key = c_src or "estimated"
            by_source[src_key] = round(by_source.get(src_key, 0.0) + c_usd, 6)
        else:
            unknown_stages += 1

    extra_cost = 0.0
    for _label, c_usd, c_src in extra_attempt_costs:
        if math.isfinite(c_usd) and c_usd >= 0.0:
            total_cost += c_usd
            extra_cost += c_usd
            src_key = c_src or "estimated"
            by_source[src_key] = round(by_source.get(src_key, 0.0) + c_usd, 6)

    has_any_known = known_stages > 0 or bool(extra_attempt_costs)
    total_rounded = round(total_cost, 6) if has_any_known else None
    effective_exceeded = bool(
        cap_exceeded
        or (
            max_cost_usd is not None
            and total_rounded is not None
            and round(total_rounded, 6) > round(max_cost_usd, 6)
        )
    )

    return {
        "total_cost_usd": total_rounded,
        "extra_attempt_cost_usd": round(extra_cost, 6) if extra_attempt_costs else 0.0,
        "known_stage_count": known_stages,
        "unknown_stage_count": unknown_stages,
        "by_source": by_source,
        "by_stage": by_stage,
        "max_cost_usd": round(max_cost_usd, 6) if max_cost_usd is not None else None,
        "cap_exceeded": effective_exceeded,
        "cap_skipped_stages": list(cap_skipped_stages),
    }
