from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping, Sequence
from math import isfinite
from typing import Any
from .models import StageArtifact, StageTelemetry

COST_SOURCES = frozenset(('local','reported','estimated'))
LOCAL_PREFIXES = ('anvil/', 'local/', 'ollama/', 'vllm/', 'lmstudio/', 'llama.cpp/', 'llamacpp/')


@dataclass(slots=True, frozen=True)
class ModelPricing:
    input_per_mtok: float
    cached_input_per_mtok: float
    output_per_mtok: float
    is_local: bool = False


_prices = {
    name: ModelPricing(*rates)
    for names, rates in [
        ('gemini-helium helium', (.25, .0625, 1.5)),
        ('gemini-4-hydrogen hydrogen', (.50, .125, 3.)),
        ('gemini-4-neon neon', (1.25, .3125, 10.)),
        ('gemini-4-carbon carbon', (2.5, .625, 15.)),
        ('gemini-2.5-flash gemini-3-flash', (.3, .075, 2.5)),
        ('gemini-2.5-pro gemini-3-pro', (1.25, .3125, 10.)),
        ('gpt-6-nano gpt-5-nano', (.1, .025, .4)),
        ('gpt-6-mini gpt-5-mini gpt-4.1-mini gpt-6-luna gpt-5.6-luna luna gpt-reserve', (.4, .1, 1.6)),
        ('gpt-6.3-astra gpt-6-astra', (2.5, .625, 15.)),
        ('gpt-5.6-terra', (2., .50, 12.)),
        ('gpt-5.6-sol gpt-6', (2.5, .625, 15.)),
        ('gpt-5', (2., .50, 12.)),
        ('o4-mini o3-mini', (1.1, .275, 4.4)),
        ('o3', (2., .5, 8.)),
        ('claude-haiku haiku', (1., .1, 5.)),
        ('claude-sonnet sonnet', (3., .3, 15.)),
        ('claude-opus opus', (15., 1.5, 75.)),
    ]
    for name in names.split()
}


def _normalize(value):
    return (value or '').lower().strip()


def is_local_model(model: str | None, harness: str | None = None) -> bool:
    name = _normalize(model)
    return 'mock' in (name, _normalize(harness)) or name.startswith(LOCAL_PREFIXES)


def resolve_model_pricing_match(model: str | None, *, harness: str | None = None) -> tuple[str | None, ModelPricing | None]:
    if is_local_model(model, harness):
        return 'local', ModelPricing(0., 0., 0., True)
    name = _normalize(model)
    return next(((key, price) for key, price in _prices.items() if key in name), (None, None))


def resolve_model_pricing(model: str | None, *, harness: str | None = None) -> ModelPricing | None:
    return resolve_model_pricing_match(model, harness=harness)[1]


def is_generic_pricing_match(model: str | None, *, harness: str | None = None) -> bool:
    return resolve_model_pricing_match(model, harness=harness)[0] in ('gpt-5','gpt-6')


def _valid(amount):
    return amount is not None and amount >= 0 and isfinite(amount)


def estimate_stage_cost(telemetry: StageTelemetry | None, *, model: str | None,
                        harness: str | None = None) -> tuple[float | None, str | None]:
    if telemetry and telemetry.cost_source == 'reported' and _valid(telemetry.cost_usd):
        return round(float(telemetry.cost_usd), 6), 'reported'
    rates = resolve_model_pricing(model, harness=harness)
    if rates and rates.is_local:
        return 0., 'local'
    if rates and telemetry and (telemetry.input_tokens is not None or telemetry.output_tokens is not None):
        inputs, cached, outputs = (max(int(count or 0), 0) for count in
                                    (telemetry.input_tokens, telemetry.cached_input_tokens, telemetry.output_tokens))
        cached = min(inputs, cached)
        amount = (rates.input_per_mtok * (inputs - cached) + rates.cached_input_per_mtok * cached
                  + rates.output_per_mtok * outputs) / 1e6
        if _valid(amount):
            return round(amount, 6), 'estimated'
    return (None, None)


def format_cost_usd(cost_usd: float | None) -> str:
    if cost_usd is not None and isfinite(cost_usd):
        return f'${cost_usd:.4f}' if cost_usd else '$0.00'
    return 'n/a'


def _rounded(value):
    return None if value is None else round(value, 6)


def artifact_cost(artifact):
    usage = artifact.telemetry
    if usage and usage.cost_usd is not None:
        return usage.cost_usd, usage.cost_source
    return estimate_stage_cost(usage, model=artifact.resolved_model or artifact.model, harness=artifact.harness)


def summarize_round_cost(stages: Mapping[str, StageArtifact], *,
                         extra_attempt_costs: Sequence[tuple[str, float, str]] = (),
                         max_cost_usd: float | None = None, cap_exceeded: bool = False,
                         cap_skipped_stages: Sequence[str] = ()) -> dict[str, Any]:
    sources, details = {}, {}
    total = extra = 0.
    known = 0

    def add(amount, source):
        nonlocal total
        if not _valid(amount):
            return False
        total += amount
        source = source or 'estimated'
        sources[source] = round(sources.get(source, 0.) + amount, 6)
        return True

    for name, artifact in stages.items():
        model = artifact.resolved_model or artifact.model
        amount, source = artifact_cost(artifact)
        details[name] = dict(harness=artifact.harness, model=model, cost_usd=_rounded(amount), cost_source=source)
        known += add(amount, source)
    for _, amount, source in extra_attempt_costs:
        if add(amount, source):
            extra += amount
    cost = round(total, 6) if known or extra_attempt_costs else None
    cap = _rounded(max_cost_usd)
    return dict(total_cost_usd=cost, extra_attempt_cost_usd=round(extra, 6),
                known_stage_count=known, unknown_stage_count=len(details)-known,
                by_source=sources, by_stage=details, max_cost_usd=cap,
                cap_exceeded=bool(cap_exceeded or cap is not None and cost is not None and cost > cap),
                cap_skipped_stages=list(cap_skipped_stages))
