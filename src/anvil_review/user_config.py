"""Operator-side (`~/.config/anvil-review/config.toml`) and repo-side (`.anvil-review.toml`) defaults loader."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import re
import tomllib
from typing import Any

from .harnesses import validate_effort_name, validate_model_name
from .models import CONCURRENCY_PRESETS, REVIEW_TIERS


_TIER_OVERRIDE_NAMES: frozenset[str] = frozenset({"light", "standard", "deep"})
_VALID_SANDBOX_BACKENDS: frozenset[str] = frozenset({"local", "openshell"})
OPERATOR_ONLY_DEFAULT_KEYS: frozenset[str] = frozenset(
    {
        "sandbox_backend",
        "disabled_harnesses",
    }
)
_DEFAULT_SCALAR_KEYS: frozenset[str] = frozenset(
    {
        "harness",
        "model",
        "effort",
        "concurrency_preset",
        "adjudicator_harness",
        "adjudicator_model",
        "adjudicator_effort",
        "adjudicator_fallback_harness",
        "adjudicator_fallback_model",
        "adjudicator_fallback_effort",
        "fallback_harness",
        "fallback_model",
        "fallback_effort",
        "escalation_stage_model",
        "evidence_provenance",
        "verification_plan",
        "strict_specialists",
        "include_language_hints",
        "no_tools",
        "max_cost_usd",
        "timeout",
        "tier",
        "sandbox_backend",
        "disabled_harnesses",
    }
)
_TIER_OVERRIDE_KEYS: frozenset[str] = _DEFAULT_SCALAR_KEYS - {"tier", "disabled_harnesses"}
REPO_DEFAULT_SCALAR_KEYS: frozenset[str] = _DEFAULT_SCALAR_KEYS - OPERATOR_ONLY_DEFAULT_KEYS
REPO_TIER_OVERRIDE_KEYS: frozenset[str] = REPO_DEFAULT_SCALAR_KEYS - {"tier"}


def _clean_token(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Config field {field_name!r} must be a non-empty string.")
    cleaned = value.strip()
    if cleaned.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", cleaned):
        raise ValueError(f"Invalid config value for {field_name!r}: {value!r}")
    return cleaned


def _clean_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean.")
    return value


def resolve_user_config_path() -> Path | None:
    """Resolve operator config path (honoring ``ANVIL_REVIEW_NO_USER_CONFIG`` / ``ANVIL_REVIEW_CONFIG``)."""
    disable = os.environ.get("ANVIL_REVIEW_NO_USER_CONFIG", "").strip().lower()
    if disable in {"1", "true", "yes", "on"}:
        return None
    explicit = os.environ.get("ANVIL_REVIEW_CONFIG", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "anvil-review" / "config.toml"


def resolve_no_repo_config() -> bool:
    """Return True when ``ANVIL_REVIEW_NO_REPO_CONFIG`` disables repo ``[defaults]``."""
    disable = os.environ.get("ANVIL_REVIEW_NO_REPO_CONFIG", "").strip().lower()
    return disable in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class UserReviewDefaults:
    """Validated review defaults loaded from operator or repository TOML config."""

    harness: str | None = None
    model: str | None = None
    effort: str | None = None
    concurrency_preset: str | None = None
    adjudicator_harness: str | None = None
    adjudicator_model: str | None = None
    adjudicator_effort: str | None = None
    adjudicator_fallback_harness: str | None = None
    adjudicator_fallback_model: str | None = None
    adjudicator_fallback_effort: str | None = None
    fallback_harness: str | None = None
    fallback_model: str | None = None
    fallback_effort: str | None = None
    escalation_stage_model: str | None = None
    evidence_provenance: bool | None = None
    verification_plan: bool | None = None
    strict_specialists: bool | None = None
    include_language_hints: bool | None = None
    no_tools: bool | None = None
    max_cost_usd: float | None = None
    timeout: int | None = None
    tier: str | None = None
    sandbox_backend: str | None = None
    disabled_harnesses: tuple[str, ...] = ()
    tier_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)

    def is_empty(self) -> bool:
        """Return True when no scalar defaults, disabled harnesses, or tier overrides are set."""
        if self.disabled_harnesses or self.tier_overrides:
            return False
        for key in _DEFAULT_SCALAR_KEYS - {"disabled_harnesses"}:
            if getattr(self, key) is not None:
                return False
        return True


def _validate_single_default_field(
    key: str,
    raw_value: Any,
    *,
    context_label: str,
    allow_host_harness: bool = True,
) -> Any:
    field_name = f"{context_label}.{key}"
    if key == "harness":
        token = _clean_token(raw_value, field_name=field_name)
        if not allow_host_harness and token.lower() == "host":
            raise ValueError(
                f"Invalid {field_name} {token!r}; 'host' cannot be set in repository .anvil-review.toml."
            )
        return token
    if key == "model":
        return validate_model_name(raw_value, field_name=field_name)
    if key == "effort":
        return validate_effort_name(raw_value, field_name=field_name)
    if key == "concurrency_preset":
        preset = _clean_token(raw_value, field_name=field_name)
        if preset not in CONCURRENCY_PRESETS:
            raise ValueError(
                f"Invalid {field_name} {preset!r}; expected one of {CONCURRENCY_PRESETS}."
            )
        return preset
    if key == "adjudicator_harness":
        token = _clean_token(raw_value, field_name=field_name)
        if not allow_host_harness and token.lower() == "host":
            raise ValueError(
                f"Invalid {field_name} {token!r}; 'host' cannot be set in repository .anvil-review.toml."
            )
        return token
    if key == "adjudicator_model":
        return validate_model_name(raw_value, field_name=field_name)
    if key == "adjudicator_effort":
        return validate_effort_name(raw_value, field_name=field_name)
    if key == "adjudicator_fallback_harness":
        adj_fb_harness = _clean_token(raw_value, field_name=field_name)
        if adj_fb_harness.lower() == "host":
            raise ValueError(
                f"Invalid {field_name} {adj_fb_harness!r}; 'host' cannot be used as a fallback harness."
            )
        return adj_fb_harness
    if key == "adjudicator_fallback_model":
        return validate_model_name(raw_value, field_name=field_name)
    if key == "adjudicator_fallback_effort":
        return validate_effort_name(raw_value, field_name=field_name)
    if key == "fallback_harness":
        fb_harness = _clean_token(raw_value, field_name=field_name)
        if fb_harness.lower() == "host":
            raise ValueError(
                f"Invalid {field_name} {fb_harness!r}; 'host' cannot be used as a fallback harness."
            )
        return fb_harness
    if key == "fallback_model":
        return validate_model_name(raw_value, field_name=field_name)
    if key == "fallback_effort":
        return validate_effort_name(raw_value, field_name=field_name)
    if key == "escalation_stage_model":
        return validate_model_name(raw_value, field_name=field_name)
    if key in {
        "evidence_provenance",
        "verification_plan",
        "strict_specialists",
        "include_language_hints",
        "no_tools",
    }:
        return _clean_bool(raw_value, field_name=field_name)
    if key == "max_cost_usd":
        if (
            isinstance(raw_value, bool)
            or not isinstance(raw_value, (int, float))
            or not math.isfinite(float(raw_value))
            or float(raw_value) < 0.0
        ):
            raise ValueError(f"{field_name} must be a finite number >= 0.")
        return round(float(raw_value), 6)
    if key == "timeout":
        if isinstance(raw_value, bool) or not isinstance(raw_value, int) or raw_value < 1:
            raise ValueError(f"{field_name} must be an integer >= 1.")
        return raw_value
    if key == "tier":
        tier_val = _clean_token(raw_value, field_name=field_name)
        if tier_val not in REVIEW_TIERS:
            raise ValueError(
                f"Invalid {field_name} {tier_val!r}; expected one of {REVIEW_TIERS}."
            )
        return tier_val
    if key == "sandbox_backend":
        sb_val = _clean_token(raw_value, field_name=field_name)
        if sb_val not in _VALID_SANDBOX_BACKENDS:
            raise ValueError(
                f"Invalid {field_name} {sb_val!r}; expected 'local' or 'openshell'."
            )
        return sb_val
    if key == "disabled_harnesses":
        if not isinstance(raw_value, list):
            raise ValueError(
                f"{field_name} must be a list of non-empty harness names."
            )
        cleaned_disabled: list[str] = []
        seen_disabled: set[str] = set()
        for idx, item in enumerate(raw_value):
            token = _clean_token(item, field_name=f"{field_name}[{idx}]").lower()
            if token not in seen_disabled:
                seen_disabled.add(token)
                cleaned_disabled.append(token)
        return tuple(cleaned_disabled)
    raise ValueError(f"Unknown key in {context_label}: {key}")


def _parse_defaults_mapping(
    raw: Mapping[str, Any],
    *,
    allowed_keys: frozenset[str],
    context_label: str,
) -> dict[str, Any]:
    unknown = set(raw.keys()) - allowed_keys
    if unknown:
        raise ValueError(
            f"Unknown key(s) in {context_label}: {', '.join(sorted(unknown))}"
        )
    parsed: dict[str, Any] = {}
    for key in sorted(raw.keys()):
        parsed[key] = _validate_single_default_field(
            key,
            raw[key],
            context_label=context_label,
            allow_host_harness=True,
        )
    return parsed


def _parse_repo_defaults_mapping(
    raw: Mapping[str, Any],
    *,
    allowed_keys: frozenset[str],
    context_label: str,
    warnings: list[str],
) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for key in sorted(raw.keys()):
        if key in OPERATOR_ONLY_DEFAULT_KEYS:
            warnings.append(
                f"policy_config_operator_only_field: {context_label}.{key} is operator-only "
                "and cannot be set in .anvil-review.toml; ignoring"
            )
            continue
        if key not in allowed_keys:
            warnings.append(
                f"policy_config_unknown_field: ignoring unknown {context_label}.{key}"
            )
            continue
        try:
            parsed[key] = _validate_single_default_field(
                key,
                raw[key],
                context_label=context_label,
                allow_host_harness=False,
            )
        except ValueError as exc:
            warnings.append(f"policy_config_invalid_field: {exc}; ignoring")
    return parsed


def parse_repo_review_defaults(
    raw: Any,
    warnings: list[str],
) -> UserReviewDefaults:
    """Parse repository ``[defaults]`` from ``base_sha:.anvil-review.toml`` with non-fatal warnings."""
    if not isinstance(raw, Mapping):
        warnings.append(
            "policy_config_invalid_field: defaults must be a table; ignoring"
        )
        return UserReviewDefaults()

    scalar_input = {k: v for k, v in raw.items() if k != "tiers"}
    base_parsed = _parse_repo_defaults_mapping(
        scalar_input,
        allowed_keys=REPO_DEFAULT_SCALAR_KEYS,
        context_label="defaults",
        warnings=warnings,
    )

    tier_overrides: dict[str, dict[str, Any]] = {}
    raw_tiers = raw.get("tiers")
    if raw_tiers is not None:
        if not isinstance(raw_tiers, Mapping):
            warnings.append(
                "policy_config_invalid_field: defaults.tiers must be a table; ignoring"
            )
        else:
            for tier_name in sorted(raw_tiers.keys()):
                tier_table = raw_tiers[tier_name]
                if tier_name not in _TIER_OVERRIDE_NAMES:
                    warnings.append(
                        f"policy_config_unknown_field: ignoring unknown defaults.tiers.{tier_name}"
                    )
                    continue
                if not isinstance(tier_table, Mapping):
                    warnings.append(
                        f"policy_config_invalid_field: defaults.tiers.{tier_name} must be a table; ignoring"
                    )
                    continue
                parsed_tier = _parse_repo_defaults_mapping(
                    tier_table,
                    allowed_keys=REPO_TIER_OVERRIDE_KEYS,
                    context_label=f"defaults.tiers.{tier_name}",
                    warnings=warnings,
                )
                if parsed_tier:
                    tier_overrides[tier_name] = parsed_tier

    return UserReviewDefaults(
        harness=base_parsed.get("harness"),
        model=base_parsed.get("model"),
        effort=base_parsed.get("effort"),
        concurrency_preset=base_parsed.get("concurrency_preset"),
        adjudicator_harness=base_parsed.get("adjudicator_harness"),
        adjudicator_model=base_parsed.get("adjudicator_model"),
        adjudicator_effort=base_parsed.get("adjudicator_effort"),
        adjudicator_fallback_harness=base_parsed.get("adjudicator_fallback_harness"),
        adjudicator_fallback_model=base_parsed.get("adjudicator_fallback_model"),
        adjudicator_fallback_effort=base_parsed.get("adjudicator_fallback_effort"),
        fallback_harness=base_parsed.get("fallback_harness"),
        fallback_model=base_parsed.get("fallback_model"),
        fallback_effort=base_parsed.get("fallback_effort"),
        escalation_stage_model=base_parsed.get("escalation_stage_model"),
        evidence_provenance=base_parsed.get("evidence_provenance"),
        verification_plan=base_parsed.get("verification_plan"),
        strict_specialists=base_parsed.get("strict_specialists"),
        include_language_hints=base_parsed.get("include_language_hints"),
        no_tools=base_parsed.get("no_tools"),
        max_cost_usd=base_parsed.get("max_cost_usd"),
        timeout=base_parsed.get("timeout"),
        tier=base_parsed.get("tier"),
        tier_overrides=tier_overrides,
    )


def load_user_review_defaults(config_path: Path | None = None) -> UserReviewDefaults:
    """Load operator review defaults from TOML, or return empty defaults if absent."""
    target = config_path if config_path is not None else resolve_user_config_path()
    if target is None or not target.exists():
        return UserReviewDefaults()
    if not target.is_file():
        raise ValueError(f"User config path is not a regular file: {target}")
    try:
        data = tomllib.loads(target.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Failed to parse user config {target}: {exc}") from exc

    if not isinstance(data, Mapping):
        raise ValueError(f"User config {target} must decode to a TOML table.")
    unknown_top = set(data.keys()) - {"defaults"}
    if unknown_top:
        raise ValueError(
            f"Unknown top-level section(s) in {target}: {', '.join(sorted(unknown_top))}"
        )
    raw_defaults = data.get("defaults")
    if raw_defaults is None:
        return UserReviewDefaults()
    if not isinstance(raw_defaults, Mapping):
        raise ValueError(f"Section [defaults] in {target} must be a TOML table.")

    scalar_input = {k: v for k, v in raw_defaults.items() if k != "tiers"}
    base_parsed = _parse_defaults_mapping(
        scalar_input,
        allowed_keys=_DEFAULT_SCALAR_KEYS,
        context_label="defaults",
    )

    tier_overrides: dict[str, dict[str, Any]] = {}
    raw_tiers = raw_defaults.get("tiers")
    if raw_tiers is not None:
        if not isinstance(raw_tiers, Mapping):
            raise ValueError("Section [defaults.tiers] must be a TOML table.")
        for tier_name, tier_table in raw_tiers.items():
            if tier_name not in _TIER_OVERRIDE_NAMES:
                raise ValueError(
                    f"Invalid [defaults.tiers.{tier_name}] section; expected light, standard, or deep."
                )
            if not isinstance(tier_table, Mapping):
                raise ValueError(f"Section [defaults.tiers.{tier_name}] must be a TOML table.")
            tier_overrides[tier_name] = _parse_defaults_mapping(
                tier_table,
                allowed_keys=_TIER_OVERRIDE_KEYS,
                context_label=f"defaults.tiers.{tier_name}",
            )

    if base_parsed.get("fallback_harness") is None and (
        base_parsed.get("fallback_model") is not None
        or base_parsed.get("fallback_effort") is not None
    ):
        raise ValueError(
            "defaults.fallback_model and defaults.fallback_effort require defaults.fallback_harness to be set."
        )
    if base_parsed.get("adjudicator_fallback_harness") is None and (
        base_parsed.get("adjudicator_fallback_model") is not None
        or base_parsed.get("adjudicator_fallback_effort") is not None
    ):
        raise ValueError(
            "defaults.adjudicator_fallback_model and defaults.adjudicator_fallback_effort "
            "require defaults.adjudicator_fallback_harness to be set."
        )
    for tier_name, tier_cfg in tier_overrides.items():
        eff_fb_harness = tier_cfg.get("fallback_harness", base_parsed.get("fallback_harness"))
        if eff_fb_harness is None and (
            tier_cfg.get("fallback_model") is not None
            or tier_cfg.get("fallback_effort") is not None
        ):
            raise ValueError(
                f"defaults.tiers.{tier_name}.fallback_model and fallback_effort require fallback_harness to be set."
            )
        eff_adj_fb_harness = tier_cfg.get(
            "adjudicator_fallback_harness",
            base_parsed.get("adjudicator_fallback_harness"),
        )
        if eff_adj_fb_harness is None and (
            tier_cfg.get("adjudicator_fallback_model") is not None
            or tier_cfg.get("adjudicator_fallback_effort") is not None
        ):
            raise ValueError(
                f"defaults.tiers.{tier_name}.adjudicator_fallback_model and "
                "adjudicator_fallback_effort require adjudicator_fallback_harness to be set."
            )

    return UserReviewDefaults(
        harness=base_parsed.get("harness"),
        model=base_parsed.get("model"),
        effort=base_parsed.get("effort"),
        concurrency_preset=base_parsed.get("concurrency_preset"),
        adjudicator_harness=base_parsed.get("adjudicator_harness"),
        adjudicator_model=base_parsed.get("adjudicator_model"),
        adjudicator_effort=base_parsed.get("adjudicator_effort"),
        adjudicator_fallback_harness=base_parsed.get("adjudicator_fallback_harness"),
        adjudicator_fallback_model=base_parsed.get("adjudicator_fallback_model"),
        adjudicator_fallback_effort=base_parsed.get("adjudicator_fallback_effort"),
        fallback_harness=base_parsed.get("fallback_harness"),
        fallback_model=base_parsed.get("fallback_model"),
        fallback_effort=base_parsed.get("fallback_effort"),
        escalation_stage_model=base_parsed.get("escalation_stage_model"),
        evidence_provenance=base_parsed.get("evidence_provenance"),
        verification_plan=base_parsed.get("verification_plan"),
        strict_specialists=base_parsed.get("strict_specialists"),
        include_language_hints=base_parsed.get("include_language_hints"),
        no_tools=base_parsed.get("no_tools"),
        max_cost_usd=base_parsed.get("max_cost_usd"),
        timeout=base_parsed.get("timeout"),
        tier=base_parsed.get("tier"),
        sandbox_backend=base_parsed.get("sandbox_backend"),
        disabled_harnesses=base_parsed.get("disabled_harnesses", ()),
        tier_overrides=tier_overrides,
    )


def _extract_scalar_defaults(
    cfg: UserReviewDefaults,
    *,
    exclude_keys: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in (_DEFAULT_SCALAR_KEYS - {"disabled_harnesses"}) - exclude_keys:
        val = getattr(cfg, key)
        if val is not None:
            out[key] = val
    return out


def _overlay_defaults_dict(
    base: Mapping[str, Any],
    override: Mapping[str, Any],
    *,
    exclude_keys: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Overlay ``override`` onto ``base`` without leaking settings across harness switches."""
    merged = dict(base)
    filtered = {k: v for k, v in override.items() if k not in exclude_keys}
    if not filtered:
        return merged

    old_harness = merged.get("harness")
    new_harness = filtered.get("harness")
    eff_old_harness = old_harness or "claude"
    if new_harness is not None and new_harness != eff_old_harness:
        for key in (
            "model",
            "effort",
            "escalation_stage_model",
            "fallback_harness",
            "fallback_model",
            "fallback_effort",
        ):
            merged.pop(key, None)
        if "adjudicator_harness" not in merged:
            merged.pop("adjudicator_model", None)
            merged.pop("adjudicator_effort", None)

    eff_old_adj = merged.get("adjudicator_harness") or eff_old_harness
    new_adj_harness = filtered.get("adjudicator_harness")
    if new_adj_harness is not None and new_adj_harness != eff_old_adj:
        merged.pop("adjudicator_model", None)
        merged.pop("adjudicator_effort", None)
        merged.pop("adjudicator_fallback_harness", None)
        merged.pop("adjudicator_fallback_model", None)
        merged.pop("adjudicator_fallback_effort", None)

    old_adj_fb_harness = merged.get("adjudicator_fallback_harness")
    new_adj_fb_harness = filtered.get("adjudicator_fallback_harness")
    if new_adj_fb_harness is not None and new_adj_fb_harness != old_adj_fb_harness:
        merged.pop("adjudicator_fallback_model", None)
        merged.pop("adjudicator_fallback_effort", None)

    old_fb_harness = merged.get("fallback_harness")
    new_fb_harness = filtered.get("fallback_harness")
    if new_fb_harness is not None and new_fb_harness != old_fb_harness:
        merged.pop("fallback_model", None)
        merged.pop("fallback_effort", None)

    merged.update(filtered)
    return merged


def resolve_defaults_for_tier(
    cfg: UserReviewDefaults, tier: str | None
) -> dict[str, Any]:
    """Return effective default settings merging ``[defaults]`` with optional tier overrides."""
    resolved = _extract_scalar_defaults(cfg)
    if tier in _TIER_OVERRIDE_NAMES and tier in cfg.tier_overrides:
        resolved = _overlay_defaults_dict(resolved, cfg.tier_overrides[tier])
    if "fallback_harness" not in resolved:
        resolved.pop("fallback_model", None)
        resolved.pop("fallback_effort", None)
    if "adjudicator_fallback_harness" not in resolved:
        resolved.pop("adjudicator_fallback_model", None)
        resolved.pop("adjudicator_fallback_effort", None)
    return resolved


def resolve_merged_defaults_for_tier(
    user_cfg: UserReviewDefaults | None,
    repo_cfg: UserReviewDefaults | None,
    tier: str | None,
) -> dict[str, Any]:
    """Merge global operator defaults with repository ``[defaults]`` (repo wins, operator-only preserved).

    Precedence (lowest to highest):
    1. Global ``[defaults]``
    2. Global ``[defaults.tiers.<tier>]``
    3. Repo ``[defaults]`` (excluding operator-only keys)
    4. Repo ``[defaults.tiers.<tier>]`` (excluding operator-only keys)

    Cost cap safety: a repository ``max_cost_usd`` can tighten (lower) an
    operator ``max_cost_usd`` ceiling, never raise it above the operator cap.
    """
    resolved: dict[str, Any] = (
        resolve_defaults_for_tier(user_cfg, tier) if user_cfg is not None else {}
    )
    operator_max_cost: float | None = (
        float(resolved["max_cost_usd"])
        if "max_cost_usd" in resolved and resolved["max_cost_usd"] is not None
        else None
    )
    if repo_cfg is not None and not repo_cfg.is_empty():
        repo_base = _extract_scalar_defaults(
            repo_cfg, exclude_keys=OPERATOR_ONLY_DEFAULT_KEYS
        )
        resolved = _overlay_defaults_dict(
            resolved, repo_base, exclude_keys=OPERATOR_ONLY_DEFAULT_KEYS
        )
        if tier in _TIER_OVERRIDE_NAMES and tier in repo_cfg.tier_overrides:
            resolved = _overlay_defaults_dict(
                resolved,
                repo_cfg.tier_overrides[tier],
                exclude_keys=OPERATOR_ONLY_DEFAULT_KEYS,
            )
    if operator_max_cost is not None:
        repo_or_eff = resolved.get("max_cost_usd")
        if repo_or_eff is None or float(repo_or_eff) > operator_max_cost:
            resolved["max_cost_usd"] = round(operator_max_cost, 6)
    if "fallback_harness" not in resolved:
        resolved.pop("fallback_model", None)
        resolved.pop("fallback_effort", None)
    if "adjudicator_fallback_harness" not in resolved:
        resolved.pop("adjudicator_fallback_model", None)
        resolved.pop("adjudicator_fallback_effort", None)
    return resolved


def reject_disabled_harnesses(
    disabled_harnesses: Sequence[str],
    *harness_names: str | None,
    stage_harnesses: Mapping[str, str] | None = None,
    config_path: Path | None = None,
    exc_type: type[Exception] = ValueError,
) -> None:
    """Raise ``exc_type`` if any selected harness is listed in ``disabled_harnesses``."""
    disabled_set = {
        name.strip().lower()
        for name in disabled_harnesses
        if isinstance(name, str) and name.strip()
    }
    if not disabled_set:
        return
    blocked: list[str] = []
    seen: set[str] = set()
    candidates: list[str] = [
        name for name in harness_names if isinstance(name, str) and name.strip()
    ]
    if stage_harnesses:
        candidates.extend(
            name for name in stage_harnesses.values() if isinstance(name, str) and name.strip()
        )
    for raw in candidates:
        norm = raw.strip().lower()
        if norm in disabled_set and norm not in seen:
            seen.add(norm)
            blocked.append(raw.strip())
    if blocked:
        joined = ", ".join(blocked)
        source = f" ({config_path})" if config_path is not None else ""
        raise exc_type(
            f"Harness {joined!r} is disabled by operator config{source}. "
            "Choose another harness or pass --no-user-config "
            "(or set ANVIL_REVIEW_NO_USER_CONFIG=1) to bypass operator defaults."
        )
