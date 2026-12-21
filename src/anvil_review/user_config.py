"""Operator-side default configuration loader (`~/.config/anvil-review/config.toml`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import tomllib
from typing import Any

from .harnesses import validate_effort_name, validate_model_name
from .models import REVIEW_TIERS
from .pipeline import CONCURRENCY_PRESETS


_TIER_OVERRIDE_NAMES: frozenset[str] = frozenset({"light", "standard", "deep"})
_VALID_SANDBOX_BACKENDS: frozenset[str] = frozenset({"local", "openshell"})
_DEFAULT_SCALAR_KEYS: frozenset[str] = frozenset(
    {
        "harness",
        "model",
        "effort",
        "concurrency_preset",
        "adjudicator_harness",
        "adjudicator_model",
        "adjudicator_effort",
        "fallback_harness",
        "fallback_model",
        "fallback_effort",
        "timeout",
        "tier",
        "sandbox_backend",
        "disabled_harnesses",
    }
)
_TIER_OVERRIDE_KEYS: frozenset[str] = _DEFAULT_SCALAR_KEYS - {"tier", "disabled_harnesses"}


def _clean_token(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"User config field {field_name!r} must be a non-empty string.")
    cleaned = value.strip()
    if cleaned.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", cleaned):
        raise ValueError(f"Invalid user config value for {field_name!r}: {value!r}")
    return cleaned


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


@dataclass(slots=True)
class UserReviewDefaults:
    """Validated operator defaults loaded from ``~/.config/anvil-review/config.toml``."""

    harness: str | None = None
    model: str | None = None
    effort: str | None = None
    concurrency_preset: str | None = None
    adjudicator_harness: str | None = None
    adjudicator_model: str | None = None
    adjudicator_effort: str | None = None
    fallback_harness: str | None = None
    fallback_model: str | None = None
    fallback_effort: str | None = None
    timeout: int | None = None
    tier: str | None = None
    sandbox_backend: str | None = None
    disabled_harnesses: tuple[str, ...] = ()
    tier_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)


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
    if "harness" in raw:
        parsed["harness"] = _clean_token(raw["harness"], field_name=f"{context_label}.harness")
    if "model" in raw:
        parsed["model"] = validate_model_name(raw["model"], field_name=f"{context_label}.model")
    if "effort" in raw:
        parsed["effort"] = validate_effort_name(raw["effort"], field_name=f"{context_label}.effort")
    if "concurrency_preset" in raw:
        preset = _clean_token(
            raw["concurrency_preset"], field_name=f"{context_label}.concurrency_preset"
        )
        if preset not in CONCURRENCY_PRESETS:
            raise ValueError(
                f"Invalid {context_label}.concurrency_preset {preset!r}; expected one of {CONCURRENCY_PRESETS}."
            )
        parsed["concurrency_preset"] = preset
    if "adjudicator_harness" in raw:
        parsed["adjudicator_harness"] = _clean_token(
            raw["adjudicator_harness"], field_name=f"{context_label}.adjudicator_harness"
        )
    if "adjudicator_model" in raw:
        parsed["adjudicator_model"] = validate_model_name(
            raw["adjudicator_model"], field_name=f"{context_label}.adjudicator_model"
        )
    if "adjudicator_effort" in raw:
        parsed["adjudicator_effort"] = validate_effort_name(
            raw["adjudicator_effort"], field_name=f"{context_label}.adjudicator_effort"
        )
    if "fallback_harness" in raw:
        fb_harness = _clean_token(
            raw["fallback_harness"], field_name=f"{context_label}.fallback_harness"
        )
        if fb_harness.lower() == "host":
            raise ValueError(
                f"Invalid {context_label}.fallback_harness {fb_harness!r}; 'host' cannot be used as a fallback harness."
            )
        parsed["fallback_harness"] = fb_harness
    if "fallback_model" in raw:
        parsed["fallback_model"] = validate_model_name(
            raw["fallback_model"], field_name=f"{context_label}.fallback_model"
        )
    if "fallback_effort" in raw:
        parsed["fallback_effort"] = validate_effort_name(
            raw["fallback_effort"], field_name=f"{context_label}.fallback_effort"
        )
    if "timeout" in raw:
        timeout_val = raw["timeout"]
        if isinstance(timeout_val, bool) or not isinstance(timeout_val, int) or timeout_val < 1:
            raise ValueError(f"{context_label}.timeout must be an integer >= 1.")
        parsed["timeout"] = timeout_val
    if "tier" in raw:
        tier_val = _clean_token(raw["tier"], field_name=f"{context_label}.tier")
        if tier_val not in REVIEW_TIERS:
            raise ValueError(
                f"Invalid {context_label}.tier {tier_val!r}; expected one of {REVIEW_TIERS}."
            )
        parsed["tier"] = tier_val
    if "sandbox_backend" in raw:
        sb_val = _clean_token(raw["sandbox_backend"], field_name=f"{context_label}.sandbox_backend")
        if sb_val not in _VALID_SANDBOX_BACKENDS:
            raise ValueError(
                f"Invalid {context_label}.sandbox_backend {sb_val!r}; expected 'local' or 'openshell'."
            )
        parsed["sandbox_backend"] = sb_val
    if "disabled_harnesses" in raw:
        raw_disabled = raw["disabled_harnesses"]
        if not isinstance(raw_disabled, list):
            raise ValueError(
                f"{context_label}.disabled_harnesses must be a list of non-empty harness names."
            )
        cleaned_disabled: list[str] = []
        seen_disabled: set[str] = set()
        for idx, item in enumerate(raw_disabled):
            token = _clean_token(
                item, field_name=f"{context_label}.disabled_harnesses[{idx}]"
            ).lower()
            if token not in seen_disabled:
                seen_disabled.add(token)
                cleaned_disabled.append(token)
        parsed["disabled_harnesses"] = tuple(cleaned_disabled)
    return parsed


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
    for tier_name, tier_cfg in tier_overrides.items():
        eff_fb_harness = tier_cfg.get("fallback_harness", base_parsed.get("fallback_harness"))
        if eff_fb_harness is None and (
            tier_cfg.get("fallback_model") is not None
            or tier_cfg.get("fallback_effort") is not None
        ):
            raise ValueError(
                f"defaults.tiers.{tier_name}.fallback_model and fallback_effort require fallback_harness to be set."
            )

    return UserReviewDefaults(
        harness=base_parsed.get("harness"),
        model=base_parsed.get("model"),
        effort=base_parsed.get("effort"),
        concurrency_preset=base_parsed.get("concurrency_preset"),
        adjudicator_harness=base_parsed.get("adjudicator_harness"),
        adjudicator_model=base_parsed.get("adjudicator_model"),
        adjudicator_effort=base_parsed.get("adjudicator_effort"),
        fallback_harness=base_parsed.get("fallback_harness"),
        fallback_model=base_parsed.get("fallback_model"),
        fallback_effort=base_parsed.get("fallback_effort"),
        timeout=base_parsed.get("timeout"),
        tier=base_parsed.get("tier"),
        sandbox_backend=base_parsed.get("sandbox_backend"),
        disabled_harnesses=base_parsed.get("disabled_harnesses", ()),
        tier_overrides=tier_overrides,
    )


def resolve_defaults_for_tier(
    cfg: UserReviewDefaults, tier: str | None
) -> dict[str, Any]:
    """Return effective default settings merging ``[defaults]`` with optional tier overrides."""
    resolved: dict[str, Any] = {}
    for key in _TIER_OVERRIDE_KEYS | {"tier"}:
        val = getattr(cfg, key)
        if val is not None:
            resolved[key] = val
    if tier in _TIER_OVERRIDE_NAMES and tier in cfg.tier_overrides:
        tier_ov = cfg.tier_overrides[tier]
        if (
            "fallback_harness" in tier_ov
            and tier_ov["fallback_harness"] != cfg.fallback_harness
        ):
            resolved.pop("fallback_model", None)
            resolved.pop("fallback_effort", None)
        resolved.update(tier_ov)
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
