from __future__ import annotations

import math
import os
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .models import CONCURRENCY_PRESETS, REVIEW_TIERS
from .harnesses import validate_model_name, validate_effort_name


def _disabled(kind):
    return os.getenv(f'ANVIL_REVIEW_NO_{kind}_CONFIG','').lower().strip() in ('true','yes','1','on')


def resolve_no_repo_config() -> bool:
    return _disabled('REPO')


def resolve_user_config_path() -> Path | None:
    if _disabled('USER'):
        return None
    override = os.getenv('ANVIL_REVIEW_CONFIG','').strip()
    if override:
        return Path(override).expanduser()
    root = os.getenv('XDG_CONFIG_HOME','').strip()
    directory = Path(root).expanduser() if root else Path.home() / '.config'
    return directory / 'anvil-review/config.toml'


@dataclass(slots=True)
class UserReviewDefaults:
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
    disabled_harnesses: tuple[str,...] = ()
    tier_overrides: dict[str,dict[str,Any]] = field(default_factory=dict)

    def _scalars(self):
        return {k:v for k in _KEYS if k != 'disabled_harnesses' and (v:=getattr(self,k)) is not None}

    def is_empty(self) -> bool:
        return not (self.tier_overrides or self.disabled_harnesses or self._scalars())


_KEYS = frozenset(f.name for f in fields(UserReviewDefaults)) - {'tier_overrides'}
_OPERATOR = {'disabled_harnesses','sandbox_backend'}
_TIERS = ('light','standard','deep')
_BACKUPS = ('fallback_', 'adjudicator_fallback_')


def _token(name, value):
    if not isinstance(value,str) or not (text:=value.strip()):
        raise ValueError(f"Config field {name!r} must be a non-empty string.")
    if re.search(r'^-|[\s\x00-\x1f\x7f]',text):
        raise ValueError(f"Invalid config value for {name!r}: {value!r}")
    return text


def _value(key, name, value, repo):
    if key.endswith('model'):
        return validate_model_name(value,field_name=name)
    if key.endswith('effort'):
        return validate_effort_name(value,field_name=name)
    if key == 'disabled_harnesses':
        if not isinstance(value,list):
            raise ValueError(f"{name} must be a list of non-empty harness names.")
        return tuple(dict.fromkeys(_token(f'{name}[{i}]',v).lower() for i,v in enumerate(value)))
    if key == 'timeout':
        if type(value) is not int or value <= 0:
            raise ValueError(f"{name} must be an integer >= 1.")
        return value
    if key == 'max_cost_usd':
        if type(value) not in (int,float) or not math.isfinite(value) or value < 0:
            raise ValueError(f"{name} must be a finite number >= 0.")
        return round(float(value),6)
    choices = {'tier':REVIEW_TIERS,'concurrency_preset':CONCURRENCY_PRESETS,'sandbox_backend':('local','openshell')}
    if key.endswith('harness') or key in choices:
        text = _token(name,value)
        error = f"Invalid {name} {text!r}; "
        if key in choices and text not in choices[key]:
            raise ValueError(error + ("expected 'local' or 'openshell'." if key=='sandbox_backend'
                                      else f"expected one of {choices[key]}."))
        if text.lower() == 'host':
            if 'fallback' in key:
                raise ValueError(error + "'host' cannot be used as a fallback harness.")
            if repo:
                raise ValueError(error + "'host' cannot be set in repository .anvil-review.toml.")
        return text
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean.")
    return value


def _parse(raw, warnings=None, path=None):
    repo = warnings is not None

    def table(label, data):
        if isinstance(data,Mapping):
            return data
        if not repo:
            where = f' in {path}' if label=='defaults' else ''
            raise ValueError(f'Section [{label}]{where} must be a TOML table.')
        warnings.append(f'policy_config_invalid_field: {label} must be a table; ignoring')
        return {}

    def parse_fields(label, data, allowed):
        unknown = data.keys() - allowed
        if unknown and not repo:
            raise ValueError(f"Unknown key(s) in {label}: {', '.join(sorted(unknown))}")
        result = {}
        for key in sorted(data):
            name = f'{label}.{key}'
            if repo and key in _OPERATOR:
                warnings.append(f"policy_config_operator_only_field: {name} is operator-only and cannot be set in .anvil-review.toml; ignoring")
            elif key in unknown:
                warnings.append(f'policy_config_unknown_field: ignoring unknown {name}')
            else:
                try:
                    result[key] = _value(key,name,data[key],repo)
                except ValueError as exc:
                    if not repo:
                        raise
                    warnings.append(f'policy_config_invalid_field: {exc}; ignoring')
        return result

    data = dict(table('defaults',raw))
    tiers = data.pop('tiers',None)
    base = parse_fields('defaults',data,_KEYS)
    overrides = {}
    if tiers is not None:
        tables = table('defaults.tiers',tiers)
        for tier in sorted(tables) if repo else tables:
            label = f'defaults.tiers.{tier}'
            if tier not in _TIERS:
                if not repo:
                    raise ValueError(f'Invalid [{label}] section; expected light, standard, or deep.')
                warnings.append(f'policy_config_unknown_field: ignoring unknown {label}')
                continue
            values = parse_fields(label,table(label,tables[tier]),_KEYS-{'tier','disabled_harnesses'})
            if values or not repo:
                overrides[tier] = values
    if not repo:
        for tier, values in [(None,base),*overrides.items()]:
            for prefix in _BACKUPS:
                if not (values.get(prefix+'harness') or base.get(prefix+'harness')) and (
                    values.get(prefix+'model') is not None or values.get(prefix+'effort') is not None):
                    start = f'defaults.tiers.{tier}.' if tier else 'defaults.'
                    related = prefix if tier else start+prefix
                    raise ValueError(f'{start}{prefix}model and {related}effort require {related}harness to be set.')
    return UserReviewDefaults(**base,tier_overrides=overrides)


def parse_repo_review_defaults(raw: Any, warnings: list[str]) -> UserReviewDefaults:
    return _parse(raw,warnings)


def load_user_review_defaults(config_path: Path | None=None) -> UserReviewDefaults:
    path = config_path or resolve_user_config_path()
    if not path or not path.exists():
        return UserReviewDefaults()
    if not path.is_file():
        raise ValueError(f'User config path is not a regular file: {path}')
    try:
        root = tomllib.loads(path.read_text(encoding='utf8'))
    except (tomllib.TOMLDecodeError,OSError) as exc:
        raise ValueError(f'Failed to parse user config {path}: {exc}') from exc
    if not isinstance(root,Mapping):
        raise ValueError(f'User config {path} must decode to a TOML table.')
    extra = sorted(root.keys()-{'defaults'})
    if extra:
        raise ValueError(f"Unknown top-level section(s) in {path}: {', '.join(extra)}")
    return _parse(root.get('defaults',{}),path=path)


def _merge(base, cfg, tier, repo):
    def clear(prefix, *keys):
        for key in keys or ('model','effort'):
            base.pop(prefix+key,None)

    if cfg:
        layers = [cfg._scalars()]
        if not repo:
            base.update(layers.pop())
        if tier in _TIERS:
            layers.append(cfg.tier_overrides.get(tier,{}))
        for layer in layers:
            primary = base.get('harness') or 'claude'
            judge = base.get('adjudicator_harness') or primary
            for prefix, previous in [('',primary),('adjudicator_',judge),*[(p,base.get(p+'harness')) for p in _BACKUPS]]:
                selected = layer.get(prefix+'harness')
                if selected is None or selected == previous:
                    continue
                clear(prefix)
                if prefix not in _BACKUPS:
                    clear(prefix+'fallback_','harness','model','effort')
                if not prefix:
                    clear('','escalation_stage_model')
                    if 'adjudicator_harness' not in base:
                        clear('adjudicator_')
            base.update((k,v) for k,v in layer.items() if not repo or k not in _OPERATOR)
    for prefix in _BACKUPS:
        if prefix+'harness' not in base:
            clear(prefix)
    return base


def resolve_defaults_for_tier(cfg: UserReviewDefaults, tier: str | None) -> dict[str, Any]:
    return _merge({},cfg,tier,False)


def resolve_merged_defaults_for_tier(user_cfg: UserReviewDefaults | None, repo_cfg: UserReviewDefaults | None,
                                     tier: str | None) -> dict[str, Any]:
    result = _merge({},user_cfg,tier,False)
    cap = result.get('max_cost_usd')
    _merge(result,repo_cfg,tier,True)
    if cap is not None and (result.get('max_cost_usd') is None or float(result['max_cost_usd']) > float(cap)):
        result['max_cost_usd'] = round(float(cap),6)
    return result


def reject_disabled_harnesses(disabled_harnesses: Sequence[str], *harness_names: str | None,
                              stage_harnesses: Mapping[str,str] | None=None, config_path: Path | None=None,
                              exc_type: type[Exception]=ValueError) -> None:
    forbidden = {v.lower().strip() for v in disabled_harnesses if isinstance(v,str) and v.strip()}
    matches = {}
    for item in (*harness_names,*(stage_harnesses or {}).values()):
        if isinstance(item,str) and item.strip().lower() in forbidden:
            matches.setdefault(item.strip().lower(),item.strip())
    if matches:
        where = f' ({config_path})' if config_path else ''
        raise exc_type(f"Harness {', '.join(matches.values())!r} is disabled by operator config{where}. "
                       "Choose another harness or pass --no-user-config (or set ANVIL_REVIEW_NO_USER_CONFIG=1) to bypass operator defaults.")
