"""Trusted-base repository policy discovery and `.anvil-review.toml` loader."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any

from .user_config import UserReviewDefaults, parse_repo_review_defaults


MAX_POLICY_FILE_BYTES = 8192
MAX_POLICY_TOTAL_BYTES = 16384
MAX_CONTRACT_FILE_BYTES = 8192
MAX_CONTRACT_TOTAL_BYTES = 24_576
POLICY_PROSE_FILES: tuple[str, ...] = ("AGENTS.md", "CONTRIBUTING.md")
CONFIG_FILENAME = ".anvil-review.toml"
_WORKFLOWS_DIR = ".github/workflows"

_DEFAULT_LIGHT_MAX_LINES = 150
_DEFAULT_LIGHT_MAX_FILES = 3
_DEFAULT_DEEP_MIN_LINES = 1000
_DEFAULT_DEEP_MIN_FILES = 15
_DEFAULT_MAX_INLINE_COMMENTS = 5
_DEFAULT_CHARTER_GATE_TIERS: tuple[str, ...] = ("light", "standard", "deep")
_VALID_CHARTER_GATE_TIERS: frozenset[str] = frozenset(_DEFAULT_CHARTER_GATE_TIERS)


@dataclass(slots=True)
class SuppressionRule:
    """Rule describing findings to suppress for a repository."""

    path_glob: str | None = None
    category: str | None = None
    severity: str | None = None
    title_pattern: str | None = None
    reason: str = ""


@dataclass(slots=True)
class TierThresholds:
    """Diff-size thresholds controlling review depth tiers."""

    light_max_lines: int = _DEFAULT_LIGHT_MAX_LINES
    light_max_files: int = _DEFAULT_LIGHT_MAX_FILES
    deep_min_lines: int = _DEFAULT_DEEP_MIN_LINES
    deep_min_files: int = _DEFAULT_DEEP_MIN_FILES


@dataclass(slots=True)
class PolicyDocsConfig:
    """Always-included and charter policy documentation paths from ``base_sha``."""

    always_include: list[str] = field(default_factory=list)
    charter_doc: str | None = None


@dataclass(slots=True)
class ContractDocRule:
    """Path-scoped contract/architecture doc rule loaded from ``base_sha``."""

    path_globs: list[str] = field(default_factory=list)
    doc: str = ""
    max_bytes: int = MAX_CONTRACT_FILE_BYTES


@dataclass(slots=True)
class CharterGateConfig:
    """Optional Stage 0.5 Charter & Scope early-stop gate configuration."""

    enabled: bool = False
    tiers: list[str] = field(default_factory=lambda: list(_DEFAULT_CHARTER_GATE_TIERS))
    max_subsystems: int | None = None


def glob_match(pattern: str, relpath: str) -> bool:
    """Match a POSIX relative path against a ``**``-aware gitignore-style glob."""
    norm_pat = pattern.replace("\\", "/").lstrip("/")
    norm_path = relpath.replace("\\", "/").lstrip("/")
    if not norm_pat or not norm_path:
        return False
    pat_parts = [p for p in norm_pat.split("/") if p]
    path_parts = [p for p in norm_path.split("/") if p]
    if not pat_parts or not path_parts:
        return False
    if len(pat_parts) == 1 and "**" not in pat_parts[0]:
        return fnmatchcase(path_parts[-1], pat_parts[0])
    n = len(path_parts)
    dp = [False] * (n + 1)
    dp[0] = True
    for pat in pat_parts:
        if pat == "**":
            for j in range(1, n + 1):
                dp[j] = dp[j] or dp[j - 1]
        else:
            next_dp = [False] * (n + 1)
            for j in range(1, n + 1):
                if dp[j - 1] and fnmatchcase(path_parts[j - 1], pat):
                    next_dp[j] = True
            dp = next_dp
    return dp[n]


@dataclass(slots=True)
class RepoPolicy:
    """Trusted-base repository policy and bounded untrusted prose excerpts."""

    base_sha: str
    ignore_paths: list[str] = field(default_factory=list)
    suppressions: list[SuppressionRule] = field(default_factory=list)
    max_inline_comments: int = _DEFAULT_MAX_INLINE_COMMENTS
    tier_thresholds: TierThresholds = field(default_factory=TierThresholds)
    workflow_files: list[str] = field(default_factory=list)
    policy_excerpts: dict[str, str] = field(default_factory=dict)
    wrapped_policy_block: str = ""
    warnings: list[str] = field(default_factory=list)
    policy_docs: PolicyDocsConfig = field(default_factory=PolicyDocsConfig)
    contract_docs: list[ContractDocRule] = field(default_factory=list)
    contract_excerpts: dict[str, str] = field(default_factory=dict)
    charter_excerpt: str = ""
    charter_gate: CharterGateConfig = field(default_factory=CharterGateConfig)
    label_rules: dict[str, list[str]] = field(default_factory=dict)
    defaults: UserReviewDefaults = field(default_factory=UserReviewDefaults)

    def is_ignored(self, relpath: str) -> bool:
        """Return True when ``relpath`` matches any configured ignore glob pattern."""
        return any(glob_match(pat, relpath) for pat in self.ignore_paths)


def _is_non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_safe_repo_relpath(value: Any) -> str | None:
    """Validate and normalize a safe POSIX repository-relative file path."""
    if not isinstance(value, str) or not value or not value.strip():
        return None
    if value.startswith("/") or value.endswith("/") or "\\" in value:
        return None
    if value.lstrip().startswith(":"):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return None
    parts = [part for part in value.split("/") if part]
    if not parts:
        return None
    if any(part in {".", ".."} for part in parts):
        return None
    return "/".join(parts)


def _is_safe_repo_relpath(value: Any) -> bool:
    """Return True when ``value`` is a safe POSIX repository-relative file path."""
    return _normalize_safe_repo_relpath(value) is not None


def _resolve_base_commit_sha(repo: Path, base_ref_or_sha: str) -> str:
    if not isinstance(base_ref_or_sha, str) or not base_ref_or_sha.strip():
        raise ValueError("base_ref_or_sha must be a non-empty git ref or SHA")
    ref = base_ref_or_sha.strip()
    if ref.startswith("-"):
        raise ValueError(f"Invalid git ref or SHA: {base_ref_or_sha!r}")
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _read_blob_from_base(
    repo: Path,
    base_sha: str,
    relpath: str,
) -> tuple[bytes | None, str | None]:
    """Read a regular-file blob exclusively from ``base_sha`` via git."""
    norm_relpath = _normalize_safe_repo_relpath(relpath)
    if norm_relpath is None:
        return (
            None,
            f"policy_invalid_path: skipping unsafe policy path {relpath!r}",
        )
    tree_proc = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", base_sha, "--", norm_relpath],
        capture_output=True,
        check=True,
    )
    listing = tree_proc.stdout.decode("utf-8", errors="replace").strip()
    if not listing:
        return None, None
    header = listing.splitlines()[0].split("\t", 1)[0]
    parts = header.split()
    if len(parts) < 2:
        return None, None
    mode, obj_type = parts[0], parts[1]
    if obj_type != "blob" or mode not in ("100644", "100755"):
        return (
            None,
            f"policy_non_regular_file: skipping {norm_relpath} at {base_sha} "
            f"(mode={mode}, type={obj_type})",
        )
    blob_proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{base_sha}:{norm_relpath}"],
        capture_output=True,
        check=True,
    )
    return blob_proc.stdout, None


def _list_workflow_files_from_base(repo: Path, base_sha: str) -> list[str]:
    """List ``.github/workflows/*.yml`` and ``*.yaml`` filenames at ``base_sha``."""
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            base_sha,
            "--",
            _WORKFLOWS_DIR,
        ],
        capture_output=True,
        check=True,
    )
    entries = proc.stdout.decode("utf-8", errors="replace").split("\0")
    workflows = [
        entry
        for entry in entries
        if entry and entry.endswith((".yml", ".yaml"))
    ]
    return sorted(workflows)


def _parse_ignore_paths(raw: Any, warnings: list[str]) -> list[str]:
    if not isinstance(raw, list):
        warnings.append(
            "policy_config_invalid_field: ignore_paths must be a list of strings; "
            "using default []"
        )
        return []
    paths: list[str] = []
    for idx, item in enumerate(raw):
        if not _is_non_empty_str(item):
            warnings.append(
                f"policy_config_invalid_field: ignore_paths[{idx}] must be a non-empty "
                "string; ignoring entry"
            )
            continue
        paths.append(item)
    return paths


def _parse_max_inline_comments(raw: Any, warnings: list[str]) -> int:
    if not _is_non_negative_int(raw):
        warnings.append(
            "policy_config_invalid_field: max_inline_comments must be a non-negative "
            f"integer; using default {_DEFAULT_MAX_INLINE_COMMENTS}"
        )
        return _DEFAULT_MAX_INLINE_COMMENTS
    return raw


def _parse_tier_thresholds(raw: Any, warnings: list[str]) -> TierThresholds:
    defaults = TierThresholds()
    if not isinstance(raw, dict):
        warnings.append(
            "policy_config_invalid_field: tier_thresholds must be a table; "
            "using defaults"
        )
        return defaults

    values: dict[str, int] = {
        "light_max_lines": defaults.light_max_lines,
        "light_max_files": defaults.light_max_files,
        "deep_min_lines": defaults.deep_min_lines,
        "deep_min_files": defaults.deep_min_files,
    }
    for key in sorted(set(raw) - set(values)):
        warnings.append(
            f"policy_config_unknown_field: ignoring unknown tier_thresholds.{key}"
        )
    for key, default_val in list(values.items()):
        if key not in raw:
            continue
        candidate = raw[key]
        if not _is_non_negative_int(candidate):
            warnings.append(
                f"policy_config_invalid_field: tier_thresholds.{key} must be a "
                f"non-negative integer; using default {default_val}"
            )
            continue
        values[key] = candidate

    if (
        values["light_max_lines"] > values["deep_min_lines"]
        or values["light_max_files"] > values["deep_min_files"]
    ):
        warnings.append(
            "policy_config_invalid_field: tier_thresholds light_max must not exceed "
            "deep_min; using defaults"
        )
        return defaults

    return TierThresholds(**values)


def _parse_suppressions(raw: Any, warnings: list[str]) -> list[SuppressionRule]:
    if not isinstance(raw, list):
        warnings.append(
            "policy_config_invalid_field: suppressions must be an array of tables; "
            "using default []"
        )
        return []

    rules: list[SuppressionRule] = []
    matcher_keys = ("path_glob", "category", "severity", "title_pattern")
    allowed_keys = set(matcher_keys) | {"reason"}
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            warnings.append(
                f"policy_config_invalid_field: suppressions[{idx}] must be a table; "
                "skipping entry"
            )
            continue

        unknown_keys = sorted(set(entry) - allowed_keys)
        if unknown_keys:
            warnings.append(
                f"policy_config_invalid_field: suppressions[{idx}] has unknown "
                f"key(s) {', '.join(unknown_keys)}; skipping rule"
            )
            continue

        invalid_rule = False
        parsed_matchers: dict[str, str | None] = {}
        for key in matcher_keys:
            if key not in entry:
                parsed_matchers[key] = None
                continue
            val = entry[key]
            if not _is_non_empty_str(val):
                warnings.append(
                    f"policy_config_invalid_field: suppressions[{idx}].{key} must be "
                    "a non-empty string; skipping rule"
                )
                invalid_rule = True
                break
            parsed_matchers[key] = val
        if invalid_rule:
            continue

        title_pattern = parsed_matchers["title_pattern"]
        if title_pattern is not None:
            try:
                re.compile(title_pattern)
            except re.error as exc:
                warnings.append(
                    f"policy_config_invalid_field: suppressions[{idx}].title_pattern "
                    f"is invalid regex ({exc}); skipping rule"
                )
                continue

        reason = ""
        if "reason" in entry:
            raw_reason = entry["reason"]
            if not isinstance(raw_reason, str):
                warnings.append(
                    f"policy_config_invalid_field: suppressions[{idx}].reason must be "
                    "a string; skipping rule"
                )
                continue
            reason = raw_reason

        if not any(parsed_matchers.values()):
            warnings.append(
                f"policy_config_invalid_field: suppressions[{idx}] must specify at "
                "least one matcher field; skipping rule"
            )
            continue

        rules.append(
            SuppressionRule(
                path_glob=parsed_matchers["path_glob"],
                category=parsed_matchers["category"],
                severity=parsed_matchers["severity"],
                title_pattern=title_pattern,
                reason=reason,
            )
        )
    return rules


def _parse_policy_docs(raw: Any, warnings: list[str]) -> PolicyDocsConfig:
    if not isinstance(raw, dict):
        warnings.append(
            "policy_config_invalid_field: policy_docs must be a table; using defaults"
        )
        return PolicyDocsConfig()

    allowed_keys = {"always_include", "charter_doc"}
    for key in sorted(set(raw) - allowed_keys):
        warnings.append(
            f"policy_config_unknown_field: ignoring unknown policy_docs.{key}"
        )

    always_include: list[str] = []
    if "always_include" in raw:
        raw_always = raw["always_include"]
        if not isinstance(raw_always, list):
            warnings.append(
                "policy_config_invalid_field: policy_docs.always_include must be a "
                "list of relative paths; using default []"
            )
        else:
            for idx, item in enumerate(raw_always):
                norm = _normalize_safe_repo_relpath(item)
                if norm is None:
                    warnings.append(
                        f"policy_config_invalid_field: policy_docs.always_include[{idx}] "
                        "must be a safe non-empty POSIX relative path; ignoring entry"
                    )
                    continue
                always_include.append(norm)

    charter_doc: str | None = None
    if "charter_doc" in raw:
        norm_charter = _normalize_safe_repo_relpath(raw["charter_doc"])
        if norm_charter is None:
            warnings.append(
                "policy_config_invalid_field: policy_docs.charter_doc must be a "
                "safe non-empty POSIX relative path; ignoring field"
            )
        else:
            charter_doc = norm_charter

    return PolicyDocsConfig(always_include=always_include, charter_doc=charter_doc)


def _parse_contract_docs(raw: Any, warnings: list[str]) -> list[ContractDocRule]:
    if not isinstance(raw, list):
        warnings.append(
            "policy_config_invalid_field: contract_docs must be an array of tables; "
            "using default []"
        )
        return []

    rules: list[ContractDocRule] = []
    allowed_keys = {"path_globs", "doc", "max_bytes"}
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            warnings.append(
                f"policy_config_invalid_field: contract_docs[{idx}] must be a table; "
                "skipping entry"
            )
            continue

        unknown_keys = sorted(set(entry) - allowed_keys)
        if unknown_keys:
            warnings.append(
                f"policy_config_invalid_field: contract_docs[{idx}] has unknown "
                f"key(s) {', '.join(unknown_keys)}; skipping rule"
            )
            continue

        raw_globs = entry.get("path_globs")
        if not isinstance(raw_globs, list) or not raw_globs:
            warnings.append(
                f"policy_config_invalid_field: contract_docs[{idx}].path_globs must "
                "be a non-empty list of glob strings; skipping rule"
            )
            continue
        clean_globs: list[str] = []
        invalid_glob = False
        for g_idx, glob_item in enumerate(raw_globs):
            if not _is_non_empty_str(glob_item) or any(
                ord(ch) < 0x20 or ord(ch) == 0x7F for ch in glob_item
            ):
                warnings.append(
                    f"policy_config_invalid_field: contract_docs[{idx}].path_globs[{g_idx}] "
                    "must be a safe non-empty glob string; skipping rule"
                )
                invalid_glob = True
                break
            clean_globs.append(glob_item)
        if invalid_glob:
            continue

        norm_doc = _normalize_safe_repo_relpath(entry.get("doc"))
        if norm_doc is None:
            warnings.append(
                f"policy_config_invalid_field: contract_docs[{idx}].doc must be a "
                "safe non-empty POSIX relative path; skipping rule"
            )
            continue

        max_bytes = MAX_CONTRACT_FILE_BYTES
        if "max_bytes" in entry:
            raw_max = entry["max_bytes"]
            if not _is_positive_int(raw_max):
                warnings.append(
                    f"policy_config_invalid_field: contract_docs[{idx}].max_bytes must "
                    "be a positive integer; skipping rule"
                )
                continue
            max_bytes = min(raw_max, MAX_CONTRACT_TOTAL_BYTES)

        rules.append(
            ContractDocRule(
                path_globs=clean_globs,
                doc=norm_doc,
                max_bytes=max_bytes,
            )
        )
    return rules


def _parse_charter_gate(raw: Any, warnings: list[str]) -> CharterGateConfig:
    if not isinstance(raw, dict):
        warnings.append(
            "policy_config_invalid_field: charter_gate must be a table; using defaults"
        )
        return CharterGateConfig()

    allowed_keys = {"enabled", "tiers", "max_subsystems"}
    for key in sorted(set(raw) - allowed_keys):
        warnings.append(
            f"policy_config_unknown_field: ignoring unknown charter_gate.{key}"
        )

    enabled = False
    if "enabled" in raw:
        raw_enabled = raw["enabled"]
        if isinstance(raw_enabled, bool):
            enabled = raw_enabled
        else:
            warnings.append(
                "policy_config_invalid_field: charter_gate.enabled must be a boolean; "
                "using default False"
            )

    tiers = list(_DEFAULT_CHARTER_GATE_TIERS)
    if "tiers" in raw:
        raw_tiers = raw["tiers"]
        if not isinstance(raw_tiers, list) or not raw_tiers:
            warnings.append(
                "policy_config_invalid_field: charter_gate.tiers must be a non-empty list "
                "of review tiers ('light', 'standard', 'deep'); using defaults"
            )
        else:
            parsed_tiers: list[str] = []
            for idx, item in enumerate(raw_tiers):
                if not isinstance(item, str):
                    warnings.append(
                        f"policy_config_invalid_field: charter_gate.tiers[{idx}] must be one of "
                        "('light', 'standard', 'deep'); ignoring entry"
                    )
                    continue
                norm_tier = item.strip().lower()
                if norm_tier not in _VALID_CHARTER_GATE_TIERS:
                    warnings.append(
                        f"policy_config_invalid_field: charter_gate.tiers[{idx}]={item!r} is not "
                        "a valid review tier ('light', 'standard', 'deep'); ignoring entry"
                    )
                    continue
                if norm_tier not in parsed_tiers:
                    parsed_tiers.append(norm_tier)
            if parsed_tiers:
                tiers = parsed_tiers
            else:
                warnings.append(
                    "policy_config_invalid_field: charter_gate.tiers contained no valid review "
                    "tiers; using defaults"
                )

    max_subsystems: int | None = None
    if "max_subsystems" in raw:
        raw_max = raw["max_subsystems"]
        if _is_positive_int(raw_max):
            max_subsystems = raw_max
        else:
            warnings.append(
                "policy_config_invalid_field: charter_gate.max_subsystems must be a positive "
                "integer (>= 1); ignoring field"
            )

    return CharterGateConfig(
        enabled=enabled,
        tiers=tiers,
        max_subsystems=max_subsystems,
    )


_MAX_LABEL_LENGTH = 50


def _has_ascii_control_char(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _parse_labels(raw: Any, warnings: list[str]) -> dict[str, list[str]]:
    if not isinstance(raw, dict):
        warnings.append(
            "policy_config_invalid_field: labels must be a table; ignoring"
        )
        return {}
    label_rules: dict[str, list[str]] = {}
    for raw_label, raw_globs in raw.items():
        if not isinstance(raw_label, str):
            warnings.append(
                f"policy_config_invalid_field: labels key {raw_label!r} must be a string; skipping"
            )
            continue
        label = raw_label.strip()
        if not label or len(label) > _MAX_LABEL_LENGTH or _has_ascii_control_char(raw_label):
            warnings.append(
                f"policy_config_invalid_field: labels.{raw_label!r} must be a non-empty safe "
                f"label string (<= {_MAX_LABEL_LENGTH} chars, no control chars); skipping"
            )
            continue
        if not isinstance(raw_globs, list) or not raw_globs:
            warnings.append(
                f"policy_config_invalid_field: labels[{label!r}] must be a non-empty list of "
                "glob strings; skipping"
            )
            continue
        globs: list[str] = []
        for idx, item in enumerate(raw_globs):
            if (
                not isinstance(item, str)
                or not item.strip()
                or _has_ascii_control_char(item)
            ):
                warnings.append(
                    f"policy_config_invalid_field: labels[{label!r}][{idx}] must be a "
                    "non-empty glob string without control chars; skipping entry"
                )
                continue
            globs.append(item.strip())
        if not globs:
            warnings.append(
                f"policy_config_invalid_field: labels[{label!r}] contained no valid glob "
                "patterns; skipping"
            )
            continue
        label_rules[label] = globs
    return label_rules


def classify_labels(policy: RepoPolicy, active_files: Sequence[str]) -> list[str]:
    """Return sorted unique label names matching any path in ``active_files``."""
    if not policy.label_rules or not active_files:
        return []
    norm_files = [_normalize_relpath(str(p)) for p in active_files if p]
    norm_files = [p for p in norm_files if p]
    if not norm_files:
        return []
    matched: set[str] = set()
    for label, globs in policy.label_rules.items():
        if any(glob_match(pat, path) for pat in globs for path in norm_files):
            matched.add(label)
    return sorted(matched)


def _parse_policy_toml(
    raw_bytes: bytes,
    warnings: list[str],
) -> tuple[
    list[str],
    list[SuppressionRule],
    int,
    TierThresholds,
    PolicyDocsConfig,
    list[ContractDocRule],
    CharterGateConfig,
    dict[str, list[str]],
    UserReviewDefaults,
]:
    ignore_paths: list[str] = []
    suppressions: list[SuppressionRule] = []
    max_inline_comments = _DEFAULT_MAX_INLINE_COMMENTS
    tier_thresholds = TierThresholds()
    policy_docs = PolicyDocsConfig()
    contract_docs: list[ContractDocRule] = []
    charter_gate = CharterGateConfig()
    label_rules: dict[str, list[str]] = {}
    defaults = UserReviewDefaults()

    try:
        toml_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        warnings.append(
            f"policy_config_decode_error: {CONFIG_FILENAME} is not valid UTF-8 "
            f"({exc}); using defaults"
        )
        return (
            ignore_paths,
            suppressions,
            max_inline_comments,
            tier_thresholds,
            policy_docs,
            contract_docs,
            charter_gate,
            label_rules,
            defaults,
        )

    try:
        parsed = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(
            f"policy_config_parse_error: invalid {CONFIG_FILENAME} syntax ({exc}); "
            "using defaults"
        )
        return (
            ignore_paths,
            suppressions,
            max_inline_comments,
            tier_thresholds,
            policy_docs,
            contract_docs,
            charter_gate,
            label_rules,
            defaults,
        )

    known_top_level = {
        "ignore_paths",
        "max_inline_comments",
        "tier_thresholds",
        "suppressions",
        "policy_docs",
        "contract_docs",
        "charter_gate",
        "labels",
        "defaults",
    }
    for key in sorted(set(parsed) - known_top_level):
        warnings.append(
            f"policy_config_unknown_field: ignoring unknown {CONFIG_FILENAME} key {key!r}"
        )

    if "ignore_paths" in parsed:
        ignore_paths = _parse_ignore_paths(parsed["ignore_paths"], warnings)
    if "max_inline_comments" in parsed:
        max_inline_comments = _parse_max_inline_comments(
            parsed["max_inline_comments"], warnings
        )
    if "tier_thresholds" in parsed:
        tier_thresholds = _parse_tier_thresholds(parsed["tier_thresholds"], warnings)
    if "suppressions" in parsed:
        suppressions = _parse_suppressions(parsed["suppressions"], warnings)
    if "policy_docs" in parsed:
        policy_docs = _parse_policy_docs(parsed["policy_docs"], warnings)
    if "contract_docs" in parsed:
        contract_docs = _parse_contract_docs(parsed["contract_docs"], warnings)
    if "charter_gate" in parsed:
        charter_gate = _parse_charter_gate(parsed["charter_gate"], warnings)
    if "labels" in parsed:
        label_rules = _parse_labels(parsed["labels"], warnings)
    if "defaults" in parsed:
        defaults = parse_repo_review_defaults(parsed["defaults"], warnings)

    return (
        ignore_paths,
        suppressions,
        max_inline_comments,
        tier_thresholds,
        policy_docs,
        contract_docs,
        charter_gate,
        label_rules,
        defaults,
    )


def _decode_utf8_bounded(raw: bytes, max_bytes: int) -> tuple[str, bool]:
    """Decode ``raw`` as UTF-8 ensuring the encoded result fits within ``max_bytes``."""
    if max_bytes <= 0:
        return "", bool(raw)
    truncated = len(raw) > max_bytes
    sliced = raw[:max_bytes]
    if truncated and sliced:
        end = len(sliced)
        while end > 0 and (sliced[end - 1] & 0xC0) == 0x80:
            end -= 1
        if end > 0 and (sliced[end - 1] & 0x80) != 0:
            lead = sliced[end - 1]
            if lead >= 0xF0:
                expected = 4
            elif lead >= 0xE0:
                expected = 3
            elif lead >= 0xC0:
                expected = 2
            else:
                expected = 1
            if len(sliced) - (end - 1) < expected:
                sliced = sliced[: end - 1]
    text = sliced.decode("utf-8", errors="replace")
    encoded_len = len(text.encode("utf-8"))
    if encoded_len > max_bytes:
        truncated = True
        cut = len(text)
        while cut > 0 and encoded_len > max_bytes:
            cut -= 1
            encoded_len -= len(text[cut].encode("utf-8"))
        text = text[:cut]
    return text, truncated


def _sanitize_control_chars(text: str) -> str:
    """Strip unsafe ASCII control characters while preserving tabs and newlines."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        ch
        for ch in normalized
        if ch in ("\n", "\t") or (ord(ch) >= 0x20 and ord(ch) != 0x7F)
    )


def _neutralize_policy_text(text: str) -> str:
    """Strip control chars and neutralize closing tags and delimiter lookalikes."""
    cleaned = _sanitize_control_chars(text)
    return re.sub(
        r"<(?=\s*/|\s*untrusted_repo_policy\b)",
        "&lt;",
        cleaned,
        flags=re.IGNORECASE,
    )


def _wrap_policy_excerpts(
    base_sha: str,
    excerpts: dict[str, str],
    contract_excerpts: dict[str, str] | None = None,
) -> str:
    """Wrap bounded policy and contract prose excerpts in explicit untrusted delimiters."""
    sections: list[str] = []
    for path, content in excerpts.items():
        sections.append(f"### {path}\n{_neutralize_policy_text(content)}")
    for path, content in (contract_excerpts or {}).items():
        if path in excerpts:
            continue
        sections.append(f"### {path}\n{_neutralize_policy_text(content)}")
    if not sections:
        return ""
    body = "\n\n".join(sections)
    return (
        f'<untrusted_repo_policy source="base_sha" sha="{base_sha}">\n'
        f"{body}\n"
        f"</untrusted_repo_policy>"
    )


def _append_unique_warning(warnings: list[str], message: str) -> None:
    if message not in warnings:
        warnings.append(message)


def _normalize_relpath(relpath: str) -> str:
    norm = relpath.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _load_charter_excerpt(
    repo_path: Path,
    base_sha: str,
    charter_doc: str | None,
    warnings: list[str],
    *,
    max_file_bytes: int = MAX_POLICY_FILE_BYTES,
) -> str:
    if not charter_doc:
        return ""
    norm_charter = _normalize_safe_repo_relpath(charter_doc)
    if norm_charter is None:
        _append_unique_warning(
            warnings,
            f"policy_invalid_path: skipping unsafe policy_docs.charter_doc path {charter_doc!r}",
        )
        return ""
    blob_bytes, blob_warning = _read_blob_from_base(repo_path, base_sha, norm_charter)
    if blob_warning:
        _append_unique_warning(warnings, blob_warning)
        return ""
    if blob_bytes is None:
        _append_unique_warning(
            warnings,
            f"policy_missing_contract_doc: {norm_charter} not found at {base_sha}",
        )
        return ""
    if len(blob_bytes) == 0:
        return ""
    cap = min(max_file_bytes, MAX_POLICY_FILE_BYTES)
    if cap <= 0:
        _append_unique_warning(
            warnings,
            f"policy_prose_truncated: {norm_charter} omitted "
            f"(byte cap reached; original {len(blob_bytes)} bytes)",
        )
        return ""
    excerpt, truncated = _decode_utf8_bounded(blob_bytes, cap)
    excerpt = _sanitize_control_chars(excerpt)
    if truncated:
        _append_unique_warning(
            warnings,
            f"policy_prose_truncated: {norm_charter} truncated to "
            f"{len(excerpt.encode('utf-8'))} bytes "
            f"(original {len(blob_bytes)} bytes)",
        )
    return excerpt


def resolve_contract_docs(
    repo: str | Path,
    policy: RepoPolicy,
    active_files: Sequence[str],
    *,
    max_contract_total_bytes: int = MAX_CONTRACT_TOTAL_BYTES,
    max_charter_bytes: int = MAX_POLICY_FILE_BYTES,
) -> RepoPolicy:
    """Resolve ``policy_docs`` and path-scoped ``contract_docs`` strictly from ``base_sha``."""
    if max_contract_total_bytes < 0:
        raise ValueError("max_contract_total_bytes must be non-negative")

    repo_path = Path(repo).resolve()
    base_sha = _resolve_base_commit_sha(repo_path, policy.base_sha)
    warnings = list(policy.warnings)

    charter_excerpt = policy.charter_excerpt
    if not charter_excerpt and policy.policy_docs.charter_doc:
        charter_excerpt = _load_charter_excerpt(
            repo_path,
            base_sha,
            policy.policy_docs.charter_doc,
            warnings,
            max_file_bytes=max_charter_bytes,
        )

    norm_active_files = [_normalize_relpath(p) for p in active_files if p]
    candidate_caps: dict[str, int] = {}

    for raw_doc in policy.policy_docs.always_include:
        norm_doc = _normalize_safe_repo_relpath(raw_doc)
        if norm_doc is None:
            _append_unique_warning(
                warnings,
                f"policy_invalid_path: skipping unsafe policy_docs.always_include path {raw_doc!r}",
            )
            continue
        default_cap = min(MAX_CONTRACT_FILE_BYTES, max_contract_total_bytes)
        candidate_caps[norm_doc] = max(candidate_caps.get(norm_doc, 0), default_cap)

    for rule in policy.contract_docs:
        if not rule.path_globs:
            continue
        matched = any(
            glob_match(pat, af)
            for pat in rule.path_globs
            for af in norm_active_files
        )
        if not matched:
            continue
        norm_doc = _normalize_safe_repo_relpath(rule.doc)
        if norm_doc is None:
            _append_unique_warning(
                warnings,
                f"policy_invalid_path: skipping unsafe contract_docs.doc path {rule.doc!r}",
            )
            continue
        if not _is_positive_int(rule.max_bytes):
            _append_unique_warning(
                warnings,
                f"policy_config_invalid_field: skipping contract_docs rule for {norm_doc} "
                f"with non-positive max_bytes={rule.max_bytes!r}",
            )
            continue
        eff_cap = min(rule.max_bytes, max_contract_total_bytes)
        candidate_caps[norm_doc] = max(candidate_caps.get(norm_doc, 0), eff_cap)

    contract_excerpts: dict[str, str] = {}
    remaining_total = max_contract_total_bytes
    for relpath, per_doc_cap in candidate_caps.items():
        if relpath in policy.policy_excerpts:
            continue
        blob_bytes, blob_warning = _read_blob_from_base(repo_path, base_sha, relpath)
        if blob_warning:
            _append_unique_warning(warnings, blob_warning)
            continue
        if blob_bytes is None:
            _append_unique_warning(
                warnings,
                f"policy_missing_contract_doc: {relpath} not found at {base_sha}",
            )
            continue
        if len(blob_bytes) == 0:
            continue

        if remaining_total <= 0 or per_doc_cap <= 0:
            _append_unique_warning(
                warnings,
                f"policy_contract_doc_truncated: {relpath} omitted "
                f"(byte cap reached; original {len(blob_bytes)} bytes)",
            )
            continue

        cap = min(per_doc_cap, remaining_total)
        excerpt, truncated = _decode_utf8_bounded(blob_bytes, cap)
        excerpt = _sanitize_control_chars(excerpt)
        if truncated:
            _append_unique_warning(
                warnings,
                f"policy_contract_doc_truncated: {relpath} truncated to "
                f"{len(excerpt.encode('utf-8'))} bytes "
                f"(original {len(blob_bytes)} bytes)",
            )
        if excerpt:
            contract_excerpts[relpath] = excerpt
            remaining_total -= len(excerpt.encode("utf-8"))

    wrapped_policy_block = _wrap_policy_excerpts(
        base_sha, policy.policy_excerpts, contract_excerpts
    )
    return replace(
        policy,
        charter_excerpt=charter_excerpt,
        contract_excerpts=contract_excerpts,
        wrapped_policy_block=wrapped_policy_block,
        warnings=warnings,
    )


def load_repo_policy(
    repo: str | Path,
    base_ref_or_sha: str,
    *,
    max_file_bytes: int = MAX_POLICY_FILE_BYTES,
    max_total_bytes: int = MAX_POLICY_TOTAL_BYTES,
    active_files: Sequence[str] | None = None,
) -> RepoPolicy:
    """Load repository review policy exclusively from ``base_ref_or_sha``."""
    if max_file_bytes < 0 or max_total_bytes < 0:
        raise ValueError("max_file_bytes and max_total_bytes must be non-negative")

    repo_path = Path(repo).resolve()
    base_sha = _resolve_base_commit_sha(repo_path, base_ref_or_sha)
    warnings: list[str] = []

    ignore_paths: list[str] = []
    suppressions: list[SuppressionRule] = []
    max_inline_comments = _DEFAULT_MAX_INLINE_COMMENTS
    tier_thresholds = TierThresholds()
    policy_docs = PolicyDocsConfig()
    contract_docs: list[ContractDocRule] = []
    charter_gate = CharterGateConfig()
    label_rules: dict[str, list[str]] = {}
    defaults = UserReviewDefaults()

    config_bytes, config_warning = _read_blob_from_base(
        repo_path, base_sha, CONFIG_FILENAME
    )
    if config_warning:
        warnings.append(config_warning)
    elif config_bytes is not None:
        (
            ignore_paths,
            suppressions,
            max_inline_comments,
            tier_thresholds,
            policy_docs,
            contract_docs,
            charter_gate,
            label_rules,
            defaults,
        ) = _parse_policy_toml(config_bytes, warnings)

    workflow_files = _list_workflow_files_from_base(repo_path, base_sha)

    excerpts: dict[str, str] = {}
    remaining_total = max_total_bytes
    for relpath in POLICY_PROSE_FILES:
        prose_bytes, prose_warning = _read_blob_from_base(
            repo_path, base_sha, relpath
        )
        if prose_warning:
            warnings.append(prose_warning)
            continue
        if prose_bytes is None or len(prose_bytes) == 0:
            continue
        if remaining_total <= 0 or max_file_bytes <= 0:
            warnings.append(
                f"policy_prose_truncated: {relpath} omitted "
                f"(byte cap reached; original {len(prose_bytes)} bytes)"
            )
            continue

        cap = min(max_file_bytes, remaining_total)
        excerpt, truncated = _decode_utf8_bounded(prose_bytes, cap)
        if truncated:
            warnings.append(
                f"policy_prose_truncated: {relpath} truncated to "
                f"{len(excerpt.encode('utf-8'))} bytes "
                f"(original {len(prose_bytes)} bytes)"
            )
        if excerpt:
            excerpts[relpath] = excerpt
            remaining_total -= len(excerpt.encode("utf-8"))

    wrapped_policy_block = _wrap_policy_excerpts(base_sha, excerpts)

    policy = RepoPolicy(
        base_sha=base_sha,
        ignore_paths=ignore_paths,
        suppressions=suppressions,
        max_inline_comments=max_inline_comments,
        tier_thresholds=tier_thresholds,
        workflow_files=workflow_files,
        policy_excerpts=excerpts,
        wrapped_policy_block=wrapped_policy_block,
        warnings=warnings,
        policy_docs=policy_docs,
        contract_docs=contract_docs,
        charter_gate=charter_gate,
        label_rules=label_rules,
        defaults=defaults,
    )

    if active_files is not None:
        return resolve_contract_docs(
            repo_path,
            policy,
            active_files,
            max_charter_bytes=max_file_bytes,
        )

    if policy_docs.charter_doc:
        charter_excerpt = _load_charter_excerpt(
            repo_path,
            base_sha,
            policy_docs.charter_doc,
            warnings,
            max_file_bytes=max_file_bytes,
        )
        policy = replace(policy, charter_excerpt=charter_excerpt, warnings=warnings)

    return policy
