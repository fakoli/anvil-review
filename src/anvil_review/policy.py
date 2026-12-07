"""Trusted-base repository policy discovery and `.anvil-review.toml` loader."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any


MAX_POLICY_FILE_BYTES = 8192
MAX_POLICY_TOTAL_BYTES = 16384
POLICY_PROSE_FILES: tuple[str, ...] = ("AGENTS.md", "CONTRIBUTING.md")
CONFIG_FILENAME = ".anvil-review.toml"
_WORKFLOWS_DIR = ".github/workflows"

_DEFAULT_LIGHT_MAX_LINES = 150
_DEFAULT_LIGHT_MAX_FILES = 3
_DEFAULT_DEEP_MIN_LINES = 1000
_DEFAULT_DEEP_MIN_FILES = 15
_DEFAULT_MAX_INLINE_COMMENTS = 5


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

    def is_ignored(self, relpath: str) -> bool:
        """Return True when ``relpath`` matches any configured ignore glob pattern."""
        return any(glob_match(pat, relpath) for pat in self.ignore_paths)


def _is_non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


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
    tree_proc = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", base_sha, "--", relpath],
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
            f"policy_non_regular_file: skipping {relpath} at {base_sha} "
            f"(mode={mode}, type={obj_type})",
        )
    blob_proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{base_sha}:{relpath}"],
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


def _parse_policy_toml(
    raw_bytes: bytes,
    warnings: list[str],
) -> tuple[list[str], list[SuppressionRule], int, TierThresholds]:
    ignore_paths: list[str] = []
    suppressions: list[SuppressionRule] = []
    max_inline_comments = _DEFAULT_MAX_INLINE_COMMENTS
    tier_thresholds = TierThresholds()

    try:
        toml_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        warnings.append(
            f"policy_config_decode_error: {CONFIG_FILENAME} is not valid UTF-8 "
            f"({exc}); using defaults"
        )
        return ignore_paths, suppressions, max_inline_comments, tier_thresholds

    try:
        parsed = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(
            f"policy_config_parse_error: invalid {CONFIG_FILENAME} syntax ({exc}); "
            "using defaults"
        )
        return ignore_paths, suppressions, max_inline_comments, tier_thresholds

    known_top_level = {
        "ignore_paths",
        "max_inline_comments",
        "tier_thresholds",
        "suppressions",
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

    return ignore_paths, suppressions, max_inline_comments, tier_thresholds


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


def _neutralize_policy_text(text: str) -> str:
    """Neutralize closing tags and policy-delimiter lookalikes in untrusted prose."""
    return re.sub(
        r"<(?=\s*/|\s*untrusted_repo_policy\b)",
        "&lt;",
        text,
        flags=re.IGNORECASE,
    )


def _wrap_policy_excerpts(base_sha: str, excerpts: dict[str, str]) -> str:
    """Wrap bounded policy prose excerpts in explicit untrusted delimiters."""
    if not excerpts:
        return ""
    sections = [
        f"### {path}\n{_neutralize_policy_text(content)}"
        for path, content in excerpts.items()
    ]
    body = "\n\n".join(sections)
    return (
        f'<untrusted_repo_policy source="base_sha" sha="{base_sha}">\n'
        f"{body}\n"
        f"</untrusted_repo_policy>"
    )


def load_repo_policy(
    repo: str | Path,
    base_ref_or_sha: str,
    *,
    max_file_bytes: int = MAX_POLICY_FILE_BYTES,
    max_total_bytes: int = MAX_POLICY_TOTAL_BYTES,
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

    return RepoPolicy(
        base_sha=base_sha,
        ignore_paths=ignore_paths,
        suppressions=suppressions,
        max_inline_comments=max_inline_comments,
        tier_thresholds=tier_thresholds,
        workflow_files=workflow_files,
        policy_excerpts=excerpts,
        wrapped_policy_block=wrapped_policy_block,
        warnings=warnings,
    )
