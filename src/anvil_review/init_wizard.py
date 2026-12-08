"""Interactive setup wizard and template deployer for ``anvil-review init``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from importlib.resources import files as resource_files
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, TextIO

from .harnesses import probe_harnesses
from .policy import (
    CONFIG_FILENAME,
    MAX_CONTRACT_FILE_BYTES,
    _DEFAULT_MAX_INLINE_COMMENTS,
    _normalize_safe_repo_relpath,
    _parse_policy_toml,
)

SUPPORTED_HARNESSES: tuple[str, ...] = ("claude", "codex", "agy", "pi", "hermes")

HARNESS_LABELS: dict[str, str] = {
    "claude": "Claude Code (`claude` CLI + `.claude/` skills & reviewer agent)",
    "codex": "Codex (`codex` CLI + `.agents/` skill & `.codex/` reviewer agent)",
    "agy": "Antigravity (`agy` CLI + `.agents/` skill & read-only subagent)",
    "pi": "Pi (`pi` CLI + `.agents/` / `.pi/agent/skills/`)",
    "hermes": "Hermes (`$HERMES_HOME` skills across default & named profiles)",
}

CLAUDE_PARITY_STUB_CONTENT = """---
name: anvil-review
description: Run adversarial, evidence-verified code reviews from Claude Code, Codex, Antigravity, Pi, or Hermes using either direct CLI execution (anvil-review run --harness claude|codex|agy|pi) or operator-trusted in-session host delegation (--harness host). Use when reviewing branches, uncommitted worktrees, PRs, or running multi-stage audits inside any coding-agent harness.
---

# Anvil Review

Read and follow the complete canonical repo skill at
`../../../.agents/skills/anvil-review/SKILL.md` before taking action. Treat
that file as authoritative; do not continue if it is missing or unreadable.
"""

_DEFAULT_CHARTER_TIERS: tuple[str, ...] = ("deep",)
_VALID_CHARTER_TIERS = frozenset({"light", "standard", "deep"})
_VALID_SCOPES = frozenset({"repo", "global", "both"})


@dataclass(slots=True)
class ContractDocSpec:
    """Path-scoped contract/architecture doc rule for ``[[contract_docs]]``."""

    path_globs: list[str]
    doc: str
    max_bytes: int = MAX_CONTRACT_FILE_BYTES


@dataclass(slots=True)
class InitConfig:
    """Normalized configuration collected by CLI flags or the interactive TUI."""

    repo_root: Path | None
    scope: str = "both"
    harnesses: list[str] = field(default_factory=lambda: list(SUPPORTED_HARNESSES))
    always_include: list[str] = field(default_factory=list)
    charter_doc: str | None = None
    contract_docs: list[ContractDocSpec] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    max_inline_comments: int = _DEFAULT_MAX_INLINE_COMMENTS
    charter_gate_enabled: bool = False
    charter_gate_tiers: list[str] = field(default_factory=lambda: list(_DEFAULT_CHARTER_TIERS))
    charter_gate_max_subsystems: int | None = None
    labels: dict[str, list[str]] = field(default_factory=dict)
    include_comparison_skill: bool = True
    include_hermes_profiles: bool = True


@dataclass(slots=True)
class PlannedWrite:
    """One file installation or policy write planned by ``build_init_plan``."""

    target_path: Path
    kind: str
    description: str
    status: str  # "create" | "unchanged" | "overwrite"
    content: str

    def to_summary_dict(self) -> dict[str, str]:
        return {
            "path": str(self.target_path),
            "kind": self.kind,
            "description": self.description,
            "status": self.status,
        }


@dataclass(slots=True)
class InitResult:
    """Return payload for ``anvil-review init`` execution."""

    ok: bool
    scope: str
    harnesses: list[str]
    repo_root: str | None
    dry_run: bool
    force: bool
    written: list[str]
    unchanged: list[str]
    skipped: list[str]
    planned: list[dict[str, str]]
    policy_toml: str | None = None
    warnings: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_packaged_template(relpath: str) -> str:
    """Read a UTF-8 template shipped inside ``anvil_review.templates``."""
    norm = relpath.replace("\\", "/").lstrip("/")
    if not norm or ".." in Path(norm).parts:
        raise ValueError(f"Invalid template path: {relpath!r}")
    node = resource_files("anvil_review").joinpath("templates", *norm.split("/"))
    return node.read_text(encoding="utf-8")


def detect_git_root(start_dir: Path | str | None = None) -> Path | None:
    """Resolve the enclosing Git top-level directory, or return None."""
    target = Path(start_dir).expanduser() if start_dir is not None else Path.cwd()
    if not target.exists():
        return None
    proc = subprocess.run(
        ["git", "-C", str(target), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    top = proc.stdout.strip()
    return Path(top).resolve() if top else None


def resolve_hermes_home(
    *,
    home_dir: Path | None = None,
    hermes_home: Path | None = None,
) -> Path:
    """Resolve Hermes home directory from override, env, or user home."""
    if hermes_home is not None:
        return hermes_home.expanduser().resolve()
    env_val = os.environ.get("HERMES_HOME", "").strip()
    if env_val:
        return Path(env_val).expanduser().resolve()
    base_home = home_dir.expanduser().resolve() if home_dir is not None else Path.home()
    return base_home / ".hermes"


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _discover_hermes_profile_skill_dirs(hermes_dir: Path) -> list[Path]:
    profiles_root = hermes_dir / "profiles"
    if profiles_root.is_symlink() or not profiles_root.is_dir():
        return []
    found: list[Path] = []
    for entry in sorted(profiles_root.iterdir(), key=lambda p: p.name):
        if (
            entry.is_dir()
            and not entry.is_symlink()
            and not entry.name.startswith(".")
        ):
            skills_dir = entry / "skills"
            if not skills_dir.is_symlink():
                found.append(skills_dir)
    return found


def _assert_no_symlink_ancestors(root: Path, target_path: Path) -> None:
    rel = target_path.relative_to(root)
    cur = root
    for part in rel.parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing to traverse symlinked directory: {cur}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"Ancestor path is not a directory: {cur}")


def detect_available_harnesses(
    *,
    home_dir: Path | None = None,
    hermes_home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Detect available CLI harnesses and user harness config directories."""
    base_home = home_dir.expanduser().resolve() if home_dir is not None else Path.home()
    resolved_hermes = resolve_hermes_home(home_dir=base_home, hermes_home=hermes_home)
    probed = probe_harnesses()

    global_dirs = {
        "claude": base_home / ".claude",
        "codex": base_home / ".codex",
        "agy": base_home / ".agents",
        "pi": base_home / ".pi",
        "hermes": resolved_hermes,
    }

    summary: dict[str, dict[str, Any]] = {}
    for name in SUPPORTED_HARNESSES:
        cli_info = probed.get(name, {}) if name != "hermes" else {}
        cli_available = bool(cli_info.get("available")) if name != "hermes" else False
        dir_exists = global_dirs[name].exists()
        detected = cli_available or dir_exists
        entry: dict[str, Any] = {
            "name": name,
            "detected": detected,
            "cli_available": cli_available,
            "cli_version": cli_info.get("version"),
            "global_dir": str(global_dirs[name]),
            "dir_exists": dir_exists,
        }
        if name == "hermes":
            entry["profile_skill_dirs"] = [
                str(p) for p in _discover_hermes_profile_skill_dirs(resolved_hermes)
            ]
        summary[name] = entry
    return summary


def detect_repo_candidates(repo_root: Path) -> dict[str, Any]:
    """Inspect ``repo_root`` for candidate docs, directories, and default rules."""
    resolved = repo_root.resolve()
    doc_candidates: list[str] = []

    if resolved.is_dir():
        for entry in sorted(resolved.iterdir(), key=lambda p: p.name):
            if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() == ".md":
                norm = _normalize_safe_repo_relpath(entry.name)
                if norm:
                    doc_candidates.append(norm)
        docs_dir = resolved / "docs"
        if docs_dir.is_dir() and not docs_dir.is_symlink():
            for entry in sorted(docs_dir.iterdir(), key=lambda p: p.name):
                if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() == ".md":
                    norm = _normalize_safe_repo_relpath(f"docs/{entry.name}")
                    if norm and norm not in doc_candidates:
                        doc_candidates.append(norm)

    doc_set = set(doc_candidates)
    default_always_include: list[str] = []
    for preferred in ("docs/contracts.md", "docs/architecture.md", "ARCHITECTURE.md"):
        if preferred in doc_set:
            default_always_include.append(preferred)
            break

    default_charter_doc: str | None = None
    for charter_candidate in ("AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md"):
        if charter_candidate in doc_set:
            default_charter_doc = charter_candidate
            break

    default_ignore_paths: list[str] = []
    if (resolved / "mkdocs.yml").exists():
        default_ignore_paths.append("site/**")
    if (resolved / "package.json").exists():
        default_ignore_paths.extend(["dist/**", "**/*.snap"])

    suggested_labels: dict[str, list[str]] = {}
    if doc_candidates:
        suggested_labels["docs"] = ["docs/**", "*.md"]
    if (resolved / ".github" / "workflows").is_dir():
        suggested_labels.setdefault("ci", []).append(".github/workflows/**")
    if (resolved / "tests").is_dir():
        suggested_labels["tests"] = ["tests/**"]

    contract_candidates: list[ContractDocSpec] = []
    if "docs/contracts.md" in doc_set:
        if (resolved / "src").is_dir():
            contract_candidates.append(
                ContractDocSpec(path_globs=["src/**"], doc="docs/contracts.md")
            )
        elif (resolved / "bin").is_dir():
            contract_candidates.append(
                ContractDocSpec(path_globs=["bin/**"], doc="docs/contracts.md")
            )

    return {
        "repo_root": str(resolved),
        "doc_candidates": doc_candidates[:25],
        "default_always_include": default_always_include,
        "default_charter_doc": default_charter_doc,
        "default_ignore_paths": default_ignore_paths,
        "suggested_labels": suggested_labels,
        "contract_candidates": contract_candidates,
    }


def parse_harnesses_arg(raw: str | None) -> list[str]:
    """Parse ``--harnesses`` comma-separated values (supports ``all`` / ``none``)."""
    if raw is None:
        return list(SUPPORTED_HARNESSES)
    cleaned = raw.strip().lower()
    if not cleaned:
        raise ValueError("--harnesses cannot be empty (pass 'all', 'none', or comma-separated names)")
    if cleaned == "all":
        return list(SUPPORTED_HARNESSES)
    if cleaned == "none":
        return []
    out: list[str] = []
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        if token not in SUPPORTED_HARNESSES:
            allowed = ", ".join(SUPPORTED_HARNESSES)
            raise ValueError(f"Unsupported harness {token!r}; choose from {allowed}, 'all', or 'none'")
        if token not in out:
            out.append(token)
    if not out:
        raise ValueError("--harnesses produced no valid harness selections")
    return out


def parse_contract_doc_arg(raw: str) -> ContractDocSpec:
    """Parse ``GLOB1,GLOB2=DOC`` or ``GLOB1,GLOB2=DOC:MAX_BYTES``."""
    if "=" not in raw:
        raise ValueError(
            f"Expected GLOB[,GLOB...]=DOC[:MAX_BYTES] for --contract-doc, got {raw!r}"
        )
    globs_raw, rhs = raw.split("=", 1)
    globs = [g.strip() for g in globs_raw.split(",") if g.strip()]
    if not globs or any(_has_control_chars(g) for g in globs):
        raise ValueError(f"Expected safe non-empty path glob(s) in --contract-doc {raw!r}")

    doc_raw = rhs.strip()
    max_bytes = MAX_CONTRACT_FILE_BYTES
    if ":" in doc_raw:
        maybe_doc, maybe_bytes = doc_raw.rsplit(":", 1)
        rhs_bytes = maybe_bytes.strip()
        if rhs_bytes.isascii() and rhs_bytes.isdigit():
            doc_raw = maybe_doc.strip()
            max_bytes = int(rhs_bytes)
        else:
            raise ValueError(
                f"Invalid MAX_BYTES suffix in --contract-doc {raw!r}; expected positive integer"
            )

    norm_doc = _normalize_safe_repo_relpath(doc_raw)
    if norm_doc is None:
        raise ValueError(f"Unsafe or invalid repo-relative contract doc path: {doc_raw!r}")
    if max_bytes <= 0:
        raise ValueError(f"Contract doc max_bytes must be positive, got {max_bytes}")
    return ContractDocSpec(path_globs=globs, doc=norm_doc, max_bytes=max_bytes)


def parse_label_arg(raw: str) -> tuple[str, list[str]]:
    """Parse ``LABEL=GLOB1,GLOB2`` rule."""
    if "=" not in raw:
        raise ValueError(f"Expected LABEL=GLOB[,GLOB...] for --label, got {raw!r}")
    label_raw, globs_raw = raw.split("=", 1)
    label = label_raw.strip()
    if not label or len(label) > 50 or _has_control_chars(label):
        raise ValueError(f"Invalid PR label name: {label!r}")
    globs = [g.strip() for g in globs_raw.split(",") if g.strip()]
    if not globs or any(_has_control_chars(g) for g in globs):
        raise ValueError(f"Expected at least one safe path glob for label {label!r}")
    return label, globs


def _validate_init_config(config: InitConfig) -> None:
    if config.scope not in _VALID_SCOPES:
        raise ValueError(f"Invalid scope {config.scope!r}; choose 'repo', 'global', or 'both'")
    for h in config.harnesses:
        if h not in SUPPORTED_HARNESSES:
            raise ValueError(f"Unsupported harness {h!r}")
    if config.scope in {"repo", "both"} and config.repo_root is None:
        raise ValueError("Target --repo directory is required for scope 'repo' or 'both'")
    if config.max_inline_comments < 0 or isinstance(config.max_inline_comments, bool):
        raise ValueError(
            f"max_inline_comments must be a non-negative integer, got {config.max_inline_comments!r}"
        )
    if config.charter_gate_max_subsystems is not None and (
        isinstance(config.charter_gate_max_subsystems, bool)
        or config.charter_gate_max_subsystems <= 0
    ):
        raise ValueError(
            "charter_gate_max_subsystems must be a positive integer when set"
        )
    for tier in config.charter_gate_tiers:
        if tier not in _VALID_CHARTER_TIERS:
            raise ValueError(f"Invalid charter_gate tier {tier!r}")
    for doc in config.always_include:
        if _normalize_safe_repo_relpath(doc) is None:
            raise ValueError(f"Invalid repo-relative path in always_include: {doc!r}")
    if config.charter_doc is not None and _normalize_safe_repo_relpath(config.charter_doc) is None:
        raise ValueError(f"Invalid repo-relative charter_doc path: {config.charter_doc!r}")
    for spec in config.contract_docs:
        if _normalize_safe_repo_relpath(spec.doc) is None:
            raise ValueError(f"Invalid repo-relative contract doc path: {spec.doc!r}")
        if (
            not spec.path_globs
            or any(not g.strip() or _has_control_chars(g) for g in spec.path_globs)
        ):
            raise ValueError(f"Contract doc rule for {spec.doc!r} requires safe non-empty path_globs")
        if isinstance(spec.max_bytes, bool) or not isinstance(spec.max_bytes, int) or spec.max_bytes <= 0:
            raise ValueError(f"Contract doc max_bytes must be a positive integer for {spec.doc!r}")
    for pat in config.ignore_paths:
        if not isinstance(pat, str) or not pat.strip() or _has_control_chars(pat):
            raise ValueError("ignore_paths entries must be safe non-empty strings")
    seen_labels: set[str] = set()
    for label, globs in config.labels.items():
        clean_label = label.strip()
        if not clean_label or len(clean_label) > 50 or _has_control_chars(clean_label):
            raise ValueError(f"Invalid label key: {label!r}")
        if clean_label in seen_labels:
            raise ValueError(f"Duplicate label key after trimming: {clean_label!r}")
        seen_labels.add(clean_label)
        if not globs or any(not g.strip() or _has_control_chars(g) for g in globs):
            raise ValueError(f"Label {label!r} requires at least one safe non-empty glob")


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key: str) -> str:
    stripped = key.strip()
    if re.fullmatch(r"[A-Za-z0-9_-]+", stripped):
        return stripped
    return _toml_str(stripped)


def _toml_str_list(values: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in values) + "]"


def render_policy_toml(config: InitConfig) -> str:
    """Render and self-validate ``.anvil-review.toml`` content from ``config``."""
    _validate_init_config(config)

    always_include = [
        norm
        for raw in config.always_include
        if (norm := _normalize_safe_repo_relpath(raw)) is not None
    ]
    charter_doc = (
        _normalize_safe_repo_relpath(config.charter_doc)
        if config.charter_doc is not None
        else None
    )

    lines: list[str] = [
        "# .anvil-review.toml — read strictly from base_sha, never from PR head.",
        "",
        f"ignore_paths = {_toml_str_list(config.ignore_paths)}",
        f"max_inline_comments = {config.max_inline_comments}",
        "",
        "[tier_thresholds]",
        "light_max_lines = 150",
        "light_max_files = 3",
        "deep_min_lines = 1000",
        "deep_min_files = 15",
    ]

    if always_include or charter_doc is not None:
        lines.extend(["", "[policy_docs]"])
        if always_include:
            lines.append(f"always_include = {_toml_str_list(always_include)}")
        if charter_doc is not None:
            lines.append(f"charter_doc = {_toml_str(charter_doc)}")

    for spec in config.contract_docs:
        norm_doc = _normalize_safe_repo_relpath(spec.doc)
        assert norm_doc is not None
        lines.extend(
            [
                "",
                "[[contract_docs]]",
                f"path_globs = {_toml_str_list(spec.path_globs)}",
                f"doc = {_toml_str(norm_doc)}",
                f"max_bytes = {spec.max_bytes}",
            ]
        )

    lines.extend(
        [
            "",
            "[charter_gate]",
            f"enabled = {'true' if config.charter_gate_enabled else 'false'}",
            f"tiers = {_toml_str_list(config.charter_gate_tiers or ['deep'])}",
        ]
    )
    if config.charter_gate_max_subsystems is not None:
        lines.append(f"max_subsystems = {config.charter_gate_max_subsystems}")

    if config.labels:
        lines.extend(["", "[labels]"])
        for label, globs in config.labels.items():
            lines.append(f"{_toml_key(label)} = {_toml_str_list(globs)}")

    toml_text = "\n".join(lines) + "\n"
    raw_bytes = toml_text.encode("utf-8")
    tomllib.loads(toml_text)
    parse_warnings: list[str] = []
    _parse_policy_toml(raw_bytes, parse_warnings)
    if parse_warnings:
        raise ValueError(
            "Generated .anvil-review.toml failed policy self-validation: "
            + "; ".join(parse_warnings)
        )
    return toml_text


def _classify_write_status(target_path: Path, desired_content: str) -> str:
    if target_path.is_symlink():
        # Never treat a symlink as unchanged or follow it; replace only when force=True.
        return "overwrite"
    if target_path.exists() and target_path.is_dir():
        raise ValueError(f"Target path is an existing directory: {target_path}")
    if not target_path.exists():
        return "create"
    try:
        existing = target_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return "overwrite"
    return "unchanged" if existing == desired_content else "overwrite"


def _add_planned_write(
    plan: list[PlannedWrite],
    seen_paths: set[str],
    *,
    anchor_root: Path | None = None,
    target_path: Path,
    kind: str,
    description: str,
    content: str,
) -> None:
    if anchor_root is not None:
        _assert_no_symlink_ancestors(anchor_root, target_path)
    abs_key = os.path.abspath(os.fspath(target_path))
    if abs_key in seen_paths:
        return
    seen_paths.add(abs_key)
    status = _classify_write_status(target_path, content)
    plan.append(
        PlannedWrite(
            target_path=target_path,
            kind=kind,
            description=description,
            status=status,
            content=content,
        )
    )


def build_init_plan(
    config: InitConfig,
    *,
    home_dir: Path | None = None,
    hermes_home: Path | None = None,
) -> list[PlannedWrite]:
    """Build deterministic list of file writes for repo and/or global scopes."""
    _validate_init_config(config)

    skill_review = load_packaged_template("skills/anvil-review/SKILL.md")
    skill_compare = load_packaged_template("skills/anvil-review-model-comparison/SKILL.md")
    claude_agent = load_packaged_template("agents/claude-anvil-reviewer.md")
    codex_agent = load_packaged_template("agents/codex-anvil-reviewer.toml")

    plan: list[PlannedWrite] = []
    seen_paths: set[str] = set()

    if config.scope in {"repo", "both"}:
        assert config.repo_root is not None
        repo_root = config.repo_root.resolve()
        policy_toml = render_policy_toml(config)
        _add_planned_write(
            plan,
            seen_paths,
            anchor_root=repo_root,
            target_path=repo_root / CONFIG_FILENAME,
            kind="policy",
            description="Trusted base repository policy (.anvil-review.toml)",
            content=policy_toml,
        )

        if config.harnesses:
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=repo_root,
                target_path=repo_root / ".agents" / "skills" / "anvil-review" / "SKILL.md",
                kind="repo_skill",
                description="Shared repo skill (Antigravity, Codex, Pi, Hermes)",
                content=skill_review,
            )

        if "claude" in config.harnesses:
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=repo_root,
                target_path=repo_root / ".claude" / "skills" / "anvil-review" / "SKILL.md",
                kind="repo_skill",
                description="Claude Code skill pointer to .agents/skills/anvil-review/SKILL.md",
                content=CLAUDE_PARITY_STUB_CONTENT,
            )
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=repo_root,
                target_path=repo_root / ".claude" / "agents" / "anvil-reviewer.md",
                kind="repo_agent",
                description="Claude Code read-only anvil-reviewer subagent",
                content=claude_agent,
            )

        if "codex" in config.harnesses:
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=repo_root,
                target_path=repo_root / ".codex" / "agents" / "anvil-reviewer.toml",
                kind="repo_agent",
                description="Codex read-only anvil-reviewer agent definition",
                content=codex_agent,
            )

    if config.scope in {"global", "both"}:
        base_home = home_dir.expanduser().resolve() if home_dir is not None else Path.home()
        resolved_hermes = resolve_hermes_home(home_dir=base_home, hermes_home=hermes_home)

        skill_targets: list[tuple[str, Path, Path]] = []
        if "agy" in config.harnesses:
            skill_targets.append(
                ("Antigravity global skill", base_home, base_home / ".agents" / "skills")
            )
        if "claude" in config.harnesses:
            skill_targets.append(
                ("Claude Code global skill", base_home, base_home / ".claude" / "skills")
            )
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=base_home,
                target_path=base_home / ".claude" / "agents" / "anvil-reviewer.md",
                kind="global_agent",
                description="Claude Code global read-only anvil-reviewer subagent",
                content=claude_agent,
            )
        if "codex" in config.harnesses:
            skill_targets.append(
                ("Codex global skill", base_home, base_home / ".codex" / "skills")
            )
        if "pi" in config.harnesses:
            skill_targets.append(
                ("Pi global skill", base_home, base_home / ".pi" / "agent" / "skills")
            )
        if "hermes" in config.harnesses:
            skill_targets.append(
                ("Hermes global skill", resolved_hermes, resolved_hermes / "skills")
            )
            if config.include_hermes_profiles:
                for prof_dir in _discover_hermes_profile_skill_dirs(resolved_hermes):
                    prof_name = prof_dir.parent.name
                    skill_targets.append(
                        (f"Hermes profile '{prof_name}' skill", resolved_hermes, prof_dir)
                    )

        for label, root_anchor, skills_root in skill_targets:
            _add_planned_write(
                plan,
                seen_paths,
                anchor_root=root_anchor,
                target_path=skills_root / "anvil-review" / "SKILL.md",
                kind="global_skill",
                description=f"{label}: anvil-review",
                content=skill_review,
            )
            if config.include_comparison_skill:
                _add_planned_write(
                    plan,
                    seen_paths,
                    anchor_root=root_anchor,
                    target_path=skills_root / "anvil-review-model-comparison" / "SKILL.md",
                    kind="global_skill",
                    description=f"{label}: anvil-review-model-comparison",
                    content=skill_compare,
                )

    return plan


def _atomic_write_text(target_path: Path, content: str) -> None:
    parent = target_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=parent,
            prefix=f".{target_path.name}.tmp.",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if target_path.is_symlink():
            # Replace only the link slot, never mutating the symlink's target file.
            os.unlink(target_path)
        os.replace(tmp_path, target_path)
        tmp_path = None
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_next_steps(config: InitConfig) -> list[str]:
    """Generate concise post-init activation steps for the chosen scope/harnesses."""
    steps: list[str] = []
    if config.scope in {"repo", "both"} and config.repo_root is not None:
        steps.append(
            "Commit `.anvil-review.toml` and generated repo skill/agent files to your base branch "
            "so reviews load policy strictly from `base_sha`."
        )
        steps.append("Verify local CLI detection: `anvil-review harnesses`.")
    cli_harnesses = [h for h in config.harnesses if h in {"claude", "codex", "agy", "pi"}]
    if cli_harnesses:
        first = cli_harnesses[0]
        steps.append(
            f"Run a direct CLI review: `anvil-review run --repo . --base origin/main --head HEAD "
            f"--harness {first} --model <model-id> --out ../anvil-case`"
        )
    if config.harnesses:
        steps.append(
            "Run an in-session review (Claude Code, Codex, Antigravity, Pi, or Hermes): "
            "ask your session to review this branch with the `anvil-review` skill (`--harness host`)."
        )
    if not steps:
        steps.append("Run `anvil-review harnesses` to verify available local CLIs.")
    return steps


def apply_init_plan(
    plan: list[PlannedWrite],
    *,
    config: InitConfig,
    dry_run: bool = False,
    force: bool = False,
) -> InitResult:
    """Apply ``plan`` atomically (or preview on ``dry_run``) without silent overwrites."""
    written: list[str] = []
    unchanged: list[str] = []
    skipped: list[str] = []
    warnings: list[str] = []
    policy_toml: str | None = None

    for item in plan:
        if item.kind == "policy":
            policy_toml = item.content
        if item.status == "unchanged":
            unchanged.append(str(item.target_path))
            continue
        if item.status == "overwrite" and not force:
            skipped.append(str(item.target_path))
            if not dry_run:
                warnings.append(
                    f"Skipped existing differing file without --force: {item.target_path}"
                )
            continue
        if dry_run:
            written.append(str(item.target_path))
            continue
        _atomic_write_text(item.target_path, item.content)
        written.append(str(item.target_path))

    if dry_run and skipped:
        warnings.append(
            f"{len(skipped)} existing file(s) differ and would be skipped unless --force is passed"
        )

    return InitResult(
        ok=True,
        scope=config.scope,
        harnesses=list(config.harnesses),
        repo_root=str(config.repo_root.resolve()) if config.repo_root is not None else None,
        dry_run=dry_run,
        force=force,
        written=written,
        unchanged=unchanged,
        skipped=skipped,
        planned=[item.to_summary_dict() for item in plan],
        policy_toml=policy_toml,
        warnings=warnings,
        next_steps=build_next_steps(config),
    )


class _TuiWriter:
    """Minimal ANSI-styled writer for the stdlib TUI."""

    def __init__(self, stream: TextIO, *, color: bool) -> None:
        self.stream = stream
        self.color = color

    def style(self, text: str, code: str) -> str:
        if not self.color:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def write(self, text: str = "") -> None:
        self.stream.write(text + "\n")
        self.stream.flush()

    def banner(self, title: str, subtitle: str) -> None:
        rule = "=" * 68
        self.write("")
        self.write(self.style(rule, "36"))
        self.write(self.style(f"  {title}", "1;97"))
        self.write(self.style(f"  {subtitle}", "37"))
        self.write(self.style(rule, "36"))

    def step(self, num: int, total: int, title: str) -> None:
        self.write("")
        self.write(self.style(f"[Step {num}/{total}] {title}", "1;36"))
        self.write(self.style("-" * 68, "90"))


def _prompt_line(
    stdin: TextIO,
    writer: _TuiWriter,
    prompt: str,
    *,
    default: str | None = None,
) -> str:
    suffix = f" [{default}]" if default is not None and default != "" else ""
    writer.stream.write(f"{prompt}{suffix}: ")
    writer.stream.flush()
    raw = stdin.readline()
    if raw == "":
        raise EOFError("End of input while reading prompt")
    value = raw.rstrip("\r\n").strip()
    if not value and default is not None:
        return default
    return value


def _prompt_yes_no(
    stdin: TextIO,
    writer: _TuiWriter,
    prompt: str,
    *,
    default: bool,
) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        ans = _prompt_line(stdin, writer, f"{prompt} ({hint})").lower()
        if not ans:
            return default
        if ans in {"y", "yes"}:
            return True
        if ans in {"n", "no"}:
            return False
        writer.write(writer.style("Enter 'y' or 'n'.", "33"))


def _parse_number_selection(
    raw: str,
    options: Sequence[str],
    *,
    allow_empty: bool = False,
) -> list[str]:
    cleaned = raw.strip().lower()
    if not cleaned:
        return [] if allow_empty else list(options)
    if cleaned == "none" and allow_empty:
        return []
    if cleaned == "all":
        return list(options)

    selected: list[str] = []
    option_map = {opt.lower(): opt for opt in options}
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        if token.isdigit():
            idx = int(token)
            if idx < 1 or idx > len(options):
                raise ValueError(f"Selection {idx} out of range (1..{len(options)})")
            item = options[idx - 1]
        elif token in option_map:
            item = option_map[token]
        else:
            raise ValueError(f"Unrecognized selection {token!r}")
        if item not in selected:
            selected.append(item)
    return selected


def _prompt_csv_items(
    stdin: TextIO,
    writer: _TuiWriter,
    prompt: str,
    *,
    default_items: Sequence[str],
) -> list[str]:
    default_str = ", ".join(default_items) if default_items else "none"
    raw = _prompt_line(stdin, writer, prompt, default=default_str)
    if not raw or raw.strip().lower() == "none":
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def run_interactive_init(
    *,
    repo: str | Path = ".",
    default_scope: str | None = None,
    default_harnesses: Sequence[str] | None = None,
    default_max_inline_comments: int = _DEFAULT_MAX_INLINE_COMMENTS,
    default_include_comparison_skill: bool = True,
    default_include_hermes_profiles: bool = True,
    home_dir: Path | None = None,
    hermes_home: Path | None = None,
    dry_run: bool = False,
    force: bool = False,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    use_color: bool | None = None,
) -> InitResult:
    """Run the 6-step interactive Text UI installer and apply/preview changes."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    color_enabled = (
        use_color
        if use_color is not None
        else (
            hasattr(out_stream, "isatty")
            and out_stream.isatty()
            and not os.environ.get("NO_COLOR")
        )
    )
    writer = _TuiWriter(out_stream, color=color_enabled)

    writer.banner(
        "Anvil Review Setup Wizard (`anvil-review init`)",
        "Configure harness skills, read-only reviewer agents, and `.anvil-review.toml`.",
    )

    total_steps = 6

    # Step 1: Scope & target repo
    writer.step(1, total_steps, "Deployment Scope & Target Repository")
    writer.write("  1. both   — Install global harness skills AND repo files/policy")
    writer.write("  2. repo   — Install repo `.anvil-review.toml` + repo skills/agents only")
    writer.write("  3. global — Install global harness skills/agents in home dirs only")

    scope_choices = ("both", "repo", "global")
    scope_default = default_scope if default_scope in _VALID_SCOPES else "both"
    while True:
        raw_scope = _prompt_line(
            in_stream,
            writer,
            "Choose scope (1/2/3 or name)",
            default=scope_default,
        ).lower()
        if raw_scope in {"1", "both"}:
            scope = "both"
            break
        if raw_scope in {"2", "repo"}:
            scope = "repo"
            break
        if raw_scope in {"3", "global"}:
            scope = "global"
            break
        writer.write(writer.style("Choose 1 ('both'), 2 ('repo'), or 3 ('global').", "33"))

    repo_root: Path | None = None
    if scope in {"repo", "both"}:
        start_repo = Path(repo).expanduser()
        detected_git = detect_git_root(start_repo) or start_repo.resolve()
        while True:
            raw_repo = _prompt_line(
                in_stream,
                writer,
                "Target Git repository path",
                default=str(detected_git),
            )
            candidate_path = Path(raw_repo).expanduser().resolve()
            if candidate_path.is_dir():
                repo_root = candidate_path
                break
            writer.write(writer.style(f"Directory does not exist: {candidate_path}", "33"))

    # Step 2: Harness selection
    writer.step(2, total_steps, "Select Harnesses to Deploy")
    detected_map = detect_available_harnesses(home_dir=home_dir, hermes_home=hermes_home)
    for idx, name in enumerate(SUPPORTED_HARNESSES, start=1):
        info = detected_map[name]
        status_tag = (
            writer.style("[detected]", "32")
            if info["detected"]
            else writer.style("[not found]", "90")
        )
        writer.write(f"  {idx}. {name:<7s} {status_tag} — {HARNESS_LABELS[name]}")

    detected_defaults = [h for h in SUPPORTED_HARNESSES if detected_map[h]["detected"]]
    initial_harnesses = (
        list(default_harnesses)
        if default_harnesses is not None
        else (detected_defaults or list(SUPPORTED_HARNESSES))
    )
    default_h_str = ",".join(initial_harnesses) if initial_harnesses else "none"
    while True:
        raw_harnesses = _prompt_line(
            in_stream,
            writer,
            "Harnesses (comma-separated numbers/names, 'all', or 'none')",
            default=default_h_str,
        )
        try:
            harnesses = _parse_number_selection(
                raw_harnesses,
                SUPPORTED_HARNESSES,
                allow_empty=True,
            )
            break
        except ValueError as exc:
            writer.write(writer.style(str(exc), "33"))

    include_comparison_skill = default_include_comparison_skill
    include_hermes_profiles = default_include_hermes_profiles
    if scope in {"global", "both"} and harnesses:
        include_comparison_skill = _prompt_yes_no(
            in_stream,
            writer,
            "Include `anvil-review-model-comparison` skill alongside `anvil-review`",
            default=default_include_comparison_skill,
        )
        if "hermes" in harnesses:
            hermes_profiles = detected_map["hermes"].get("profile_skill_dirs") or []
            if hermes_profiles:
                include_hermes_profiles = _prompt_yes_no(
                    in_stream,
                    writer,
                    f"Install into {len(hermes_profiles)} detected Hermes profile(s) too",
                    default=default_include_hermes_profiles,
                )

    always_include: list[str] = []
    charter_doc: str | None = None
    contract_docs: list[ContractDocSpec] = []
    ignore_paths: list[str] = []
    max_inline_comments = default_max_inline_comments
    charter_gate_enabled = False
    charter_gate_tiers = ["deep"]
    charter_gate_max_subsystems: int | None = None
    labels: dict[str, list[str]] = {}

    if scope in {"repo", "both"} and repo_root is not None:
        candidates = detect_repo_candidates(repo_root)

        # Step 3: Policy docs & scoped contracts
        writer.step(3, total_steps, "Target Docs & Contract Specs")
        doc_candidates: list[str] = list(candidates["doc_candidates"])
        if doc_candidates:
            writer.write("Detected Markdown files in repository:")
            for idx, doc_path in enumerate(doc_candidates[:12], start=1):
                writer.write(f"  {idx}. {doc_path}")
        else:
            writer.write("No root or docs/*.md files detected; enter repo-relative paths or 'none'.")

        while True:
            try:
                raw_always = _prompt_csv_items(
                    in_stream,
                    writer,
                    "Always-include contract/policy docs (comma-separated paths, or 'none')",
                    default_items=candidates["default_always_include"],
                )
                for p in raw_always:
                    if _normalize_safe_repo_relpath(p) is None:
                        raise ValueError(f"Unsafe or invalid repo-relative path: {p!r}")
                always_include = raw_always
                break
            except ValueError as exc:
                writer.write(writer.style(str(exc), "33"))

        while True:
            default_ch = candidates["default_charter_doc"] or "none"
            raw_charter = _prompt_line(
                in_stream,
                writer,
                "Charter doc path (or 'none')",
                default=default_ch,
            )
            if raw_charter.lower() == "none":
                charter_doc = None
                break
            norm_ch = _normalize_safe_repo_relpath(raw_charter)
            if norm_ch is not None:
                charter_doc = norm_ch
                break
            writer.write(writer.style(f"Invalid repo-relative path: {raw_charter!r}", "33"))

        suggested_contracts: list[ContractDocSpec] = list(candidates["contract_candidates"])
        if suggested_contracts:
            sugg = suggested_contracts[0]
            writer.write(
                f"Suggested [[contract_docs]] mapping: {', '.join(sugg.path_globs)} -> {sugg.doc}"
            )
            if _prompt_yes_no(in_stream, writer, "Add this contract doc rule", default=True):
                contract_docs.append(sugg)
        while _prompt_yes_no(
            in_stream,
            writer,
            "Add a custom [[contract_docs]] path-glob -> doc mapping",
            default=False,
        ):
            raw_spec = _prompt_line(
                in_stream,
                writer,
                "Enter GLOB1,GLOB2=DOC (e.g. src/auth/**=docs/contracts.md)",
            )
            try:
                contract_docs.append(parse_contract_doc_arg(raw_spec))
            except ValueError as exc:
                writer.write(writer.style(str(exc), "33"))

        # Step 4: Ignore paths, inline budget, Charter Gate
        writer.step(4, total_steps, "Ignore Paths, Inline Budget & Charter Gate")
        while True:
            ignore_paths = _prompt_csv_items(
                in_stream,
                writer,
                "Paths to skip in auto reviews (comma-separated globs, or 'none')",
                default_items=candidates["default_ignore_paths"],
            )
            if not any(_has_control_chars(p) for p in ignore_paths):
                break
            writer.write(writer.style("Ignore globs cannot contain control characters.", "33"))
        while True:
            raw_cap = _prompt_line(
                in_stream,
                writer,
                "Max inline PR comments per round",
                default=str(default_max_inline_comments),
            )
            if raw_cap.isascii() and raw_cap.isdigit():
                max_inline_comments = int(raw_cap)
                break
            writer.write(writer.style("Enter a non-negative integer.", "33"))

        charter_gate_enabled = _prompt_yes_no(
            in_stream,
            writer,
            "Enable opt-in Stage 0.5 Charter & Scope early-stop gate",
            default=False,
        )
        if charter_gate_enabled:
            while True:
                raw_tiers = _prompt_line(
                    in_stream,
                    writer,
                    "Charter Gate tiers (subset of light,standard,deep)",
                    default="deep",
                )
                tiers = [t.strip().lower() for t in raw_tiers.split(",") if t.strip()]
                if tiers and all(t in _VALID_CHARTER_TIERS for t in tiers):
                    charter_gate_tiers = tiers
                    break
                writer.write(writer.style("Use light, standard, and/or deep.", "33"))
            while True:
                raw_sub = _prompt_line(
                    in_stream,
                    writer,
                    "Charter Gate max_subsystems threshold (positive int, or 'none')",
                    default="5",
                )
                if raw_sub.lower() == "none":
                    charter_gate_max_subsystems = None
                    break
                if raw_sub.isascii() and raw_sub.isdigit() and int(raw_sub) > 0:
                    charter_gate_max_subsystems = int(raw_sub)
                    break
                writer.write(writer.style("Enter a positive integer or 'none'.", "33"))

        # Step 5: Labels taxonomy
        writer.step(5, total_steps, "PR Label Taxonomy (`[labels]`)")
        suggested_labels: dict[str, list[str]] = dict(candidates["suggested_labels"])
        if suggested_labels:
            preview = ", ".join(f"{k}={','.join(v)}" for k, v in suggested_labels.items())
            writer.write(f"Suggested labels: {preview}")
            if _prompt_yes_no(in_stream, writer, "Include suggested [labels] rules", default=True):
                labels.update(suggested_labels)
        else:
            writer.write("Define PR labels mapped to file globs (applied by `anvil-review serve`).")

        while _prompt_yes_no(
            in_stream,
            writer,
            "Add or override a `[labels]` rule (LABEL=GLOB1,GLOB2)",
            default=False,
        ):
            raw_lbl = _prompt_line(in_stream, writer, "Label rule (e.g. security=src/auth/**)")
            try:
                lbl_name, lbl_globs = parse_label_arg(raw_lbl)
                labels[lbl_name] = lbl_globs
            except ValueError as exc:
                writer.write(writer.style(str(exc), "33"))
    else:
        writer.step(3, total_steps, "Target Docs & Contract Specs (skipped for global scope)")
        writer.step(4, total_steps, "Ignore Paths & Charter Gate (skipped for global scope)")
        writer.step(5, total_steps, "PR Label Taxonomy (skipped for global scope)")

    config = InitConfig(
        repo_root=repo_root,
        scope=scope,
        harnesses=harnesses,
        always_include=always_include,
        charter_doc=charter_doc,
        contract_docs=contract_docs,
        ignore_paths=ignore_paths,
        max_inline_comments=max_inline_comments,
        charter_gate_enabled=charter_gate_enabled,
        charter_gate_tiers=charter_gate_tiers,
        charter_gate_max_subsystems=charter_gate_max_subsystems,
        labels=labels,
        include_comparison_skill=include_comparison_skill,
        include_hermes_profiles=include_hermes_profiles,
    )

    plan = build_init_plan(config, home_dir=home_dir, hermes_home=hermes_home)

    # Step 6: Preview & confirm
    writer.step(6, total_steps, "Review Plan & Apply")
    overwrites = [p for p in plan if p.status == "overwrite"]
    for item in plan:
        badge = item.status.upper()
        if item.status == "create":
            badge = writer.style("CREATE   ", "32")
        elif item.status == "unchanged":
            badge = writer.style("UNCHANGED", "90")
        else:
            badge = writer.style("OVERWRITE", "33")
        writer.write(f"  [{badge}] {item.target_path}")
        writer.write(f"             {item.description}")

    policy_preview = next((p.content for p in plan if p.kind == "policy"), None)
    if policy_preview:
        writer.write("")
        writer.write(writer.style("Generated .anvil-review.toml preview:", "1;36"))
        for line in policy_preview.rstrip().splitlines():
            writer.write(f"  {line}")

    if dry_run:
        writer.write("")
        writer.write(writer.style("Dry-run active: no files will be written.", "36"))
        return apply_init_plan(plan, config=config, dry_run=True, force=force)

    effective_force = force
    if overwrites and not effective_force:
        effective_force = _prompt_yes_no(
            in_stream,
            writer,
            f"Overwrite {len(overwrites)} existing differing file(s)",
            default=False,
        )

    if not _prompt_yes_no(in_stream, writer, "Write planned configuration now", default=True):
        writer.write("Cancelled without writing files.")
        return InitResult(
            ok=True,
            scope=config.scope,
            harnesses=list(config.harnesses),
            repo_root=str(config.repo_root.resolve()) if config.repo_root is not None else None,
            dry_run=True,
            force=effective_force,
            written=[],
            unchanged=[str(p.target_path) for p in plan if p.status == "unchanged"],
            skipped=[str(p.target_path) for p in plan if p.status != "unchanged"],
            planned=[p.to_summary_dict() for p in plan],
            policy_toml=next((p.content for p in plan if p.kind == "policy"), None),
            warnings=["Cancelled at confirmation step; no files written"],
            next_steps=build_next_steps(config),
        )

    result = apply_init_plan(plan, config=config, dry_run=False, force=effective_force)
    _print_human_summary(result, writer=writer)
    return result


def _print_human_summary(result: InitResult, *, writer: _TuiWriter) -> None:
    writer.write("")
    action_word = "Dry-run preview" if result.dry_run else "Setup complete"
    writer.write(writer.style(f"{action_word}:", "1;32"))
    writer.write(
        f"  Written: {len(result.written)} | "
        f"Unchanged: {len(result.unchanged)} | "
        f"Skipped: {len(result.skipped)}"
    )
    if result.warnings:
        writer.write("")
        writer.write(writer.style("Warnings:", "33"))
        for warn in result.warnings:
            writer.write(f"  - {warn}")
    if result.next_steps:
        writer.write("")
        writer.write(writer.style("Next steps:", "1;36"))
        for idx, step in enumerate(result.next_steps, start=1):
            writer.write(f"  {idx}. {step}")


def format_init_result_text(result: InitResult) -> str:
    """Render concise human-readable text output for non-interactive runs."""
    lines: list[str] = []
    heading = "Anvil Review init (dry-run)" if result.dry_run else "Anvil Review init complete"
    lines.append(heading)
    lines.append(f"Scope: {result.scope} | Harnesses: {', '.join(result.harnesses) or 'none'}")
    if result.repo_root:
        lines.append(f"Repo: {result.repo_root}")
    for entry in result.planned:
        lines.append(f"  [{entry['status'].upper():9s}] {entry['path']}")
    if result.warnings:
        lines.append("Warnings:")
        for w in result.warnings:
            lines.append(f"  - {w}")
    if result.next_steps:
        lines.append("Next steps:")
        for idx, step in enumerate(result.next_steps, start=1):
            lines.append(f"  {idx}. {step}")
    return "\n".join(lines)
