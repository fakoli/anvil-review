"""Zero-LLM harness, MCP cold-start, and review-config preflight doctor."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path, PurePath
import queue
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any

from .harnesses import build_sanitized_env, get_harness, probe_harnesses
from .models import SCHEMA_VERSION
from .policy import RepoPolicy, load_repo_policy
from .pricing import (
    is_generic_pricing_match,
    is_local_model,
    resolve_model_pricing_match,
)
from .redact import redact_data, redact_text
from .user_config import (
    UserReviewDefaults,
    load_user_review_defaults,
    resolve_merged_defaults_for_tier,
    resolve_user_config_path,
)


_MAX_MCP_STDOUT_LINES = 256
_MAX_MCP_LINE_CHARS = 4_194_304
_BROWSER_MCP_TOKENS: frozenset[str] = frozenset(
    {"chrome", "devtools", "playwright", "puppeteer", "browser"}
)
_REMOTE_FETCH_RUNNERS: frozenset[str] = frozenset({"npx", "bunx", "uvx"})


def _validate_mcp_timeout(timeout_s: float) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError(f"mcp_timeout_s must be a positive number, got {timeout_s!r}")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0 or val > 60.0:
        raise ValueError(
            f"mcp_timeout_s must be in (0, 60], got {timeout_s!r}"
        )
    return val


def _validate_canary_timeout(timeout_s: int) -> int:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 1 or timeout_s > 600:
        raise ValueError(
            f"canary_timeout_s must be an integer in [1, 600], got {timeout_s!r}"
        )
    return timeout_s


def _infer_vendor_family(harness: str | None, model: str | None) -> str:
    norm_h = (harness or "").strip().lower()
    norm_m = (model or "").strip().lower()
    if norm_h == "mock" or norm_m == "mock":
        return "mock"
    short = norm_m.split("/", 1)[-1] if "/" in norm_m else norm_m
    if "deepseek" in norm_m or "dsv4" in norm_m:
        return "deepseek"
    if "qwen" in norm_m:
        return "qwen"
    if "glm" in norm_m:
        return "glm"
    if any(tok in short for tok in ("gemini", "helium", "hydrogen", "neon", "carbon")):
        return "google"
    if any(tok in short for tok in ("gpt-", "o3", "o4", "codex", "astra", "terra", "sol", "luna", "reserve")):
        return "openai"
    if any(tok in short for tok in ("claude", "opus", "sonnet", "haiku")):
        return "anthropic"
    if is_local_model(model, harness=harness):
        return "local"
    if norm_h == "agy":
        return "google"
    if norm_h == "codex":
        return "openai"
    if norm_h == "claude":
        return "anthropic"
    return "unknown"


def _command_basename(command: str) -> str:
    cleaned = command.strip()
    if not cleaned:
        return ""
    # Handle both POSIX and Windows path separators deterministically.
    norm = cleaned.replace("\\", "/")
    base = PurePath(norm).name.lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base


def _detect_launcher_antipattern(command: str, args: Sequence[str]) -> str | None:
    base = _command_basename(command)
    str_args = [str(a).strip() for a in args]
    has_latest = any("@latest" in a.lower() for a in str_args)
    has_offline = any(a in {"--offline", "--prefer-offline"} for a in str_args)

    if base in _REMOTE_FETCH_RUNNERS:
        if has_latest:
            return (
                f"{base} uses '@latest', triggering cold registry lookups and cache-lock "
                "contention on headless spawns; pre-install a local package entrypoint."
            )
        if not has_offline:
            return (
                f"{base} runs without '--offline' or a pre-installed binary, risking "
                "network/cache stalls on parallel spawns."
            )
    if base == "npm" and any(a in {"exec", "x"} for a in str_args):
        if has_latest or not has_offline:
            return (
                "npm exec runs without a pre-installed binary or '--offline', risking "
                "registry lookups and cache-lock contention."
            )
    if base == "pnpm" and "dlx" in str_args:
        return (
            "pnpm dlx fetches packages dynamically on cold spawns; pre-install a local entrypoint."
        )
    return None


def _is_browser_mcp_name(name: str) -> bool:
    lowered = name.lower()
    return any(tok in lowered for tok in _BROWSER_MCP_TOKENS)


def _discover_agy_mcp_specs(home_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Discover Antigravity global and plugin MCP server specs under ``home_path``."""
    specs: list[dict[str, Any]] = []
    parse_errors: list[str] = []

    candidates: list[tuple[str, Path, Path | None]] = []
    global_cfg = home_path / ".gemini" / "config" / "mcp_config.json"
    if global_cfg.exists():
        candidates.append((".gemini/config/mcp_config.json", global_cfg, None))

    plugins_root = home_path / ".gemini" / "config" / "plugins"
    if plugins_root.is_dir():
        try:
            plugin_dirs = sorted(p for p in plugins_root.iterdir() if p.is_dir())
        except OSError as exc:
            parse_errors.append(f".gemini/config/plugins: {redact_text(str(exc))}")
            plugin_dirs = []
        for pdir in plugin_dirs:
            # Avoid duplicate probing when a plugin carries both mcp_config.json and mcp.json.
            chosen: Path | None = None
            for fname in ("mcp_config.json", "mcp.json"):
                cand = pdir / fname
                if cand.is_file():
                    chosen = cand
                    break
            if chosen is not None:
                rel_label = f".gemini/config/plugins/{pdir.name}/{chosen.name}"
                candidates.append((rel_label, chosen, pdir))

    for source_label, cfg_path, plugin_root in candidates:
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            parse_errors.append(f"{source_label}: {redact_text(str(exc))}")
            continue
        if not isinstance(raw, Mapping):
            parse_errors.append(f"{source_label}: root must be a JSON object")
            continue
        servers = raw.get("mcpServers")
        if servers is None:
            continue
        if not isinstance(servers, Mapping):
            parse_errors.append(f"{source_label}: mcpServers must be an object")
            continue
        for srv_name, srv_cfg in sorted(servers.items()):
            if not isinstance(srv_cfg, Mapping):
                continue
            disabled = bool(srv_cfg.get("disabled", False))
            qualified_name = (
                f"plugin:{plugin_root.name}:{srv_name}"
                if plugin_root is not None and plugin_root.name != str(srv_name)
                else str(srv_name)
            )
            raw_cmd = srv_cfg.get("command")
            raw_url = srv_cfg.get("serverUrl") or srv_cfg.get("url")
            if isinstance(raw_cmd, str) and raw_cmd.strip():
                cmd_str = raw_cmd.strip()
                raw_args = srv_cfg.get("args")
                args_list = (
                    [str(a) for a in raw_args]
                    if isinstance(raw_args, list)
                    else []
                )
                if plugin_root is not None:
                    root_str = str(plugin_root)
                    cmd_str = cmd_str.replace("${PLUGIN_ROOT}", root_str)
                    args_list = [a.replace("${PLUGIN_ROOT}", root_str) for a in args_list]
                raw_cwd = srv_cfg.get("cwd")
                resolved_cwd: Path | None = None
                if isinstance(raw_cwd, str) and raw_cwd.strip():
                    cwd_str = (
                        raw_cwd.strip().replace("${PLUGIN_ROOT}", str(plugin_root))
                        if plugin_root is not None
                        else raw_cwd.strip()
                    )
                    cwd_path = Path(cwd_str)
                    if not cwd_path.is_absolute() and plugin_root is not None:
                        cwd_path = (plugin_root / cwd_path).resolve()
                    resolved_cwd = cwd_path
                elif plugin_root is not None:
                    resolved_cwd = plugin_root

                specs.append(
                    {
                        "name": qualified_name,
                        "source": source_label,
                        "transport": "stdio",
                        "disabled": disabled,
                        "command": cmd_str,
                        "args": args_list,
                        "cwd": resolved_cwd,
                    }
                )
            elif isinstance(raw_url, str) and raw_url.strip():
                specs.append(
                    {
                        "name": qualified_name,
                        "source": source_label,
                        "transport": "http",
                        "disabled": disabled,
                        "command": "",
                        "args": [],
                        "cwd": None,
                    }
                )
    return specs, parse_errors


def _terminate_probe_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                proc.wait(timeout=0.4)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        else:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=2,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _probe_stdio_mcp_server(
    spec: Mapping[str, Any],
    *,
    timeout_s: float,
    env: Mapping[str, str],
) -> dict[str, Any]:
    """Run a bounded headless JSON-RPC ``initialize`` + ``tools/list`` check."""
    command = str(spec.get("command") or "")
    args = [str(a) for a in (spec.get("args") or [])]
    cwd_obj = spec.get("cwd")
    run_cwd = (
        str(cwd_obj)
        if isinstance(cwd_obj, Path) and cwd_obj.is_dir()
        else tempfile.gettempdir()
    )

    exe = command
    if not os.path.isabs(exe):
        resolved_exe = shutil.which(exe, path=env.get("PATH"))
        if resolved_exe:
            exe = resolved_exe

    popen_kwargs: dict[str, Any] = {
        "cwd": run_cwd,
        "env": dict(env),
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen([exe, *args], **popen_kwargs)
    except OSError as exc:
        return {
            "probe_status": "spawn_error",
            "init_ms": None,
            "tools_list_ms": None,
            "tool_count": None,
            "error": redact_text(str(exc))[:200],
        }

    line_queue: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        stream = proc.stdout
        if stream is None:
            line_queue.put(None)
            return
        count = 0
        try:
            while count < _MAX_MCP_STDOUT_LINES:
                line = stream.readline(_MAX_MCP_LINE_CHARS)
                if not line:
                    break
                count += 1
                line_queue.put(line)
        except (OSError, ValueError):
            pass
        finally:
            line_queue.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    init_ms: float | None = None
    tools_ms: float | None = None
    tool_count: int | None = None
    probe_status = "timeout"
    err_detail: str | None = None

    try:
        assert proc.stdin is not None
        init_req = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "anvil-review-doctor", "version": "1.0"},
                    },
                },
                separators=(",", ":"),
            )
            + "\n"
        )
        try:
            proc.stdin.write(init_req)
            proc.stdin.flush()
        except OSError as exc:
            probe_status = "exited"
            err_detail = redact_text(str(exc))[:200]
            return {
                "probe_status": probe_status,
                "init_ms": None,
                "tools_list_ms": None,
                "tool_count": None,
                "error": err_detail,
            }

        deadline = t0 + timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                probe_status = "timeout"
                err_detail = f"timed out after {timeout_s:.2f}s"
                break
            try:
                raw_line = line_queue.get(timeout=remaining)
            except queue.Empty:
                probe_status = "timeout"
                err_detail = f"timed out after {timeout_s:.2f}s"
                break
            if raw_line is None:
                rc = proc.poll()
                probe_status = "exited"
                err_detail = f"closed stdout before completing handshake (rc={rc})"
                break
            stripped = raw_line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, Mapping):
                continue
            msg_id = msg.get("id")
            if msg_id == 1 and init_ms is None:
                if "error" in msg and msg["error"] is not None:
                    probe_status = "rpc_error"
                    err_detail = redact_text(str(msg["error"]))[:200]
                    break
                init_ms = round((time.monotonic() - t0) * 1000.0, 1)
                follow_up = (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/initialized",
                            "params": {},
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                    + json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/list",
                            "params": {},
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                try:
                    proc.stdin.write(follow_up)
                    proc.stdin.flush()
                except OSError as exc:
                    probe_status = "exited"
                    err_detail = redact_text(str(exc))[:200]
                    break
            elif msg_id == 2:
                if "error" in msg and msg["error"] is not None:
                    probe_status = "rpc_error"
                    err_detail = redact_text(str(msg["error"]))[:200]
                    break
                tools_ms = round((time.monotonic() - t0) * 1000.0, 1)
                res_obj = msg.get("result")
                tools_raw = res_obj.get("tools") if isinstance(res_obj, Mapping) else None
                tool_count = len(tools_raw) if isinstance(tools_raw, list) else 0
                probe_status = "ok"
                break
    finally:
        _terminate_probe_process(proc)

    return {
        "probe_status": probe_status,
        "init_ms": init_ms,
        "tools_list_ms": tools_ms,
        "tool_count": tool_count,
        "error": err_detail,
    }


def _clean_role_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _merge_effective_roles(
    user_defaults: UserReviewDefaults,
    repo_defaults: UserReviewDefaults | None,
) -> tuple[dict[str, dict[str, str | None]], dict[str, Any]]:
    merged = resolve_merged_defaults_for_tier(user_defaults, repo_defaults, None)
    roles = {
        "primary": {
            "harness": _clean_role_str(merged.get("harness")),
            "model": _clean_role_str(merged.get("model")),
            "effort": _clean_role_str(merged.get("effort")),
        },
        "fallback": {
            "harness": _clean_role_str(merged.get("fallback_harness")),
            "model": _clean_role_str(merged.get("fallback_model")),
            "effort": _clean_role_str(merged.get("fallback_effort")),
        },
        "adjudicator": {
            "harness": _clean_role_str(merged.get("adjudicator_harness")),
            "model": _clean_role_str(merged.get("adjudicator_model")),
            "effort": _clean_role_str(merged.get("adjudicator_effort")),
        },
        "adjudicator_fallback": {
            "harness": _clean_role_str(merged.get("adjudicator_fallback_harness")),
            "model": _clean_role_str(merged.get("adjudicator_fallback_model")),
            "effort": _clean_role_str(merged.get("adjudicator_fallback_effort")),
        },
    }
    return roles, merged


def run_harness_doctor(
    *,
    home_dir: str | Path | None = None,
    repo_dir: str | Path | None = None,
    base_ref: str = "HEAD",
    no_user_config: bool = False,
    no_repo_config: bool = False,
    mcp_timeout_s: float = 3.0,
    probe_mcp: bool = True,
    canary: bool = False,
    canary_timeout_s: int = 45,
    strict: bool = False,
    harness_snapshot: Mapping[str, Mapping[str, Any]] | None = None,
    mcp_prober: Callable[[Mapping[str, Any], float, Mapping[str, str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Audit CLI harnesses, headless MCP startup latency, and review defaults."""
    validated_mcp_timeout = _validate_mcp_timeout(mcp_timeout_s)
    validated_canary_timeout = _validate_canary_timeout(canary_timeout_s)
    resolved_home = (
        Path(home_dir).expanduser().resolve()
        if home_dir is not None
        else Path.home().resolve()
    )

    checks: list[dict[str, Any]] = []

    def _add_check(check_id: str, name: str, status: str, detail: str) -> None:
        checks.append(
            {
                "id": check_id,
                "name": name,
                "status": status,
                "passed": status != "fail",
                "detail": redact_text(detail),
            }
        )

    # 1. Load operator & optional repository configuration.
    user_defaults = UserReviewDefaults()
    repo_policy: RepoPolicy | None = None
    config_errors: list[str] = []
    config_warnings: list[str] = []

    if not no_user_config:
        cfg_path = (
            resolved_home / ".config" / "anvil-review" / "config.toml"
            if home_dir is not None
            else resolve_user_config_path()
        )
        if cfg_path is not None and cfg_path.exists():
            try:
                user_defaults = load_user_review_defaults(cfg_path)
            except (ValueError, OSError) as exc:
                config_errors.append(f"user config: {exc}")

    if repo_dir is not None and not no_repo_config:
        try:
            repo_policy = load_repo_policy(Path(repo_dir).resolve(), base_ref)
            for w in repo_policy.warnings:
                if w.startswith("policy_config_"):
                    config_warnings.append(f"repo policy ({base_ref}): {w}")
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            detail = str(exc)
            if isinstance(exc, subprocess.CalledProcessError):
                stderr_txt = (
                    exc.stderr.decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or "")
                ).strip()
                if stderr_txt:
                    detail = f"{detail} ({stderr_txt})"
            config_errors.append(f"repo policy ({base_ref}): {detail}")

    if config_errors:
        _add_check("config_load", "Operator and repository config parse", "fail", "; ".join(config_errors))
    elif config_warnings:
        _add_check("config_load", "Operator and repository config parse", "warn", "; ".join(config_warnings))
    else:
        _add_check("config_load", "Operator and repository config parse", "pass", "Configuration loaded cleanly")

    # 2. Probe harnesses and check configured roles.
    raw_harnesses = (
        {str(k): dict(v) for k, v in harness_snapshot.items()}
        if harness_snapshot is not None
        else probe_harnesses()
    )
    disabled_set = {name.lower() for name in user_defaults.disabled_harnesses}
    annotated_harnesses = {
        name: ({**info, "disabled": True} if name.lower() in disabled_set else dict(info))
        for name, info in raw_harnesses.items()
    }

    repo_defaults = repo_policy.defaults if repo_policy is not None else None
    effective_roles, merged_defaults = _merge_effective_roles(user_defaults, repo_defaults)

    role_problems: list[str] = []
    configured_role_count = 0
    for role_name, spec in effective_roles.items():
        h_name = spec.get("harness")
        if not h_name:
            continue
        configured_role_count += 1
        norm_h = h_name.lower()
        if norm_h in disabled_set:
            role_problems.append(f"{role_name} selects disabled harness {h_name!r}")
            continue
        h_info = annotated_harnesses.get(norm_h)
        if h_info is None:
            role_problems.append(f"{role_name} selects unknown harness {h_name!r}")
        elif not h_info.get("available", False):
            role_problems.append(f"{role_name} selects unavailable harness {h_name!r}")

    if role_problems:
        _add_check(
            "configured_harnesses",
            "Configured harnesses are enabled and installed",
            "fail",
            "; ".join(role_problems),
        )
    elif configured_role_count > 0:
        _add_check(
            "configured_harnesses",
            "Configured harnesses are enabled and installed",
            "pass",
            f"Verified {configured_role_count} configured role(s)",
        )
    else:
        avail_live = [
            n
            for n, info in annotated_harnesses.items()
            if n != "mock" and info.get("available") and not info.get("disabled")
        ]
        if avail_live:
            _add_check(
                "configured_harnesses",
                "Configured harnesses are enabled and installed",
                "pass",
                f"Available harnesses: {', '.join(sorted(avail_live))}",
            )
        else:
            _add_check(
                "configured_harnesses",
                "Configured harnesses are enabled and installed",
                "warn",
                "No non-mock CLI harness is currently available",
            )

    # 3. Cross-vendor judge separation & local-primary override drift.
    routing_warnings: list[str] = []
    prim = effective_roles["primary"]
    adj = effective_roles["adjudicator"]
    if prim.get("harness") and adj.get("harness"):
        p_fam = _infer_vendor_family(prim.get("harness"), prim.get("model"))
        a_fam = _infer_vendor_family(adj.get("harness"), adj.get("model"))
        if p_fam not in {"mock", "unknown"} and p_fam == a_fam:
            routing_warnings.append(
                f"primary reviewer ({prim.get('harness')}/{prim.get('model')}) and adjudicator "
                f"({adj.get('harness')}/{adj.get('model')}) share vendor family {p_fam!r}"
            )

    if (
        repo_defaults is not None
        and user_defaults.harness
        and is_local_model(user_defaults.model, harness=user_defaults.harness)
        and repo_defaults.harness
        and not is_local_model(repo_defaults.model, harness=repo_defaults.harness)
        and is_local_model(
            repo_defaults.fallback_model, harness=repo_defaults.fallback_harness
        )
    ):
        routing_warnings.append(
            f"repo policy ({base_ref}) overrides local primary "
            f"({user_defaults.harness}/{user_defaults.model}) onto cloud primary "
            f"({repo_defaults.harness}/{repo_defaults.model}) with local demoted to fallback"
        )

    if routing_warnings:
        _add_check(
            "role_independence_and_routing",
            "Cross-vendor judge separation and primary/fallback routing",
            "warn",
            "; ".join(routing_warnings),
        )
    else:
        _add_check(
            "role_independence_and_routing",
            "Cross-vendor judge separation and primary/fallback routing",
            "pass",
            "Reviewer and adjudicator routing pass independence checks",
        )

    # 4. Pricing table coverage for configured cloud models.
    pricing_warnings: list[str] = []
    for role_name, spec in effective_roles.items():
        h_name = spec.get("harness")
        m_name = spec.get("model")
        if not m_name or (h_name and h_name.lower() == "mock"):
            continue
        needle, rate = resolve_model_pricing_match(m_name, harness=h_name)
        if rate is None:
            pricing_warnings.append(
                f"{role_name} model {m_name!r} has no reference pricing rule for max_cost_usd"
            )
        elif is_generic_pricing_match(m_name, harness=h_name):
            pricing_warnings.append(
                f"{role_name} model {m_name!r} matched generic family fallback {needle!r} "
                "instead of an explicit tier pricing rule"
            )

    if pricing_warnings:
        _add_check(
            "pricing_coverage",
            "Configured models map to explicit pricing rules",
            "warn",
            "; ".join(pricing_warnings),
        )
    else:
        _add_check(
            "pricing_coverage",
            "Configured models map to explicit pricing rules",
            "pass",
            "All configured models resolve to explicit pricing rules",
        )

    # 5. MCP discovery, launcher anti-pattern audit, and headless handshake preflight.
    mcp_rows: list[dict[str, Any]] = []
    agy_disabled = "agy" in disabled_set
    if not agy_disabled:
        mcp_specs, mcp_parse_errors = _discover_agy_mcp_specs(resolved_home)
    else:
        mcp_specs, mcp_parse_errors = [], []

    launcher_warnings: list[str] = list(mcp_parse_errors)
    enabled_stdio_entries: list[tuple[dict[str, Any], dict[str, Any]]] = []
    name_counts: dict[str, int] = {}
    for spec in mcp_specs:
        antipattern = (
            _detect_launcher_antipattern(spec["command"], spec["args"])
            if spec["transport"] == "stdio" and not spec["disabled"]
            else None
        )
        if antipattern:
            launcher_warnings.append(f"{spec['name']} ({spec['source']}): {antipattern}")
        row = {
            "name": spec["name"],
            "source": spec["source"],
            "transport": spec["transport"],
            "disabled": spec["disabled"],
            "command_basename": (
                _command_basename(spec["command"]) if spec["transport"] == "stdio" else ""
            ),
            "launcher_warning": antipattern,
            "probe_status": "skipped",
            "init_ms": None,
            "tools_list_ms": None,
            "tool_count": None,
            "error": None,
        }
        mcp_rows.append(row)
        name_counts[row["name"]] = name_counts.get(row["name"], 0) + 1
        if spec["transport"] == "stdio" and not spec["disabled"]:
            enabled_stdio_entries.append((spec, row))

    if launcher_warnings:
        _add_check(
            "mcp_launcher_hygiene",
            "MCP configs avoid cold remote-registry fetchers",
            "warn",
            "; ".join(launcher_warnings),
        )
    else:
        _add_check(
            "mcp_launcher_hygiene",
            "MCP configs avoid cold remote-registry fetchers",
            "pass",
            f"Audited {len(mcp_rows)} MCP server config(s)",
        )

    if probe_mcp and not agy_disabled and enabled_stdio_entries:
        sanitized_env = build_sanitized_env({"ANVIL_REVIEW_HEADLESS": "1"})
        active_prober = (
            mcp_prober
            if mcp_prober is not None
            else lambda s, t, e: _probe_stdio_mcp_server(s, timeout_s=t, env=e)
        )
        max_workers = min(4, len(enabled_stdio_entries))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            probe_results = list(
                pool.map(
                    lambda entry: active_prober(entry[0], validated_mcp_timeout, sanitized_env),
                    enabled_stdio_entries,
                )
            )
        stalled_servers: list[str] = []
        warn_servers: list[str] = []
        for (_spec, row), res in zip(enabled_stdio_entries, probe_results, strict=True):
            row["probe_status"] = res.get("probe_status", "skipped")
            row["init_ms"] = res.get("init_ms")
            row["tools_list_ms"] = res.get("tools_list_ms")
            row["tool_count"] = res.get("tool_count")
            row["error"] = res.get("error")
            p_status = row["probe_status"]
            row_label = (
                f"{row['name']} ({row['source']})"
                if name_counts.get(row["name"], 0) > 1
                else str(row["name"])
            )
            if p_status == "timeout":
                stalled_servers.append(
                    f"{row_label} ({row['error'] or f'>{validated_mcp_timeout}s'})"
                )
            elif p_status != "ok":
                warn_servers.append(
                    f"{row_label} ({p_status}: {row['error'] or 'unavailable in sanitized env'})"
                )
            elif _is_browser_mcp_name(row["name"]) and (row["tool_count"] or 0) > 0:
                warn_servers.append(
                    f"{row_label} exposes {row['tool_count']} browser tool(s) in headless mode"
                )

        if stalled_servers:
            _add_check(
                "mcp_headless_handshake",
                "Stdio MCP servers complete headless handshake within budget",
                "fail",
                f"Stalled MCP server(s) blocking headless turns: {', '.join(stalled_servers)}",
            )
        elif warn_servers:
            _add_check(
                "mcp_headless_handshake",
                "Stdio MCP servers complete headless handshake within budget",
                "warn",
                "; ".join(warn_servers),
            )
        else:
            max_ms = max(
                (float(r["tools_list_ms"] or 0.0) for r in mcp_rows if r["probe_status"] == "ok"),
                default=0.0,
            )
            _add_check(
                "mcp_headless_handshake",
                "Stdio MCP servers complete headless handshake within budget",
                "pass",
                f"All {len(enabled_stdio_entries)} enabled stdio MCP server(s) responded (max {max_ms:.1f} ms)",
            )
    elif probe_mcp:
        _add_check(
            "mcp_headless_handshake",
            "Stdio MCP servers complete headless handshake within budget",
            "pass",
            "No enabled stdio MCP servers require probing",
        )

    # 6. Opt-in 1-turn live harness canary.
    canary_rows: list[dict[str, Any]] = []
    if canary:
        seen_targets: set[tuple[str, str | None, str | None]] = set()
        canary_failures: list[str] = []
        for role_name in ("primary", "fallback", "adjudicator", "adjudicator_fallback"):
            spec = effective_roles[role_name]
            h_name = spec.get("harness")
            m_name = spec.get("model")
            eff = spec.get("effort")
            if not h_name:
                continue
            norm_h = h_name.lower()
            h_info = annotated_harnesses.get(norm_h) or {}
            if norm_h in disabled_set or not h_info.get("available"):
                continue
            if norm_h != "mock" and not m_name:
                continue
            target_key = (norm_h, m_name, eff)
            if target_key in seen_targets:
                continue
            seen_targets.add(target_key)
            adapter = get_harness(
                norm_h, no_tools=bool(merged_defaults.get("no_tools", False))
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                res = adapter.run(
                    prompt="Reply with the single word OK.",
                    system_prompt="Headless latency canary.",
                    cwd=tmpdir,
                    timeout_s=validated_canary_timeout,
                    model=m_name,
                    effort=eff,
                )
            ok_run = (
                res.exit_code == 0
                and bool(res.stdout.strip())
                and res.duration_s <= validated_canary_timeout
            )
            canary_rows.append(
                {
                    "role": role_name,
                    "harness": norm_h,
                    "model": m_name,
                    "effort": eff,
                    "ok": ok_run,
                    "exit_code": res.exit_code,
                    "duration_s": res.duration_s,
                }
            )
            if not ok_run:
                canary_failures.append(
                    f"{role_name} ({norm_h}/{m_name}) exit={res.exit_code} duration={res.duration_s}s"
                )
        if canary_failures:
            _add_check(
                "live_canary",
                "Live 1-turn harness latency canary",
                "fail",
                "; ".join(canary_failures),
            )
        elif canary_rows:
            max_dur = max(float(r["duration_s"]) for r in canary_rows)
            _add_check(
                "live_canary",
                "Live 1-turn harness latency canary",
                "pass",
                f"Verified {len(canary_rows)} unique role target(s) (max {max_dur:.2f}s <= {validated_canary_timeout}s)",
            )
        else:
            _add_check(
                "live_canary",
                "Live 1-turn harness latency canary",
                "warn",
                "No pinned active role targets configured for canary",
            )

    passed_count = sum(1 for c in checks if c["status"] == "pass")
    warning_count = sum(1 for c in checks if c["status"] == "warn")
    failed_count = sum(1 for c in checks if c["status"] == "fail")
    overall_ok = failed_count == 0 and (not strict or warning_count == 0)

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ok": overall_ok,
        "strict": bool(strict),
        "passed_count": passed_count,
        "warning_count": warning_count,
        "failed_count": failed_count,
        "effective_roles": effective_roles,
        "harnesses": annotated_harnesses,
        "mcp_servers": mcp_rows,
        "checks": checks,
    }
    if canary:
        report["canary"] = canary_rows
    return redact_data(report)


def format_doctor_text(report: Mapping[str, Any]) -> str:
    """Format a ``run_harness_doctor`` report as concise human-readable text."""
    verdict = "PASS" if report.get("ok") else "FAIL"
    lines = [
        f"Harness Doctor: {verdict} "
        f"(passed={report.get('passed_count', 0)}, "
        f"warnings={report.get('warning_count', 0)}, "
        f"failed={report.get('failed_count', 0)})"
    ]
    for chk in report.get("checks") or []:
        if not isinstance(chk, Mapping):
            continue
        badge = str(chk.get("status", "pass")).upper()
        lines.append(f"  [{badge:4s}] {chk.get('id')}: {chk.get('detail')}")
    mcp_servers = report.get("mcp_servers") or []
    text_name_counts: dict[str, int] = {}
    for s in mcp_servers:
        if isinstance(s, Mapping):
            nm = str(s.get("name", ""))
            text_name_counts[nm] = text_name_counts.get(nm, 0) + 1
    probed = [
        s
        for s in mcp_servers
        if isinstance(s, Mapping) and s.get("probe_status") not in {None, "skipped"}
    ]
    if probed:
        lines.append("  MCP Headless Handshake:")
        for srv in probed:
            t_ms = srv.get("tools_list_ms")
            ms_str = f"{t_ms} ms" if t_ms is not None else "n/a"
            tools_str = f"tools={srv.get('tool_count')}" if srv.get("tool_count") is not None else ""
            err_str = f" ({srv.get('error')})" if srv.get("error") else ""
            nm = str(srv.get("name", ""))
            srv_label = (
                f"{nm} ({srv.get('source')})"
                if text_name_counts.get(nm, 0) > 1
                else nm
            )
            lines.append(
                f"    - {srv_label}: {srv.get('probe_status')} "
                f"({ms_str}{', ' + tools_str if tools_str else ''}){err_str}"
            )
    return "\n".join(lines)
