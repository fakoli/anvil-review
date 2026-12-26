"""Direct, ToS-compliant CLI adapters for coding-agent harnesses."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any

from .models import HarnessResult, StageTelemetry
from .pricing import estimate_stage_cost


_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "PI_CODING_AGENT_DIR",
        "PI_OFFLINE",
    }
)


CommandExecutor = Callable[
    [list[str], str | None, Path, int, dict[str, str]],
    tuple[int, str, str] | HarnessResult,
]


class HarnessError(RuntimeError):
    """Raised when an invalid harness or schema input is requested."""


_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_KEY_CONTROL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_CODEX_MODEL_HEADER_RE = re.compile(r"^model:\s+([A-Za-z0-9._:/-]+)\s*$")


def _validate_cli_token(value: str | None, *, field_name: str) -> str | None:
    """Validate and strip an optional CLI token (model or effort) against flag/control injection."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty or whitespace")
    if cleaned.startswith("-"):
        raise ValueError(f"{field_name} must not start with '-': {cleaned!r}")
    if _CONTROL_OR_WS_RE.search(cleaned):
        raise ValueError(
            f"{field_name} must not contain whitespace or control characters: {cleaned!r}"
        )
    return cleaned


def validate_model_name(
    value: str | None, *, field_name: str = "model"
) -> str | None:
    """Validate an optional model identifier string."""
    return _validate_cli_token(value, field_name=field_name)


def validate_effort_name(
    value: str | None, *, field_name: str = "effort"
) -> str | None:
    """Validate an optional reasoning/effort level string."""
    return _validate_cli_token(value, field_name=field_name)


def validate_stage_value_map(
    mapping: Mapping[str, str] | None,
    *,
    field_name: str,
    validator: Callable[[str | None], str | None],
) -> dict[str, str]:
    """Validate a mapping of stage/harness keys to sanitized CLI token values."""
    if mapping is None:
        return {}
    if not isinstance(mapping, Mapping):
        raise ValueError(f"{field_name} must be a mapping")
    cleaned_map: dict[str, str] = {}
    for raw_key, raw_val in mapping.items():
        if not isinstance(raw_key, str):
            raise ValueError(f"{field_name} keys must be strings")
        key = raw_key.strip()
        if not key or _KEY_CONTROL_RE.search(key):
            raise ValueError(f"Invalid key in {field_name}: {raw_key!r}")
        try:
            validated_val = validator(raw_val)
        except ValueError as exc:
            raise ValueError(f"{field_name}[{key!r}]: {exc}") from exc
        if validated_val is None:
            raise ValueError(f"{field_name}[{key!r}] must not be None")
        cleaned_map[key] = validated_val
    return cleaned_map


HOST_HARNESS_RUN_ONLY_ERROR = (
    "host harness is supported only by 'anvil-review run' "
    "and is rejected for this command"
)


def reject_host_harness(
    *harness_names: str | None,
    stage_harnesses: Mapping[str, Any] | None = None,
    harness_models: Mapping[str, Any] | None = None,
    exc_type: type[Exception] = ValueError,
) -> None:
    """Fail closed with ``HOST_HARNESS_RUN_ONLY_ERROR`` if ``host`` is selected."""
    for raw in harness_names:
        if isinstance(raw, str) and raw.strip().lower() == "host":
            raise exc_type(HOST_HARNESS_RUN_ONLY_ERROR)
    if isinstance(stage_harnesses, Mapping):
        for raw in stage_harnesses.values():
            if isinstance(raw, str) and raw.strip().lower() == "host":
                raise exc_type(HOST_HARNESS_RUN_ONLY_ERROR)
    if isinstance(harness_models, Mapping):
        for raw in harness_models.keys():
            if isinstance(raw, str) and raw.strip().lower() == "host":
                raise exc_type(HOST_HARNESS_RUN_ONLY_ERROR)


def _select_primary_model_from_usage(model_usage: Mapping[str, Any]) -> str | None:
    """Select the primary resolved model ID deterministically from a ``modelUsage`` map."""
    candidates: list[tuple[int, str]] = []
    for raw_key, raw_usage in model_usage.items():
        if not isinstance(raw_key, str):
            continue
        model_id = raw_key.strip()
        if not model_id:
            continue
        tokens = 0
        if isinstance(raw_usage, Mapping):
            inp = raw_usage.get("inputTokens", 0)
            out = raw_usage.get("outputTokens", 0)
            if isinstance(inp, (int, float)) and not isinstance(inp, bool):
                tokens += int(inp)
            if isinstance(out, (int, float)) and not isinstance(out, bool):
                tokens += int(out)
        candidates.append((-tokens, model_id))
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][1]


def build_sanitized_env(
    extra_env: Mapping[str, str] | None = None,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a minimal allowlisted subprocess environment free of ambient secrets."""
    source = os.environ if base_env is None else base_env
    sanitized: dict[str, str] = {}
    for key, value in source.items():
        if key in _SAFE_ENV_KEYS or key.startswith("LC_"):
            sanitized[key] = value
    if extra_env:
        for key, value in extra_env.items():
            sanitized[str(key)] = str(value)
    return sanitized


def _normalize_json_schema(json_schema: dict[str, Any] | str | None) -> str | None:
    """Serialize a dict or string JSON schema to a compact non-empty string."""
    if json_schema is None:
        return None
    if isinstance(json_schema, dict):
        return json.dumps(json_schema, sort_keys=True, separators=(",", ":"))
    if isinstance(json_schema, str):
        stripped = json_schema.strip()
        return stripped or None
    raise HarnessError(f"Unsupported json_schema type: {type(json_schema).__name__}")


def _normalize_claude_json_schema(json_schema: dict[str, Any] | str | None) -> str | None:
    """Serialize a schema for ``claude --json-schema`` without a top-level ``$schema`` ref."""
    schema_str = _normalize_json_schema(json_schema)
    if schema_str is None:
        return None
    try:
        parsed = json.loads(schema_str)
    except json.JSONDecodeError:
        return schema_str
    if isinstance(parsed, dict) and "$schema" in parsed:
        sanitized = {k: v for k, v in parsed.items() if k != "$schema"}
        return json.dumps(sanitized, sort_keys=True, separators=(",", ":"))
    if isinstance(parsed, dict):
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    return schema_str


def _format_role_and_prompt(prompt: str, system_prompt: str) -> str:
    """Combine shared prompt context and stage role instructions for stdin transport.

    Places ``prompt`` first so Stage 2 specialists and Stage 3 ``verifier_judge``
    share an identical leading byte prefix (``build_blind_shared_prefix``) across
    prompt/KV-cache boundaries before diverging on per-stage role instructions.
    """
    if system_prompt:
        return f"{prompt}\n\n---\n\n## System Role\n\n{system_prompt}"
    return prompt


def _append_schema_instructions(prompt: str, schema_str: str | None) -> str:
    """Append fenced-JSON output instructions when native schema flags are absent."""
    if not schema_str:
        return prompt
    return (
        f"{prompt}\n\n"
        "Return ONLY a single ```json fenced code block whose JSON object conforms "
        f"to this JSON Schema:\n```json\n{schema_str}\n```"
    )


def _nonneg_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value >= 0 and value.is_integer():
        return int(value)
    return None


def _nonneg_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            val = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        return val if math.isfinite(val) and val >= 0.0 else None
    return None


_CODEX_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "thread.started",
        "turn.started",
        "turn.completed",
        "turn.failed",
        "item.started",
        "item.updated",
        "item.completed",
        "error",
    }
)

_AGY_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "init",
        "session",
        "step_update",
        "tool_use",
        "tool_call",
        "message",
        "result",
        "error",
    }
)


def _extract_ttft_seconds(container: Mapping[str, Any]) -> float | None:
    for key in ("ttft_s",):
        sec = _nonneg_float(container.get(key))
        if sec is not None:
            return round(sec, 3)
    for key in ("ttft_ms", "ttft_stream_ms"):
        ms = _nonneg_float(container.get(key))
        if ms is not None:
            return round(ms / 1000.0, 3)
    return None


def _extract_usage_tokens(usage: Mapping[str, Any]) -> tuple[int | None, int | None, int | None]:
    """Extract normalized (input_tokens, cached_input_tokens, output_tokens) from usage dicts."""
    if (
        "cache_creation_input_tokens" in usage
        or "cache_read_input_tokens" in usage
        or "cacheCreationInputTokens" in usage
        or "cacheReadInputTokens" in usage
    ):
        uncached = _nonneg_int(usage.get("input_tokens"))
        if uncached is None:
            uncached = _nonneg_int(usage.get("inputTokens"))
        created = _nonneg_int(usage.get("cache_creation_input_tokens"))
        if created is None:
            created = _nonneg_int(usage.get("cacheCreationInputTokens"))
        read_cached = _nonneg_int(usage.get("cache_read_input_tokens"))
        if read_cached is None:
            read_cached = _nonneg_int(usage.get("cacheReadInputTokens"))
        out = _nonneg_int(usage.get("output_tokens"))
        if out is None:
            out = _nonneg_int(usage.get("outputTokens"))
        total_in = (
            (uncached or 0) + (created or 0) + (read_cached or 0)
            if any(x is not None for x in (uncached, created, read_cached))
            else None
        )
        return total_in, read_cached, out

    inp = _nonneg_int(usage.get("input_tokens"))
    if inp is None:
        inp = _nonneg_int(usage.get("inputTokens"))
    if inp is None:
        inp = _nonneg_int(usage.get("prompt_tokens"))
    cached = _nonneg_int(usage.get("cached_input_tokens"))
    if cached is None:
        cached = _nonneg_int(usage.get("cachedInputTokens"))
    if cached is None:
        cached = _nonneg_int(usage.get("cache_read_tokens"))
    if cached is None:
        cached = _nonneg_int(usage.get("cacheReadTokens"))
    if cached is None:
        details = usage.get("input_tokens_details")
        if isinstance(details, Mapping):
            cached = _nonneg_int(details.get("cached_tokens"))
    out = _nonneg_int(usage.get("output_tokens"))
    if out is None:
        out = _nonneg_int(usage.get("outputTokens"))
    if out is None:
        out = _nonneg_int(usage.get("completion_tokens"))
    if inp is not None and cached is not None and inp < cached:
        inp = cached
    return inp, cached, out


def _sum_model_usage_tokens(model_usage: Mapping[str, Any]) -> tuple[int | None, int | None, int | None]:
    total_in = 0
    total_cached = 0
    total_out = 0
    saw_in = False
    saw_cached = False
    saw_out = False
    for entry in model_usage.values():
        if not isinstance(entry, Mapping):
            continue
        ei, ec, eo = _extract_usage_tokens(entry)
        if ei is not None:
            total_in += ei
            saw_in = True
        if ec is not None:
            total_cached += ec
            saw_cached = True
        if eo is not None:
            total_out += eo
            saw_out = True
    return (
        total_in if saw_in else None,
        total_cached if saw_cached else None,
        total_out if saw_out else None,
    )


def _iter_json_objects(raw_stdout: str) -> list[dict[str, Any]]:
    text = raw_stdout.strip()
    if not text:
        return []
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return [parsed]
        except json.JSONDecodeError:
            pass
    objs: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            objs.append(parsed)
    return objs


def _extract_reported_cost_usd(mapping: Mapping[str, Any]) -> float | None:
    """Extract a reported non-negative USD cost from a CLI JSON payload, if present."""
    for key in ("total_cost_usd", "cost_usd", "costUSD", "totalCostUsd"):
        val = mapping.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            fval = float(val)
            if math.isfinite(fval) and fval >= 0.0:
                return round(fval, 6)
    cost_obj = mapping.get("cost")
    if isinstance(cost_obj, Mapping):
        for key in ("total", "total_usd", "usd"):
            val = cost_obj.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                fval = float(val)
                if math.isfinite(fval) and fval >= 0.0:
                    return round(fval, 6)
    return None


def _attach_direct_telemetry(result: HarnessResult, *, prompt_chars: int) -> HarnessResult:
    if result.telemetry is None:
        result.telemetry = StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=len(result.stdout or ""),
        )
    if result.telemetry.cost_usd is None:
        cost_usd, cost_source = estimate_stage_cost(
            result.telemetry,
            model=result.resolved_model or result.model,
            harness=result.harness,
        )
        result.telemetry.cost_usd = cost_usd
        result.telemetry.cost_source = cost_source
    return result


class ReviewHarness(ABC):
    """Abstract base adapter for local non-interactive coding-agent CLIs."""

    name: str = ""
    binary: str = ""
    confinement_mode: str = ""

    def __init__(self, *, executor: CommandExecutor | None = None) -> None:
        self._executor = executor

    def available_path(self) -> str | None:
        """Return resolved binary path on PATH, or ``None`` if absent."""
        return shutil.which(self.binary) if self.binary else "builtin"

    @abstractmethod
    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        """Build the subprocess argv for this harness."""

    def _stdin_payload(
        self,
        prompt: str,
        system_prompt: str,
        *,
        json_schema: dict[str, Any] | str | None = None,
    ) -> str | None:
        return _format_role_and_prompt(prompt, system_prompt)

    def _extract_stdout(self, stdout: str) -> str:
        return stdout.strip()

    def _extract_resolved_model(self, stdout: str, stderr: str = "") -> str | None:
        del stdout, stderr
        return None

    def _uses_json_output(self, cmd: Sequence[str]) -> bool:
        for idx, token in enumerate(cmd):
            if token == "--output-format" and idx + 1 < len(cmd):
                return cmd[idx + 1] in {"json", "stream-json"}
        return False

    def _extract_telemetry(
        self,
        raw_stdout: str,
        stderr: str = "",
        *,
        prompt_chars: int = 0,
        output_chars: int = 0,
        json_output: bool = True,
    ) -> StageTelemetry:
        del raw_stdout, stderr, json_output
        return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)

    def _run_timeout(
        self,
        cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        run_env = build_sanitized_env() if env is None else env
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                cwd=str(cwd),
                env=run_env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            out = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            err = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            suffix = f"\n[timed out after {timeout_s}s]"
            return 124, out, f"{err}{suffix}".strip()
        except FileNotFoundError as exc:
            return 127, "", str(exc)

    def _execute_command(
        self,
        cmd: list[str],
        stdin_text: str | None,
        cwd_path: Path,
        timeout_s: int,
        env: dict[str, str],
        executor: CommandExecutor | None,
    ) -> tuple[int, str, str, HarnessResult | None]:
        active_executor = executor if executor is not None else self._executor
        if active_executor is not None:
            result = active_executor(cmd, stdin_text, cwd_path, timeout_s, env)
            if isinstance(result, HarnessResult):
                return result.exit_code, result.stdout, result.stderr, result
            code, stdout, stderr = result
            return code, stdout, stderr, None
        code, stdout, stderr = self._run_timeout(
            cmd, stdin_text, cwd_path, timeout_s, env=env
        )
        return code, stdout, stderr, None

    def _probe_cli_text(
        self, args: list[str], *, path: str | None = None, timeout_s: int = 5
    ) -> str | None:
        executable = path or self.binary
        if not executable:
            return None
        try:
            proc = subprocess.run(
                [executable, *args],
                env=build_sanitized_env(),
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        output = (proc.stdout or proc.stderr or "").strip()
        return output or None

    def _probe_version(self, path: str | None) -> str | None:
        if path is None:
            return None
        text = self._probe_cli_text(["--version"], path=path)
        if not text:
            return None
        return text.splitlines()[0].strip()

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        if path is None:
            return None, False, self.confinement_mode
        return self._probe_version(path), False, self.confinement_mode

    def probe(self) -> dict[str, Any]:
        """Inspect CLI availability, version, schema capability, and confinement."""
        path = self.available_path()
        version, supports_json_schema, confinement_mode = self._probe_capabilities(path)
        return {
            "available": path is not None,
            "binary": self.binary or "(builtin)",
            "path": path,
            "version": version,
            "supports_json_schema": supports_json_schema,
            "confinement_mode": confinement_mode,
        }

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
        executor: CommandExecutor | None = None,
    ) -> HarnessResult:
        """Execute a single-turn read-only invocation and return captured output."""
        started = time.monotonic()
        validated_model = validate_model_name(model)
        validated_effort = validate_effort_name(effort)
        cwd_path = Path(cwd).resolve()
        cmd = self.build_command(
            prompt=prompt,
            system_prompt=system_prompt,
            cwd=cwd_path,
            model=validated_model,
            effort=validated_effort,
            json_schema=json_schema,
        )
        stdin_text = self._stdin_payload(
            prompt, system_prompt, json_schema=json_schema
        )
        prompt_chars = len(stdin_text or "")
        env = build_sanitized_env({"ANVIL_REVIEW_HEADLESS": "1"})
        code, stdout, stderr, direct_result = self._execute_command(
            cmd, stdin_text, cwd_path, timeout_s, env, executor
        )
        if direct_result is not None:
            return _attach_direct_telemetry(direct_result, prompt_chars=prompt_chars)
        extracted_stdout = self._extract_stdout(stdout)
        resolved_model = self._extract_resolved_model(stdout, stderr) or validated_model
        telemetry = self._extract_telemetry(
            stdout,
            stderr,
            prompt_chars=prompt_chars,
            output_chars=len(extracted_stdout),
            json_output=self._uses_json_output(cmd),
        )
        cost_usd, cost_source = estimate_stage_cost(
            telemetry,
            model=resolved_model,
            harness=self.name,
        )
        telemetry.cost_usd = cost_usd
        telemetry.cost_source = cost_source
        return HarnessResult(
            harness=self.name,
            model=validated_model,
            command=cmd,
            exit_code=code,
            stdout=extracted_stdout,
            stderr=stderr.strip(),
            duration_s=round(time.monotonic() - started, 3),
            resolved_model=resolved_model,
            telemetry=telemetry,
        )


class ClaudeHarness(ReviewHarness):
    """Direct Claude Code CLI adapter in read-only plan mode (no ``--bare``)."""

    name = "claude"
    binary = "claude"
    confinement_mode = "setting-sources"

    def __init__(
        self,
        *,
        executor: CommandExecutor | None = None,
        supports_restricted: bool | None = None,
        supports_safe_mode: bool | None = None,
    ) -> None:
        super().__init__(executor=executor)
        self._probe_lock = threading.Lock()
        self._supports_restricted = supports_restricted
        self._supports_safe_mode = supports_safe_mode

    def _detect_confinement_flags(self) -> tuple[bool, bool]:
        with self._probe_lock:
            if (
                self._supports_restricted is not None
                and self._supports_safe_mode is not None
            ):
                return self._supports_restricted, self._supports_safe_mode
            path = self.available_path()
            if path is None:
                return (
                    bool(self._supports_restricted),
                    bool(self._supports_safe_mode),
                )
            help_text = self._probe_cli_text(["--help"], path=path)
            if help_text is None:
                return (
                    bool(self._supports_restricted),
                    bool(self._supports_safe_mode),
                )
            if self._supports_restricted is None:
                self._supports_restricted = "--restricted" in help_text
            if self._supports_safe_mode is None:
                self._supports_safe_mode = "--safe-mode" in help_text
            return self._supports_restricted, self._supports_safe_mode

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        with self._probe_lock:
            if path is None:
                mode = "restricted" if self._supports_restricted else "setting-sources"
                return None, False, mode
            help_text = self._probe_cli_text(["--help"], path=path)
            if help_text is None:
                mode = "restricted" if self._supports_restricted else "setting-sources"
                return self._probe_version(path), False, mode
            if self._supports_restricted is None:
                self._supports_restricted = "--restricted" in help_text
            if self._supports_safe_mode is None:
                self._supports_safe_mode = "--safe-mode" in help_text
            mode = "restricted" if self._supports_restricted else "setting-sources"
            return self._probe_version(path), "--json-schema" in help_text, mode

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        restricted, safe_mode = self._detect_confinement_flags()
        schema_str = _normalize_claude_json_schema(json_schema)
        output_format = "json" if schema_str else "text"
        cmd = [
            self.binary,
            "-p",
            "--output-format",
            output_format,
            "--no-session-persistence",
            "--permission-mode",
            "plan",
            "--tools",
            "Read,Glob,Grep",
            "--disable-slash-commands",
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
        ]
        if safe_mode:
            cmd.append("--safe-mode")
        if restricted:
            cmd.append("--restricted")
        else:
            cmd.extend(["--setting-sources", "user"])
        if schema_str:
            cmd.extend(["--json-schema", schema_str])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd

    def _extract_stdout(self, stdout: str) -> str:
        text = stdout.strip()
        if not text:
            return ""
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                return text
            if isinstance(obj, dict) and (
                obj.get("type") == "result" or "structured_output" in obj
            ):
                structured = obj.get("structured_output")
                if structured is not None:
                    return (
                        structured
                        if isinstance(structured, str)
                        else json.dumps(structured)
                    )
                result = obj.get("result")
                if result is not None:
                    return (
                        result.strip()
                        if isinstance(result, str)
                        else json.dumps(result)
                    )
        return text

    def _extract_resolved_model(self, stdout: str, stderr: str = "") -> str | None:
        del stderr
        text = stdout.strip()
        if not text.startswith("{"):
            return None
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        usage = obj.get("modelUsage")
        if isinstance(usage, Mapping):
            picked = _select_primary_model_from_usage(usage)
            if picked:
                return picked
        raw_model = obj.get("model")
        if isinstance(raw_model, str) and raw_model.strip():
            return raw_model.strip()
        return None

    def _extract_telemetry(
        self,
        raw_stdout: str,
        stderr: str = "",
        *,
        prompt_chars: int = 0,
        output_chars: int = 0,
        json_output: bool = True,
    ) -> StageTelemetry:
        del stderr
        if not json_output:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        text = raw_stdout.strip()
        if not text.startswith("{"):
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        if not isinstance(obj, dict) or not (
            obj.get("type") == "result" or "structured_output" in obj
        ):
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        envelope = obj

        ttft_s = _extract_ttft_seconds(envelope)
        turn_count = _nonneg_int(envelope.get("num_turns"))
        inp: int | None = None
        cached: int | None = None
        out: int | None = None
        tool_calls: int | None = None

        usage = envelope.get("usage")
        if isinstance(usage, Mapping):
            inp, cached, out = _extract_usage_tokens(usage)
            server_tool_use = usage.get("server_tool_use")
            if isinstance(server_tool_use, Mapping):
                vals = [
                    v
                    for v in (_nonneg_int(val) for val in server_tool_use.values())
                    if v is not None
                ]
                if vals:
                    tool_calls = sum(vals)

        model_usage = envelope.get("modelUsage")
        if isinstance(model_usage, Mapping) and (
            inp is None or cached is None or out is None
        ):
            mi, mc, mo = _sum_model_usage_tokens(model_usage)
            if inp is None or (cached is None and mc is not None and mi is not None):
                inp = mi
            if cached is None:
                cached = mc
            if out is None:
                out = mo
        if inp is not None and cached is not None and inp < cached:
            inp = cached

        reported_cost = _extract_reported_cost_usd(envelope)
        if reported_cost is None and isinstance(model_usage, Mapping):
            mu_costs = [
                c
                for entry in model_usage.values()
                if isinstance(entry, Mapping)
                for c in (_extract_reported_cost_usd(entry),)
                if c is not None
            ]
            if mu_costs:
                reported_cost = round(sum(mu_costs), 6)

        return StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=output_chars,
            ttft_s=ttft_s,
            turn_count=turn_count,
            tool_call_count=tool_calls,
            input_tokens=inp,
            cached_input_tokens=cached,
            output_tokens=out,
            cost_usd=reported_cost,
            cost_source="reported" if reported_cost is not None else None,
        )


class CodexHarness(ReviewHarness):
    """Direct Codex CLI adapter confined with ``--sandbox read-only``."""

    name = "codex"
    binary = "codex"
    confinement_mode = "sandbox-read-only"

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        if path is None:
            return None, False, self.confinement_mode
        exec_help = self._probe_cli_text(["exec", "--help"], path=path) or ""
        return self._probe_version(path), "--output-schema" in exec_help, self.confinement_mode

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
        schema_file: str | None = None,
        skip_git_repo_check: bool = False,
    ) -> list[str]:
        cmd = [
            self.binary,
            "exec",
            "--sandbox",
            "read-only",
            "--ephemeral",
            "--color",
            "never",
            "--json",
            "--ignore-rules",
            "-c",
            "project_doc_max_bytes=0",
            "-c",
            "features.hooks=false",
            "-c",
            "features.plugins=false",
            "-c",
            "features.memories=false",
            "-c",
            "mcp_servers={}",
            *(["--skip-git-repo-check"] if skip_git_repo_check else []),
            "-C",
            str(cwd),
        ]
        if output_file:
            cmd.extend(["-o", output_file])
        resolved_schema_file = schema_file
        if resolved_schema_file is None and isinstance(json_schema, str):
            candidate = json_schema.strip()
            if candidate and not candidate.startswith("{"):
                resolved_schema_file = candidate
        if resolved_schema_file:
            cmd.extend(["--output-schema", resolved_schema_file])
        if model:
            cmd.extend(["-m", model])
        if effort:
            cmd.extend(["-c", f"model_reasoning_effort={json.dumps(effort)}"])
        cmd.append("-")
        return cmd

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
        executor: CommandExecutor | None = None,
        container_cwd: str | None = None,
        skip_git_repo_check: bool = False,
    ) -> HarnessResult:
        started = time.monotonic()
        validated_model = validate_model_name(model)
        validated_effort = validate_effort_name(effort)
        cwd_path = Path(cwd).resolve()
        command_cwd: str | Path = container_cwd if container_cwd is not None else cwd_path

        existing_schema_file: str | None = None
        schema_str: str | None = None
        if isinstance(json_schema, str):
            candidate = json_schema.strip()
            if candidate and not candidate.startswith("{") and Path(candidate).is_file():
                existing_schema_file = str(Path(candidate))
            elif candidate:
                schema_str = candidate
        else:
            schema_str = _normalize_json_schema(json_schema)

        active_executor = executor if executor is not None else self._executor
        out_path: Path | None = None
        schema_path: Path | None = None
        try:
            if active_executor is None:
                with tempfile.NamedTemporaryFile(
                    prefix="anvil-review-codex-", suffix=".md", delete=False
                ) as handle:
                    out_path = Path(handle.name)

            if schema_str is not None:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    prefix="anvil-review-codex-schema-",
                    suffix=".json",
                    delete=False,
                ) as shandle:
                    shandle.write(schema_str)
                    schema_path = Path(shandle.name)

            effective_schema_file = existing_schema_file or (
                str(schema_path) if schema_path is not None else None
            )
            cmd = self.build_command(
                prompt=prompt,
                system_prompt=system_prompt,
                cwd=command_cwd,
                model=validated_model,
                effort=validated_effort,
                output_file=str(out_path) if out_path is not None else None,
                json_schema=json_schema,
                schema_file=effective_schema_file,
                skip_git_repo_check=skip_git_repo_check,
            )
            stdin_text = self._stdin_payload(
                prompt, system_prompt, json_schema=json_schema
            )
            prompt_chars = len(stdin_text or "")
            env = build_sanitized_env()
            code, stdout, stderr, direct_result = self._execute_command(
                cmd, stdin_text, cwd_path, timeout_s, env, active_executor
            )
            if direct_result is not None:
                return _attach_direct_telemetry(direct_result, prompt_chars=prompt_chars)
            message = (
                out_path.read_text(encoding="utf-8", errors="replace").strip()
                if out_path is not None and out_path.exists()
                else ""
            )
            if not message:
                message = self._extract_stdout(stdout)
            resolved_model = (
                self._extract_resolved_model(stdout, stderr) or validated_model
            )
            telemetry = self._extract_telemetry(
                stdout,
                stderr,
                prompt_chars=prompt_chars,
                output_chars=len(message),
                json_output=self._uses_json_output(cmd),
            )
            return HarnessResult(
                harness=self.name,
                model=validated_model,
                command=cmd,
                exit_code=code,
                stdout=message,
                stderr=stderr.strip(),
                duration_s=round(time.monotonic() - started, 3),
                resolved_model=resolved_model,
                telemetry=telemetry,
            )
        finally:
            if out_path is not None:
                out_path.unlink(missing_ok=True)
            if schema_path is not None:
                schema_path.unlink(missing_ok=True)

    def _extract_resolved_model(self, stdout: str, stderr: str = "") -> str | None:
        for stream in (stderr, stdout):
            if not stream:
                continue
            for line in stream.splitlines():
                match = _CODEX_MODEL_HEADER_RE.match(line.strip())
                if match:
                    return match.group(1)
        return None

    def _uses_json_output(self, cmd: Sequence[str]) -> bool:
        return "--json" in cmd

    def _extract_stdout(self, stdout: str) -> str:
        last_agent_message: str | None = None
        saw_codex_event = False
        for obj in _iter_json_objects(stdout):
            ev_type = obj.get("type")
            if isinstance(ev_type, str) and ev_type in _CODEX_EVENT_TYPES:
                saw_codex_event = True
            if ev_type == "item.completed":
                item = obj.get("item")
                if isinstance(item, Mapping) and item.get("type") == "agent_message":
                    text = item.get("text")
                    if isinstance(text, str):
                        last_agent_message = text.strip()
        if last_agent_message is not None:
            return last_agent_message
        if saw_codex_event:
            return ""
        return stdout.strip()

    def _extract_telemetry(
        self,
        raw_stdout: str,
        stderr: str = "",
        *,
        prompt_chars: int = 0,
        output_chars: int = 0,
        json_output: bool = True,
    ) -> StageTelemetry:
        del stderr
        if not json_output:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        objs = _iter_json_objects(raw_stdout)
        turn_count = 0
        tool_calls = 0
        saw_events = False
        total_in = 0
        total_cached = 0
        total_out = 0
        saw_in = False
        saw_cached = False
        saw_out = False
        ttft_s: float | None = None
        total_cost = 0.0
        saw_cost = False

        for obj in objs:
            ev_type = obj.get("type")
            if isinstance(ev_type, str) and ev_type in _CODEX_EVENT_TYPES:
                saw_events = True
            if ttft_s is None:
                ttft_s = _extract_ttft_seconds(obj)
            if ev_type == "turn.completed":
                turn_count += 1
                turn_cost = _extract_reported_cost_usd(obj)
                if turn_cost is not None:
                    total_cost += turn_cost
                    saw_cost = True
                usage = obj.get("usage")
                if isinstance(usage, Mapping):
                    if turn_cost is None:
                        u_cost = _extract_reported_cost_usd(usage)
                        if u_cost is not None:
                            total_cost += u_cost
                            saw_cost = True
                    ui, uc, uo = _extract_usage_tokens(usage)
                    if ui is not None:
                        total_in += ui
                        saw_in = True
                    if uc is not None:
                        total_cached += uc
                        saw_cached = True
                    if uo is not None:
                        total_out += uo
                        saw_out = True
            elif ev_type == "item.completed":
                item = obj.get("item")
                item_type = item.get("type") if isinstance(item, Mapping) else None
                if isinstance(item_type, str) and item_type in {
                    "command_execution",
                    "mcp_tool_call",
                    "file_change",
                    "web_search",
                    "tool_call",
                }:
                    tool_calls += 1

        if not saw_events:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        return StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=output_chars,
            ttft_s=ttft_s,
            turn_count=turn_count if turn_count > 0 else None,
            tool_call_count=tool_calls,
            input_tokens=total_in if saw_in else None,
            cached_input_tokens=total_cached if saw_cached else None,
            output_tokens=total_out if saw_out else None,
            cost_usd=round(total_cost, 6) if saw_cost else None,
            cost_source="reported" if saw_cost else None,
        )


_AGY_HEADLESS_READONLY_GUARD = (
    "Headless read-only review mode: use ONLY read-only file inspection tools "
    "(read/view/grep/find/list). Do NOT invoke run_command, shell commands, or "
    "write/browser/network tools — headless mode auto-denies command permissions."
)


class AgyHarness(ReviewHarness):
    """Direct Antigravity CLI adapter using NDJSON stdin transport and ``--mode plan --sandbox``."""

    name = "agy"
    binary = "agy"
    confinement_mode = "plan-sandbox"

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        if path is None:
            return None, False, self.confinement_mode
        help_text = self._probe_cli_text(["--help"], path=path) or ""
        return self._probe_version(path), "--json-schema" in help_text, self.confinement_mode

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "--mode",
            "plan",
            "--sandbox",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--settings",
            '{"enableTerminalSandbox":true,"permissions":{"deny":["command(*)"]}}',
        ]
        schema_str = _normalize_json_schema(json_schema)
        if schema_str:
            cmd.extend(["--json-schema", schema_str])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd

    def _stdin_payload(
        self,
        prompt: str,
        system_prompt: str,
        *,
        json_schema: dict[str, Any] | str | None = None,
    ) -> str:
        effective_system = (
            f"{system_prompt}\n\n{_AGY_HEADLESS_READONLY_GUARD}"
            if system_prompt.strip()
            else _AGY_HEADLESS_READONLY_GUARD
        )
        combined = _format_role_and_prompt(prompt, effective_system)
        envelope = {
            "event": "user",
            "message": {"content": combined},
        }
        return json.dumps(envelope) + "\n"

    def _extract_stdout(self, stdout: str) -> str:
        text = stdout.strip()
        if not text:
            return ""
        last_result: dict[str, Any] | None = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if obj.get("event") == "result":
                nested = obj.get("result")
                last_result = nested if isinstance(nested, dict) else obj
            elif obj.get("type") == "result":
                last_result = obj
        if last_result is not None:
            structured = last_result.get("structured_output")
            if structured is not None:
                return (
                    structured
                    if isinstance(structured, str)
                    else json.dumps(structured)
                )
            response = last_result.get("response")
            if isinstance(response, str) and response.strip():
                return response.strip()
            return ""
        return text

    def _extract_resolved_model(self, stdout: str, stderr: str = "") -> str | None:
        del stderr
        text = stdout.strip()
        if not text:
            return None
        resolved: str | None = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            event_type = obj.get("event") or obj.get("type")
            candidates: list[Mapping[str, Any]] = [obj]
            nested_res = obj.get("result")
            if isinstance(nested_res, Mapping):
                candidates.append(nested_res)
            for item in candidates:
                usage = item.get("modelUsage")
                if isinstance(usage, Mapping):
                    picked = _select_primary_model_from_usage(usage)
                    if picked:
                        resolved = picked
                        continue
                if (event_type is None or isinstance(event_type, str)) and event_type in {
                    "result",
                    "init",
                    "session",
                    None,
                }:
                    for key in ("resolved_model", "model"):
                        val = item.get(key)
                        if isinstance(val, str) and val.strip():
                            resolved = val.strip()
                            break
        return resolved

    def _extract_telemetry(
        self,
        raw_stdout: str,
        stderr: str = "",
        *,
        prompt_chars: int = 0,
        output_chars: int = 0,
        json_output: bool = True,
    ) -> StageTelemetry:
        del stderr
        if not json_output:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        objs = _iter_json_objects(raw_stdout)
        if not objs:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)

        tool_calls = 0
        saw_stream = False
        completed_step_durations: dict[int, float] = {}
        fallback_step_counter = 0
        last_result_items: list[Mapping[str, Any]] = []
        for obj in objs:
            ev = obj.get("event") or obj.get("type")
            if isinstance(ev, str):
                if ev in _AGY_EVENT_TYPES:
                    saw_stream = True
                if ev in {"tool_use", "tool_call"}:
                    tool_calls += 1
            if obj.get("event") == "step_update":
                step = obj.get("step_update")
                if isinstance(step, Mapping):
                    step_type = step.get("step_type")
                    if isinstance(step_type, str) and step_type in {
                        "tool_call",
                        "tool_use",
                        "command",
                        "read_file",
                        "grep",
                        "search",
                        "find",
                    }:
                        tool_calls += 1
                    if step.get("state") == "DONE":
                        step_dur = _nonneg_float(step.get("duration_seconds"))
                        if step_dur is not None:
                            raw_idx = step.get("step_index")
                            if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
                                step_key = raw_idx
                            else:
                                fallback_step_counter -= 1
                                step_key = fallback_step_counter
                            completed_step_durations[step_key] = step_dur
            if obj.get("event") == "result":
                nested = obj.get("result")
                last_result_items = [nested, obj] if isinstance(nested, Mapping) else [obj]
            elif obj.get("type") == "result":
                last_result_items = [obj]

        model_duration_s = (
            round(sum(completed_step_durations.values()), 3)
            if completed_step_durations
            else None
        )

        ttft_s: float | None = None
        turn_count: int | None = None
        inp: int | None = None
        cached: int | None = None
        out: int | None = None
        reported_cost: float | None = None
        if last_result_items:
            candidates: list[Mapping[str, Any]] = []
            for base_item in last_result_items:
                candidates.append(base_item)
                stats = base_item.get("stats")
                if isinstance(stats, Mapping):
                    candidates.append(stats)
            for item in candidates:
                if reported_cost is None:
                    reported_cost = _extract_reported_cost_usd(item)
                if ttft_s is None:
                    ttft_s = _extract_ttft_seconds(item)
                if turn_count is None:
                    turn_count = _nonneg_int(item.get("num_turns"))
                    if turn_count is None:
                        turn_count = _nonneg_int(item.get("turns"))
                usage = item.get("usage")
                if isinstance(usage, Mapping):
                    if reported_cost is None:
                        reported_cost = _extract_reported_cost_usd(usage)
                    ui, uc, uo = _extract_usage_tokens(usage)
                    if inp is None:
                        inp = ui
                    if cached is None:
                        cached = uc
                    if out is None:
                        out = uo
                model_usage = item.get("modelUsage")
                if isinstance(model_usage, Mapping) and (
                    inp is None or cached is None or out is None
                ):
                    mi, mc, mo = _sum_model_usage_tokens(model_usage)
                    if inp is None or (cached is None and mc is not None and mi is not None):
                        inp = mi
                    if cached is None:
                        cached = mc
                    if out is None:
                        out = mo
            if inp is not None and cached is not None and inp < cached:
                inp = cached

        return StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=output_chars,
            ttft_s=ttft_s,
            model_duration_s=model_duration_s,
            turn_count=turn_count,
            tool_call_count=tool_calls if saw_stream else None,
            input_tokens=inp,
            cached_input_tokens=cached,
            output_tokens=out,
            cost_usd=reported_cost,
            cost_source="reported" if reported_cost is not None else None,
        )


_PI_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "session",
        "agent_start",
        "agent_end",
        "turn_start",
        "turn_end",
        "message_start",
        "message_update",
        "message_end",
        "tool_execution_start",
        "tool_execution_end",
    }
)


def _extract_pi_message_text(msg: Mapping[str, Any]) -> str:
    content = msg.get("content")
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, Sequence):
        return ""
    parts: list[str] = []
    for block in content:
        if not isinstance(block, Mapping):
            continue
        if block.get("type") == "text":
            txt = block.get("text")
            if isinstance(txt, str) and txt.strip():
                parts.append(txt.strip())
    return "\n".join(parts).strip()


_PI_NO_TOOLS_GUARD = (
    "Single-shot no-tools mode: interactive tools are disabled in this run. "
    "Do NOT invoke tools or emit XML/DSML tool-call markup; produce your final "
    "answer directly from the supplied diff, context pack, and stage inputs."
)


class PiHarness(ReviewHarness):
    """Direct Pi CLI adapter restricted to read-only built-in tools with untrusted repo isolation."""

    name = "pi"
    binary = "pi"
    confinement_mode = "tools-allowlist"

    def __init__(
        self,
        *,
        executor: CommandExecutor | None = None,
        no_tools: bool = False,
    ) -> None:
        super().__init__(executor=executor)
        self.no_tools = bool(no_tools)

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        del cwd, output_file
        tool_flags = ["--no-tools"] if self.no_tools else ["--tools", "read,grep,ls"]
        cmd = [
            self.binary,
            "-p",
            "--no-session",
            "--mode",
            "json",
            *tool_flags,
            "--no-extensions",
            "--no-skills",
            "--no-context-files",
            "--no-prompt-templates",
            "--no-approve",
        ]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--thinking", effort])
        return cmd

    def _stdin_payload(
        self,
        prompt: str,
        system_prompt: str,
        *,
        json_schema: dict[str, Any] | str | None = None,
    ) -> str:
        effective_system = system_prompt
        if self.no_tools:
            effective_system = (
                f"{system_prompt}\n\n{_PI_NO_TOOLS_GUARD}"
                if system_prompt.strip()
                else _PI_NO_TOOLS_GUARD
            )
        combined = _format_role_and_prompt(prompt, effective_system)
        schema_str = _normalize_json_schema(json_schema)
        return _append_schema_instructions(combined, schema_str)

    def _uses_json_output(self, cmd: Sequence[str]) -> bool:
        for idx, token in enumerate(cmd):
            if token == "--mode" and idx + 1 < len(cmd):
                return cmd[idx + 1] == "json"
        return False

    def _extract_stdout(self, stdout: str) -> str:
        objs = _iter_json_objects(stdout)
        saw_pi_event = False
        final_text: str | None = None
        last_nonempty_text: str | None = None
        for obj in objs:
            ev_type = obj.get("type")
            if isinstance(ev_type, str) and ev_type in _PI_EVENT_TYPES:
                saw_pi_event = True
            if ev_type != "message_end":
                continue
            msg = obj.get("message")
            if not isinstance(msg, Mapping) or msg.get("role") != "assistant":
                continue
            txt = _extract_pi_message_text(msg)
            if not txt:
                continue
            last_nonempty_text = txt
            if msg.get("stopReason") != "toolUse":
                final_text = txt
        if final_text is not None:
            return final_text
        if last_nonempty_text is not None:
            return last_nonempty_text
        if saw_pi_event:
            return ""
        return stdout.strip()

    def _extract_resolved_model(self, stdout: str, stderr: str = "") -> str | None:
        del stderr
        resolved: str | None = None
        for obj in _iter_json_objects(stdout):
            if obj.get("type") != "message_end":
                continue
            msg = obj.get("message")
            if not isinstance(msg, Mapping) or msg.get("role") != "assistant":
                continue
            raw_model = msg.get("model")
            if not isinstance(raw_model, str) or not raw_model.strip():
                continue
            model_name = raw_model.strip()
            provider = msg.get("provider")
            if (
                isinstance(provider, str)
                and provider.strip()
                and "/" not in model_name
            ):
                resolved = f"{provider.strip()}/{model_name}"
            else:
                resolved = model_name
        return resolved

    def _extract_telemetry(
        self,
        raw_stdout: str,
        stderr: str = "",
        *,
        prompt_chars: int = 0,
        output_chars: int = 0,
        json_output: bool = True,
    ) -> StageTelemetry:
        del stderr
        if not json_output:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        objs = _iter_json_objects(raw_stdout)
        turn_count = 0
        tool_calls = 0
        saw_events = False
        total_input = 0
        total_cached = 0
        total_out = 0
        saw_in = False
        saw_cached = False
        saw_out = False
        total_cost = 0.0
        saw_cost = False

        for obj in objs:
            ev_type = obj.get("type")
            if isinstance(ev_type, str) and ev_type in _PI_EVENT_TYPES:
                saw_events = True
            if ev_type == "turn_start":
                turn_count += 1
            elif ev_type == "tool_execution_start":
                tool_calls += 1
            elif ev_type == "message_end":
                msg = obj.get("message")
                if not isinstance(msg, Mapping) or msg.get("role") != "assistant":
                    continue
                usage = msg.get("usage")
                if not isinstance(usage, Mapping):
                    continue
                u_cost = _extract_reported_cost_usd(usage)
                if u_cost is not None:
                    total_cost += u_cost
                    saw_cost = True
                if (
                    "input" in usage
                    or "cacheRead" in usage
                    or "cacheWrite" in usage
                    or "output" in usage
                ):
                    ui = _nonneg_int(usage.get("input"))
                    uc = _nonneg_int(usage.get("cacheRead"))
                    uw = _nonneg_int(usage.get("cacheWrite"))
                    uo = _nonneg_int(usage.get("output"))
                    if ui is not None or uc is not None or uw is not None:
                        total_input += (ui or 0) + (uc or 0) + (uw or 0)
                        saw_in = True
                    if uc is not None:
                        total_cached += uc
                        saw_cached = True
                    if uo is not None:
                        total_out += uo
                        saw_out = True
                else:
                    ui, uc, uo = _extract_usage_tokens(usage)
                    if ui is not None:
                        total_input += ui
                        saw_in = True
                    if uc is not None:
                        total_cached += uc
                        saw_cached = True
                    if uo is not None:
                        total_out += uo
                        saw_out = True

        if not saw_events:
            return StageTelemetry(prompt_chars=prompt_chars, output_chars=output_chars)
        return StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=output_chars,
            turn_count=turn_count if turn_count > 0 else None,
            tool_call_count=tool_calls,
            input_tokens=total_input if saw_in else None,
            cached_input_tokens=total_cached if saw_cached else None,
            output_tokens=total_out if saw_out else None,
            cost_usd=round(total_cost, 6) if saw_cost else None,
            cost_source="reported" if saw_cost else None,
        )


class MockHarness(ReviewHarness):
    """Deterministic in-memory harness for offline unit tests and dry runs."""

    name = "mock"
    binary = ""
    confinement_mode = "in-memory"

    def __init__(
        self,
        responder: Callable[[str, str], str] | None = None,
        *,
        executor: CommandExecutor | None = None,
    ) -> None:
        super().__init__(executor=executor)
        self._responder = responder

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        return "mock-v1", False, self.confinement_mode

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        return ["mock", "--cwd", str(cwd)]

    def _stdin_payload(
        self,
        prompt: str,
        system_prompt: str,
        *,
        json_schema: dict[str, Any] | str | None = None,
    ) -> str:
        schema_str = _normalize_json_schema(json_schema)
        return _append_schema_instructions(prompt, schema_str)

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
        executor: CommandExecutor | None = None,
    ) -> HarnessResult:
        started = time.monotonic()
        validated_model = validate_model_name(model)
        validated_effort = validate_effort_name(effort)
        cwd_path = Path(cwd).resolve()
        cmd = self.build_command(
            prompt=prompt,
            system_prompt=system_prompt,
            cwd=cwd_path,
            model=validated_model,
            effort=validated_effort,
            json_schema=json_schema,
        )
        effective_prompt = self._stdin_payload(
            prompt, system_prompt, json_schema=json_schema
        )
        prompt_chars = len(effective_prompt or "")
        active_executor = executor if executor is not None else self._executor
        if active_executor is not None:
            env = build_sanitized_env()
            code, stdout, stderr, direct_result = self._execute_command(
                cmd, effective_prompt, cwd_path, timeout_s, env, active_executor
            )
            if direct_result is not None:
                return _attach_direct_telemetry(direct_result, prompt_chars=prompt_chars)
            resolved_model = validated_model or "mock-v1"
            out_text = stdout.strip()
            return HarnessResult(
                harness=self.name,
                model=resolved_model,
                command=cmd,
                exit_code=code,
                stdout=out_text,
                stderr=stderr.strip(),
                duration_s=round(time.monotonic() - started, 3),
                resolved_model=resolved_model,
                telemetry=StageTelemetry(
                    prompt_chars=prompt_chars,
                    output_chars=len(out_text),
                ),
            )
        if self._responder is not None:
            text = self._responder(system_prompt, effective_prompt)
        else:
            text = self._default_response(system_prompt, json_schema=json_schema)
        resolved_model = validated_model or "mock-v1"
        return HarnessResult(
            harness=self.name,
            model=resolved_model,
            command=cmd,
            exit_code=0,
            stdout=text,
            stderr="",
            duration_s=round(time.monotonic() - started, 3),
            resolved_model=resolved_model,
            telemetry=StageTelemetry(
                prompt_chars=prompt_chars,
                output_chars=len(text),
            ),
        )

    @staticmethod
    def _default_response(
        system_prompt: str, *, json_schema: dict[str, Any] | str | None = None
    ) -> str:
        if _normalize_json_schema(json_schema) is not None:
            return '```json\n{"status": "ok"}\n```'
        lower = system_prompt.lower()
        if "verification judge" in lower:
            return (
                "### Recommendation: Approve\n"
                "All checked citations and invariants match the diff.\n\n"
                "## Blockers\nNone.\n\n"
                "## Should Fix\nNone.\n\n"
                "## Subtract / Simplify\nNone.\n\n"
                "## Nits\nNone.\n\n"
                "## Dropped on verification\nNone.\n\n"
                "ANVIL_REVIEW_SUMMARY: recommendation=Approve blockers=0 "
                "should_fix=0 subtract=0 nits=0 dropped=0\n"
            )
        return "### Findings\nNo verified issues found in this stage.\n"


_REGISTRY: dict[str, type[ReviewHarness]] = {
    "claude": ClaudeHarness,
    "codex": CodexHarness,
    "agy": AgyHarness,
    "pi": PiHarness,
    "mock": MockHarness,
}


def get_harness(name: str, *, no_tools: bool = False) -> ReviewHarness:
    """Instantiate a harness adapter by name."""
    cls = _REGISTRY.get(name)
    if cls is None:
        valid = ", ".join(sorted(_REGISTRY))
        raise HarnessError(f"Unknown harness {name!r}; expected one of: {valid}")
    if cls is PiHarness:
        return PiHarness(no_tools=no_tools)
    return cls()


def probe_harnesses() -> dict[str, dict[str, Any]]:
    """Inspect all registered harness CLIs and report availability and capabilities."""
    return {name: cls().probe() for name, cls in _REGISTRY.items()}
