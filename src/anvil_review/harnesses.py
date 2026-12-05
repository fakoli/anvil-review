"""Direct, ToS-compliant CLI adapters for coding-agent harnesses."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any

from .models import HarnessResult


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
        return json.dumps(json_schema, separators=(",", ":"))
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
        return json.dumps(sanitized, separators=(",", ":"))
    return schema_str


def _format_role_and_prompt(prompt: str, system_prompt: str) -> str:
    """Combine system role instructions and prompt for stdin-only transport."""
    if system_prompt:
        return f"## System Role\n\n{system_prompt}\n\n---\n\n{prompt}"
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
        cwd_path = Path(cwd).resolve()
        cmd = self.build_command(
            prompt=prompt,
            system_prompt=system_prompt,
            cwd=cwd_path,
            model=model,
            effort=effort,
            json_schema=json_schema,
        )
        stdin_text = self._stdin_payload(
            prompt, system_prompt, json_schema=json_schema
        )
        env = build_sanitized_env()
        code, stdout, stderr, direct_result = self._execute_command(
            cmd, stdin_text, cwd_path, timeout_s, env, executor
        )
        if direct_result is not None:
            return direct_result
        return HarnessResult(
            harness=self.name,
            model=model,
            command=cmd,
            exit_code=code,
            stdout=self._extract_stdout(stdout),
            stderr=stderr.strip(),
            duration_s=round(time.monotonic() - started, 3),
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
    ) -> list[str]:
        cmd = [
            self.binary,
            "exec",
            "--sandbox",
            "read-only",
            "--ephemeral",
            "--color",
            "never",
            "--ignore-rules",
            "-c",
            "project_doc_max_bytes=0",
            "-c",
            "features.hooks=false",
            "-c",
            "features.plugins=false",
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
    ) -> HarnessResult:
        started = time.monotonic()
        cwd_path = Path(cwd).resolve()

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
                cwd=cwd_path,
                model=model,
                effort=effort,
                output_file=str(out_path) if out_path is not None else None,
                json_schema=json_schema,
                schema_file=effective_schema_file,
            )
            stdin_text = self._stdin_payload(
                prompt, system_prompt, json_schema=json_schema
            )
            env = build_sanitized_env()
            code, stdout, stderr, direct_result = self._execute_command(
                cmd, stdin_text, cwd_path, timeout_s, env, active_executor
            )
            if direct_result is not None:
                return direct_result
            message = (
                out_path.read_text(encoding="utf-8", errors="replace").strip()
                if out_path is not None and out_path.exists()
                else ""
            )
            if not message:
                message = stdout.strip()
            return HarnessResult(
                harness=self.name,
                model=model,
                command=cmd,
                exit_code=code,
                stdout=message,
                stderr=stderr.strip(),
                duration_s=round(time.monotonic() - started, 3),
            )
        finally:
            if out_path is not None:
                out_path.unlink(missing_ok=True)
            if schema_path is not None:
                schema_path.unlink(missing_ok=True)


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
            '{"enableTerminalSandbox":true}',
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
        combined = _format_role_and_prompt(prompt, system_prompt)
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
        return text


class PiHarness(ReviewHarness):
    """Direct Pi CLI adapter restricted to read-only built-in tools with untrusted repo isolation."""

    name = "pi"
    binary = "pi"
    confinement_mode = "tools-allowlist"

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
            "-p",
            "--no-session",
            "--mode",
            "text",
            "--tools",
            "read,grep,find,ls",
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
        combined = _format_role_and_prompt(prompt, system_prompt)
        schema_str = _normalize_json_schema(json_schema)
        return _append_schema_instructions(combined, schema_str)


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
        cwd_path = Path(cwd).resolve()
        cmd = self.build_command(
            prompt=prompt,
            system_prompt=system_prompt,
            cwd=cwd_path,
            model=model,
            effort=effort,
            json_schema=json_schema,
        )
        effective_prompt = self._stdin_payload(
            prompt, system_prompt, json_schema=json_schema
        )
        active_executor = executor if executor is not None else self._executor
        if active_executor is not None:
            env = build_sanitized_env()
            code, stdout, stderr, direct_result = self._execute_command(
                cmd, effective_prompt, cwd_path, timeout_s, env, active_executor
            )
            if direct_result is not None:
                return direct_result
            return HarnessResult(
                harness=self.name,
                model=model or "mock-v1",
                command=cmd,
                exit_code=code,
                stdout=stdout.strip(),
                stderr=stderr.strip(),
                duration_s=round(time.monotonic() - started, 3),
            )
        if self._responder is not None:
            text = self._responder(system_prompt, effective_prompt)
        else:
            text = self._default_response(system_prompt, json_schema=json_schema)
        return HarnessResult(
            harness=self.name,
            model=model or "mock-v1",
            command=cmd,
            exit_code=0,
            stdout=text,
            stderr="",
            duration_s=round(time.monotonic() - started, 3),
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


def get_harness(name: str) -> ReviewHarness:
    """Instantiate a harness adapter by name."""
    cls = _REGISTRY.get(name)
    if cls is None:
        valid = ", ".join(sorted(_REGISTRY))
        raise HarnessError(f"Unknown harness {name!r}; expected one of: {valid}")
    return cls()


def probe_harnesses() -> dict[str, dict[str, Any]]:
    """Inspect all registered harness CLIs and report availability and capabilities."""
    return {name: cls().probe() for name, cls in _REGISTRY.items()}
