"""Direct, ToS-compliant CLI adapters for coding-agent harnesses."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable

from .models import HarnessResult


class HarnessError(RuntimeError):
    """Raised when an invalid harness is requested."""


class ReviewHarness(ABC):
    """Abstract base adapter for local non-interactive coding-agent CLIs."""

    name: str = ""
    binary: str = ""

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
    ) -> list[str]:
        """Build the subprocess argv for this harness."""

    def _stdin_payload(self, prompt: str, system_prompt: str) -> str | None:
        return f"{system_prompt}\n\n{prompt}" if system_prompt else prompt

    def _run_timeout(self, cmd: list[str], stdin_text: str | None, cwd: Path, timeout_s: int) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            suffix = f"\n[timed out after {timeout_s}s]"
            return 124, out, f"{err}{suffix}".strip()
        except FileNotFoundError as exc:
            return 127, "", str(exc)

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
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
        )
        code, stdout, stderr = self._run_timeout(
            cmd, self._stdin_payload(prompt, system_prompt), cwd_path, timeout_s
        )
        return HarnessResult(
            harness=self.name,
            model=model,
            command=cmd,
            exit_code=code,
            stdout=stdout.strip(),
            stderr=stderr.strip(),
            duration_s=round(time.monotonic() - started, 3),
        )


class ClaudeHarness(ReviewHarness):
    """Direct Claude Code CLI adapter in read-only plan mode (no ``--bare``)."""

    name = "claude"
    binary = "claude"

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "-p",
            "--output-format",
            "text",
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
        if system_prompt:
            cmd.extend(["--append-system-prompt", system_prompt])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd

    def _stdin_payload(self, prompt: str, system_prompt: str) -> str:
        return prompt


class CodexHarness(ReviewHarness):
    """Direct Codex CLI adapter confined with ``--sandbox read-only``."""

    name = "codex"
    binary = "codex"

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "exec",
            "--sandbox",
            "read-only",
            "--ephemeral",
            "--color",
            "never",
            "-C",
            str(cwd),
        ]
        if output_file:
            cmd.extend(["-o", output_file])
        if model:
            cmd.extend(["-m", model])
        if effort:
            cmd.extend(["-c", f'model_reasoning_effort="{effort}"'])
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
    ) -> HarnessResult:
        started = time.monotonic()
        cwd_path = Path(cwd).resolve()
        with tempfile.NamedTemporaryFile(
            prefix="anvil-review-codex-", suffix=".md", delete=False
        ) as handle:
            out_path = Path(handle.name)
        try:
            cmd = self.build_command(
                prompt=prompt,
                system_prompt=system_prompt,
                cwd=cwd_path,
                model=model,
                effort=effort,
                output_file=str(out_path),
            )
            stdin_text = (
                f"## System Role\n\n{system_prompt}\n\n---\n\n{prompt}"
                if system_prompt
                else prompt
            )
            code, stdout, stderr = self._run_timeout(cmd, stdin_text, cwd_path, timeout_s)
            message = out_path.read_text(encoding="utf-8", errors="replace").strip() if out_path.exists() else ""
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
            out_path.unlink(missing_ok=True)


class AgyHarness(ReviewHarness):
    """Direct Antigravity CLI adapter using ``-p=<prompt> --mode plan --sandbox``."""

    name = "agy"
    binary = "agy"

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
    ) -> list[str]:
        combined = f"{system_prompt}\n\n{prompt}" if system_prompt else prompt
        cmd = [
            self.binary,
            f"-p={combined}",
            "--mode",
            "plan",
            "--sandbox",
            "--output-format",
            "text",
            "--disable-slash-commands",
        ]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd

    def _stdin_payload(self, prompt: str, system_prompt: str) -> str | None:
        return None


class PiHarness(ReviewHarness):
    """Direct Pi CLI adapter restricted to read-only built-in ``read`` tool."""

    name = "pi"
    binary = "pi"

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "-p",
            "--no-session",
            "--mode",
            "text",
            "--tools",
            "read",
        ]
        if system_prompt:
            cmd.extend(["--append-system-prompt", system_prompt])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--thinking", effort])
        return cmd

    def _stdin_payload(self, prompt: str, system_prompt: str) -> str:
        return prompt


class MockHarness(ReviewHarness):
    """Deterministic in-memory harness for offline unit tests and dry runs."""

    name = "mock"
    binary = ""

    def __init__(self, responder: Callable[[str, str], str] | None = None) -> None:
        self._responder = responder

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
    ) -> list[str]:
        return ["mock", "--cwd", str(cwd)]

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
    ) -> HarnessResult:
        started = time.monotonic()
        if self._responder is not None:
            text = self._responder(system_prompt, prompt)
        else:
            text = self._default_response(system_prompt)
        return HarnessResult(
            harness=self.name,
            model=model or "mock-v1",
            command=self.build_command(prompt=prompt, system_prompt=system_prompt, cwd=cwd),
            exit_code=0,
            stdout=text,
            stderr="",
            duration_s=round(time.monotonic() - started, 3),
        )

    @staticmethod
    def _default_response(system_prompt: str) -> str:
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
    """Inspect all registered harness CLIs and report PATH availability."""
    out: dict[str, dict[str, Any]] = {}
    for name, cls in _REGISTRY.items():
        inst = cls()
        path = inst.available_path()
        out[name] = {
            "available": path is not None,
            "binary": inst.binary or "(builtin)",
            "path": path,
        }
    return out
