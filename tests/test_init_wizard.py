"""Offline tests for ``anvil-review init`` interactive TUI and template deployer."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from anvil_review import cli, init_wizard
from anvil_review.policy import load_repo_policy


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Anvil Test")
    _git(repo, "config", "user.email", "test@example.test")
    (repo / "AGENTS.md").write_text("# Agents Policy\nFollow strict contracts.\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "contracts.md").write_text("# Contracts\nFail closed.\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def run() -> int:\n    return 0\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text("def test_ok() -> None:\n    pass\n", encoding="utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    return repo


def test_packaged_templates_load_and_avoid_bare_serve_backtick() -> None:
    review_skill = init_wizard.load_packaged_template("skills/anvil-review/SKILL.md")
    compare_skill = init_wizard.load_packaged_template(
        "skills/anvil-review-model-comparison/SKILL.md"
    )
    claude_agent = init_wizard.load_packaged_template("agents/claude-anvil-reviewer.md")
    codex_agent = init_wizard.load_packaged_template("agents/codex-anvil-reviewer.toml")

    assert "name: anvil-review" in review_skill
    assert "name: anvil-review-model-comparison" in compare_skill
    assert "disallowedTools: Write, Edit" in claude_agent
    assert 'sandbox_mode = "read-only"' in codex_agent
    # Downstream repos (such as anvil-serving) reject bare `serve` in backticks.
    assert re.search(r"(?<![A-Za-z0-9_-])`serve`", review_skill) is None
    assert "`anvil-review serve`" in review_skill


def test_interactive_tui_walkthrough_and_policy_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    hermes_dir = tmp_path / "hermes"
    (hermes_dir / "profiles" / "primary" / "skills").mkdir(parents=True)
    (hermes_dir / "profiles" / "secondary").mkdir(parents=True)

    monkeypatch.setattr(
        init_wizard,
        "probe_harnesses",
        lambda: {
            "claude": {"available": True, "version": "2.1.0"},
            "codex": {"available": True, "version": "0.9.0"},
            "agy": {"available": False, "version": None},
            "pi": {"available": False, "version": None},
        },
    )

    answers = "\n".join(
        [
            "both",  # Step 1: scope
            str(repo),  # Step 1: repo path
            "claude,codex,hermes",  # Step 2: harnesses
            "y",  # Step 2: include comparison skill
            "y",  # Step 2: install into Hermes profile(s)
            "docs/contracts.md",  # Step 3: always_include
            "AGENTS.md",  # Step 3: charter_doc
            "y",  # Step 3: add suggested contract rule
            "n",  # Step 3: custom contract rule
            "site/**",  # Step 4: ignore_paths
            "4",  # Step 4: max_inline_comments
            "y",  # Step 4: enable charter_gate
            "deep",  # Step 4: charter_gate tiers
            "5",  # Step 4: max_subsystems
            "y",  # Step 5: include suggested labels
            "y",  # Step 5: add custom label
            "security=src/**",  # Step 5: label spec
            "n",  # Step 5: no more custom labels
            "y",  # Step 6: write planned configuration
        ]
    ) + "\n"

    stdin = io.StringIO(answers)
    stdout = io.StringIO()
    result = init_wizard.run_interactive_init(
        repo=repo,
        home_dir=home_dir,
        hermes_home=hermes_dir,
        stdin=stdin,
        stdout=stdout,
        use_color=False,
    )

    tui_output = stdout.getvalue()
    assert "[Step 1/6]" in tui_output
    assert "[Step 6/6]" in tui_output
    assert result.ok is True
    assert result.dry_run is False
    assert (repo / ".anvil-review.toml").is_file()
    assert (repo / ".agents" / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert (repo / ".claude" / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert (repo / ".claude" / "agents" / "anvil-reviewer.md").is_file()
    assert (repo / ".codex" / "agents" / "anvil-reviewer.toml").is_file()
    assert (home_dir / ".claude" / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert (home_dir / ".claude" / "agents" / "anvil-reviewer.md").is_file()
    assert (home_dir / ".codex" / "skills" / "anvil-review-model-comparison" / "SKILL.md").is_file()
    assert (hermes_dir / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert (hermes_dir / "profiles" / "primary" / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert not (home_dir / ".pi" / "agent" / "skills" / "anvil-review").exists()

    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "add policy from init")
    loaded = load_repo_policy(repo, "HEAD")
    bad_warnings = [
        w
        for w in loaded.warnings
        if not w.startswith(("policy_prose_truncated:", "policy_contract_doc_truncated:"))
    ]
    assert not bad_warnings, bad_warnings
    assert loaded.max_inline_comments == 4
    assert loaded.ignore_paths == ["site/**"]
    assert loaded.policy_docs.always_include == ["docs/contracts.md"]
    assert loaded.policy_docs.charter_doc == "AGENTS.md"
    assert loaded.charter_gate.enabled is True
    assert loaded.charter_gate.max_subsystems == 5
    assert loaded.label_rules["security"] == ["src/**"]


def test_interactive_tui_cancel_writes_nothing(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    answers = "\n".join(
        [
            "repo",  # Step 1: scope
            str(repo),  # Step 1: repo
            "claude",  # Step 2: harnesses
            "",  # Step 3: always_include default
            "",  # Step 3: charter_doc default
            "n",  # Step 3: decline suggested contract
            "n",  # Step 3: no custom contract
            "",  # Step 4: ignore_paths default
            "",  # Step 4: max_inline_comments default
            "n",  # Step 4: charter_gate
            "n",  # Step 5: suggested labels
            "n",  # Step 5: custom labels
            "n",  # Step 6: decline final write
        ]
    ) + "\n"

    result = init_wizard.run_interactive_init(
        repo=repo,
        home_dir=home_dir,
        stdin=io.StringIO(answers),
        stdout=io.StringIO(),
        use_color=False,
    )
    assert result.dry_run is True
    assert result.written == []
    assert not (repo / ".anvil-review.toml").exists()
    assert not (repo / ".claude" / "agents" / "anvil-reviewer.md").exists()


def test_cli_init_dry_run_overwrite_guard_and_symlink_safety(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    external_source = tmp_path / "external-skill.md"
    external_source.write_text("# Custom external version\n", encoding="utf-8")

    agy_skill_dir = home_dir / ".agents" / "skills" / "anvil-review"
    agy_skill_dir.mkdir(parents=True)
    symlink_slot = agy_skill_dir / "SKILL.md"
    symlink_slot.symlink_to(external_source)

    dry_rc = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "both",
            "--harnesses",
            "agy,pi",
            "--home-dir",
            str(home_dir),
            "--dry-run",
            "--yes",
            "--json",
        ]
    )
    assert dry_rc == 0
    assert not (repo / ".anvil-review.toml").exists()

    rc_no_force = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "both",
            "--harnesses",
            "agy",
            "--home-dir",
            str(home_dir),
            "--contract-doc",
            "src/**=docs/contracts.md:4096",
            "--label",
            "core=src/**",
            "--yes",
        ]
    )
    assert rc_no_force == 0
    assert symlink_slot.is_symlink()
    assert symlink_slot.read_text(encoding="utf-8") == "# Custom external version\n"
    assert (repo / ".anvil-review.toml").is_file()

    # Overwrite with --force unlinks the symlink and never mutates external_source.
    rc_force = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "global",
            "--harnesses",
            "agy",
            "--home-dir",
            str(home_dir),
            "--no-comparison-skill",
            "--force",
            "--yes",
        ]
    )
    assert rc_force == 0
    assert not symlink_slot.is_symlink()
    assert symlink_slot.read_text(encoding="utf-8") == init_wizard.load_packaged_template(
        "skills/anvil-review/SKILL.md"
    )
    assert external_source.read_text(encoding="utf-8") == "# Custom external version\n"


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--harnesses", "unknown-cli"],
        ["--charter-doc", "../escape.md"],
        ["--always-include", "../escape.md"],
        ["--contract-doc", "missing-equals"],
        ["--contract-doc", "src/**=../outside.md"],
        ["--contract-doc", "src/**=docs/contracts.md:-1"],
        ["--contract-doc", "src/**=docs/contracts.md:0"],
        ["--contract-doc", "src/**=docs/contracts.md:abc"],
        ["--max-inline-comments", "-1"],
        ["--charter-max-subsystems", "0"],
        ["--ignore-path", "bad\x01glob"],
        ["--label", "noequals"],
        ["--label", "sec=src\x01/**"],
        ["--repo", "/nonexistent/path/that/does/not/exist"],
    ],
)
def test_cli_init_invalid_flags_exit_two(tmp_path: Path, bad_args: list[str]) -> None:
    repo = _init_sample_repo(tmp_path)
    args = ["init", "--yes"]
    if "--repo" not in bad_args:
        args.extend(["--repo", str(repo)])
    args.extend(bad_args)
    rc = cli.main(args)
    assert rc == 2


def test_matching_content_symlink_and_regular_file_overwrite_guards(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    config = init_wizard.InitConfig(
        repo_root=repo,
        scope="repo",
        harnesses=["claude"],
        always_include=["docs/contracts.md"],
        charter_doc="AGENTS.md",
    )
    rendered = init_wizard.render_policy_toml(config)
    shared_target = tmp_path / "shared.toml"
    shared_target.write_text(rendered, encoding="utf-8")
    policy_path = repo / ".anvil-review.toml"
    policy_path.symlink_to(shared_target)

    # Without --force, matching-content symlink is NOT marked unchanged and NOT followed.
    rc_skip = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude",
            "--always-include",
            "docs/contracts.md",
            "--charter-doc",
            "AGENTS.md",
            "--home-dir",
            str(home_dir),
            "--yes",
        ]
    )
    assert rc_skip == 0
    assert policy_path.is_symlink()

    # With --force, symlink is replaced by a real regular file accepted by load_repo_policy.
    rc_force = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude",
            "--always-include",
            "docs/contracts.md",
            "--charter-doc",
            "AGENTS.md",
            "--home-dir",
            str(home_dir),
            "--force",
            "--yes",
        ]
    )
    assert rc_force == 0
    assert policy_path.is_file() and not policy_path.is_symlink()

    # Regular file differing content is preserved without --force and updated with --force.
    policy_path.write_text("# custom hand-edited\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "init",
                "--repo",
                str(repo),
                "--scope",
                "repo",
                "--harnesses",
                "claude",
                "--home-dir",
                str(home_dir),
                "--yes",
            ]
        )
        == 0
    )
    assert policy_path.read_text(encoding="utf-8") == "# custom hand-edited\n"

    assert (
        cli.main(
            [
                "init",
                "--repo",
                str(repo),
                "--scope",
                "repo",
                "--harnesses",
                "claude",
                "--home-dir",
                str(home_dir),
                "--force",
                "--yes",
            ]
        )
        == 0
    )
    assert policy_path.read_text(encoding="utf-8").startswith("# .anvil-review.toml")

    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "commit regular policy")
    loaded = load_repo_policy(repo, "HEAD")
    assert not [w for w in loaded.warnings if not w.startswith("policy_prose_truncated:")]


def test_ancestor_symlink_and_hermes_profile_symlink_blocked(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / ".claude").symlink_to(outside)

    rc = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude",
            "--yes",
        ]
    )
    assert rc == 2
    assert not any(outside.iterdir())

    # Dangling ancestor symlink also fails cleanly with exit 2 and no partial writes.
    (repo / ".claude").unlink()
    (repo / ".claude").symlink_to(tmp_path / "nonexistent")
    rc_dangling = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude",
            "--yes",
        ]
    )
    assert rc_dangling == 2
    assert not (repo / ".anvil-review.toml").exists()

    # Symlinked Hermes profile dir is ignored safely without escaping hermes_home.
    home_dir = tmp_path / "home"
    hermes_dir = tmp_path / "hermes"
    (hermes_dir / "profiles").mkdir(parents=True)
    (hermes_dir / "profiles" / "evil").symlink_to(outside)
    rc_hermes = cli.main(
        [
            "init",
            "--scope",
            "global",
            "--harnesses",
            "hermes",
            "--home-dir",
            str(home_dir),
            "--hermes-home",
            str(hermes_dir),
            "--yes",
        ]
    )
    assert rc_hermes == 0
    assert (hermes_dir / "skills" / "anvil-review" / "SKILL.md").is_file()
    assert not any(outside.iterdir())


def test_non_bmp_unicode_label_valid_toml(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    rc = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude",
            "--label",
            "🚀=docs/**",
            "--home-dir",
            str(home_dir),
            "--yes",
        ]
    )
    assert rc == 0
    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "unicode label policy")
    loaded = load_repo_policy(repo, "HEAD")
    assert loaded.label_rules["🚀"] == ["docs/**"]


def test_cli_init_interactive_tty_and_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"

    class _FakeTty(io.StringIO):
        def isatty(self) -> bool:
            return True

    answers = "\n".join(
        [
            "repo",
            str(repo),
            "claude",
            "none",
            "none",
            "n",
            "n",
            "none",
            "",  # accept --max-inline-comments 9 passed on CLI
            "n",
            "n",
            "n",
            "y",
        ]
    ) + "\n"
    monkeypatch.setattr(sys, "stdin", _FakeTty(answers))
    rc = cli.main(
        [
            "init",
            "--repo",
            str(repo),
            "--max-inline-comments",
            "9",
            "--home-dir",
            str(home_dir),
        ]
    )
    assert rc == 0
    assert "max_inline_comments = 9" in (repo / ".anvil-review.toml").read_text(encoding="utf-8")

    # Ctrl-C / EOF returns exit 130 cleanly.
    monkeypatch.setattr(sys, "stdin", _FakeTty(""))
    rc_eof = cli.main(["init", "--repo", str(repo), "--home-dir", str(home_dir)])
    assert rc_eof == 130


def test_cli_init_subprocess_smoke(tmp_path: Path) -> None:
    repo = _init_sample_repo(tmp_path)
    home_dir = tmp_path / "home"
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "anvil_review",
            "init",
            "--repo",
            str(repo),
            "--scope",
            "repo",
            "--harnesses",
            "claude,codex",
            "--home-dir",
            str(home_dir),
            "--yes",
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["scope"] == "repo"
    assert payload["harnesses"] == ["claude", "codex"]
    assert str(repo / ".anvil-review.toml") in payload["written"]
    assert str(repo / ".codex" / "agents" / "anvil-reviewer.toml") in payload["written"]
