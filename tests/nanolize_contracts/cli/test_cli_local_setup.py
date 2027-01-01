import json
import tomllib

import pytest

from anvil_review.cli import main, probe_harnesses


def test_harness_listing_with_empty_search_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    modes = {
        "claude": "setting-sources",
        "codex": "sandbox-read-only",
        "agy": "plan-sandbox",
        "pi": "tools-allowlist",
    }
    expected = {
        name: {
            "available": False, "binary": name, "path": None, "version": None,
            "supports_json_schema": False, "confinement_mode": mode,
        }
        for name, mode in modes.items()
    }
    expected["mock"] = {
        "available": True, "binary": "(builtin)", "path": "builtin", "version": "mock-v1",
        "supports_json_schema": False, "confinement_mode": "in-memory",
    }
    assert probe_harnesses() == expected
    assert main(["harnesses", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == json.dumps(expected, indent=2) + "\n"
    assert main(["harnesses"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        "claude   available=False version=- path=missing confinement_mode=setting-sources supports_json_schema=False",
        "codex    available=False version=- path=missing confinement_mode=sandbox-read-only supports_json_schema=False",
        "agy      available=False version=- path=missing confinement_mode=plan-sandbox supports_json_schema=False",
        "pi       available=False version=- path=missing confinement_mode=tools-allowlist supports_json_schema=False",
        "mock     available=True  version=mock-v1 path=builtin confinement_mode=in-memory supports_json_schema=False",
    ]


def test_doctor_warning_only_fails_under_strict_mode(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    arguments = [
        "harnesses", "--doctor", "--home-dir", str(tmp_path), "--skip-mcp-probe",
        "--mcp-timeout", "60",
    ]
    assert main(arguments) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        "Harness Doctor: PASS (passed=4, warnings=1, failed=0)",
        "  [PASS] config_load: Configuration loaded cleanly",
        "  [WARN] configured_harnesses: No non-mock CLI harness is currently available",
        "  [PASS] role_independence_and_routing: Reviewer and adjudicator routing pass independence checks",
        "  [PASS] pricing_coverage: All configured models resolve to explicit pricing rules",
        "  [PASS] mcp_launcher_hygiene: Audited 0 MCP server config(s)",
    ]
    assert main([*arguments, "--strict", "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["ok"] is False
    assert report["strict"] is True
    assert (report["passed_count"], report["warning_count"], report["failed_count"]) == (4, 1, 0)
    assert report["mcp_servers"] == []
    assert [(item["id"], item["status"]) for item in report["checks"]] == [
        ("config_load", "pass"),
        ("configured_harnesses", "warn"),
        ("role_independence_and_routing", "pass"),
        ("pricing_coverage", "pass"),
        ("mcp_launcher_hygiene", "pass"),
    ]


@pytest.mark.parametrize("options", [["--base", "HEAD"], ["--mcp-timeout", "3.0"], ["--canary-timeout", "45"]])
def test_explicit_default_still_requires_doctor(options, capsys):
    assert main(["harnesses", *options]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "ok": False,
        "error": (
            "Doctor flags (--repo, --base, --no-repo-config, --home-dir, --mcp-timeout, "
            "--skip-mcp-probe, --canary, --canary-timeout, --strict) require --doctor"
        ),
    }


def test_policy_preview_install_repeat_conflict_and_force(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "project"
    repo.mkdir()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    policy = repo / ".anvil-review.toml"
    arguments = [
        "init", "--scope", "repo", "--harnesses", "none", "--repo", str(repo),
        "--home-dir", str(tmp_path), "--json", "--always-include", "none",
        "--charter-doc", "none", "--contract-doc", "src/**,lib/**=CONTRACT.md:80",
        "--ignore-path", " out/** ", "--ignore-path", "dist/**",
        "--enable-charter-gate", "--charter-max-subsystems", "2",
        "--label", "api=src/**,docs/**", "--max-inline-comments",
    ]

    def initialize(limit, *options):
        assert main([*arguments, str(limit), *options]) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        result = json.loads(captured.out)
        assert result["ok"] is True
        assert result["harnesses"] == []
        assert result["scope"] == "repo"
        assert result["repo_root"] == str(repo)
        return result

    expected = {
        "ignore_paths": ["out/**", "dist/**"],
        "max_inline_comments": 0,
        "tier_thresholds": {
            "light_max_lines": 150, "light_max_files": 3, "deep_min_lines": 1000, "deep_min_files": 15,
        },
        "contract_docs": [{"path_globs": ["src/**", "lib/**"], "doc": "CONTRACT.md", "max_bytes": 80}],
        "charter_gate": {"enabled": True, "tiers": ["deep"], "max_subsystems": 2},
        "labels": {"api": ["src/**", "docs/**"]},
    }
    preview = initialize(0, "--dry-run")
    assert preview["dry_run"] is True
    assert preview["written"] == [str(policy)]
    assert tomllib.loads(preview["policy_toml"]) == expected
    assert list(repo.iterdir()) == []

    installed = initialize(0)
    assert installed["dry_run"] is False
    assert installed["written"] == [str(policy)]
    assert list(repo.iterdir()) == [policy]
    assert tomllib.loads(policy.read_bytes().decode("utf-8")) == expected
    unchanged = initialize(0)
    assert unchanged["written"] == []
    assert unchanged["unchanged"] == [str(policy)]
    assert unchanged["skipped"] == []

    conflict = initialize(1)
    assert conflict["written"] == []
    assert conflict["skipped"] == [str(policy)]
    assert conflict["warnings"] == [f"Skipped existing differing file without --force: {policy}"]
    assert tomllib.loads(policy.read_bytes().decode("utf-8")) == expected
    forced = initialize(1, "--force")
    assert forced["force"] is True
    assert forced["written"] == [str(policy)]
    assert forced["skipped"] == []
    assert tomllib.loads(policy.read_bytes().decode("utf-8")) == {**expected, "max_inline_comments": 1}
