from anvil_review.cli import build_parser, main


def run_options(tmp_path, *options):
    return main([
        "run", "--repo", str(tmp_path / "repo"), "--base", "main",
        "--out", str(tmp_path / "case"), "--harness", "mock", "--model", "mock-v1",
        *options,
    ])


def scenario_run_empty_stages(tmp_path):
    return run_options(tmp_path, "--stages", " , , ")


def scenario_run_stage_harness_without_equals(tmp_path):
    return run_options(tmp_path, "--stage-harness", "explorer")


def scenario_run_empty_stage_model_key(tmp_path):
    return run_options(tmp_path, "--stage-model", "  =small")


def scenario_run_blank_harness_model_value(tmp_path):
    return run_options(tmp_path, "--harness-model", "mock=  ")


def scenario_run_adjudicator_harness_disagrees_with_verifier(tmp_path):
    return run_options(
        tmp_path, "--adjudicator-harness", "mock", "--stage-harness", "verifier_judge=host",
    )


def scenario_run_adjudicator_model_disagrees_with_verifier(tmp_path):
    return run_options(
        tmp_path, "--stage-model", "verifier_judge=judge-a", "--adjudicator-model", "judge-b",
    )


def scenario_run_adjudicator_effort_disagrees_with_verifier(tmp_path):
    return run_options(
        tmp_path, "--stage-effort", "verifier_judge=low", "--adjudicator-effort", "high",
    )


def scenario_run_fallback_effort_without_harness(tmp_path):
    return run_options(tmp_path, "--fallback-effort", "high")


def scenario_run_adjudicator_fallback_model_without_harness(tmp_path):
    return run_options(tmp_path, "--adjudicator-fallback-model", "secondary")


def scenario_run_mixed_case_host_as_fallback(tmp_path):
    return run_options(tmp_path, "--fallback-harness", " Host ")


def scenario_run_stage_delegated_with_adjudicator_fallback(tmp_path):
    return run_options(
        tmp_path, "--stage-harness", "explorer=host", "--adjudicator-fallback-harness", "mock",
    )


def scenario_run_cost_nan(tmp_path):
    return run_options(tmp_path, "--max-cost-usd", "nan")


def scenario_run_cost_below_zero(tmp_path):
    return run_options(tmp_path, "--max-cost-usd=-0.0000001")


def scenario_run_untrusted_adjudicator_on_host(tmp_path):
    return run_options(tmp_path, "--trust", "untrusted", "--adjudicator-harness", "host")


def scenario_run_contradictory_openshell_sources(tmp_path):
    return run_options(
        tmp_path, "--sandbox-backend", "openshell", "--openshell-template", "small",
        "--openshell-from", "example:latest",
    )


def scenario_run_zero_workers(tmp_path):
    return run_options(tmp_path, "--max-workers", "0")


def scenario_harnesses_doctor_explicit_default_timeout_without_canary():
    return main(["harnesses", "--doctor", "--canary-timeout", "45"])


def scenario_harnesses_doctor_zero_mcp_timeout(tmp_path):
    return main(["harnesses", "--doctor", "--home-dir", str(tmp_path), "--mcp-timeout", "0"])


def scenario_harnesses_doctor_mcp_timeout_just_above_limit(tmp_path):
    return main(["harnesses", "--doctor", "--home-dir", str(tmp_path), "--mcp-timeout", "60.001"])


def scenario_init_empty_harness_list():
    return main(["init", "--json", "--dry-run", "--harnesses", ""])


def scenario_init_negative_comment_limit():
    return main(["init", "--dry-run", "--max-inline-comments", "-1"])


def scenario_serve_host_for_reply_stage():
    return main(["serve", "--check-config", "--harness", "mock", "--stage-harness", "thread_reply=host"])


def scenario_eval_empty_ablation_profiles(tmp_path):
    manifest = tmp_path / "corpus.json"
    manifest.write_bytes(b"{}")
    return main(["eval", "--manifest", str(manifest), "--harness", "mock", "--profiles", " , "])


def scenario_eval_markdown_without_ablation(tmp_path):
    return main([
        "eval", "--manifest", str(tmp_path / "corpus.json"), "--harness", "mock",
        "--markdown-out", str(tmp_path / "table.md"),
    ])


def scenario_compare_no_target():
    return main(["compare", "--json"])


def scenario_compare_both_target_modes():
    return main(["compare", "--repo", "demo", "--manifest", "sample.json"])


def scenario_compare_missing_base():
    return main(["compare", "--repo", "demo", "--head", "WORKTREE"])


def scenario_compare_frozen_baseline_without_challenger():
    return main(["compare", "--manifest", "sample.json", "--baseline-receipt", "baseline.json"])


def scenario_compare_repeated_candidate_name(tmp_path):
    return main([
        "compare", "--repo", str(tmp_path), "--base", "main",
        "--candidate", "name=one,harness=mock", "--candidate", "name=one,harness=mock",
    ])


def scenario_compare_above_maximum_precision():
    return main([
        "compare", "--manifest", "sample.json", "--min-precision", "101",
        "--candidate", "name=a,harness=mock", "--candidate", "name=b,harness=mock",
    ])


def scenario_compare_adjudicate_unmatched_alias():
    options = build_parser().parse_args([
        "compare", "--manifest", "sample.json", "--adjudicate-unmatched",
        "--candidate", "name=a,harness=mock", "--candidate", "name=b,harness=mock",
        "--judge-harness", "mock", "--judge-effort", "high", "--line-tolerance", "0",
    ])
    return [options.adjudicate, options.judge_harness, options.judge_effort, options.candidate, options.line_tolerance]


def scenario_validate_no_target():
    return main(["validate", "--json"])


def scenario_validate_receipt_array_and_absent_case(tmp_path):
    receipt = tmp_path / "receipt.json"
    receipt.write_bytes(b"[]")
    return main(["validate", "--eval-receipt", str(receipt), "--case-dir", str(tmp_path / "absent")])


def scenario_validate_empty_case_without_redaction_scan(tmp_path):
    directory = tmp_path / "empty"
    directory.mkdir()
    return main(["validate", "--case-dir", str(directory), "--skip-redaction-check", "--json"])


def scenario_profile_without_source():
    return main(["profile"])


def scenario_profile_zero_round():
    return main(["profile", "--case-dir", "sample", "--round", "0"])


def scenario_profile_zero_top():
    return main(["profile", "--eval-receipt", "receipt.json", "--top", "0"])


def scenario_profile_unknown_name_with_unsorted_profiles(tmp_path):
    receipt = tmp_path / "evaluation.json"
    receipt.write_bytes(b'{"profiles": {"standard": {}, "deep": {}}}')
    return main(["profile", "--eval-receipt", str(receipt), "--profile", "light"])


def scenario_webhook_unsupported_event_with_empty_payload(tmp_path):
    payload = tmp_path / "event.json"
    payload.write_bytes(b"{}")
    return main(["webhook-check", "--event", "ping", "--payload", str(payload)])


def scenario_render_url_with_userinfo(tmp_path):
    return main([
        "render", "--case-dir", str(tmp_path), "--public-base-url", "https://reader@example.test/",
    ])
