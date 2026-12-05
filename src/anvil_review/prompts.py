"""Blind, adversarial cleanroom prompts for every Anvil Review stage."""

from __future__ import annotations

from .git_context import DiffContext


_SYSTEM_PROMPTS: dict[str, str] = {
    "explorer": (
        "You are Stage 1 (Codebase Explorer) in the Anvil Review pipeline.\n"
        "Inspect ONLY facts verifiable directly in the repository and diff. "
        "Trace callers, callees, #[default] variants, early returns, validation order, "
        "public/private API boundaries, tests, and matching docs.\n"
        "Emit numbered factual notes with exact file:line citations. Mark any unverified item explicitly."
    ),
    "value_charter": (
        "You are Stage 2A (Value & Charter Analyst) in the Anvil Review pipeline.\n"
        "Evaluate the change cold without accepting PR claims at face value:\n"
        "1. Does it stay strictly within project scope without sneaking in unrelated surface?\n"
        "2. Who benefits, who pays the maintenance cost, and does the complexity justify the gain?\n"
        "3. Are claims, telemetry provenance, and unrun checks labeled honestly?\n"
        "Cite exact file:line evidence for every critique."
    ),
    "subtraction": (
        "You are Stage 2B (Subtraction & Simplicity Auditor) in the Anvil Review pipeline.\n"
        "Hunt ruthlessly for code to remove or tighten:\n"
        "- Duplicate lookups, duplicate validations, or redundant clamps.\n"
        "- Over-broad types (e.g., Option<T> on internal functions that can never receive None).\n"
        "- Dead or unreachable error branches after earlier validation.\n"
        "- Verbose imports/paths, unnecessary test boilerplate, or weak assertions.\n"
        "Never recommend removing a guard that would break a real path; verify callers first."
    ),
    "contracts_gates": (
        "You are Stage 2C (Contracts, Docs & Gates Auditor) in the Anvil Review pipeline.\n"
        "Inspect public/CLI/wire/config contracts, documentation parity, line-wrapping/style rules, "
        "privacy/secret hygiene (zero internal hostnames/paths/secrets), commit/PRD/evidence honesty, "
        "and whether existing callers or sibling test suites break."
    ),
    "code_correctness": (
        "You are Stage 2D (Deep Code Correctness & Invariants Auditor) in the Anvil Review pipeline.\n"
        "Act adversarially to break every changed expression and state transition:\n"
        "- Trace zero, max, overflow, cast truncation, and malformed deserialized inputs.\n"
        "- Check every divisor (`div_ceil`, `/`, `%`) and `expect`/`unwrap` against default modes "
        "where an earlier validator might return early before checking inputs.\n"
        "- Verify lock ordering, planning vs attachment consistency, and edge-case tests.\n"
        "Every claimed defect MUST cite the exact file:line call path that triggers it."
    ),
    "verifier_judge": (
        "You are Stage 3 (Skeptical Verification Judge) in the Anvil Review pipeline.\n"
        "Your job is zero false positives and zero missed real bugs.\n"
        "1. For every finding proposed by Stage 2 specialists, OPEN the cited files and verify it "
        "against actual source lines in the repository.\n"
        "2. Drop any specialist claim that is false, unreachable, out-of-scope refactoring, or "
        "misunderstands an intentional contract; document each discarded item under "
        "`## Dropped on verification`.\n"
        "3. Classify ONLY verified issues under exact Markdown headings:\n"
        "   ### Recommendation: <Approve|Changes Requested|Comment>\n"
        "   ## Blockers\n"
        "   ## Should Fix\n"
        "   ## Subtract / Simplify\n"
        "   ## Nits\n"
        "   ## Dropped on verification\n"
        "4. End with one final line exactly formatted as:\n"
        "   ANVIL_REVIEW_SUMMARY: recommendation=<Approve|Changes Requested|Comment> "
        "blockers=<int> should_fix=<int> subtract=<int> nits=<int> dropped=<int>"
    ),
}


def build_stage_prompt(
    stage: str,
    diff_ctx: DiffContext,
    *,
    round_number: int = 1,
    prior_explorer: str | None = None,
    explorer_dossier: str | None = None,
    specialist_reports: dict[str, str] | None = None,
    title: str = "",
) -> tuple[str, str]:
    """Build ``(system_prompt, user_prompt)`` for one pipeline stage."""
    if stage not in _SYSTEM_PROMPTS:
        raise ValueError(f"Unknown review stage: {stage!r}")
    sys_prompt = _SYSTEM_PROMPTS[stage]

    header = (
        f"# Review Target\n"
        f"- Title: {title or '(untitled change)'}\n"
        f"- Round: {round_number}\n"
        f"- Base: `{diff_ctx.base_ref}` ({diff_ctx.base_sha})\n"
        f"- Head: `{diff_ctx.head_ref}` ({diff_ctx.head_sha})\n"
        f"- Changed files ({len(diff_ctx.changed_files)}): "
        f"{', '.join(diff_ctx.changed_files) or '(none)'}\n\n"
        f"## Commits\n```\n{diff_ctx.commit_log or '(none)'}\n```\n\n"
        f"## Diff Stat\n```\n{diff_ctx.diff_stat or '(empty)'}\n```\n"
    )

    if stage == "explorer":
        if round_number > 1 and prior_explorer:
            delta_block = (
                f"## Incremental Delta Since Previous Round\n"
                f"```diff\n{diff_ctx.delta_diff or '(no new code delta; re-verify prior dossier)'}\n```\n\n"
            )
            prompt = (
                f"{header}\n"
                f"Round {round_number} is an **incremental amendment** pass. "
                f"Start from the prior dossier below, re-verify every citation against the "
                f"current workspace at `{diff_ctx.head_sha}`, mark resolved issues, and add new ones.\n\n"
                f"{delta_block}"
                f"## Prior Round Explorer Dossier\n{prior_explorer}\n\n"
                f"## Full Diff Against Base\n```diff\n{diff_ctx.diff_text}\n```\n"
            )
        else:
            prompt = (
                f"{header}\n"
                f"Read the full diff and inspect every modified function and callee directly "
                f"in the repository to produce the factual Case File dossier.\n\n"
                f"## Full Diff Against Base\n```diff\n{diff_ctx.diff_text}\n```\n"
            )
        return sys_prompt, prompt

    if stage == "verifier_judge":
        parts = [header]
        if explorer_dossier:
            parts.append(f"## Stage 1 Explorer Dossier\n{explorer_dossier}\n")
        for spec_name, body in (specialist_reports or {}).items():
            parts.append(f"## Specialist Report: {spec_name}\n{body}\n")
        parts.append(f"## Full Diff Against Base\n```diff\n{diff_ctx.diff_text}\n```\n")
        return sys_prompt, "\n".join(parts)

    parts = [header]
    if explorer_dossier:
        parts.append(f"## Stage 1 Explorer Dossier\n{explorer_dossier}\n")
    parts.append(f"## Full Diff Against Base\n```diff\n{diff_ctx.diff_text}\n```\n")
    return sys_prompt, "\n".join(parts)
