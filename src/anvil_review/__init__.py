"""Cleanroom multi-harness adversarial code-review engine for Anvil."""

from .compare import (
    CandidateSpec,
    CompareConfigError,
    ComparisonThresholds,
    build_finding_overlap_matrix,
    load_baseline_receipt_row,
    load_candidate_matrix,
    parse_candidate_spec,
    render_comparison_html,
    render_comparison_markdown,
    run_corpus_comparison,
    run_diff_comparison,
    select_comparison_winner,
    write_comparison_bundle,
)
from .validate import (
    combine_validation_reports,
    validate_case_dir,
    validate_comparison_receipt,
    validate_corpus_manifest,
    validate_eval_receipt,
)
from .context_pack import (
    ContextPack,
    build_context_pack,
    format_context_pack_markdown,
)
from .doctor import (
    format_doctor_text,
    run_harness_doctor,
)
from .models import StageTelemetry
from .profile import (
    detect_case_regressions,
    format_profile_text,
    profile_case_dir,
    profile_eval_receipt,
)
from .prompts import (
    build_blind_shared_prefix,
    serialize_json_schema,
)

__all__ = [
    "__version__",
    "CandidateSpec",
    "CompareConfigError",
    "ComparisonThresholds",
    "ContextPack",
    "StageTelemetry",
    "build_blind_shared_prefix",
    "build_context_pack",
    "build_finding_overlap_matrix",
    "combine_validation_reports",
    "detect_case_regressions",
    "format_context_pack_markdown",
    "format_doctor_text",
    "format_profile_text",
    "load_baseline_receipt_row",
    "load_candidate_matrix",
    "parse_candidate_spec",
    "profile_case_dir",
    "profile_eval_receipt",
    "render_comparison_html",
    "render_comparison_markdown",
    "run_corpus_comparison",
    "run_diff_comparison",
    "run_harness_doctor",
    "select_comparison_winner",
    "serialize_json_schema",
    "validate_case_dir",
    "validate_comparison_receipt",
    "validate_corpus_manifest",
    "validate_eval_receipt",
    "write_comparison_bundle",
]

__version__ = "0.2.5b1"
