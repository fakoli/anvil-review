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
from .models import StageTelemetry
from .profile import (
    format_profile_text,
    profile_case_dir,
    profile_eval_receipt,
)

__all__ = [
    "__version__",
    "CandidateSpec",
    "CompareConfigError",
    "ComparisonThresholds",
    "StageTelemetry",
    "build_finding_overlap_matrix",
    "combine_validation_reports",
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
    "select_comparison_winner",
    "validate_case_dir",
    "validate_comparison_receipt",
    "validate_corpus_manifest",
    "validate_eval_receipt",
    "write_comparison_bundle",
]

__version__ = "0.2.0"
