from .doctor import format_doctor_text, run_harness_doctor
from .profile import detect_case_regressions, format_profile_text, profile_case_dir, profile_eval_receipt
from .validate import (combine_validation_reports, validate_case_dir, validate_comparison_receipt,
                       validate_corpus_manifest, validate_eval_receipt)
from .models import StageTelemetry
from .context_pack import ContextPack, build_context_pack, format_context_pack_markdown
from .prompts import build_blind_shared_prefix, serialize_json_schema

from .compare import (CandidateSpec, ComparisonThresholds, CompareConfigError, parse_candidate_spec,
                      load_baseline_receipt_row, load_candidate_matrix, build_finding_overlap_matrix,
                      run_diff_comparison, run_corpus_comparison, select_comparison_winner,
                      render_comparison_markdown, render_comparison_html, write_comparison_bundle)

__version__ = '0.2.5b1'
__all__ = ['__version__', *sorted(name for name, value in globals().items()
                                  if not name.startswith('_') and callable(value))]
