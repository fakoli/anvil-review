"""Persistent multi-round Case File storage for Anvil Review."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import uuid

from .models import CaseRecord, RoundRecord


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def load_or_create_case(
    case_dir: str | Path,
    *,
    repo: str,
    base_ref: str,
    title: str = "",
) -> CaseRecord:
    """Load an existing ``case.json`` or initialize a new CaseRecord."""
    root = Path(case_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    case_file = root / "case.json"
    if case_file.exists():
        data = json.loads(case_file.read_text(encoding="utf-8"))
        case = CaseRecord.from_dict(data)
        if title and not case.title:
            case.title = title
        return case
    return CaseRecord(
        case_id=str(uuid.uuid4()),
        title=title or f"Review {Path(repo).name}",
        repo=str(Path(repo).resolve()),
        base_ref=base_ref,
        created_at=utc_now_iso(),
        rounds=[],
    )


def save_case(case_dir: str | Path, case: CaseRecord) -> Path:
    """Persist ``case.json`` cleanly and return its path."""
    root = Path(case_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    case_file = root / "case.json"
    case_file.write_text(json.dumps(case.to_dict(), indent=2) + "\n", encoding="utf-8")
    return case_file


def save_round_artifact(
    case_dir: str | Path,
    round_number: int,
    stage: str,
    content: str,
) -> tuple[str, Path]:
    """Write a stage Markdown report under ``rounds/round-NN/<stage>.md``."""
    root = Path(case_dir).resolve()
    relpath = f"rounds/round-{round_number:02d}/{stage}.md"
    target = root / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content.rstrip() + "\n", encoding="utf-8")
    return relpath, target


def save_round_record(case_dir: str | Path, round_record: RoundRecord) -> Path:
    """Persist ``rounds/round-NN/round.json``."""
    root = Path(case_dir).resolve()
    target = root / f"rounds/round-{round_record.round_number:02d}/round.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(round_record.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    return target


def read_prior_explorer(case_dir: str | Path, case: CaseRecord) -> tuple[str | None, str | None]:
    """Return ``(prior_head_sha, prior_explorer_markdown)`` from the latest round."""
    if not case.rounds:
        return None, None
    last = case.rounds[-1]
    explorer = last.stages.get("explorer")
    if explorer is None:
        return last.head_sha, None
    path = Path(case_dir).resolve() / explorer.report_relpath
    if not path.exists():
        return last.head_sha, None
    return last.head_sha, path.read_text(encoding="utf-8")
