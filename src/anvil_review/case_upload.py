"""Publish the reader-facing Case File bundle to an operator's named rclone remote."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from .case_store import case_lock, load_case
from .render import render_case_bundle


def validate_case_remote(remote: str, public_base_url: str | None) -> None:
    name, separator, path = remote.partition(":")
    if (
        not separator
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*", name)
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or any(ord(ch) < 32 or ch in "\\:" for ch in path)
    ):
        raise ValueError("Use a named rclone destination such as reports:bucket or reports:bucket/prefix.")
    if not public_base_url:
        raise ValueError("--case-remote requires --public-base-url for readers.")
    if not shutil.which("rclone"):
        raise ValueError("Install rclone on the publishing host to use --case-remote.")


def upload_case(case_dir: Path, remote: str, public_base_url: str) -> str:
    """Upload linked assets before replacing the stable case.html entry point."""
    validate_case_remote(remote, public_base_url)
    with case_lock(case_dir) as root, tempfile.TemporaryDirectory() as temp:
        case = load_case(root)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", case.case_id):
            raise ValueError("Cannot publish an unsafe Case File ID.")
        if Path(case.repo).is_absolute():
            case.repo = Path(case.repo).name
        staging = Path(temp)
        render_case_bundle(root, case, public_base_url=public_base_url, export_dir=staging)
        destination = f"{remote}/cases/{case.case_id}"
        common = ["--metadata-set", "cache-control=no-cache", "--s3-no-check-bucket"]
        transfers = [
            ["copy", str(staging), destination, "--include", "/assets/**", "--include", "/reports/**",
             "--include", "/rounds/**", "--checksum", "--no-traverse"],
            ["copyto", str(staging / "case.html"), f"{destination}/case.html", "--ignore-times"],
        ]
        for transfer in transfers:
            result = subprocess.run(
                ["rclone", *transfer, *common], cwd=staging, timeout=300, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
            if result.returncode:
                raise OSError(
                    f"Case File upload failed (rclone {transfer[0]} exited {result.returncode}). "
                    "Check the service account's remote configuration and bucket permissions."
                )
    return f"{public_base_url.rstrip('/')}/cases/{case.case_id}/case.html"
