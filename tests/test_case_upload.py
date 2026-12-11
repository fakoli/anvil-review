"""Case File uploads contain reader artifacts and change the index last."""

from pathlib import Path
import subprocess

import pytest

from anvil_review import case_upload
from anvil_review.case_store import load_or_create_case, save_case, save_round_artifact
from anvil_review.models import RoundRecord, StageArtifact


def test_publish_stages_only_reader_files_and_commits_index_last(tmp_path, monkeypatch):
    case = load_or_create_case(tmp_path, title="Example review")
    relative, source = save_round_artifact(tmp_path, 1, "verifier_judge", "Approve")
    stage = StageArtifact("verifier_judge", "mock", "test", 0, 1.0, relative)
    case.rounds.append(RoundRecord(1, case.created_at, "aaa", "bbb", None, "mock",
                                   stages={"verifier_judge": stage}))
    save_case(tmp_path, case)
    (tmp_path / "operator-notes.txt").write_text("private")
    monkeypatch.setattr(case_upload.shutil, "which", lambda name: "/usr/bin/rclone")
    calls = []
    fail_copy = False

    def transfer(argv, **kwargs):
        calls.append(argv[1])
        staging = Path(kwargs["cwd"])
        assert (staging / relative).read_text().strip() == "Approve"
        assert not (staging / "operator-notes.txt").exists()
        assert not list(staging.rglob("*.json"))
        return subprocess.CompletedProcess(argv, int(fail_copy))

    monkeypatch.setattr(case_upload.subprocess, "run", transfer)
    remote = "reports:bucket/team"
    url = "https://reviews.example.test/team"
    assert case_upload.upload_case(tmp_path, remote, url) == f"{url}/cases/{case.case_id}/case.html"
    assert calls == ["copy", "copyto"]
    calls.clear()
    fail_copy = True
    with pytest.raises(OSError, match="upload failed"):
        case_upload.upload_case(tmp_path, remote, url)
    assert calls == ["copy"]
    source.unlink()
    source.symlink_to(tmp_path / "operator-notes.txt")
    with pytest.raises(ValueError, match="symlinked"):
        case_upload.upload_case(tmp_path, remote, url)
    assert calls == ["copy"]


@pytest.mark.parametrize("remote", ["--flag", ":s3:bucket", "s3:bucket/../private", "s3,token=x:bucket"])
def test_reject_embedded_credentials_and_ambiguous_destinations(remote):
    with pytest.raises(ValueError, match="named rclone"):
        case_upload.validate_case_remote(remote, "https://reviews.example.test")
