from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .case_store import case_lock, load_case
from .render import render_case_bundle


def validate_case_remote(remote: str, public_base_url: str | None) -> None:
    match = re.fullmatch(r'[a-zA-Z0-9][\w-]*:([^:\\\x00-\x1f]+)',remote,re.ASCII)
    if not match or {'','.','..'}.intersection(match[1].split('/')):
        raise ValueError('Use a named rclone destination such as reports:bucket or reports:bucket/prefix.')
    if not public_base_url:
        raise ValueError('--case-remote requires --public-base-url for readers.')
    if not shutil.which('rclone'):
        raise ValueError('Install rclone on the publishing host to use --case-remote.')


def upload_case(case_dir: Path, remote: str, public_base_url: str) -> str:
    validate_case_remote(remote,public_base_url)
    with case_lock(case_dir) as directory, tempfile.TemporaryDirectory() as folder:
        case = load_case(directory)
        if not re.fullmatch(r'[A-Za-z0-9][\w.-]*',case.case_id,re.ASCII):
            raise ValueError('Cannot publish an unsafe Case File ID.')
        repo = Path(case.repo)
        if repo.is_absolute():
            case.repo = repo.name
        root = Path(folder)
        render_case_bundle(directory,case,export_dir=root,public_base_url=public_base_url)
        suffix = '/cases/'+case.case_id
        destination = remote+suffix

        def transfer(action,*args):
            command = ['rclone',action,*args,'--metadata-set','cache-control=no-cache','--s3-no-check-bucket']
            discard = subprocess.DEVNULL
            process = subprocess.run(command,check=False,cwd=root,timeout=300,stdin=discard,stdout=discard,stderr=discard)
            if process.returncode:
                raise OSError(f'Case File upload failed (rclone {action} exited {process.returncode}). '
                              "Check the service account's remote configuration and bucket permissions.")

        includes = [part for name in ('assets','reports','rounds') for part in ('--include',f'/{name}/**')]
        transfer('copy',folder,destination,*includes,'--checksum','--no-traverse')
        transfer('copyto',str(root/'case.html'),destination+'/case.html','--ignore-times')
    return public_base_url.rstrip('/')+suffix+'/case.html'
