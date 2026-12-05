"""CLI interface for Anvil Review."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import os
from typing import Sequence

from .case_store import load_or_create_case
from .github_app import route_github_event, verify_webhook_signature
from .harnesses import probe_harnesses
from .models import SPECIALIST_STAGES
from .pipeline import run_review_pipeline
from .render import render_case_bundle


def _parse_stage_overrides(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected STAGE=HARNESS, got {item!r}")
        stage, harness = item.split("=", 1)
        out[stage.strip()] = harness.strip()
    return out


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for ``anvil-review``."""
    parser = argparse.ArgumentParser(
        prog="anvil-review",
        description="Cleanroom multi-harness adversarial code-review pipeline",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_h = sub.add_parser("harnesses", help="Inspect available local CLI harnesses")
    p_h.add_argument("--json", action="store_true", help="Emit JSON output")

    p_run = sub.add_parser("run", help="Run 3-stage adversarial review and render Case File")
    p_run.add_argument("--repo", required=True, help="Target git repository path")
    p_run.add_argument("--base", required=True, help="Base git ref/SHA to diff against")
    p_run.add_argument("--head", default="HEAD", help="Head git ref/SHA or WORKTREE")
    p_run.add_argument("--out", required=True, help="Output Case File directory")
    p_run.add_argument("--harness", default="claude", help="Default CLI harness")
    p_run.add_argument(
        "--stage-harness",
        action="append",
        default=[],
        help="Override harness for one stage (STAGE=HARNESS)",
    )
    p_run.add_argument("--model", default=None, help="Optional model override")
    p_run.add_argument("--effort", default=None, help="Optional reasoning/effort override")
    p_run.add_argument("--title", default="", help="Optional Case File title")
    p_run.add_argument("--timeout", type=int, default=300, help="Per-stage timeout seconds")
    p_run.add_argument("--max-workers", type=int, default=4, help="Max parallel specialists")
    p_run.add_argument(
        "--stages",
        default=",".join(SPECIALIST_STAGES),
        help="Comma-separated specialist stages to run in Stage 2",
    )
    p_run.add_argument("--json", action="store_true", help="Emit JSON summary")

    p_ren = sub.add_parser("render", help="Re-render static HTML/Markdown from an existing Case File")
    p_ren.add_argument("--case-dir", required=True, help="Existing Case File directory")

    p_wh = sub.add_parser("webhook-check", help="Dry-run GitHub webhook signature & routing")
    p_wh.add_argument("--event", required=True, help="GitHub event header (e.g. pull_request)")
    p_wh.add_argument("--payload", required=True, help="Path to JSON payload file")
    p_wh.add_argument("--signature", default=None, help="Optional X-Hub-Signature-256 value")
    p_wh.add_argument("--secret-env", default=None, help="Env var holding webhook secret")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "harnesses":
        data = probe_harnesses()
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            for name, info in data.items():
                status = info["path"] if info["available"] else "missing"
                print(f"{name:8s} available={str(info['available']):5s} path={status}")
        return 0

    if args.command == "run":
        specialists = tuple(s.strip() for s in args.stages.split(",") if s.strip())
        overrides = _parse_stage_overrides(args.stage_harness)
        result = run_review_pipeline(
            repo=args.repo,
            base_ref=args.base,
            head_ref=args.head,
            out_dir=args.out,
            harness_name=args.harness,
            stage_harnesses=overrides,
            model=args.model,
            effort=args.effort,
            title=args.title,
            timeout_s=args.timeout,
            max_workers=args.max_workers,
            specialists=specialists,
        )
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            s = result["summary"]
            outs = result["outputs"]
            print(
                f"Round {result['round_number']} complete ({result['head_sha'][:12]}): "
                f"{s['recommendation']} "
                f"[blockers={s['blockers']} should_fix={s['should_fix']} "
                f"subtract={s['subtract']} nits={s['nits']} dropped={s['dropped']}]"
            )
            print(f"Case HTML: {outs['case_html']}")
            print(f"PR Comment: {outs['pr_comment_md']}")
        return 0

    if args.command == "render":
        case_dir = Path(args.case_dir).resolve()
        case = load_or_create_case(case_dir, repo=str(case_dir), base_ref="HEAD")
        outs = render_case_bundle(case_dir, case)
        print(json.dumps(outs, indent=2))
        return 0

    if args.command == "webhook-check":
        raw = Path(args.payload).read_bytes()
        sig_ok: bool | None = None
        if args.secret_env:
            secret = os.environ.get(args.secret_env, "")
            sig_ok = verify_webhook_signature(secret, raw, args.signature)
        decision = route_github_event(args.event, json.loads(raw.decode("utf-8")))
        out = {"signature_valid": sig_ok, **decision.to_dict()}
        print(json.dumps(out, indent=2))
        return 0

    return 1
