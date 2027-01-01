import argparse


class _Explicit(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        vars(namespace).update({self.dest: values, '_' + self.dest + '_explicit': True})


class Options(argparse.ArgumentParser):
    def option(self, name, description, **kwargs):
        self.add_argument('--' + name, help=description, **kwargs)

    def switch(self, name, description):
        self.option(name, description, action='store_true')

    def finish(self, *, user=False, repo=False, summary=False):
        if user:
            self.switch('no-user-config', 'Ignore operator defaults from ~/.config/anvil-review/config.toml')
        if repo:
            self.switch('no-repo-config', 'Ignore [defaults] execution settings from repository base_sha:.anvil-review.toml')
        self.switch('json', 'Emit JSON summary' if summary else 'Emit JSON output')

    def stage_harness(self):
        self.option('stage-harness', 'Override harness for one stage (STAGE=HARNESS)', action='append', default=[])

    def pins(self):
        for name, description in (
            ('harness-model', 'Pin model for a specific harness (HARNESS=MODEL; repeatable)'),
            ('stage-model', 'Pin model for a specific pipeline stage (STAGE=MODEL; repeatable)'),
            ('stage-effort', 'Override reasoning/effort for a specific stage (STAGE=EFFORT; repeatable)'),
        ):
            self.option(name, description, action='append', default=[])
        for field, description in (
            ('harness', 'Independent Stage 3 frontier adjudicator harness'),
            ('model', 'Stage 3 adjudicator model'),
            ('effort', 'Stage 3 adjudicator reasoning/effort'),
        ):
            self.option('adjudicator-'+field, f'{description} (shorthand for --stage-{field} verifier_judge={field.upper()})', action=_Explicit)
        self.switch('allow-default-model', 'Allow non-mock harnesses to fall back to CLI default models when unpinned')

    def workers(self, action, presets):
        self.option('timeout', 'Per-stage timeout seconds', type=int, default=300, action=action)
        self.option('max-workers', 'Max parallel specialists', type=int, default=4, action=_Explicit)
        self.option('concurrency-preset', 'Stage 2 concurrency preset (auto, local-serialized, parallel)',
                    choices=presets, default='auto', action=action)

    def isolation(self, full):
        self.option('sandbox-backend', 'Execution isolation backend', choices=('local','openshell'),
                    action=_Explicit if full else 'store', default='local')
        if full:
            self.option('openshell-binary', 'OpenShell CLI binary name or path', default='openshell')
            self.option('openshell-gateway', 'Optional OpenShell gateway name')
            self.option('openshell-template', 'Optional OpenShell sandbox template')
            self.option('openshell-from', 'Optional OpenShell sandbox image reference or rootfs archive (.tar/.tar.gz/.tgz)')
            self.option('openshell-policy', 'Optional OpenShell policy YAML/JSON file path')
            self.option('openshell-provider', 'OpenShell provider attachment (repeatable)', action='append', default=[])
            self.option('openshell-cpu', 'Optional OpenShell CPU allocation')
            self.option('openshell-memory', 'Optional OpenShell memory allocation')

    def routing(self, tiers, presets, serving=False):
        action = 'store' if serving else _Explicit
        self.option('harness', 'Default CLI harness', default='claude', action=action)
        self.stage_harness()
        if serving:
            self.option('tier', 'Default review depth tier', choices=tiers, default='auto')
        self.option('model', 'Explicit model for default harness', action=action)
        self.option('effort', 'Optional reasoning/effort override', action=action)
        for prefix, description in (
            ('fallback-', 'Fallback CLI harness used when the primary default harness fails'),
            ('adjudicator-fallback-', 'Fallback CLI harness used specifically when the adjudicator (verifier_judge) fails'),
        ):
            self.option(prefix+'harness', description, action=action)
            self.option(prefix+'model', 'Explicit model for --'+prefix+'harness', action=action)
            self.option(prefix+'effort', 'Optional reasoning/effort override for --'+prefix+'harness', action=action)
        self.option('max-cost-usd', 'Optional per-round USD spend cap (stops launching new stages when exceeded)', type=float, action=action)
        if serving:
            self.escalation(action)
        self.pins()
        if serving:
            self.option('timeout', 'Per-stage timeout seconds', type=int, default=300)
        else:
            self.option('title', 'Optional Case File title', default='')
            self.workers(action, presets)
            self.option('tier', 'Review depth tier (auto, skip, light, standard, deep)', choices=tiers, default='auto', action=action)
            self.option('stages', 'Comma-separated specialist stages to run in Stage 2 (overrides tier specialists)')
        self.isolation(True)

    def escalation(self, action):
        self.option('escalation-stage-model', 'Optional escalated model for Stage 3 verifier_judge on medium_high risk rounds', action=action)

    def tools(self):
        self.switch('no-tools', 'Disable interactive harness tools for Pi (single-shot review from diff and Stage 0 Context Pack)')

    def public_url(self):
        self.option('public-base-url', 'Optional public HTTP/HTTPS base URL for Case File links')

    def bot(self):
        self.option('bot-mention', 'Bot mention trigger (also determines trusted `<slug>[bot]` author for parent finding markers)', default='@anvil-review')
        self.option('opt-out-tag', 'Opt-out marker tag', default='#anvil-review:ignore')

    def thresholds(self, compare=False):
        for name, label, default, validation in (
            ('min-precision', 'min precision %%', 75, 'Min precision %% gate'),
            ('min-recall', 'min recall %%', 50, 'Min recall %% gate'),
            ('max-clean-fpr', 'max clean PR FPR %%', 10, 'Max clean PR FPR %% gate'),
            ('max-p50-latency', 'max p50 latency (s)', 360, 'Max p50 latency (s) gate'),
            ('max-failed-cases', 'max failed cases', 0, 'Max failed cases in eval receipt'),
        ):
            help_text = f'Corpus gate: {label} (default {default})' if compare else validation
            self.option(name, help_text, type=int, default=None if compare else default)


def register(commands, inline_limit, body_limit, tiers, presets, profiles):
    inspect = commands.add_parser('harnesses', help='Inspect available local CLI harnesses')
    inspect.switch('doctor', 'Run zero-LLM headless MCP preflight, launcher lint, and config/pricing checks')
    inspect.option('repo', 'Optional git repository path to audit base_sha:.anvil-review.toml (--doctor only)')
    inspect.option('base', 'Base git ref/SHA when --repo is passed with --doctor (default: HEAD)', default='HEAD', action=_Explicit)
    inspect.switch('no-repo-config', 'Ignore repository [defaults] when --repo is passed with --doctor')
    inspect.option('home-dir', 'Override user home directory for config and MCP discovery (--doctor only)')
    inspect.option('mcp-timeout', 'Per-server headless MCP handshake timeout in seconds (default: 3.0, --doctor only)', type=float, default=3., action=_Explicit)
    inspect.switch('skip-mcp-probe', 'Skip spawning stdio MCP server handshake probes (--doctor only)')
    inspect.switch('canary', 'Run opt-in live 1-turn latency canary across configured harnesses (--doctor only)')
    inspect.option('canary-timeout', 'Per-role timeout in seconds for --canary (default: 45)', type=int, default=45, action=_Explicit)
    inspect.switch('strict', 'Treat doctor warnings as failures (--doctor only)')
    inspect.finish(user=True)

    setup = commands.add_parser('init', help='Interactive setup wizard for harness skills, agents, and .anvil-review.toml')
    setup.option('repo', 'Target repository directory (default: .)', default='.')
    setup.option('scope', 'Deployment scope (both, repo, or global)', choices=('both','repo','global'))
    setup.option('harnesses', "Comma-separated harnesses (claude,codex,agy,pi,hermes), 'all', or 'none'")
    setup.option('always-include', "Always-included repo policy/contract doc path (repeatable, or 'none')", action='append')
    setup.option('charter-doc', "Charter doc path read from base_sha (or 'none')")
    setup.option('contract-doc', "Scoped contract doc mapping GLOB1,GLOB2=DOC[:MAX_BYTES] (repeatable, or 'none')", action='append')
    setup.option('ignore-path', "Glob pattern to exclude from review (repeatable, or 'none')", action='append')
    setup.option('label', "PR label rule LABEL=GLOB1,GLOB2 (repeatable, or 'none')", action='append')
    setup.option('max-inline-comments', 'Maximum inline PR comments per round', type=int, default=inline_limit)
    setup.switch('enable-charter-gate', 'Enable opt-in Stage 0.5 Charter & Scope early-stop gate')
    setup.option('charter-max-subsystems', 'Optional max_subsystems threshold for Stage 0.5 Charter Gate', type=int)
    setup.option('home-dir', 'Override home directory for global harness skill installation')
    setup.option('hermes-home', 'Override Hermes home directory (default: $HERMES_HOME or ~/.hermes)')
    setup.switch('no-comparison-skill', 'Skip installing anvil-review-model-comparison in global scope')
    setup.switch('no-hermes-profiles', 'Skip installing into detected Hermes profile subdirectories')
    setup.switch('dry-run', 'Preview planned file writes and .anvil-review.toml without modifying disk')
    setup.add_argument('-y','--yes', action='store_true', help='Run non-interactively using flags and detected repository defaults')
    setup.switch('force', 'Overwrite differing existing files cleanly (atomic replace)')
    setup.finish()

    review = commands.add_parser('run', help='Run adversarial review and render Case File')
    review.option('repo', 'Target git repository path', required=True)
    review.option('base', 'Base git ref/SHA to diff against', required=True)
    review.option('head', 'Head git ref/SHA or WORKTREE', default='HEAD')
    review.option('out', 'Output Case File directory (defaults to persistent per-branch dir for Round 2+ delta convergence)')
    review.switch('fresh', 'Clear an existing Case File directory and start fresh at Round 1')
    review.routing(tiers, presets)
    review.public_url()
    review.switch('no-language-hints', 'Disable language-specific review hint overlays')
    review.option('pi-answer-reserve', 'Reserve output tokens for each local Pi anvil/llm.primary answer (default: 4096, 0 disables)', type=int)
    review.tools()
    review.switch('strict-specialists', 'Fail the review round if any Stage 2 specialist fails')
    review.switch('evidence-provenance', 'Run opt-in isolated Stage 2 claim-vs-evidence provenance lane')
    review.escalation(_Explicit)
    review.switch('verification-plan', 'Generate a blind post-Approve live/hardware verification plan when blockers == 0')
    review.option('host-dir', 'Work-order directory for host-delegated stages (default: <out>/.host)')
    review.option('trust', "Input trust classification (default: trusted; 'untrusted' rejects host harness)", choices=('trusted','untrusted'), default='trusted')
    review.finish(user=True, repo=True, summary=True)

    render = commands.add_parser('render', help='Re-render static HTML/Markdown from an existing Case File')
    render.option('case-dir', 'Existing Case File directory', required=True)
    render.public_url()
    render.option('case-remote', 'Publish this case to a named rclone remote:bucket[/prefix]')
    render.finish()

    check = commands.add_parser('webhook-check', help='Dry-run GitHub webhook signature & routing')
    check.option('event', 'GitHub event header (e.g. pull_request)', required=True)
    check.option('payload', 'Path to JSON payload file', required=True)
    check.option('signature', 'Optional X-Hub-Signature-256 value')
    check.option('secret-env', 'Env var holding webhook secret')
    check.bot()
    check.finish()

    server = commands.add_parser('serve', help='Run loopback webhook listener, Case File server, and queue coordinator')
    server.option('case-remote', 'Publish each review to a named rclone remote:bucket[/prefix]')
    server.option('bind-host', 'Loopback bind IP (default 127.0.0.1)', default='127.0.0.1')
    server.option('bind-port', 'Webhook HTTP bind port', type=int, default=8787)
    server.option('cases-bind-port', 'Optional separate port for read-only static Case File serving', type=int)
    server.switch('allow-non-loopback', 'Allow binding to a non-loopback address')
    server.public_url()
    server.option('cases-dir', 'Root directory for rendered Case Files', default='.anvil-review/cases')
    server.option('db-path', 'SQLite queue database path', default='.anvil-review/queue.sqlite3')
    server.option('debounce-seconds', 'Per-PR webhook debounce window in seconds', type=float, default=15.)
    server.option('max-webhook-body-bytes', 'Maximum allowed webhook request body size in bytes', type=int, default=body_limit)
    server.option('max-workers', 'Maximum concurrent PR review jobs', type=int, default=2)
    server.routing(tiers, presets, serving=True)
    server.switch('allow-unsandboxed-reviews', 'Allow running non-mock serve PR reviews without OpenShell isolation (all-mock configs are exempt)')
    server.option('repos-dir', 'Optional local bare/mirror repos root')
    server.option('repo-url-template', 'Optional git clone URL template ({repo_full_name}, {owner}, {repo})')
    server.bot()
    server.option('app-id', 'Optional GitHub App ID')
    server.option('app-id-env', 'Env var holding GitHub App ID', default='ANVIL_REVIEW_APP_ID')
    server.option('webhook-secret-env', 'Env var holding GitHub webhook secret', default='ANVIL_REVIEW_WEBHOOK_SECRET')
    server.option('private-key-path', 'Path to GitHub App PEM private key file (or ANVIL_REVIEW_PRIVATE_KEY_PATH env)')
    server.option('private-key-env', 'Env var holding GitHub App PEM private key', default='ANVIL_REVIEW_PRIVATE_KEY_PEM')
    server.option('api-base-url', 'GitHub REST API base URL', default='https://api.github.com')
    server.option('check-name', 'GitHub Check Run name', default='Anvil Review')
    server.option('max-inline-comments', 'Maximum inline review comments per round', type=int, default=inline_limit)
    server.switch('no-repo-activity', 'Disable bounded Stage 0 repo activity / overlap surfacing in explorer prompts')
    server.tools()
    server.switch('check-config', 'Validate configuration and exit without binding ports')
    server.finish(user=True, repo=True)

    evaluate = commands.add_parser('eval', help='Run empirical corpus evaluation or stage ablation')
    evaluate.option('manifest', 'Path to corpus manifest JSON', required=True)
    evaluate.option('out', 'Optional output JSON receipt path')
    evaluate.option('markdown-out', 'Optional output Markdown ablation table path')
    evaluate.switch('ablation', 'Run multi-profile stage-count ablation')
    evaluate.option('profile', 'Single evaluation profile name', default='standard_3spec', choices=profiles)
    evaluate.option('profiles', 'Comma-separated list of ablation profile names')
    evaluate.option('select-profile', 'Explicitly select a winning ablation profile')
    evaluate.option('harness', 'Default review CLI harness', default='claude')
    evaluate.option('model', 'Explicit review model for default harness')
    evaluate.option('effort', 'Optional reasoning/effort override')
    evaluate.pins()
    evaluate.stage_harness()
    evaluate.option('judge-harness', 'Optional evaluation judge harness')
    evaluate.option('judge-model', 'Optional evaluation judge model')
    evaluate.option('judge-effort', 'Optional evaluation judge reasoning/effort level')
    evaluate.switch('adjudicate-unmatched', 'Use an independent cross-family judge harness to adjudicate unmatched defect-PR findings')
    evaluate.switch('no-independent-judge', 'Disable independent-judge enforcement')
    evaluate.isolation(False)
    evaluate.workers('store', presets)
    evaluate.option('out-dir', 'Optional evaluation Case Files output dir')
    evaluate.finish(user=True)

    compare = commands.add_parser('compare', help='Compare multiple models/harnesses side-by-side on one diff or frozen corpus')
    compare.option('repo', 'Target git repo path for single-diff comparison')
    compare.option('base', 'Base git ref/SHA (required with --repo)')
    compare.option('head', 'Head git ref/SHA or WORKTREE (for --repo)', default='HEAD')
    compare.option('manifest', 'Frozen corpus manifest JSON for corpus comparison')
    compare.option('matrix', 'Path to TOML/JSON candidate matrix config')
    compare.option('candidate', 'Candidate key=value spec (e.g. name=base,harness=claude,model=claude-opus-5-5,effort=medium)', action='append', default=[])
    compare.option('baseline', 'Baseline candidate name')
    compare.option('baseline-receipt', 'Optional measured eval receipt JSON to load as frozen baseline (--manifest mode only)')
    compare.option('baseline-profile', 'Optional profile name inside --baseline-receipt')
    compare.option('title', 'Comparison report title', default='')
    compare.option('out-dir', 'Output directory for candidate Case Files & comparison.{json,md,html}')
    compare.option('out', 'Optional output comparison receipt JSON path')
    compare.option('markdown-out', 'Optional output Markdown report path')
    compare.option('html-out', 'Optional output HTML report path')
    compare.option('line-tolerance', 'Line tolerance for matching findings', type=int)
    compare.add_argument('--adjudicate','--adjudicate-unmatched', action='store_true', help='Run cross-family judge adjudication')
    compare.option('judge-harness', 'Cross-family judge CLI harness')
    compare.option('judge-model', 'Cross-family judge model')
    compare.option('judge-effort', 'Cross-family judge reasoning/effort')
    compare.switch('allow-default-model', 'Allow default unpinned models')
    compare.switch('no-independent-judge', 'Disable independent-judge enforcement')
    compare.switch('no-language-hints', 'Disable language hint overlays in diff mode')
    compare.thresholds(compare=True)
    compare.switch('allow-degraded', 'Do not fail comparison gate on degraded runs')
    compare.switch('strict', 'Exit non-zero if comparison gate does not pass')
    compare.finish(user=True)

    validate = commands.add_parser('validate', help='Run zero-LLM deterministic validation gates on corpora, receipts, comparisons, or Case Files')
    validate.option('manifest', 'Corpus manifest JSON to validate')
    validate.option('eval-receipt', 'Evaluation/ablation receipt JSON to validate')
    validate.option('comparison-receipt', 'Model comparison receipt JSON to validate')
    validate.option('case-dir', 'Rendered Case File directory to validate')
    validate.switch('check-repos', 'Verify local corpus refs and zero fix_sha leakage')
    validate.option('profile', 'Specific ablation profile to validate in eval receipt')
    validate.option('candidate', 'Specific candidate to validate in comparison receipt')
    validate.option('min-defect-prs', 'Min defect PRs in corpus manifest', type=int, default=15)
    validate.option('min-clean-prs', 'Min clean control PRs in corpus manifest', type=int, default=5)
    validate.thresholds()
    validate.option('max-adjudication-errors', 'Max adjudication errors in eval receipt', type=int, default=0)
    validate.switch('allow-simulated', 'Allow mock/simulated eval receipts')
    validate.switch('allow-non-independent', 'Allow non-independent judge flags')
    validate.switch('allow-degraded', 'Allow degraded rounds in Case Files/comparisons')
    validate.switch('allow-host-delegated', 'Allow host-delegated or mixed rounds in Case Files')
    validate.switch('require-winner', 'Require a selected winner in corpus comparison')
    validate.switch('skip-redaction-check', 'Skip secret-redaction scan on Case Files')
    validate.option('out', 'Optional output validation JSON report path')
    validate.finish()

    profile = commands.add_parser('profile', help='Summarize zero-LLM execution waterfall, token/cache stats, and judge drop ratio from Case Files or eval receipts')
    profile.option('case-dir', 'Rendered Case File directory to profile')
    profile.option('round', 'Specific round number in --case-dir (default: latest)', type=int)
    profile.option('eval-receipt', 'Evaluation/ablation receipt JSON to profile')
    profile.option('profile', 'Specific ablation profile name inside --eval-receipt')
    profile.option('top', 'Number of slowest cases to list per eval profile', type=int, default=5)
    profile.switch('check-regressions', 'Exit 1 if any pre-turn stall, timeout/fallback, cold-cache stampede, or eval regression is detected')
    profile.option('out', 'Optional output profile JSON report path')
    profile.finish()
