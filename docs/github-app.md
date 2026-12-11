# Deploying Anvil Review as a Self-Hosted GitHub App

This runbook covers deploying `anvil-review serve` behind **Cloudflare Tunnel** and **Cloudflare Access** with **NVIDIA OpenShell** sandbox isolation for all non-mock pull-request reviews.

> **Transport & Loopback Rules:** `anvil-review serve` binds to `127.0.0.1` by default (loopback addresses such as `127.0.0.1` or `::1` are permitted) and refuses non-loopback addresses unless `--allow-non-loopback` is passed. All examples below use `127.0.0.1` and synthetic hostnames (`review.example.test`, `cases.example.test`).

---

## 1. Installation

The core `anvil-review` package is 100% stdlib-only Python (`>=3.12`). GitHub App `RS256` JWT signing (`cryptography>=42`) is isolated behind the optional `[github]` extra, which `serve` needs to publish to GitHub:

```bash
pip install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git"
```

The host also needs `git`, at least one authenticated coding-agent CLI (`claude`, `codex`, or `pi` for sandboxed `serve`/`run`; `agy` recommended for local `run` only per [operator policy](#agy-harness-policy-operator-host-interactive-session-only)), and, for sandboxed isolation, the `openshell` CLI. See the [README](../README.md#installation) for details.

Verify the CLI entrypoint and inspect available local harnesses:

```bash
anvil-review serve --help
anvil-review harnesses --json
```

---

## 2. GitHub App Setup (Permissions & Webhook Events)

In the account or organization that owns the repository, open **Settings → Developer settings → GitHub Apps → New GitHub App**. Give the App a name and homepage. Under **Webhook**, select **Active**, enter your public webhook URL (for example, `https://review.example.test/webhook`), and set a secret. Store the same secret with the review service.

### Repository Permissions

| Permission | Access | Purpose |
| --- | --- | --- |
| **Checks** | Read & write | Create and update Check Runs (`queued`, `in_progress`, `completed`) on `head_sha` |
| **Issues** | Read-only for review requests. Read & write for labels | Subscribe to issue comments. Grant write access if you enable `[labels]` |
| **Pull requests** | Read & write | Post bounded inline PR review comments and PR issue comments |
| **Contents** | Read-only | Clone/fetch base and head commits for review |

### Subscribed Webhook Events

| Event | Trigger Behavior in `anvil_review.github_app` |
| --- | --- |
| `pull_request` | Triggers review on `opened`, `synchronize`, `reopened`, and `ready_for_review` for non-draft PRs unless `#anvil-review:ignore` appears in the PR body; syncs `RepoIndex` PR state (`closed` -> `merged`/`closed`, `reopened` -> `open`) |
| `issue_comment` | Triggers re-review on `created` comments on a pull request (not a plain issue) from non-bot accounts (`type != "Bot"` and login not ending in `[bot]`) mentioning `@anvil-review` (without `#anvil-review:ignore`); `@anvil-review test-plan` routes with reason `issue_comment.test_plan` to run Stage 3.5 `verification_plan` when `Approve`d |
| `pull_request_review_comment` | Triggers `reply_finding` on `created` in-thread replies (`in_reply_to_id` present) from non-bot accounts referencing an `anvil-review` finding (trusted parent marker `<!-- anvil-review:finding=... -->` authored by the `--bot-mention` `<slug>[bot]` account with `type == "Bot"`, or an in-thread `@anvil-review` mention, without `#anvil-review:ignore`); deduplicated by `comment_id` and bounded by a per-PR active reply cap (`5`), posting evidence-gated replies back to the thread root comment (`in_reply_to_id`) |

Select **Pull request** for automatic reviews and **Issue comment** for on-demand reviews in the PR conversation. Add **Pull request review comment** if you want the App to respond to replies on individual findings.

<figure markdown="1">

![GitHub App event settings with Issue comment and Pull request checked](img/github-app-events.webp)

<figcaption>The two subscriptions used for the automatic and on-demand reviews on PR #26.</figcaption>
</figure>

### Install the App on a repository

1. Save the registration. On the App’s **General** page, note the App ID and choose **Generate a private key**. Store the downloaded PEM where the review service can read it.
2. Open **Install App**, choose the account that owns the repository, and select **Only select repositories**.
3. Pick the repository and click **Install**. Check the repository name and permissions on the installation page.

<figure markdown="1">

![GitHub installation settings showing read access to code and issues, write access to checks and pull requests, and only fakoli/anvil-review selected](img/github-app-install.webp)

<figcaption>The demo installation has access to one repository.</figcaption>
</figure>

### Activate a review

Start the service with the App credentials, an authenticated reviewer inside OpenShell, and the Case File host described below. Then open a non-draft PR or mark a draft ready for review.

1. Open the PR’s **Conversation** tab. The App posts a summary with the verdict, round number, and **Open Case File** link. On [PR #26](https://github.com/fakoli/anvil-review/pull/26), it requested changes because a $50 order lost free shipping.
2. Open **Files changed** to read the [finding on line 3](https://github.com/fakoli/anvil-review/pull/26#discussion_r4884025902). **View Case File** opens the same report.
3. Return to **Conversation** and post `@anvil-review` as a new comment. On the same commit, the App updates its original summary to **Round 2**. You can follow the [actual request](https://github.com/fakoli/anvil-review/pull/26#issuecomment-7612126461) and the [updated summary](https://github.com/fakoli/anvil-review/pull/26#issuecomment-7612102694).

<figure markdown="1">

![The Anvil Review Demo bot on the changed shipping comparison, with evidence, a suggested fix, and a View Case File link](img/github-app-inline.webp)

<figcaption>GitHub anchors the finding to the comparison that introduced the fee.</figcaption>
</figure>

<figure markdown="1">

![The GitHub App’s Round 2 summary requests changes and offers Open Case File and Latest Judge Report links](img/github-app-round-two.webp)

<figcaption>After the mention, the summary links to the same Case File and the second round’s judge report.</figcaption>
</figure>

---

## 3. Secrets & Credential Loading

`anvil-review serve` loads secrets strictly from environment variables or protected PEM file paths—never from CLI arguments or committed config files.

| Secret / Identity | CLI Override / Env Pointer | Default Env Variable | Requirement |
| --- | --- | --- | --- |
| **Webhook HMAC Secret** | `--webhook-secret-env <VAR>` | `ANVIL_REVIEW_WEBHOOK_SECRET` | **Required** (`serve` fails fast if missing/empty) |
| **GitHub App ID** | `--app-id <ID>` or `--app-id-env <VAR>` | `ANVIL_REVIEW_APP_ID` | Optional; must be paired with private key |
| **App Private Key (File)** | `--private-key-path <PATH>` | `ANVIL_REVIEW_PRIVATE_KEY_PATH` | Preferred PEM source (`chmod 0600`) |
| **App Private Key (Env)** | `--private-key-env <VAR>` | `ANVIL_REVIEW_PRIVATE_KEY_PEM` | Fallback if `--private-key-path` / path env is unset |

### Pairing & Auth Rules

- **Combined configuration:** `ANVIL_REVIEW_APP_ID` and a private key (`ANVIL_REVIEW_PRIVATE_KEY_PATH` or `ANVIL_REVIEW_PRIVATE_KEY_PEM`) must either both be set (enabling `GitHubReviewPublisher`) or both be omitted (falling back to `NoOpPublisher` for dry-run/local webhook ingestion). Providing only one fails startup with exit code `2`.
- **Short-lived JWTs & token caching:** `GitHubAppClient` signs `RS256` App JWTs (`ttl_s=540`, max `600s`) using `cryptography`, exchanges them via `POST /app/installations/{installation_id}/access_tokens`, caches per-installation tokens, refreshes `60s` prior to expiry (or once on `401`), and refuses HTTP redirects (`_RejectRedirectsHandler`).
- **GitHub REST API base URL:** `--api-base-url` defaults to `https://api.github.com`. Plain `http://` is permitted only for `127.0.0.1` or `::1`.
- **Webhook verification & bounds:**
  - Constant-time `hmac.compare_digest` verification of `X-Hub-Signature-256` (`sha256=<hex>`) over raw body bytes.
  - Atomic delivery idempotency via `X-GitHub-Delivery` stored in SQLite (`webhook_deliveries` table); duplicate deliveries return `200 OK` with `{"ok": true, "duplicate": true, ...}`.
  - Bounded request body reading capped at **1 MiB** (`1048576` bytes by default, configurable via `--max-webhook-body-bytes`), supporting `Content-Length` and `Transfer-Encoding: chunked` while rejecting conflicting framing headers.
  - Requests rejected before their body is read (`413`, framing `400`, unknown paths) get a bounded lingering close: the server half-closes and discards up to 16 MiB or 2 s of the remaining upload, so clients receive the error response instead of a TCP reset.

Validate configuration without binding ports or printing secret values (`--check-config` exits `2` on invalid config, including missing OpenShell isolation for non-mock harnesses without `--allow-unsandboxed-reviews` or disallowed `host` harness usage; note `--check-config` initializes the SQLite schema at `--db-path` inside `build_serve_runtime`, so pass `--db-path :memory:` for a pure dry check):

```bash
export ANVIL_REVIEW_WEBHOOK_SECRET="replace-with-runtime-secret"
export ANVIL_REVIEW_APP_ID="123456"
export ANVIL_REVIEW_PRIVATE_KEY_PATH="/etc/anvil-review/github-app.pem"

anvil-review serve \
  --cases-dir /var/lib/anvil-review/cases \
  --db-path /var/lib/anvil-review/queue.sqlite3 \
  --cases-bind-port 8788 \
  --public-base-url https://cases.example.test \
  --harness claude \
  --model claude-review-example \
  --sandbox-backend openshell \
  --check-config \
  --json
```

---

## 4. HTTP Endpoints & Security Headers

`anvil_review.github_app` exposes three endpoints over HTTP/1.1 (`30s` socket timeout):

| Route | Methods | Listener Mode(s) | Responses |
| --- | --- | --- | --- |
| `/webhook` | `POST` | `combined`, `webhook` | `202 Accepted` (enqueued `trigger_review`), `200 OK` (`ignore` or duplicate `X-GitHub-Delivery`), `400 Bad Request` (missing `X-GitHub-Event`, malformed/non-object JSON, invalid framing or PR fields), `401 Unauthorized` (invalid/missing `X-Hub-Signature-256`), `413 Payload Too Large` (body `> --max-webhook-body-bytes`), `405 Method Not Allowed` (with `Allow` header on `PUT`/`DELETE`/`PATCH`) |
| `/healthz` | `GET`, `HEAD` | `combined`, `webhook`, `cases` | `200 OK` with `{"ok": true, "mode": "combined" \| "webhook" \| "cases"}` |
| `/cases/<case_id>/...` | `GET`, `HEAD` | `combined`, `cases` | `200 OK` (static `.html`, `.css`, `.md`, `.txt`, `.json`), `302 Found` (`/cases/<case_id>` -> `/cases/<case_id>/case.html`), `403 Forbidden` (path traversal, dotfiles, `%2f`/`%5c`/`%00`, backslashes, or symlink escapes), `404 Not Found` |

### Host the Case Files linked from GitHub

Keep `--cases-dir` and the queue database on persistent storage. Point `--public-base-url` at the HTTPS origin that serves the Case Files. The [split-port configuration below](#topology-a-split-port-listener-recommended) gives the webhook and reports separate listeners. For private repositories, restrict the report host to authorized readers.

After each review, `serve` writes the report and its assets under `<cases-dir>/<case_id>/`. The App puts `<public-base-url>/cases/<case_id>/case.html` in the PR summary, inline findings, and Check Run. Later rounds update that report at the same URL. The summary’s **Latest Judge Report** link points to the completed round. Open both links from GitHub as a repository reader to verify the deployment.

The [public demo Case File](https://fakoli.github.io/anvil-review/cases/59b0dd33-8de6-4d52-a840-1a78b72cc27e/case.html) is archived on GitHub Pages. It contains both rounds and their linked reports, so the links on the closed PR continue to work.

### Choose where readers open reports

The review produces a static report that you can host independently of the worker. Playwright uses the same pattern in its example for publishing HTML test reports to Azure Blob Storage. [Playwright’s publishing example](https://playwright.dev/docs/ci-intro#publishing-report-on-the-web).

| Host | Where the files live | When to use it |
| --- | --- | --- |
| Cloudflare Tunnel | Your review host’s persistent `--cases-dir` | You already run the host and want to avoid object-storage charges. Readers need the host and tunnel online. |
| Cloudflare R2 Standard | Your R2 bucket | You want reports to stay available while the reviewer is offline. Cloudflare meters storage and requests above the monthly free allowance. |
| Amazon S3 | Your S3 bucket | You already operate AWS storage and a reader-facing HTTPS endpoint. AWS storage, requests and delivery may incur charges. |

**Cloudflare Tunnel.** In Cloudflare Zero Trust, create a named tunnel or use your existing connector. Add a published application route for `cases.example.test` to `http://127.0.0.1:8788` on the review host. Set `--public-base-url https://cases.example.test`. For private reports, create a self-hosted Access application on the report hostname and allow your reviewers. Route the GitHub webhook separately using the [split-port example](#topology-a-split-port-listener-recommended). [Cloudflare Tunnel documentation](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/).

**R2 or S3.** Install rclone on the review host. Under the service account, run `rclone config` and create a named S3 remote such as `reports`. Select the Amazon Web Services or Cloudflare provider. For R2, use your account’s S3 endpoint and region `auto`. Scope credentials to the report bucket. Use an existing bucket and configure how readers reach it over HTTPS. For private cases, enforce reader authentication and close any public alternate route. [rclone S3 and R2 setup](https://rclone.org/s3/), [R2 custom domains](https://developers.cloudflare.com/r2/buckets/public-buckets/), [S3 with CloudFront](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-s3.html).

Add these options to the service’s existing `anvil-review serve` command:

```text
--case-remote reports:review-artifacts --public-base-url https://cases.example.test
```

For a bucket prefix such as `reports:review-artifacts/team`, point the reader URL at that prefix, for example `https://cases.example.test/team` when the hostname serves the bucket root. The App uploads the linked reports before updating `cases/<case_id>/case.html` and posting the completed review. Later rounds use the same URL. Allow the entry page to revalidate in your CDN cache. Configure the [response headers below](#static-case-file-api-security-headers) on the reader-facing host.

To publish an existing case or retry an upload after fixing credentials:

```bash
anvil-review render --case-dir ./case-out --case-remote reports:review-artifacts --public-base-url https://cases.example.test
```

For **zero additional hosting cost** on an existing machine and domain, use Cloudflare Tunnel on the Free plan. R2 Standard includes 10 GB-month of storage, one million Class A requests and ten million Class B requests per month across the account. Egress is free. Usage above the included storage or requests is billable. [Cloudflare R2 pricing](https://developers.cloudflare.com/r2/pricing/), [Amazon S3 pricing](https://aws.amazon.com/s3/pricing/).

### Static Case File & API Security Headers

Every `/cases/<case_id>/...` response (including `302` redirects) sends strict browser-isolation headers:

```http
Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: private, no-store
X-Frame-Options: DENY
```

All JSON responses (`/webhook`, `/healthz`, and error envelopes) also include `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`, and `X-Frame-Options: DENY`.

---

## 5. Cloudflare Tunnel & Cloudflare Access Topologies

Choose one of two ingress layouts:

### Topology A: Split-Port Listener (Recommended)

Run `--bind-port 8787` for webhooks and `--cases-bind-port 8788` for static Case Files:

- `127.0.0.1:8787` (`mode="webhook"`): exposes **only** `POST /webhook` and `GET /healthz`. Requests to `/cases/*` return `404`.
- `127.0.0.1:8788` (`mode="cases"`): exposes **only** `GET /cases/*` and `GET /healthz`. Requests to `POST /webhook` return `404`.

Because the two surfaces are bound to separate loopback ports and hostnames:

1. Point `review.example.test` -> `http://127.0.0.1:8787` **without** Cloudflare Access (authenticated via GitHub's `X-Hub-Signature-256` HMAC signature).
2. Point `cases.example.test` -> `http://127.0.0.1:8788` **behind** Cloudflare Access (requiring SSO/Zero Trust identity for the entire hostname).
3. Pass `--public-base-url https://cases.example.test` so PR Check Runs and comments link to `https://cases.example.test/cases/<case_id>/case.html`.

### Topology B: Combined Port (`--bind-port 8787` only)

Omit `--cases-bind-port` to serve `/webhook`, `/healthz`, and `/cases/*` from `127.0.0.1:8787` (`mode="combined"`) on a single hostname (`https://review.example.test`, with `--public-base-url https://review.example.test`):

1. Create a Cloudflare Access application protecting `review.example.test/cases/*`.
2. Create an explicit **Access Bypass** policy on `review.example.test/webhook` so GitHub webhook POSTs reach `127.0.0.1:8787` without an interactive Access redirect, relying on `X-Hub-Signature-256` verification.

> **Recommendation:** Prefer **Topology A (split-port)** in production so a Cloudflare Access path-matching error can never expose `/cases/*` or disrupt `/webhook`.

### Example `cloudflared` Ingress Configuration (Split-Port)

```yaml
# /etc/cloudflared/config.yml (synthetic example)
tunnel: <TUNNEL_UUID>
credentials-file: /etc/cloudflared/<TUNNEL_UUID>.json

ingress:
  - hostname: review.example.test
    service: http://127.0.0.1:8787
  - hostname: cases.example.test
    service: http://127.0.0.1:8788
  - service: http_status:404
```

For **Topology B (combined port)**, replace the two hostname rules with:

```yaml
ingress:
  - hostname: review.example.test
    service: http://127.0.0.1:8787
  - service: http_status:404
```

---

## 6. Coordinator Lifecycle Guarantees & GitHub Feedback

`ReviewCoordinator` + `QueueStore` + `GitHubReviewPublisher` enforce the following runtime behavior:

- **Per-PR push debouncing:** `--debounce-seconds` (default `15.0`) holds newly enqueued jobs in `debouncing` status until the quiet window elapses before dispatching workers. Identical active `(repo_full_name, pr_number, head_sha)` jobs are deduplicated unless triggered by an explicit `@anvil-review` comment (`allow_rerun=True`).
- **Single-`serve`-per-queue-DB assumption:** Each SQLite `--db-path` must be owned by a single `anvil-review serve` process.
- **Crash-resilient startup recovery & durable `check_run_id`:** Before starting worker threads, `serve` calls `ReviewCoordinator.recover_interrupted()` (`QueueStore.fail_interrupted_jobs()` + `QueueStore.list_pending_interrupted_cleanups()`), marking leftover `running` rows `failed` (`"interrupted: server restarted"`, never auto-requeueing) and invoking `ReviewPublisher.on_interrupted(job)` (retrying across up to `MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3` restarts via `cleanup_pending`/`cleanup_attempts`) to close orphaned Check Runs with conclusion `"cancelled"` via the persisted `review_jobs.check_run_id` (falling back to `GitHubAppClient.list_check_runs` filtered to incomplete runs matching `check_name`, own numeric `app.id`, and matching `external_id == job.job_id` or absent `external_id`, or strictly `external_id == job.job_id` when `app_id` is non-numeric). Transient GitHub API errors during recovery are logged redacted and never crash-loop startup.
- **Manual sandbox cleanup after hard crashes:** If `serve` is killed abruptly (`SIGKILL` / power loss) mid-stage, inspect `openshell sandbox list` and delete any leftover ephemeral `anvil-rev-*` sandboxes manually (`openshell sandbox delete <name>`), leaving protected or durable sandboxes untouched.
- **Supersede-in-flight:** Enqueuing a newer commit (or explicit re-run) for the same PR marks prior `queued`/`debouncing`/`running` jobs `superseded` and invokes `coordinator.supersede_in_flight`:
  - `local` backend terminates the active subprocess process group (`SIGTERM` followed by `SIGKILL`).
  - `openshell` backend signals cancellation on the active run and stops/deletes the disposable OpenShell sandbox while verifying teardown custody.
- **Ephemeral clean checkout & redaction:** `DefaultGitCheckoutManager` clones into a temporary directory with `core.fsmonitor=false`, `core.symlinks=false`, `core.hooksPath=/dev/null`, and `protocol.ext.allow=never`, strips URL userinfo into ephemeral `GIT_CONFIG_*` variables, and scrubs `.git/config` remote URLs before any harness executes. All comments, Check Run summaries, and error strings pass through `redact_text` / `redact_data`.
- **Compact PR feedback:**
  - **1 Check Run** (`--check-name`, default `"Anvil Review"`): transitions `queued` -> `in_progress` -> `completed` (`success`, `action_required`, `neutral`, `failure`, or `cancelled`).
  - **1 Living PR Summary Comment:** upserted in place via `pr_state.living_comment_id` and hidden marker `<!-- anvil-review:case=<case_id> -->` (scanning PR comments if the SQLite cache misses).
  - **Bounded Inline Comments:** posts at most `--max-inline-comments` (default `5`) verified `blocker` / `should_fix` hunk findings ordered by severity, file path, and line range. If GitHub returns HTTP `422` for unanchorable diff lines, the publisher degrades cleanly to a summary-only notice.

---

## 7. NVIDIA OpenShell Sandbox & Review Isolation Policy

### All-PR OpenShell Fail-Closed Rule

All non-mock `anvil-review serve` PR reviews require OpenShell isolation by default (regardless of whether the PR originates from a fork or same-repository branch). `ReviewCoordinator` also records fork metadata (`head.repo` null, `head.repo.fork == true`, or differing `full_name`) in webhook/job records for observability, though OpenShell isolation applies uniformly to all non-mock PR reviews.

- **Default (`--allow-unsandboxed-reviews` unset):** Non-mock `serve` configurations using `--sandbox-backend local` fail fast with exit code `2` in `build_serve_runtime` (`serve` and `--check-config`), and `ReviewCoordinator._execute_job` enforces defense-in-depth rejection (`external_review_requires_openshell`, incrementing `CoordinatorStats.rejected_unsandboxed`). Only configurations where every resolved stage harness is `"mock"` are exempt.
- **Explicit override:** `--allow-unsandboxed-reviews` (no legacy `--allow-unsandboxed-forks` alias) opts into running `serve` on `--sandbox-backend local`. Do not enable this flag on internet-facing deployments.

### OpenShell CLI Flags (`run` and `serve`)

| Flag | Default | Purpose |
| --- | --- | --- |
| `--sandbox-backend` | `local` | Isolation backend (`local` or `openshell`) |
| `--openshell-binary` | `openshell` | OpenShell CLI binary name or path |
| `--openshell-gateway` | `None` | Optional OpenShell gateway name (`--gateway`) |
| `--openshell-template` | `None` | Named OpenShell sandbox template (`--template`; mutually exclusive with `--openshell-from`) |
| `--openshell-from` | `None` | OpenShell container image reference or rootfs archive (`--from`; mutually exclusive with `--openshell-template`) |
| `--openshell-policy` | `None` | Path to OpenShell sandbox policy YAML/JSON (`--policy`) |
| `--openshell-provider` | `[]` | Repeatable OpenShell credential provider name (`--provider`) |
| `--openshell-cpu` | `None` | Inline CPU allocation (cannot be combined with `--openshell-template`) |
| `--openshell-memory` | `None` | Inline memory allocation (cannot be combined with `--openshell-template`) |

Additional repository-resolution flags on `serve`:

- `--repos-dir <DIR>`: local bare/mirror repository root (`<repos_dir>/<owner>/<repo>.git` or `<repos_dir>/<owner>/<repo>`, containment-checked).
- `--repo-url-template <TEMPLATE>`: git clone URL template supporting `{repo_full_name}`, `{owner}`, and `{repo}`.

### Disposable Execution & Custody Contract (`OpenShellExecutor`)

1. **Preflight (fail closed):** Verifies `--openshell-binary` exists on `PATH`, verifies `--openshell-policy` (if set) exists, and runs `openshell status -o json` requiring `status == "connected"`. Never falls back to `local`.
2. **Clean git-archive staging:** Resolves `head_sha^{tree}` (refuses `WORKTREE`), exports a clean `git archive` tarball (free of `.git`, host `.env`, or untracked files), computes its SHA-256 digest (`staged_archive_sha256`), extracts under `staged/<workspace_name>`, and uploads to the parent directory (`/sandbox` by default) so the sandbox working tree lands at `/sandbox/workspace` (default `workspace_dir`).

   > **Upgrade note (`workspace_dir`):** OpenShell `0.1.6` uses an unprivileged sandbox user (`uid=1000`) whose home is `/sandbox`, so the default `workspace_dir` moved from `/workspace` to `/sandbox/workspace` (uploaded via `/sandbox`). Existing custom OpenShell policies allowing `/workspace` must be updated for `/sandbox`, or callers can override `SandboxConfig(workspace_dir=...)` in Python when targeting an image with a writable custom path.

3. **Protected sandbox guard:** Allocates an ephemeral 18-character `anvil-rev-<8hex>` name (`<= 19` chars, OpenShell `0.1.6` limit) and refuses to create, upload to, or delete any sandbox matching protected names (`default`, `main`, `prod`, `production`, `durable`, `shared`) or protected tokens (`primary`, `live`).
4. **No secret env vars:** Passes `--no-auto-providers` on creation and rejects `AUTHORIZATION` or any key containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, or `CREDENTIAL` in sandbox `--env` flags. Attach LLM/API credentials strictly via `--openshell-provider`.
5. **Guaranteed teardown custody:** In `finally`, runs `openshell sandbox stop`, `openshell sandbox delete`, and `openshell sandbox get -o json` (with bounded polling across transient `terminating`, `deleting`, and `stopping` phases) to confirm `custody_verified` (`deleted` or `stopped`).

### Synthetic OpenShell Policy Example

See [`examples/openshell/review-policy.yaml`](../examples/openshell/review-policy.yaml) (and companion L7 provider profiles in [`examples/openshell/`](../examples/openshell/)) for the tested OpenShell `0.1.6` default-deny policy:

```yaml
# examples/openshell/review-policy.yaml (synthetic/public-safe baseline)
version: 1
filesystem_policy:
  include_workdir: false
  read_only:
    - /app
    - /bin
    - /usr
    - /lib
    - /lib64
    - /etc
    - /proc
    - /dev/urandom
  read_write:
    - /sandbox
    - /tmp
    - /dev/null
landlock:
  compatibility: best_effort
network_policies: {}
```

Keep `network_policies: {}` empty for default-deny egress (`/sandbox` is writable so `openshell sandbox upload` can extract the staged clean tree into `/sandbox/workspace` under Landlock in each disposable sandbox), and attach your configured inference credential provider via `--openshell-provider <provider-name>` rather than opening broad outbound network access or passing raw API keys into sandbox environment variables.

### Trust Boundaries & Subscription-Safe Harness Onboarding

Keep credential custody separated across three trust zones (note: every configured `--openshell-provider` is attached to each stage sandbox, and each profile's `binaries:` and endpoint allowlist scope credential injection per harness):

| Zone | Workloads | Secret Custody & Egress Rules |
| --- | --- | --- |
| **Operator Host** | Interactive `anvil-review run` (`--sandbox-backend local`, `host` harness disabled in this release) and `anvil-review serve` control plane (listeners, `QueueStore`, `ReviewCoordinator`) | Holds local interactive sessions (`run`) and GitHub App webhook/PEM credentials (`serve`); forwards `SIGINT`/`SIGTERM` for cooperative cleanup |
| **OpenShell Gateway** | Out-of-sandbox L7 credential & OAuth refresh proxy (`openshell provider ...`) | Holds tokens/refresh secrets outside containers; with `allow_uninspected_credentials: false` and `enforcement: enforce`, injects `Authorization` headers only for allowlisted endpoints and binaries |
| **Disposable Sandbox** | `serve` and `run --sandbox-backend openshell` stages (`anvil-rev-<8hex>`) | Runs clean `.git`-free `git archive` snapshots (`network_policies: {}`); stopped/deleted with custody verification in `finally` after every stage |

> **Never bind-mount host `~/.claude` or `~/.codex` directories into sandboxes:** Host CLI state directories store long-lived OAuth refresh tokens, session histories, local hook/MCP configurations, and mutable caches. Mounting them into a sandbox exposes host account credentials to untrusted repository contents and risks cross-PR state tampering.

#### Claude Code Subscription Auth (`claude setup-token` + L7 Proxy)

Use [`examples/openshell/claude-subscription-provider.yaml`](../examples/openshell/claude-subscription-provider.yaml) to keep the host-generated OAuth token strictly on the OpenShell gateway, scoping egress to `api.anthropic.com:443` and `/usr/local/bin/claude` with `allow_uninspected_credentials: false`:

```bash
# Requires bash. Run in a subshell so CLAUDE_CODE_OAUTH_TOKEN never outlives a failed step.
(
  claude setup-token &&
    read -rs -p "Paste Claude setup token: " CLAUDE_CODE_OAUTH_TOKEN &&
    printf '\n' &&
    export CLAUDE_CODE_OAUTH_TOKEN &&
    # Lint profile with: PYTHONPATH=src ANVIL_REVIEW_LIVE_OPENSHELL=1 uv run --no-project --with pytest pytest tests/test_examples_openshell.py -k lint
    openshell provider profile import --file examples/openshell/claude-subscription-provider.yaml &&
    openshell provider create --name claude-review --type anvil-review-claude-sub --credential CLAUDE_CODE_OAUTH_TOKEN
)
```

Attach the policy and provider (when running from a checkout, or copy `examples/openshell/review-policy.yaml` to `/etc/anvil-review/review-policy.yaml`):

```bash
--sandbox-backend openshell \
  --harness claude --model <pinned-claude-model> \
  --openshell-policy examples/openshell/review-policy.yaml \
  --openshell-provider claude-review
```

#### Local Inference via `pi` + Anvil Serving Router (Zero Cloud API Keys)

For local, offline-capable reviews via an OpenAI-compatible Anvil Serving router with zero third-party cloud API keys or OAuth token expiry, route `pi` through [`examples/openshell/local-router-provider.yaml`](../examples/openshell/local-router-provider.yaml) (using synthetic TLS endpoint `router.example.test:443`, or enabling its commented `127.0.0.1:30000` gateway-loopback alternative when the router runs on the OpenShell gateway host). Because host `~/.pi` is not bind-mounted and OpenShell stages do not forward host `PI_CODING_AGENT_DIR`, pre-configure Pi's non-secret model/router base URL inside the disposable review image or template so it targets the gateway-routed endpoint cleanly:

```bash
openshell provider profile import --file examples/openshell/local-router-provider.yaml
# Omit --credential when your gateway-local Anvil Serving router needs no bearer token;
# pass `--credential ANVIL_ROUTER_TOKEN` if router authentication is enabled.
openshell provider create --name local-pi-review --type anvil-review-local-router
```

For an authenticated router, configure Pi’s provider in the review image’s `models.json` to read the gateway-provided token. For the profile above and Pi 0.85.1, use `"apiKey": "!printenv ANVIL_ROUTER_TOKEN"` and `"authHeader": true`. Match the provider’s model ID and request compatibility settings to your router. Run a review inside the disposable sandbox to verify that the model accepts a request.

Run `serve` or `run` with `--sandbox-backend openshell --harness pi` and an explicitly pinned local model:

```bash
--sandbox-backend openshell \
  --harness pi --model <pinned-local-model> \
  --openshell-policy examples/openshell/review-policy.yaml \
  --openshell-provider local-pi-review
```

#### `agy` Harness Policy (Operator Host / Interactive Session Only)

As an **operator deployment policy** (not runtime-enforced in code), keep `agy` strictly **operator-host / interactive-session only** (`anvil-review run` on trusted repositories). Because `agy` authenticates against the user's interactive desktop/IDE session rather than a container-isolated headless token, do not configure `agy` inside unattended containerized `anvil-review serve` OpenShell sandboxes.

### Codex Subscription Auth (Gateway OAuth Refresh + Non-Secret Stub)

Never bind-mount your host `~/.codex/auth.json` into a sandbox: host `auth.json` holds long-lived OAuth refresh tokens that would expose account credentials to any untrusted code evaluated inside the container. Instead, keep refresh credentials strictly on the OpenShell gateway using [`examples/openshell/codex-subscription-provider.yaml`](../examples/openshell/codex-subscription-provider.yaml) (`env_vars: []` so the gateway does not inject `CODEX_ACCESS_TOKEN`, which `codex` reserves for Agent Identity JWTs and gives precedence over `auth.json`; `websocket_credential_rewrite: true`; `allow_uninspected_credentials: false`; egress scoped strictly to `chatgpt.com:443` and `api.openai.com:443` for `/usr/local/bin/codex`, with `auth.openai.com` kept gateway-only):

```bash
# Illustrative OpenShell 0.1.6 gateway onboarding (lint the profile with:
# PYTHONPATH=src ANVIL_REVIEW_LIVE_OPENSHELL=1 uv run --no-project --with pytest pytest tests/test_examples_openshell.py -k lint;
# verify live gateway execution and Codex WebSocket header rewriting in your environment)
openshell provider profile import --file examples/openshell/codex-subscription-provider.yaml
openshell provider create --name codex-review --type anvil-review-codex-sub --runtime-credentials
openshell provider refresh configure \
  --credential-key CODEX_ACCESS_TOKEN \
  --strategy oauth2-refresh-token \
  --material token_url=https://auth.openai.com/oauth/token \
  --material client_id=<CODEX_OAUTH_CLIENT_ID> \
  --secret-material-env refresh_token=CODEX_REFRESH_TOKEN \
  codex-review
```

Render `/sandbox/.codex/auth.json` from [`examples/openshell/codex-auth-stub.json`](../examples/openshell/codex-auth-stub.json) during **container/entrypoint startup** (not only image build time, so `last_refresh` never ages out):

1. Populate `tokens.id_token` with a synthetic three-part base64url JWT: base64url-encode (without `=` padding) the header `{"alg":"none","typ":"JWT"}`, payload `{"sub":"sandbox"}`, and a non-empty synthetic third segment (for example `c3R1Yg`, unpadded base64url for `stub`), joined as `<base64url(header)>.<base64url(payload)>.c3R1Yg` (Codex CLI `0.153.4` rejects an empty third segment) so `codex` accepts `auth_mode: "chatgpt"` without storing real user identity claims.
2. Set `tokens.account_id` to your non-secret ChatGPT account/workspace ID if required by your workspace routing, or `null` / remove the key when unused so `codex` does not send a literal placeholder `ChatGPT-Account-ID` header.
3. Set `last_refresh` to the current UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) on startup, while keeping `tokens.refresh_token` as `""` and `tokens.access_token` as a non-secret placeholder sent as the bearer value, which OpenShell's L7 proxy substitutes in the outbound `Authorization` header on HTTPS and WebSocket requests to `chatgpt.com:443` and `api.openai.com:443`.

Attach the policy and provider on `serve` or `run`:

```bash
--sandbox-backend openshell \
  --harness codex --model <pinned-codex-model> \
  --openshell-policy examples/openshell/review-policy.yaml \
  --openshell-provider codex-review
```

Verify, rotate, or revoke gateway-managed refresh credentials without modifying images or exposing tokens to sandboxes:

```bash
openshell provider refresh status --credential-key CODEX_ACCESS_TOKEN codex-review
openshell provider refresh rotate --credential-key CODEX_ACCESS_TOKEN codex-review
openshell provider refresh delete --credential-key CODEX_ACCESS_TOKEN codex-review
```

After re-authenticating Codex on the operator host, re-run `openshell provider refresh configure` with the updated `CODEX_REFRESH_TOKEN` environment variable.

### Model Pinning

`--stage-harness STAGE=HARNESS`, `--harness-model HARNESS=MODEL`, `--stage-model STAGE=MODEL`, and `--stage-effort STAGE=EFFORT` (plus operator environment fallbacks `ANVIL_REVIEW_MODEL` and `ANVIL_REVIEW_MODEL_{CLAUDE,CODEX,AGY,PI}`) keep model/effort allocation strictly operator-owned. Non-`mock` `serve` startups fail closed with exit code `2` unless an explicit model is configured for every active harness/stage or `--allow-default-model` is passed. See [Configuration](configuration.md#model-and-effort-pinning).

---

## 8. Complete Production Launch Example (Split-Port + OpenShell)

```bash
# Copy examples/openshell/review-policy.yaml to /etc/anvil-review/review-policy.yaml when
# installing without a source checkout.
export ANVIL_REVIEW_WEBHOOK_SECRET="replace-with-runtime-secret"
export ANVIL_REVIEW_APP_ID="123456"
export ANVIL_REVIEW_PRIVATE_KEY_PATH="/etc/anvil-review/github-app.pem"

anvil-review serve \
  --bind-host 127.0.0.1 \
  --bind-port 8787 \
  --cases-bind-port 8788 \
  --public-base-url https://cases.example.test \
  --cases-dir /var/lib/anvil-review/cases \
  --db-path /var/lib/anvil-review/queue.sqlite3 \
  --debounce-seconds 15 \
  --max-workers 2 \
  --harness claude \
  --model claude-review-example \
  --stage-harness verifier_judge=codex \
  --harness-model codex=gpt-judge-example \
  --tier auto \
  --sandbox-backend openshell \
  --openshell-gateway review-gateway \
  --openshell-policy /etc/anvil-review/review-policy.yaml \
  --openshell-provider claude-review \
  --openshell-provider codex-review \
  --openshell-cpu 2 \
  --openshell-memory 4Gi
```
