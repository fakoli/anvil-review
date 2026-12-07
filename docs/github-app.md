# Deploying Anvil Review as a Self-Hosted GitHub App

This runbook covers deploying `anvil-review serve` behind **Cloudflare Tunnel** and **Cloudflare Access** with **NVIDIA OpenShell** sandbox isolation for external pull-request forks.

> **Transport & Loopback Rules:** `anvil-review serve` binds to `127.0.0.1` by default (loopback addresses such as `127.0.0.1` or `::1` are permitted) and refuses non-loopback addresses unless `--allow-non-loopback` is passed. All examples below use `127.0.0.1` and synthetic hostnames (`review.example.test`, `cases.example.test`).

---

## 1. Installation

The core `anvil-review` package is 100% stdlib-only Python (`>=3.12`). GitHub App `RS256` JWT signing (`cryptography>=42`) is isolated behind the optional `[github]` extra, which `serve` needs to publish to GitHub:

```bash
pip install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git"
```

The host also needs `git`, at least one authenticated coding-agent CLI (`claude`, `codex`, `agy`, or `pi`), and, for fork isolation, the `openshell` CLI. See the [README](../README.md#installation) for details.

Verify the CLI entrypoint and inspect available local harnesses:

```bash
anvil-review serve --help
anvil-review harnesses --json
```

---

## 2. GitHub App Setup (Permissions & Webhook Events)

Create a GitHub App under your user or organization settings with the following configuration:

### Repository Permissions

| Permission | Access | Purpose |
| --- | --- | --- |
| **Checks** | Read & write | Create and update Check Runs (`queued`, `in_progress`, `completed`) on `head_sha` |
| **Pull requests** | Read & write | Post bounded inline PR review comments and PR issue comments |
| **Contents** | Read-only | Clone/fetch base and head commits for review |

### Subscribed Webhook Events

| Event | Trigger Behavior in `anvil_review.github_app` |
| --- | --- |
| `pull_request` | Triggers review on `opened`, `synchronize`, `reopened`, and `ready_for_review` for non-draft PRs unless `#anvil-review:ignore` appears in the PR body |
| `issue_comment` | Triggers re-review on `created` comments on a pull request (not a plain issue) from non-bot accounts (`type != "Bot"` and login not ending in `[bot]`) mentioning `@anvil-review` (without `#anvil-review:ignore`) |
| `pull_request_review_comment` | Ignored cleanly (`200 OK`, `action: "ignore"`, reason `unsupported event 'pull_request_review_comment'`) if delivered |

Set the GitHub App **Webhook URL** to `https://review.example.test/webhook` and configure a high-entropy webhook secret.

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

Validate configuration without binding ports or printing secret values (note that `--check-config` initializes the SQLite schema at `--db-path` inside `build_serve_runtime`; pass `--db-path :memory:` for a pure dry check without creating local files):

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
- **Supersede-in-flight:** Enqueuing a newer commit (or explicit re-run) for the same PR marks prior `queued`/`debouncing`/`running` jobs `superseded` and invokes `coordinator.supersede_in_flight`:
  - `local` backend terminates the active subprocess process group (`SIGTERM` followed by `SIGKILL`).
  - `openshell` backend signals cancellation on the active run and stops/deletes the disposable OpenShell sandbox while verifying teardown custody.
- **Ephemeral clean checkout & redaction:** `DefaultGitCheckoutManager` clones into a temporary directory with `core.fsmonitor=false`, `core.symlinks=false`, `core.hooksPath=/dev/null`, and `protocol.ext.allow=never`, strips URL userinfo into ephemeral `GIT_CONFIG_*` variables, and scrubs `.git/config` remote URLs before any harness executes. All comments, Check Run summaries, and error strings pass through `redact_text` / `redact_data`.
- **Compact PR feedback:**
  - **1 Check Run** (`--check-name`, default `"Anvil Review"`): transitions `queued` -> `in_progress` -> `completed` (`success`, `action_required`, `neutral`, or `failure`).
  - **1 Living PR Summary Comment:** upserted in place via `pr_state.living_comment_id` and hidden marker `<!-- anvil-review:case=<case_id> -->` (scanning PR comments if the SQLite cache misses).
  - **Bounded Inline Comments:** posts at most `--max-inline-comments` (default `5`) verified `blocker` / `should_fix` hunk findings ordered by severity, file path, and line range. If GitHub returns HTTP `422` for unanchorable diff lines, the publisher degrades cleanly to a summary-only notice.

---

## 7. NVIDIA OpenShell Sandbox & External Fork Policy

### External Fork Fail-Closed Rule

`ReviewCoordinator` detects external forks from webhook payload metadata (`head.repo` null, `head.repo.fork == true`, or `head.repo.full_name` differing from `repository.full_name`).

- **Default (`--allow-unsandboxed-forks` unset):** External fork PRs **fail closed** (`external_fork_requires_openshell`) unless `--sandbox-backend openshell` is configured.
- **Explicit override:** `--allow-unsandboxed-forks` opts into running external fork PRs on `--sandbox-backend local`. Do not enable this flag on internet-facing deployments.

### OpenShell CLI Flags (`run` and `serve`)

| Flag | Default | Purpose |
| --- | --- | --- |
| `--sandbox-backend` | `local` | Isolation backend (`local` or `openshell`) |
| `--openshell-binary` | `openshell` | OpenShell CLI binary name or path |
| `--openshell-gateway` | `None` | Optional OpenShell gateway name (`--gateway`) |
| `--openshell-template` | `None` | Named OpenShell sandbox template (`--template`) |
| `--openshell-policy` | `None` | Path to OpenShell sandbox policy YAML/JSON (`--policy`) |
| `--openshell-provider` | `[]` | Repeatable OpenShell credential provider name (`--provider`) |
| `--openshell-cpu` | `None` | Inline CPU allocation (cannot be combined with `--openshell-template`) |
| `--openshell-memory` | `None` | Inline memory allocation (cannot be combined with `--openshell-template`) |

Additional repository-resolution flags on `serve`:

- `--repos-dir <DIR>`: local bare/mirror repository root (`<repos_dir>/<owner>/<repo>.git` or `<repos_dir>/<owner>/<repo>`, containment-checked).
- `--repo-url-template <TEMPLATE>`: git clone URL template supporting `{repo_full_name}`, `{owner}`, and `{repo}`.

### Disposable Execution & Custody Contract (`OpenShellExecutor`)

1. **Preflight (fail closed):** Verifies `--openshell-binary` exists on `PATH`, verifies `--openshell-policy` (if set) exists, and runs `openshell status -o json` requiring `status == "connected"`. Never falls back to `local`.
2. **Clean git-archive staging:** Resolves `head_sha^{tree}` (refuses `WORKTREE`), exports a clean `git archive` tarball (free of `.git`, host `.env`, or untracked files), computes its SHA-256 digest (`staged_archive_sha256`), and uploads it to `/workspace` with `--no-git-ignore`.
3. **Protected sandbox guard:** Allocates an ephemeral `anvil-rev-<12hex>` name and refuses to create, upload to, or delete any sandbox matching protected names (`default`, `main`, `prod`, `production`, `durable`, `shared`) or protected tokens (`primary`, `live`).
4. **No secret env vars:** Passes `--no-auto-providers` on creation and rejects `AUTHORIZATION` or any key containing `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, or `CREDENTIAL` in sandbox `--env` flags. Attach LLM/API credentials strictly via `--openshell-provider`.
5. **Guaranteed teardown custody:** In `finally`, runs `openshell sandbox stop`, `openshell sandbox delete`, and `openshell sandbox get -o json` to confirm `custody_verified` (`deleted` or `stopped`).

### Synthetic OpenShell Policy Example

```yaml
# /etc/anvil-review/openshell-review-policy.yaml (synthetic example)
version: 1
filesystem_policy:
  include_workdir: true
  read_only:
    - /usr
    - /lib
    - /etc/ssl/certs
    - /workspace
  read_write:
    - /tmp
landlock:
  compatibility: best_effort
network_policies:
  default: deny
```

Attach your configured inference credential provider via `--openshell-provider <provider-name>` rather than opening broad outbound network access or passing raw API keys into sandbox environment variables.

### Model Pinning

`--stage-harness STAGE=HARNESS`, `--harness-model HARNESS=MODEL`, `--stage-model STAGE=MODEL`, and `--stage-effort STAGE=EFFORT` (plus operator environment fallbacks `ANVIL_REVIEW_MODEL` and `ANVIL_REVIEW_MODEL_{CLAUDE,CODEX,AGY,PI}`) keep model/effort allocation strictly operator-owned. Non-`mock` `serve` startups fail closed with exit code `2` unless an explicit model is configured for every active harness/stage or `--allow-default-model` is passed. See [Configuration](configuration.md#model-and-effort-pinning).

---

## 8. Complete Production Launch Example (Split-Port + OpenShell)

```bash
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
  --openshell-policy /etc/anvil-review/openshell-review-policy.yaml \
  --openshell-provider claude-review \
  --openshell-cpu 2 \
  --openshell-memory 4Gi
```
