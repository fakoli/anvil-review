# Anvil Review Architecture

## 1. Three-Stage Adversarial Review DAG

```
                ┌──────────────────────────────────────┐
                │   Git Context + Prior Round Dossier  │
                └──────────────────┬───────────────────┘
                                   ▼
                ┌──────────────────────────────────────┐
                │ Stage 1: Explorer / Round Amendment  │
                └──────┬───────────┬──────────┬────────┘
          ┌────────────┘           │          └────────────┐
          ▼                        ▼                       ▼
┌──────────────────┐  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────────────┐
│ Value & Charter  │  │ Subtraction &       │  │ Contracts & Gates   │  │ Code Correctness &      │
│ (`value_charter`)│  │ Simplicity          │  │ (`contracts_gates`) │  │ Invariants              │
└────────┬─────────┘  └──────────┬──────────┘  └──────────┬──────────┘  └────────────┬────────────┘
         └───────────────────────┴────────────────────────┴──────────────────────────┘
                                                  │
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Stage 3: Skeptical Verifier Judge  │
                               │  - Re-reads every cited file:line  │
                               │  - Drops unverified claims         │
                               │  - Emits structured Verdict        │
                               └──────────────────┬─────────────────┘
                                                  ▼
                               ┌────────────────────────────────────┐
                               │ Case Store + Static HTML/MD Render │
                               │ + Compact PR Comment Summary       │
                               └────────────────────────────────────┘
```

## 2. Harness Confinement

Each CLI adapter forces non-interactive, single-turn, read-only execution and feeds prompts via `stdin` to avoid OS command-line length caps:

| Harness | Command Pattern | Read-Only Confinement | Auth Behavior |
| --- | --- | --- | --- |
| `claude` | `claude -p --output-format text --no-session-persistence --permission-mode plan --tools Read,Glob,Grep --disable-slash-commands --strict-mcp-config --mcp-config '{"mcpServers":{}}' --append-system-prompt <role>` | Plan mode + Read/Glob/Grep only | Preserves user OAuth session via stdin (no `--bare`) |
| `codex` | `codex exec --sandbox read-only --ephemeral --color never -C <repo> -o <tmpfile> [-m <model>] [-c model_reasoning_effort="<effort>"] -` | OS-enforced `read-only` sandbox | Uses user Codex CLI credentials |
| `agy` | `agy -p=<prompt> --mode plan --sandbox --output-format text --disable-slash-commands [--model <m>] [--effort <e>]` | Plan mode + sandbox restrictions | Uses user Antigravity CLI session |
| `pi` | `pi -p --no-session --mode text --tools read --append-system-prompt <role> [--provider <p>] [--model <m>] [--thinking <e>]` | Built-in `read` tool only | Uses user Pi provider/API config |

## 3. On-Disk Case File Layout

```
<case-dir>/
├── case.json
├── case.md
├── case.html
├── pr-comment.md
├── rounds/
│   └── round-01/
│       ├── round.json
│       ├── explorer.md
│       ├── value_charter.md
│       ├── subtraction.md
│       ├── contracts_gates.md
│       ├── code_correctness.md
│       └── verifier_judge.md
└── reports/
    ├── round-01-explorer.html
    ├── round-01-explorer.md
    └── ...
```

Re-running `anvil-review run` against an existing `--out <case-dir>` automatically increments `round-NN`, passes the prior round's `explorer.md` dossier plus the `prev_head..new_head` delta to `explorer`, and updates `case.html` with full round history.

## 4. GitHub App Webhook Mode

`anvil_review.github_app` provides stdlib HMAC-SHA256 signature validation (`X-Hub-Signature-256`) and deterministic event routing:
- `pull_request` (`opened`, `synchronize`, `reopened`) on non-draft PRs (unless `#anvil-review:ignore` appears in the PR body) -> `trigger_review`.
- `issue_comment` (`created`) on pull requests from non-bot accounts mentioning `@anvil-review` (without `#anvil-review:ignore`) -> `trigger_review`.
- Bot-authored comments, drafts, and opt-outs resolve cleanly to `ignore` with an explicit reason for audit logs.
