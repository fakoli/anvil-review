# Harness Setup & Activation

Anvil Review works in **two complementary ways** across five coding-agent harnesses:

1. **Direct CLI Runner (`run --harness claude|codex|agy|pi`):** `anvil-review` shells out directly to installed first-party CLIs in read-only mode via allowlisted environment variables or OpenShell containers.
2. **In-Session Skill & Subagents (`SKILL.md` + `anvil-reviewer`):** Activate reviews directly from inside **Claude Code**, **Codex**, **Antigravity (`agy`)**, **Pi**, or **Hermes** (either triggering Mode A Direct CLI or Mode B `--harness host` pause/resume subagents).

---

## Discovery & Locations Matrix

| Harness | Global Skills Directory | Repo-Local Skills Directory | Read-Only Reviewer Subagent | Supported Execution Modes |
| --- | --- | --- | --- | --- |
| **Antigravity (`agy`)** | `~/.agents/skills/` | `.agents/skills/` | Inherits session read-only tools / `anvil-reviewer` | Direct CLI (`agy`), Host-Delegated (`host`) |
| **Claude Code (`claude`)** | `~/.claude/skills/` | `.claude/skills/` | `~/.claude/agents/anvil-reviewer.md` & `.claude/agents/anvil-reviewer.md` | Direct CLI (`claude`), Host-Delegated (`host`) |
| **Codex (`codex`)** | `~/.codex/skills/` | `.agents/skills/` | `.codex/agents/anvil-reviewer.toml` | Direct CLI (`codex`), Host-Delegated (`host`) |
| **Pi (`pi`)** | `~/.pi/agent/skills/` | `.agents/skills/` or `.pi/skills/` | Session read-only tools / `anvil-reviewer` | Direct CLI (`pi`), Host-Delegated (`host`) |
| **Hermes (`hermes`)** | `~/.hermes/skills/` (+ `profiles/*/skills/`) | `.agents/skills/` | Fresh non-forked subagent (no shell/write) | Host-Delegated (`host`), or calling `anvil-review run` CLI |

---

## 1. Global Multi-Harness Skill Installation

From a clone of `anvil-review` (for example `/path/to/anvil-review`), symlink both shipped skills (`anvil-review` and `anvil-review-model-comparison`) once so every harness sees updates automatically:

```bash
REPO=/path/to/anvil-review

# Canonical shared directory (Antigravity + shared target)
mkdir -p ~/.agents/skills
ln -sfn "$REPO/.agents/skills/anvil-review" ~/.agents/skills/anvil-review
ln -sfn "$REPO/.agents/skills/anvil-review-model-comparison" ~/.agents/skills/anvil-review-model-comparison

# Claude Code (skills + read-only subagent)
mkdir -p ~/.claude/skills ~/.claude/agents
ln -sfn ../../.agents/skills/anvil-review ~/.claude/skills/anvil-review
ln -sfn ../../.agents/skills/anvil-review-model-comparison ~/.claude/skills/anvil-review-model-comparison
ln -sfn "$REPO/.claude/agents/anvil-reviewer.md" ~/.claude/agents/anvil-reviewer.md

# Codex
mkdir -p ~/.codex/skills
ln -sfn ~/.agents/skills/anvil-review ~/.codex/skills/anvil-review
ln -sfn ~/.agents/skills/anvil-review-model-comparison ~/.codex/skills/anvil-review-model-comparison

# Pi
mkdir -p ~/.pi/agent/skills
ln -sfn ../../../.agents/skills/anvil-review ~/.pi/agent/skills/anvil-review
ln -sfn ../../../.agents/skills/anvil-review-model-comparison ~/.pi/agent/skills/anvil-review-model-comparison

# Hermes (default home + all profiles)
mkdir -p ~/.hermes/skills
ln -sfn ~/.agents/skills/anvil-review ~/.hermes/skills/anvil-review
ln -sfn ~/.agents/skills/anvil-review-model-comparison ~/.hermes/skills/anvil-review-model-comparison
for profile_skills in ~/.hermes/profiles/*/skills; do
  [ -d "$profile_skills" ] || continue
  ln -sfn ~/.agents/skills/anvil-review "$profile_skills/anvil-review"
  ln -sfn ~/.agents/skills/anvil-review-model-comparison "$profile_skills/anvil-review-model-comparison"
done
```

Verify every link resolves cleanly:

```bash
for p in ~/.agents/skills ~/.claude/skills ~/.codex/skills ~/.pi/agent/skills ~/.hermes/skills; do
  test -r "$p/anvil-review/SKILL.md" && echo "OK: $p/anvil-review"
done
test -r ~/.claude/agents/anvil-reviewer.md && echo "OK: ~/.claude/agents/anvil-reviewer.md"
```

---

## 2. Per-Repository Installation Checklist

To enable repository-native contracts and local agent discovery inside any Git project (`<target-repo>`):

1. **Add `.anvil-review.toml`** at `<target-repo>/.anvil-review.toml` pinning `AGENTS.md`/`CLAUDE.md`, `[[contract_docs]]`, `[charter_gate]`, and `[labels]` (see [Configuration](configuration.md)).
2. **Add `.agents/skills/anvil-review/SKILL.md`** so Antigravity, Codex, Pi, and Hermes discover the skill directly from the repo.
3. **Add `.claude/skills/anvil-review/SKILL.md` and `.claude/agents/anvil-reviewer.md`** so Claude Code discovers the matching skill and read-only subagent.
4. **Add `.codex/agents/anvil-reviewer.toml`** with `sandbox_mode = "read-only"` so Codex spawns cold read-only reviewers during `--harness host`.

---

## 3. Activating in Each Harness

- **Claude Code:** Run `/anvil-review` or ask *"Review my changes against `origin/main` using `anvil-review`"*. Direct CLI mode uses `claude` in Plan mode (`Read`/`Glob`/`Grep` only); host mode delegates each stage to `.claude/agents/anvil-reviewer.md`.
- **Codex:** Mention `$anvil-review` or ask Codex to run `anvil-review`. Direct CLI uses `codex exec --sandbox read-only --ephemeral`; host mode uses `.codex/agents/anvil-reviewer.toml`.
- **Antigravity (`agy`):** Mention the `anvil-review` skill or ask Antigravity to run `anvil-review run --harness agy --model <model>` (or `--harness host` with fresh `research`/read-only subagents reading `prompt_abs_path` to EOF).
- **Pi:** Activate `anvil-review` from Pi; Pi runs read-only (`read`/`grep`/`find`/`ls` tools, `--no-extensions`) in Direct CLI mode or drives the `--harness host` pause/resume loop using fresh non-forked read-only subagents.
- **Hermes:** Hermes triggers the `anvil-review` skill via `--harness host` (spawning cold non-forked read-only subagents for each pending stage in `<host-dir>/tasks/<stage>.md`), or invokes `anvil-review run --harness <installed-cli>` on hosts where `claude`/`codex`/`agy`/`pi` is installed.
