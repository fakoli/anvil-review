# DESIGN.md — Anvil Review

Product design, documentation, and CLI UX rules learned from user corrections in this repository.

## Interaction

- **Ship interactive setup and installer flows as a step-by-step CLI TUI subcommand (`anvil-review init` with `--yes` / `--dry-run` / `--json` and templates packaged inside the wheel), never a copy-paste shell script.**
  Why: standalone shell scripts for setup are fragile and non-ideal; an interactive subcommand walks the user through harness, targets, and labels in one guided flow.
  <!-- 2026-12-07: "The harness installer should be a command that you run after you install Anvil Review, like anvil-review init... step-by-step text user interface... rather than having to run a shell script, which is not the ideal situation." -->

## Copy

- **Keep onboarding in one flat `Getting Started` page (`docs/getting-started.md`), never nest redundant navigation labels (such as `Manual -> Step-by-Step Manual`), and audit headings and sections so pages never repeat the same setup steps.**
  Why: duplicative titles, redundant navigation labels, and overlapping guides clutter reading flow and navigation.
  <!-- 2026-12-07: "For the manual, you can just convert that to getting started. Instead of having separate pages, just have a getting started area. If it's manual, you don't need to call it manual. It's already a page called manual, so it's duplicative. You should look out for things like that because that seems to happen a lot, a lot of duplicative things within what you write." -->

- **Structure API and schema documentation (`docs/api-reference.md`) for humans: open with a short copy-paste Quick Start snippet, group symbols into 2-column tables (`Symbol | Role`), format multi-parameter signatures in multi-line code blocks, and show indented JSON schema examples — never pack signatures or schema specs into single-line bullet walls.**
  Why: single-line signature walls and inline JSON specs are hard for humans to scan and read.
  <!-- 2026-12-07: "Also, the Python API and schema section is really hard to read, so that also needs to get addressed. It needs to be easier to read by humans." -->

- **When revising a flawed or stale issue, spec, or doc, rewrite it cleanly in place with the corrected information instead of keeping an error-by-error audit of what the previous author got wrong.**
  Why: leaving stale errors and fault commentary in backlog issues or docs misleads future models and readers who consume the artifact.
  <!-- 2026-12-07: "So let's do a full revision of that, taking in the problems that you have found and just rewrite it with the correct information. You don't need to highlight how it got things wrong, but you just need to essentially revise it with the corrected issue." -->

## Surfaces & Graphics

- **Render architecture DAGs and `"How It Works"` pipelines as generated visual block-diagram PNGs (`docs/img/*.png`, visually inspected via image review for spelling and legibility), never ASCII box-frame art (`┌┐┘╔╗╚╝═` or `+---+`). Directory trees using `├──`/`└──` and Mermaid diagrams where appropriate remain allowed.** (Enforced by `tests/test_docs_hygiene.py`.)
  Why: visual block diagrams communicate architecture more clearly and read better than text-based ASCII art.
  <!-- 2026-12-07: "For the architecture DAG, I think it's good that you have it, but it would be good if that was actual graphics... It could be a block diagram, but I think that comes off a little bit better than the text-based ASCII art. In the 'How it Works' section, definitely use a block diagram instead of the ASCII art. You can use some of the Gemini image tools for that." -->

## Typography & Spacing

- **Maintain readable body typography (`max(16px, 0.85rem)` in `docs/stylesheets/anvil-review.css` and `max(16px, 0.88rem)` in `docs/stylesheets/home.css`, `line-height: 1.68`–`1.72`), bordered pill padding and margins on inline `<code>` (`padding: 0.14em 0.44em; margin-inline: 0.1em`), max 2-column desktop text cards, `minmax(0, ...)` + `min-width: 0` on CSS grids holding nowrap code, and a blank line before every Markdown list.** (Enforced by `tests/test_docs_hygiene.py` and `scripts/mkdocs_hooks.py`.)
  Why: tight wording, unpadded inline code, narrow multi-column cards, and collapsed Python-Markdown lists make words run together and look crammed.
  <!-- 2026-12-07: "Some of the spacing in the wording is really tight, and that's across the board. You'll see a bunch of words mixed together and they run together. It looks crammed." -->
