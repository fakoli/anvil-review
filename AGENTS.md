# AGENTS.md — Anvil Review

`anvil-review` is a standalone, stdlib-only Python (`>=3.12`) review engine and future GitHub App service in the Anvil product family.

## Working Conventions

- **Stdlib-only runtime:** Keep `src/anvil_review/` free of third-party Python dependencies (`pytest` is test-only).
- **Direct ToS-compliant CLI invocation:** Shell out directly to installed first-party CLIs (`claude`, `codex`, `agy`, `pi`) in strict read-only modes via stdin prompts. Never bypass authentication, scrape private UIs, or embed raw credential values in logs or Case Files.
- **Blind separation of duties:** Stage 2 specialists and Stage 3 judges inspect the repository and diff cold without author rationale or confirmation checklists.
- **Public-safe hygiene:** Never commit private hostnames, personal filesystem paths, credentials, or internal operator configs. Keep library modules return-value driven (`cli.py` handles terminal printing).
- **Verification:** Run `PYTHONPATH=src uv run --no-project --with pytest pytest -q` after edits.
