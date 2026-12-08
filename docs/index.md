---
template: home.html
title: Anvil Review — adversarial, evidence-verified code review
description: >-
  Cleanroom, harness-neutral adversarial code review engine — independent
  blind specialists, skeptical judge verification, deterministic git gates,
  and auditable Case Files across Claude Code, Codex, Antigravity, Pi, and Hermes.
hide:
  - navigation
  - toc
---

<section class="ar-hero ar-ink" aria-labelledby="hero-title">
  <div class="ar-wrap ar-hero__grid">
    <div>
      <span class="ar-badge-beta">Beta · v0.2.3-beta.1</span>
      <div class="ar-hero__brand">
        <img src="img/logo.svg" alt="Anvil Review mark" width="36" height="36">
        <span class="ar-kicker">Adversarial Code Review Engine</span>
      </div>
      <h1 class="ar-hero__title" id="hero-title">
        <span>Put every finding</span> <span class="is-accent">on trial.</span>
      </h1>
      <p class="ar-hero__lede">
        Independent blind specialists hunt for defects without seeing the author's persuasion,
        a skeptical judge tries to disprove every claim against real code, and a deterministic
        git gate verifies every file and line before anything touches your PR.
      </p>
      <div class="ar-actions">
        <a class="ar-btn ar-btn--primary" href="manual/">Step-by-step manual</a>
        <a class="ar-btn ar-btn--ghost" href="harnesses/">5-harness setup</a>
        <a class="ar-btn ar-btn--ghost" href="https://github.com/fakoli/anvil-review">GitHub</a>
      </div>
      <div class="ar-install">
        <code>uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"</code>
        <button class="ar-copy-btn" type="button" data-copy='uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git@v0.2.3-beta.1"'>Copy</button>
      </div>
      <ul class="ar-facts">
        <li>Python 3.12+</li>
        <li>0 core runtime dependencies</li>
        <li>MIT licensed</li>
        <li>Works in CLI, Host Mode &amp; OpenShell</li>
      </ul>
    </div>
    <figure class="ar-art-frame">
      <img src="img/hero-banner.png" alt="Anvil Review visual: luminous diff streams passing through inspection planes into an anvil and verification prism">
    </figure>
  </div>
</section>

<section class="ar-band" id="how-it-works" aria-labelledby="trial-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">How Anvil Review Works</p>
      <h2 id="trial-title">Four stages built around separation of duties</h2>
      <p>Single-pass bots mix discovery, persuasion, and hallucinated line numbers in one prompt. Anvil Review isolates each step behind verifiable contracts.</p>
    </div>

    <figure class="ar-art-frame" style="margin-bottom: 1.5rem;">
      <img src="img/trial-pipeline.png" alt="Four-chamber trial pipeline: base-commit context, blind parallel specialists, skeptical verification prism, and deterministic proof dossier">
    </figure>

    <div class="ar-grid">
      <article class="ar-card">
        <span class="ar-card__tag">Stage 0 · Ground</span>
        <h3>Trusted-Base Context &amp; Contracts</h3>
        <p>Loads <code>.anvil-review.toml</code>, <code>[[contract_docs]]</code>, and suppressions strictly from <code>base_sha</code>, routes tier depth, and builds bounded symbol/caller snapshots.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 1–2 · Inspect Cold</span>
        <h3>Blind Parallel Specialists</h3>
        <p>Correctness, contract, and simplicity auditors read only code and read-only repo context—never the PR body or author framing—and emit grounded candidate claims.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 3 · Disprove</span>
        <h3>Skeptical Verification Judge</h3>
        <p>Re-verifies surviving claims against actual code paths, enforces Stage 2.5 deduplication and Convergence Guards, and discards unsupported findings with reasons.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 4 · Seal</span>
        <h3>Zero-LLM Deterministic Gate</h3>
        <p>Checks every blob SHA, line range, diff hunk, and <code>contract_ref</code> via git, fingerprints across pushes, scrubs secrets, and publishes an offline-verifiable Case File.</p>
      </article>
    </div>
  </div>
</section>

<section class="ar-band ar-band--alt ar-ink" id="results" aria-labelledby="results-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Measured Results (v1 Baseline Corpus)</p>
      <h2 id="results-title">More than 2x the recall with zero clean-PR false positives</h2>
      <p>Evaluated across 21 real public PRs (15 with known defects, 6 clean controls) against a single-pass baseline on the same model (<code>claude-opus-5-5</code> medium), adjudicated cross-vendor.</p>
    </div>

    <div class="ar-metrics">
      <div class="ar-metric">
        <div class="ar-metric__val">96%</div>
        <div class="ar-metric__label">Precision (up from 100% on fewer calls)</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val">61%</div>
        <div class="ar-metric__label">Recall (single-pass: 26%)</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val">74%</div>
        <div class="ar-metric__label">F1 score (single-pass: 41%)</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val ar-metric__val--ember">0 / 6</div>
        <div class="ar-metric__label">Clean-PR false positives (verified offline)</div>
      </div>
    </div>

    <div class="ar-table-wrap">
      <table class="ar-table">
        <thead>
          <tr>
            <th>Topology</th>
            <th>LLM Calls</th>
            <th>Precision</th>
            <th>Recall</th>
            <th>F1</th>
            <th>Clean-PR FPR</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Single-pass baseline</td>
            <td>1</td>
            <td>100%</td>
            <td>26%</td>
            <td>41%</td>
            <td>0 / 6</td>
          </tr>
          <tr>
            <td><strong>Anvil <code>standard</code></strong></td>
            <td>4</td>
            <td><strong>96%</strong></td>
            <td><strong>61%</strong></td>
            <td><strong>74%</strong></td>
            <td><strong>0 / 6</strong></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p style="margin-top: 0.85rem; font-size: 0.75rem; color: var(--ink-400);">
      Re-verify the frozen corpus and proof receipt offline with zero API calls:
      <code>anvil-review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json</code>.
      See <a href="evaluation-results/">Evaluation Results</a>.
    </p>
  </div>
</section>

<section class="ar-band" id="harnesses" aria-labelledby="harness-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Harness-Neutral By Design</p>
      <h2 id="harness-title">Activate across all five agent harnesses</h2>
      <p>Use the agent CLIs you already have signed in, mix vendors between Stage 2 specialists and Stage 3 judge, or delegate cold subagents inside interactive sessions with <code>--harness host</code>.</p>
    </div>

    <div class="ar-table-wrap">
      <table class="ar-table">
        <thead>
          <tr>
            <th>Harness</th>
            <th>Direct CLI</th>
            <th>Host-Delegated Mode</th>
            <th>Global &amp; Repo Discovery</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>Claude Code</strong></td>
            <td><code>--harness claude</code> (Plan mode)</td>
            <td><code>--harness host</code> + <code>anvil-reviewer</code></td>
            <td><code>~/.claude/skills/</code>, <code>~/.claude/agents/</code></td>
          </tr>
          <tr>
            <td><strong>Codex</strong></td>
            <td><code>--harness codex</code> (<code>--sandbox read-only</code>)</td>
            <td><code>--harness host</code> + <code>.codex/agents/anvil-reviewer.toml</code></td>
            <td><code>~/.codex/skills/</code>, <code>.agents/skills/</code></td>
          </tr>
          <tr>
            <td><strong>Antigravity (<code>agy</code>)</strong></td>
            <td><code>--harness agy</code> (<code>--mode plan --sandbox</code>)</td>
            <td><code>--harness host</code> (read-only subagents)</td>
            <td><code>~/.agents/skills/</code>, <code>.agents/skills/</code></td>
          </tr>
          <tr>
            <td><strong>Pi</strong></td>
            <td><code>--harness pi</code> (read-only tools)</td>
            <td><code>--harness host</code> (read-only subagents)</td>
            <td><code>~/.pi/agent/skills/</code>, <code>.agents/skills/</code></td>
          </tr>
          <tr>
            <td><strong>Hermes</strong></td>
            <td>Invokes installed CLIs via skill</td>
            <td><code>--harness host</code> across all profiles</td>
            <td><code>~/.hermes/skills/</code> &amp; <code>profiles/*/skills/</code></td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="ar-band ar-band--alt" id="v23" aria-labelledby="v23-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Included in v0.2.3-beta.1 (M1–M12)</p>
      <h2 id="v23-title">Built for high-rigor teams and multi-repo workflows</h2>
      <p>Every beta release ships with strict offline test suites, receipt validation, and transparent safety invariants.</p>
    </div>
    <div class="ar-grid">
      <article class="ar-card">
        <h3>Repo-Native Contracts</h3>
        <p>Pin architecture specs to file globs in <code>.anvil-review.toml</code>, verify <code>contract_ref</code> citations against <code>base_sha</code>, and optionally run a blind Stage 0.5 Charter Gate.</p>
      </article>
      <article class="ar-card">
        <h3>SQLite FTS5 Repo Memory</h3>
        <p>Detects open sibling-PR overlap and recent touched-file commits inside a bounded 4 KB <code>&lt;untrusted_repo_activity&gt;</code> block—strictly out of blind code prompts.</p>
      </article>
      <article class="ar-card">
        <h3>Isolated Provenance &amp; Thread Replies</h3>
        <p>Optional <code>--evidence-provenance</code> audits stale PR-body claims without waiving code bugs; PR comment replies run cold verification against <code>head_sha</code> under anti-sycophancy rules.</p>
      </article>
      <article class="ar-card">
        <h3>Risk Escalation &amp; Actionable Plans</h3>
        <p>Route complex diffs with <code>--escalation-stage-model</code>, classify PR labels via <code>[labels]</code>, audit injection defenses, and generate post-<code>Approve</code> verification plans.</p>
      </article>
    </div>
    <div class="ar-actions" style="margin-top: 1.5rem;">
      <a class="ar-btn ar-btn--primary" href="manual/">Follow the step-by-step manual</a>
      <a class="ar-btn ar-btn--ghost" href="cli/">CLI reference</a>
      <a class="ar-btn ar-btn--ghost" href="contracts/">Security &amp; verification contracts</a>
    </div>
  </div>
</section>
