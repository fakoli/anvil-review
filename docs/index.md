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
      <span class="ar-badge-beta">Beta · v0.2.4-beta.1</span>
      <div class="ar-hero__brand">
        <img src="img/logo.svg" alt="Anvil Review mark" width="36" height="36">
        <span class="ar-kicker">Adversarial Code Review Engine</span>
      </div>
      <h1 class="ar-hero__title" id="hero-title">
        <span>Put every finding</span> <span class="is-accent">on trial.</span>
      </h1>
      <p class="ar-hero__lede">
        Blind specialists inspect your diff without reading the author's PR description. A skeptical judge verifies each claim against real files, and git checks every line before anything reaches your pull request.
      </p>
      <div class="ar-actions">
        <a class="ar-btn ar-btn--primary" href="getting-started/">Get started</a>
        <a class="ar-btn ar-btn--ghost" href="#demo">Watch the demo</a>
        <a class="ar-btn ar-btn--ghost" href="architecture/">How it works</a>
        <a class="ar-btn ar-btn--ghost" href="https://github.com/fakoli/anvil-review">GitHub</a>
      </div>
      <div class="ar-install">
        <code>uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git" && anvil-review init</code>
        <button class="ar-copy-btn" type="button" data-copy='uv tool install "anvil-review[github] @ git+https://github.com/fakoli/anvil-review.git" && anvil-review init'>Copy</button>
      </div>
      <ul class="ar-facts">
        <li>Python 3.12+</li>
        <li>Zero core runtime dependencies</li>
        <li>MIT licensed</li>
        <li>Interactive CLI, Host Mode, and OpenShell</li>
      </ul>
    </div>
    <figure class="ar-art-frame">
      <img src="img/hero-banner.png" alt="Anvil Review visual showing code diff streams passing into an anvil and verification prism">
    </figure>
  </div>
</section>

<section class="ar-band" id="demo" aria-labelledby="demo-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <h2 id="demo-title">Three ways to review a pull request</h2>
      <p>Watch Pi review a change in the terminal. Then see the GitHub App review PR #26 when it opens and again after an <code>@anvil-review</code> comment. Narrated walkthrough · 72 seconds.</p>
    </div>
    <video class="ar-demo-player" controls playsinline preload="none" width="1280" height="720"
           aria-labelledby="demo-title" poster="media/github-review-poster.webp">
      <source src="media/github-review.mp4" type="video/mp4">
      <track kind="captions" src="media/github-review.en.vtt" srclang="en" label="English">
      <a href="media/github-review.mp4">Download the walkthrough (MP4)</a>
    </video>
    <p>Read the <a href="https://github.com/fakoli/anvil-review/pull/26#issuecomment-7612102694">App’s summary on PR #26</a>, the <a href="https://github.com/fakoli/anvil-review/pull/26#discussion_r4884025902">inline finding on line 3</a>, or the <a href="https://fakoli.github.io/anvil-review/cases/59b0dd33-8de6-4d52-a840-1a78b72cc27e/case.html">hosted Case File</a>. To use it on your repository, follow the <a href="github-app/#install-the-app-on-a-repository">illustrated App setup guide</a>.</p>
    <details class="ar-demo-transcript">
      <summary>Read the walkthrough</summary>
      <p>In the Pi coding agent, a developer asks for a review of <a href="https://github.com/fakoli/anvil-review/pull/19">PR #19</a>. Pi runs <code>anvil-review run</code> on the checked-out change. The independent judge approves it with zero verified findings.</p>
      <p>On PR #26, changing <code>&gt;=</code> to <code>&gt;</code> adds a $5.99 fee to $50 orders. Opening the PR starts round one. Anvil Review Demo requests changes in the conversation and explains the regression on the changed line.</p>
      <p>A developer posts <a href="https://github.com/fakoli/anvil-review/pull/26#issuecomment-7612126461"><code>@anvil-review</code></a>. The App reviews the same commit again and updates its summary to round two. Both rounds appear in the linked Case File. The PR closed without merging.</p>
    </details>
    <details class="ar-demo-example">
      <summary id="shipping-demo-title">Follow the $5.99 shipping bug from terminal to PR (narrated, 44 seconds)</summary>
      <video class="ar-demo-player" controls playsinline preload="none" width="1280" height="720"
             aria-labelledby="shipping-demo-title" poster="media/shipping-review-poster.webp">
        <source src="media/shipping-review.mp4" type="video/mp4">
        <track kind="captions" src="media/shipping-review.en.vtt" srclang="en" label="English">
        <a href="media/shipping-review.mp4">Download the walkthrough (MP4)</a>
      </video>
      <p>Shipping is free on orders of $50 or more. The diff changes <code>&gt;= 5000</code> to <code>&gt; 5000</code>, so a $50 order now incurs a $5.99 fee.</p>
      <p>In the terminal, <code>anvil-review run</code> reviews the diff. The judge requests changes with one blocker. <code>anvil-review validate</code> passes all six Case File checks.</p>
      <p>On PR #26 the GitHub App reviews the same diff, classifies the bug as <code>should_fix</code>, and posts an inline finding that suggests restoring <code>&gt;=</code>.</p>
    </details>
  </div>
</section>

<section class="ar-band" id="how-it-works" aria-labelledby="trial-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">How Anvil Review Works</p>
      <h2 id="trial-title">Four stages built around separation of duties</h2>
      <p>Single-pass bots mix defect discovery, author persuasion, and ungrounded line numbers in one prompt. Anvil Review separates each phase behind verifiable contracts.</p>
    </div>

    <figure class="ar-art-frame" style="margin-bottom: 2rem;">
      <img src="img/how-it-works.png" alt="Block diagram of the PR Review Pipeline connecting PR Diff through Stage 0 Route and Policy, Stage 1-2 Blind Review, Stage 3 Skeptical Judge, and Stage 4 Zero-LLM Gate">
    </figure>

    <div class="ar-grid">
      <article class="ar-card">
        <span class="ar-card__tag">Stage 0 · Ground</span>
        <h3>Base-Commit Context and Contracts</h3>
        <p>Loads <code>.anvil-review.toml</code>, <code>[[contract_docs]]</code>, and suppressions from <code>base_sha</code>, selects tier depth, and builds symbol caller snapshots.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 1–2 · Inspect Cold</span>
        <h3>Blind Parallel Specialists</h3>
        <p>Correctness, contract, and simplicity auditors inspect only code and bounded snapshots, without reading the PR body or author framing.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 3 · Disprove</span>
        <h3>Skeptical Verification Judge</h3>
        <p>Re-opens every surviving <code>file:line</code> claim against live repository code, drops weak claims with reasons, and outputs strict verdict JSON.</p>
      </article>
      <article class="ar-card">
        <span class="ar-card__tag">Stage 4 · Seal</span>
        <h3>Zero-LLM Git Gate</h3>
        <p>Validates every blob SHA, line range, diff hunk, and <code>contract_ref</code> citation, scrubs secrets, and writes an auditable Case File.</p>
      </article>
    </div>
  </div>
</section>

<section class="ar-band ar-band--alt ar-ink" id="results" aria-labelledby="results-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Measured Results (v1 Baseline Corpus)</p>
      <h2 id="results-title">More than 2x the recall with zero clean-PR false positives</h2>
      <p>Evaluated across 21 public PRs (15 defect PRs and 6 clean controls) against a single-pass baseline on <code>claude-opus-5-5</code> medium, adjudicated cross-vendor.</p>
    </div>

    <div class="ar-metrics">
      <div class="ar-metric">
        <div class="ar-metric__val">96%</div>
        <div class="ar-metric__label">Precision across surviving findings</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val">61%</div>
        <div class="ar-metric__label">Recall (single-pass baseline: 26%)</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val">74%</div>
        <div class="ar-metric__label">F1 score (single-pass baseline: 41%)</div>
      </div>
      <div class="ar-metric">
        <div class="ar-metric__val ar-metric__val--ember">0 / 6</div>
        <div class="ar-metric__label">Clean-PR false positives</div>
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
    <p style="margin-top: 1.15rem; font-size: 0.85rem; color: var(--ink-300);">
      Verify the frozen receipt offline with zero API calls:
      <code>anvil-review validate --manifest benchmarks/corpus.json --eval-receipt benchmarks/v1-ablation-receipt.json</code>.
      Read full details in <a href="evaluation-results/">Evaluation Results</a>.
    </p>
  </div>
</section>

<section class="ar-band" id="harnesses" aria-labelledby="harness-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Harness-Neutral By Design</p>
      <h2 id="harness-title">Run across all five agent harnesses</h2>
      <p>Use your signed-in coding CLIs, split Stage 2 specialists from Stage 3 across vendors, or delegate inside live sessions with <code>--harness host</code>. Run <code>anvil-review init</code> once to wire every harness automatically.</p>
    </div>

    <div class="ar-table-wrap">
      <table class="ar-table">
        <thead>
          <tr>
            <th>Harness</th>
            <th>Direct CLI</th>
            <th>Host-Delegated Mode</th>
            <th>Discovery Paths</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>Claude Code</strong></td>
            <td><code>--harness claude</code> (Plan mode)</td>
            <td><code>--harness host</code> with <code>anvil-reviewer</code></td>
            <td><code>~/.claude/skills/</code>, <code>~/.claude/agents/</code></td>
          </tr>
          <tr>
            <td><strong>Codex</strong></td>
            <td><code>--harness codex</code> (read-only sandbox)</td>
            <td><code>--harness host</code> with <code>.codex/agents/anvil-reviewer.toml</code></td>
            <td><code>~/.codex/skills/</code>, <code>.agents/skills/</code></td>
          </tr>
          <tr>
            <td><strong>Antigravity (<code>agy</code>)</strong></td>
            <td><code>--harness agy</code> (plan + sandbox)</td>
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
            <td><code>~/.hermes/skills/</code>, <code>profiles/*/skills/</code></td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</section>

<section class="ar-band ar-band--alt" id="v23" aria-labelledby="v23-title">
  <div class="ar-wrap">
    <div class="ar-head">
      <p class="ar-kicker">Included in v0.2.4-beta.1</p>
      <h2 id="v23-title">Controls for production repositories</h2>
      <p>Every feature runs offline-tested checks, strict secret redaction, and explicit trust boundaries.</p>
    </div>
    <div class="ar-grid">
      <article class="ar-card">
        <h3>Interactive Setup Wizard</h3>
        <p>Run <code>anvil-review init</code> to deploy skills, agent specs, and a self-validated <code>.anvil-review.toml</code> in six guided steps.</p>
      </article>
      <article class="ar-card">
        <h3>Repository Memory and Contracts</h3>
        <p>Map architecture specs via <code>[[contract_docs]]</code>, verify <code>contract_ref</code> at <code>base_sha</code>, and surface bounded sibling-PR overlap.</p>
      </article>
      <article class="ar-card">
        <h3>Isolated Provenance and Thread Replies</h3>
        <p>Audit PR claims with <code>--evidence-provenance</code> without waiving code bugs, and verify review-thread replies cold against <code>head_sha</code>.</p>
      </article>
      <article class="ar-card">
        <h3>Risk Escalation and Test Plans</h3>
        <p>Route high-risk diffs via <code>--escalation-stage-model</code>, apply <code>[labels]</code>, and generate post-<code>Approve</code> verification plans.</p>
      </article>
    </div>
    <div class="ar-actions" style="margin-top: 2rem;">
      <a class="ar-btn ar-btn--primary" href="getting-started/">Start the walkthrough</a>
      <a class="ar-btn ar-btn--ghost" href="cli/">CLI reference</a>
      <a class="ar-btn ar-btn--ghost" href="api-reference/">Python API and schemas</a>
    </div>
  </div>
</section>
