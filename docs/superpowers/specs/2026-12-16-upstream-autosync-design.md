# Design: Automated upstream sync with a security gate and auto-merge

Date: 2026-12-16
Repo: `gianghoang-io/javis-os` (fork of the upstream Javis OS project)
Status: Draft for approval

## Intent and why

The owner runs their own fork of Javis OS and will keep developing on it, but wants to
stay current with upstream releases without hand-reviewing every change. Upstream is a
large, fast-moving AI assistant that executes code, handles user credentials, and talks
to many services, so blindly pulling upstream is a real supply-chain risk. The owner has
already had this fork security-audited once (backdoor / hidden-script / data-exfiltration
threat model) and wants that same scrutiny applied automatically to every upstream change.

The goal: upstream changes arrive as pull requests, each change is scanned and audited
with the same threat model as the manual audit, and a PR that is fully green merges on its
own. Anything that trips a check stays open and is surfaced through GitHub itself (which
reaches the owner's GitHub mobile app). The owner keeps running Black Duck by hand, in
parallel, as a separate non-gating safety net.

## Goals

- A scheduled job pulls upstream `main` into the fork as a single, reviewable PR.
- Every sync PR runs the existing CI, the existing Claude code review, and a **new
  security-audit gate** that mirrors the manual audit's threat model, scoped to the diff.
- The security gate is **hybrid**: as many deterministic scanners as practical produce
  hard signals, and Claude adjudicates the ambiguous remainder, reading the diff as data.
- A PR that passes all required checks (CI + Claude review + security audit) merges
  automatically, with no human step.
- A PR that fails any check, or cannot merge cleanly, stays open and alarms the owner
  **through GitHub** (failing check, `needs-review` label, assignment, review request).
- The gate is **tamper-proof against the upstream code it audits**: the workflow, its
  prompt, the scanners' config, and the allowlists all come from trusted `main`; the PR
  diff is never executed.

## Non-goals

- Black Duck is **not** wired into CI and does **not** gate auto-merge. It stays a manual,
  parallel activity (owner's explicit decision, 2026-12-16).
- No Telegram / Slack / email notifications. GitHub-native alarms only (owner's decision).
- Not auditing the owner's own PRs with this gate beyond what already exists
  (`review.yml` + CI). This design targets the upstream-sync flow. (The security-audit
  workflow may run on all PRs; see "What's left to the builder".)
- No automatic conflict resolution. A sync PR with merge conflicts is a manual stop: the
  owner resolves it, or decides which parts to contribute back upstream (owner's decision).
- Not rewriting the fork's own code to minimise divergence. The owner intends to diverge
  and develop on the fork; conflicts are accepted as manual work.

## Anti-goals (these would make it a failure even if it "works")

- Auto-merging upstream code that a deterministic scanner flagged, because the AI step
  waved it through. Deterministic tripwires must be able to **hard-fail** on their own.
- The audited PR being able to alter its own audit (e.g. upstream edits a workflow,
  scanner rule, or allowlist and the change grades itself). The gate must read all policy
  from `main`.
- Silent failure: a sync that stops producing PRs, or a gate that errors and is treated as
  "pass", so the owner believes they are current/safe when they are not. Errors must fail
  closed (block merge) and be visible.

## Constraints and relevant findings

- **Existing scaffolding to reuse.** `.github/workflows/review.yml` already runs Claude as
  a required, merge-gating PR check using the correct tamper-proof pattern:
  `pull_request_target`, workflow + rules + script checked out from `base/` (main), the PR
  checked out to `pr/` as data only (`persist-credentials: false`, nothing from `pr/` is
  executed), Claude in restricted read-only mode, and external-fork PRs skipped. The new
  security-audit workflow follows this pattern exactly. Auth already supported:
  `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY` secret; optional `REVIEW_MODEL` var.
- **CI runs on any PR to `main`.** `.github/workflows/ci.yml` triggers on `pull_request`
  for base `main` and executes the branch (pip install, tests, `docker build`). Per owner
  decision Q1 the pipeline opens the sync PR **only after the audit passes**, so CI never
  executes un-audited upstream code, and `ci.yml` is not edited (it stays conflict-free).
  `ci.yml` references **no secrets** (verified), so even post-audit CI exposes none.
- **Upstream endpoint.** Both `https://git.javisos.com/javis-os.git` and
  `https://github.com/blogminhquy/javis-os.git` currently answer and are at the same
  commit. Sync from **`git.javisos.com`** for resilience (it fails over GitHub -> GitLab ->
  R2; the upstream GitHub account has been locked before). This is configurable.
- **The default-token trigger gotcha (critical).** A branch pushed, or a PR opened, by the
  Actions default `GITHUB_TOKEN` does **not** trigger other workflows (GitHub blocks
  recursive workflow runs). If the sync workflow used `GITHUB_TOKEN`, CI / review / audit
  would never run on the sync PR, and auto-merge would merge an **unchecked** PR. The sync
  workflow therefore must push the branch and open the PR with a **separate credential**: a
  fine-grained PAT (or GitHub App installation token) stored as a secret. This is a hard
  requirement, not a nicety.
- **Auto-merge needs two repo settings.** "Allow auto-merge" must be enabled, and branch
  protection on `main` must require the three checks **without** requiring a human review
  approval (a required human approval would block true auto-merge). Consequence the owner
  accepts: for upstream-sync PRs, the AI audit + CI stand in for human sign-off.
- **The fork carries local edits** (the updater/compose repointing to `gianghoang-io`, plus
  future development). Upstream changes to those same lines will conflict; such PRs stop
  for manual merge and never auto-merge. Expected and acceptable.
- Secrets live only in the repo's Actions secrets. The security-focused owner prefers
  self-contained workflows over third-party marketplace Actions where reasonable; pin any
  external Action by commit SHA.

## Approaches considered

For the **security-audit stage** (the outer pipeline - scheduled sync, native branch
protection, native `gh pr merge --auto`, PR-as-alarm - was convergent and is taken as the
chosen shape):

1. **AI audit on the diff only.** One Claude call reads the upstream diff under the
   backdoor/exfiltration threat model and emits PASS/FLAG. Smallest build, closest to the
   manual audit, but judgment-only with no deterministic backstop - a secret or a new
   egress host rides entirely on the model noticing it.
2. **Hybrid: deterministic scanners feed the AI. [CHOSEN]** A deterministic stage runs as
   many scanners as practical over the diff (secrets, SAST, new-egress-host differ, new /
   non-registry dependency differ, new binary/opaque-file detector, obfuscation and
   `curl|bash` heuristics, known-vuln scan). Hard tripwires fail the gate on their own.
   Claude then reasons over the diff **plus** the scanner output to adjudicate the
   ambiguous middle and to catch logic-level backdoors scanners miss. Most trustworthy gate
   for auto-merging someone else's code; a bit more to build and maintain.
3. **Fold security into the existing `review.yml`.** One Claude review covers both code
   review and security. Cheapest, no new workflow, but a coarser single gate, and it edits
   upstream-tracked files (`REVIEW.md` / `review_pr.py`), guaranteeing a conflict on most
   syncs. Rejected: conflicts with "clean syncs" and gives a weaker, non-independent signal.

Chosen: **Approach 2 (hybrid)**, with the deterministic layer made as comprehensive as
practical (owner's instruction, 2026-12-16).

## The design

### Components

Four pieces, all under `.github/` and `tools/`. The pipeline is **two-phase so no upstream
code executes until the audit passes** (owner decision Q1): the audit runs inside the
trusted, `main`-defined sync workflow - reading the merged branch and diff as **data**,
executing nothing - and a PR (which triggers the code-executing CI) is opened only on pass.

1. **`sync-upstream.yml`** - scheduled daily (`cron`) + manual (`workflow_dispatch`); runs
   from `main`, authenticated with the fine-grained PAT. All steps run in this trusted
   context:
   - Add the upstream remote, fetch `main`, create `sync/upstream-<UTC-date>` from the
     fork's `main`, merge upstream `main`.
   - **Stop conditions (Issue, not PR, so ci.yml never runs the un-audited code):** if the
     merge conflicts, or the merged diff touches the **gate's own files**
     (`.github/workflows/**`, `tools/` audit+scanner scripts, scanner configs, the egress
     allowlist), open a GitHub **Issue** assigned to the owner, labeled `needs-review`,
     linking the branch and listing the paths; stop.
   - If nothing is new upstream: no-op.
   - **Run the audit inline** (the two stages below) over the merged tree and diff as data.
     It runs from `main`'s definition, so upstream code cannot alter it and nothing from the
     branch is executed.
   - **Audit FAIL** (or oversized / error) -> open an Issue (assigned, `needs-review`,
     branch link, findings); no PR, no CI.
   - **Audit PASS** -> open the PR `Upstream sync <date> (<short-sha>)`, label
     `upstream-sync`, assign the owner, publish the audit verdict as a required status on the
     PR (Checks API via the PAT), and call `gh pr merge --auto --merge`.
   - One open sync PR/Issue at a time (skip if one is already open), so syncs queue.

2. **The audit (hybrid gate)** - two stages invoked inline by `sync-upstream.yml`, written
   as reusable scripts under `tools/` so they are defined on `main`:
   - **Deterministic scan.** Runs the scanner suite (below) over the added/changed lines and
     files of the merge diff. Writes one `audit-signals.json` (findings + severity + which
     are hard tripwires). Any hard tripwire -> audit fails.
   - **AI adjudication.** `claude` in restricted read-only mode (Read/Grep/Glob) with a
     prompt + threat model stored on `main` (`tools/security_audit_pr.py` +
     `SECURITY-AUDIT.md`, analogous to `review_pr.py` + `REVIEW.md`). Input: the diff (as
     data) + `audit-signals.json`. A diff over the single-pass budget is **split into bounded
     chunks and every chunk audited, then verdicts combined** (any chunk FLAG -> FLAG), never
     truncated; only a pathological oversize (one file too big to chunk, or more chunks than
     a hard ceiling) falls back to manual. Output: PASS/FLAG + a summary posted to the
     PR/Issue. FLAG or any error -> audit fails (fail closed).
   Because the audit runs before the PR exists it is not a `pull_request_target` check;
   tamper-proofing comes instead from running entirely in the `main`-defined sync workflow
   with the branch as data. The verdict is published to the PR as the required status.

3. **Branch protection on `main`** (configured once, documented in the doc and the repo):
   required status checks = CI's PR check(s) + `Claude review` + `Security audit`; required
   approving reviews = 0; "Allow auto-merge" enabled; "Automatically delete head branches"
   enabled. Exact check names to be read from the live workflows by the builder.

4. **Labels + assignment** created once: `upstream-sync`, `sync-conflict`, `needs-review`.
   The alarm is entirely GitHub-native and reaches the GitHub mobile app: a blocked sync
   (conflict, failed audit, oversized, gate-file edit) becomes an **Issue** assigned to the
   owner with `needs-review`; a PR that opened but later fails CI or Claude review is left
   open, `needs-review` + assigned, with a requested review on the owner.

### Deterministic scanner suite (run on the diff)

As comprehensive as practical; each maps to the audit's threat model. A subset are **hard
tripwires** that fail the gate with no AI override:

- **Secrets** - `gitleaks` (and/or `trufflehog`) over the diff. Hard tripwire.
- **New external network egress** - a repo-local differ: extract hostnames/URLs added in
  the diff, subtract a maintained allowlist in `base/` (the known-good hosts from the
  audit: AI providers, Telegram/Zalo/Google/Meta, `git.javisos.com`, PyPI, standard CDNs,
  test placeholders). Any **new** external host -> flag; AI adjudicates whether it is
  benign. (Candidate hard tripwire for high-risk sinks.)
- **New or non-registry dependencies** - differ on `requirements.txt`, `cli/pyproject.toml`,
  and any `package.json`: flag added deps, and **hard-fail** on any non-PyPI/npm source
  (`git+`, URL, alternate index) or obvious typosquat.
- **New binaries / opaque blobs** - detect added files that are Mach-O/ELF/PE/`.so`/
  `.dylib`/`.wasm`/`.exe`/`.dll`, or large non-text blobs. Hard tripwire (matches "hidden
  payload").
- **Obfuscation / remote-exec heuristics** - grep the diff for added `eval(`/`exec(`/
  `atob(`/`fromCharCode`/base64 blobs and for added `curl ... | bash` / `irm ... | iex` in
  scripts. Flag for AI; `curl|bash` additions in privileged scripts are a hard tripwire.
- **High-privilege surface changes** - any diff touching `install.sh` / `install.ps1` /
  `update.sh` / `watchdog*` / autostart scripts, `Dockerfile`, `docker-compose*.yml`, or
  general `.github/workflows/**`. Surfaced as a signal for the AI to scrutinise; per owner
  decision Q2 the AI **may PASS** an otherwise-clean one so auto-merge still fires.
  **Exception:** a diff to the **gate's own files** (the audit workflow, `tools/`
  audit/scanner scripts, scanner configs, the egress allowlist) is a hard stop handled
  earlier in `sync-upstream.yml` - it never reaches auto-merge.
- **SAST** - `semgrep` with security rulesets (`p/security-audit`, `p/secrets`,
  `p/python`, `p/javascript`), plus `bandit` for Python. Findings feed the AI; critical-
  severity findings are hard tripwires.
- **Known-vulnerability scan** - `osv-scanner` (and/or `pip-audit`) on changed manifests.
  Overlaps Black Duck but is cheap and in-pipeline; high/critical -> flag.

All scanner configs, rulesets, and the egress allowlist live in `base/` (main) so a PR
cannot relax them to pass itself. Scanner tooling is installed in the `scan` job from
pinned versions; nothing from `pr/` is executed or installed.

### Failure / edge behaviour (fail closed)

- The audit runs before any PR, so a failing or erroring audit means **no PR is opened and
  no upstream code executes** - an Issue is raised and assigned instead. No "error == pass".
- No Claude secret present: the deterministic scan still runs; the AI step is skipped with a
  visible `::warning::` and the change is routed to manual review (Issue + assigned), never
  silently auto-merged.
- Oversized diff (first sync, or a long gap): audited automatically by chunk-and-combine;
  manual review only on a pathological oversize (the hard-ceiling fallback).
- Conflicted sync, or upstream edits to the gate's own files: Issue + assigned, no PR.
- After a PASS opens the PR, a later CI or Claude-review failure leaves the PR open,
  `needs-review` + assigned; it does not auto-merge. (Upstream code has by then executed in
  CI, but only after the security audit passed - honouring Q1.)
- Nothing new upstream: no-op.

## What's left to the builder

- Exact required-status-check names, read from the live `ci.yml` / `review.yml` /
  `security-audit.yml` job definitions.
- Final scanner tool selection and pinned versions, and the precise JSON schema of
  `audit-signals.json` and the AI prompt/threat-model text (modelled on `REVIEW.md` and the
  `security-audit` skill's threat model).
- Minor glue: PR title/body templates, label colours, cron expression wording, the exact
  diff command for the merge commit, and how the egress allowlist file is seeded from the
  known-good host list.
- Whether `security-audit.yml` also runs on the owner's own PRs (recommended: yes, same
  gate, since it is cheap insurance and already fork-safe) - builder may enable unless the
  owner objects.

## Calls settled during builder review (my calls)

- **Large diffs are handled by automation (chunk-and-combine), not punted to manual**
  (owner, 2026-12-16). When the diff exceeds the single-pass budget, the `adjudicate` step
  splits it into bounded chunks, audits every chunk automatically, and combines the verdicts
  (any chunk FLAG -> overall FLAG; all PASS -> PASS). No content is dropped or truncated, so
  the "no silent truncation -> PASS" anti-goal still holds. A manual fallback fires only as a
  rare last resort - a single file too large to fit one chunk, or the chunk count exceeding a
  hard ceiling - never as the default. The deterministic scanners are size-linear and run
  over the whole diff regardless.
- **Conflicted-PR representation (mechanic left to builder).** Two properties are required:
  (a) GitHub itself marks the PR un-mergeable (defence beyond merely not enabling
  auto-merge), and (b) the PR still shows the real upstream delta for the owner to resolve.
  Do **not** commit conflict markers - they look mergeable and break CI confusingly. The
  builder picks the exact git mechanic that meets both.
- **Claude auth for the unattended gate: default to `ANTHROPIC_API_KEY`.** This repo's own
  `CLAUDE.md` warns that unattended/scheduled use of a Claude *subscription* token risks
  account lock, and this gate is scheduled and unattended (review + audit per sync). The
  owner may switch to `CLAUDE_CODE_OAUTH_TOKEN` if they accept that risk.
- **CI secret exposure: verified low, hardened repo-wide.** `ci.yml` references no secrets,
  so upstream code executing in CI cannot steal repo credentials. Recommended hardening:
  set the repo default workflow token to read-only (Settings -> Actions), which covers CI on
  sync branches without editing the upstream-tracked `ci.yml` (review/audit declare their
  own elevated scopes explicitly). The residual accepted exposure depends on owner decision
  Q1 below.

## Owner decisions from builder review

- **Q1: the audit must pass before any upstream code executes** (owner, 2026-12-16). No CI
  build/test job runs on upstream code until the deterministic + AI audit has passed. This
  drives the two-phase pipeline below: the PR (which triggers code-executing CI) is opened
  only after the audit passes.
- **Q2: the AI may PASS an otherwise-clean high-privilege change** (owner, 2026-12-16) -
  install/update scripts, `Dockerfile`, `docker-compose*`, general `.github/workflows` edits
  - so auto-merge still fires. **Exception (correctness, my call):** upstream edits to the
  **gate's own files** (the audit workflow, its `tools/` scripts, scanner configs, the
  egress allowlist) always hard-stop, because a gate the audited code can rewrite is no gate.

## Decisions made by the owner

- **Sync cadence: daily** `cron` plus manual `workflow_dispatch` (owner, 2026-12-16).
- **Trigger credential: a fine-grained PAT** scoped to this repo (contents + pull-requests
  write), stored as an Actions secret; used by `sync-upstream.yml` to push the branch and
  open the PR so the downstream checks fire (owner, 2026-12-16).
- Deterministic hard-tripwires may block even when the AI step would pass; this draft
  assumes that and the owner confirmed the "maximal deterministic scanning" intent.
