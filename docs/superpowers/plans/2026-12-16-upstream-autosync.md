# Upstream Auto-Sync with Security Gate - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A scheduled job pulls upstream into the fork as a PR, runs a hybrid (deterministic + AI) security audit on the diff *before* any upstream code executes, and auto-merges only clean, green syncs; anything blocked becomes a GitHub Issue assigned to the owner.

**Architecture:** A trusted, `main`-defined orchestrator (`tools/autosync/`, Python) merges upstream into a `sync/*` branch, runs the audit over the merge diff as data (executing nothing), then either opens a PR with native auto-merge (audit PASS) or opens an Issue (blocked). Audit logic is pure, unit-tested Python; external scanners and the `claude` CLI are called behind injectable interfaces so they mock in tests. The GitHub Actions workflow is thin wiring over the Python.

**Tech Stack:** Python 3 (stdlib + the repo's existing deps), `pytest`-style tests run via `tests/run.py`, GitHub Actions, `gh` CLI, and these pinned external scanners: `gitleaks`, `semgrep`, `bandit`, `osv-scanner`. Claude via the `claude` CLI (same invocation as `tools/review_pr.py`).

**Spec:** [docs/superpowers/specs/2026-12-16-upstream-autosync-design.md](../specs/2026-12-16-upstream-autosync-design.md)

## Global Constraints

- **Tamper-proofing:** all audit logic, scanner configs, and the egress allowlist live under `tools/autosync/` on `main`; the orchestrator runs from `main`'s checkout and reads the sync branch only as data. Nothing from the sync branch is imported, built, or executed during the audit.
- **No edits to `ci.yml`, `VERSION`, or `CHANGELOG*`.** Record the change with one `changelog.d/<slug>.md` file (frontmatter `bump:` + `title:`, then `## vi` / `## en`); CI numbers it after merge.
- **New files only**, confined to `tools/autosync/`, `tests/python/`, `.github/workflows/sync-upstream.yml`, `docs/upstream-autosync-setup.md`, `SECURITY-AUDIT.md`, and `changelog.d/` - to minimize conflicts with upstream.
- **Never use the em dash character (U+2014).** Use a hyphen.
- **Fail closed:** any scanner error, `claude` error, unparseable verdict, or pathological-size condition yields a blocking outcome (no PR / audit fail), never a silent PASS.
- **Deterministic hard tripwires block regardless of the AI verdict.**
- **Default unattended Claude auth is `ANTHROPIC_API_KEY`** (not the subscription token); `REVIEW_MODEL`/`--model` optional, as in `review_pr.py`.
- Tests: one file per area under `tests/python/test_autosync_*.py`, each a standalone process (stdlib `unittest`/`pytest`-compatible, `tmp_path`-style temp dirs), discoverable by `tests/run.py --py`.
- Pin external Actions by commit SHA and scanner tools by exact version.

## Review Focus

- **A new external egress host introduced in a non-obvious form** (string-concatenated, or in a `.yml`/`.json`/Dockerfile line rather than `.py`/`.js`) must still be flagged, or at minimum any unknown host in any added line is surfaced - silence here means an exfiltration endpoint merges. Test in Task 1.
- **The sync branch modifying the gate's own files** (audit scripts, allowlist, the sync workflow) must hard-stop even when the AI would PASS. Tests in Task 4 and Task 8.
- **A pathological or oversized diff** must never silently truncate to PASS: the chunker must cover every byte, and an un-chunkable file must route to manual, not pass. Tests in Task 6 and Task 7.
- **A `claude` call that errors, times out, or returns unparseable output** must be treated as FLAG (block), never PASS. Test in Task 7.
- **The sync PR must be opened with the fine-grained PAT, not the default `GITHUB_TOKEN`**, or CI/review never trigger and an unchecked PR auto-merges. Verified by a first-run observation step and documented as a hard requirement in Tasks 10 and 11 (not unit-testable).

---

### Task 1: Foundations (model, diff parsing) + egress-host scanner

**Files:**
- Create: `tools/autosync/__init__.py`, `tools/autosync/model.py`, `tools/autosync/diffutil.py`, `tools/autosync/egress.py`, `tools/autosync/egress-allowlist.txt`
- Test: `tests/python/test_autosync_egress.py`

**Interfaces:**
- Produces:
  - `model.Finding` dataclass: `scanner: str`, `severity: str` (one of `SEVERITIES = ("critical","high","medium","low","info")`), `path: str`, `line: int | None`, `detail: str`, `hard_tripwire: bool`.
  - `model.Verdict`: string constants `PASS`, `FLAG`, `ERROR`.
  - `diffutil.parse_unified_diff(text: str) -> list[FileDiff]` where `FileDiff` has `path: str`, `is_new: bool`, `added_lines: list[str]`.
  - `egress.load_allowlist(path: Path) -> set[str]`
  - `egress.extract_hosts(lines: Iterable[str]) -> set[str]`
  - `egress.new_egress_findings(files: list[FileDiff], allowlist: set[str]) -> list[Finding]`

- [ ] **Step 1: Write failing tests** in `tests/python/test_autosync_egress.py`:
  - `test_parse_unified_diff_extracts_added_lines_per_file` - a 2-file unified diff yields the right `added_lines` and `is_new` flags, ignoring removed/context lines.
  - `test_extract_hosts_finds_urls_and_bare_hosts` - pulls `api.evil.test` from both `https://api.evil.test/x` and a bare `host: api.evil.test` line.
  - `test_new_egress_flags_unknown_host` - a host absent from the allowlist produces one `high` Finding; a host present produces none.
  - `test_new_egress_flags_host_in_yaml_or_dockerfile_line` (Review Focus) - an unknown host added in a `.yml` value or `FROM`/`RUN` line is still flagged.
  - `test_private_and_placeholder_hosts_ignored` - `127.0.0.1`, `localhost`, `*.example`, `*.test`, `example.invalid` produce no finding.

- [ ] **Step 2: Run tests, verify they fail.** Run: `python tests/run.py test_autosync_egress -v` - Expected: FAIL (module not found).

- [ ] **Step 3: Implement** `model.py`, `diffutil.py`, `egress.py`. Seed `egress-allowlist.txt` (one host or glob per line, `#` comments) from the known-good hosts in the spec/audit: AI providers (`api.anthropic.com`, `api.openai.com`, `api.groq.com`, `generativelanguage.googleapis.com`, `api.x.ai`, `openrouter.ai`, `api.deepseek.com`), `git.javisos.com`, `raw.githubusercontent.com`, `pypi.org`, `*.zdn.vn`, `graph.facebook.com`, `api.telegram.org`, Google/Meta/Slack/Lark OAuth hosts, plus placeholders (`*.example`, `*.test`, `example.invalid`, `localhost`, loopback). `new_egress_findings` lowercases, skips private/loopback and placeholder globs, and emits non-tripwire `high` findings (AI adjudicates).

- [ ] **Step 4: Run tests, verify pass.** Run: `python tests/run.py test_autosync_egress -v` - Expected: PASS.

- [ ] **Step 5: Commit.** `git add tools/autosync tests/python/test_autosync_egress.py && git commit -m "feat(autosync): diff parsing, model, egress-host scanner"`

---

### Task 2: Dependency-change scanner

**Files:**
- Create: `tools/autosync/deps.py`
- Test: `tests/python/test_autosync_deps.py`

**Interfaces:**
- Consumes: `FileDiff` (Task 1), `Finding` (Task 1).
- Produces: `deps.dependency_findings(files: list[FileDiff]) -> list[Finding]`.

- [ ] **Step 1: Write failing tests:**
  - `test_added_pypi_dep_is_info_not_tripwire` - a new `foo==1.2.3` line in `requirements.txt` gives one `info`/`low` Finding, `hard_tripwire=False`.
  - `test_non_registry_source_is_hard_tripwire` - `git+https://...`, a direct URL/`.whl`/`.tar.gz`, or `--index-url`/`--extra-index-url` gives `hard_tripwire=True`.
  - `test_npm_git_or_url_dep_is_hard_tripwire` - a `package.json` dependency value that is a git/URL/tarball ref is `hard_tripwire=True`.
  - `test_manifest_paths_only` - added lines in non-manifest files produce nothing.

- [ ] **Step 2: Run, verify fail.** `python tests/run.py test_autosync_deps -v`.

- [ ] **Step 3: Implement** `dependency_findings`: inspect added lines of `requirements*.txt`, `cli/pyproject.toml`, any `**/package.json`; flag every added dependency, and set `hard_tripwire=True` for non-registry sources / alternate indexes.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): dependency-change scanner`

---

### Task 3: Binary/opaque-blob + obfuscation heuristics scanners

**Files:**
- Create: `tools/autosync/blobs.py`, `tools/autosync/obfuscation.py`
- Test: `tests/python/test_autosync_blobs.py`

**Interfaces:**
- Consumes: `FileDiff` (Task 1), `Finding` (Task 1).
- Produces:
  - `blobs.binary_findings(added_files: list[tuple[str, bytes]]) -> list[Finding]` (path + first bytes of each newly-added file).
  - `obfuscation.obfuscation_findings(files: list[FileDiff]) -> list[Finding]`.
  - `obfuscation.PRIVILEGED_SCRIPT_GLOBS: tuple[str, ...]` (install/update/watchdog/autostart scripts).

- [ ] **Step 1: Write failing tests:**
  - `test_elf_macho_pe_wasm_are_hard_tripwires` - added files whose leading bytes are ELF (`\x7fELF`), Mach-O, PE (`MZ`), or wasm, or whose extension is `.so/.dylib/.wasm/.exe/.dll`, give `hard_tripwire=True`.
  - `test_text_file_is_not_binary` - a UTF-8 text file gives no binary finding.
  - `test_eval_exec_atob_flagged` - added lines containing `eval(`, `exec(`, `atob(`, `fromCharCode`, or a long base64 blob give findings (non-tripwire; AI adjudicates).
  - `test_curl_pipe_bash_in_privileged_script_is_tripwire` (Review Focus) - `curl ... | bash` or `irm ... | iex` added inside an install/update/watchdog script is `hard_tripwire=True`; the same in a Markdown doc is not.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** both modules using magic-byte/extension checks and line regexes; privileged-path detection via `PRIVILEGED_SCRIPT_GLOBS`.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): binary and obfuscation scanners`

---

### Task 4: Path classifier (gate-own files + high-privilege surfaces)

**Files:**
- Create: `tools/autosync/paths.py`
- Test: `tests/python/test_autosync_paths.py`

**Interfaces:**
- Produces:
  - `paths.GATE_OWN_GLOBS`, `paths.HIGH_PRIV_GLOBS` (tuples of globs).
  - `paths.classify_paths(changed: list[str]) -> PathClasses` with `.gate_own: list[str]`, `.high_priv: list[str]`.

- [ ] **Step 1: Write failing tests:**
  - `test_gate_own_files_detected` (Review Focus) - any of `tools/autosync/**`, `SECURITY-AUDIT.md`, `.github/workflows/sync-upstream.yml`, `tools/autosync/egress-allowlist.txt` land in `.gate_own`.
  - `test_high_priv_surfaces_detected` - `install.sh`, `update.sh`, `watchdog*`, `Dockerfile`, `docker-compose*.yml`, `.github/workflows/*` land in `.high_priv`.
  - `test_ordinary_file_in_neither` - `server/foo.py` is in neither list.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `classify_paths` with `fnmatch` over the glob tuples. `GATE_OWN_GLOBS` covers every file this plan creates under the gate.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): path classifier for gate-own and high-privilege files`

---

### Task 5: Deterministic scan orchestrator + `audit-signals.json`

**Files:**
- Create: `tools/autosync/scan.py`
- Test: `tests/python/test_autosync_scan.py`

**Interfaces:**
- Consumes: Tasks 1-4 (`Finding`, `FileDiff`, the four scanners), and an injectable `tool_runner(name: str, args: list[str], cwd: Path) -> ToolResult`, where `ToolResult` has `returncode: int` and `stdout: str`.
- Produces:
  - `scan.run_scanners(merge_dir: Path, files: list[FileDiff], added_files: list[tuple[str,bytes]], allowlist_path: Path, *, tool_runner=run_tool) -> ScanResult`.
  - `ScanResult`: `findings: list[Finding]`, `deterministic_pass: bool` (False iff any `hard_tripwire`), `signals: dict` (the `audit-signals.json` body: `{generated_at, counts_by_severity, hard_tripwire: bool, findings: [...]}`).
  - `scan.write_signals(result: ScanResult, path: Path) -> None`.
  - `scan.EXTERNAL_TOOLS` with pinned versions for `gitleaks`, `semgrep` (rulesets `p/security-audit`, `p/secrets`, `p/python`, `p/javascript`), `bandit`, `osv-scanner`.

- [ ] **Step 1: Write failing tests** (external tools mocked via `tool_runner`):
  - `test_gitleaks_secret_finding_is_hard_tripwire` - a mocked gitleaks hit becomes a `critical` `hard_tripwire` Finding and `deterministic_pass is False`.
  - `test_clean_scanners_and_scanners_pass` - all mocked tools clean and no pure-scanner tripwire gives `deterministic_pass is True`.
  - `test_semgrep_critical_is_tripwire_warning_is_not` - a critical semgrep rule is a tripwire; a warning is a non-tripwire finding.
  - `test_pure_scanner_tripwire_blocks` - a Task-2 non-registry dep (via real `dependency_findings`) sets `deterministic_pass is False`.
  - `test_write_signals_shape` - `write_signals` writes valid JSON with the documented keys.
  - `test_tool_crash_fails_closed` - a `tool_runner` that raises/non-zero-exits yields a blocking `ERROR`-severity tripwire, not a silent skip.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `run_scanners`: run the four pure scanners over `files`/`added_files`, run each external tool via `tool_runner` and map its output to `Finding`s (secrets and critical SAST/known-vuln are hard tripwires), aggregate, set `deterministic_pass`, build `signals`. A tool error maps to a blocking finding (fail closed).

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): deterministic scan orchestrator and signals output`

---

### Task 6: Diff chunking + verdict combination

**Files:**
- Create: `tools/autosync/chunk.py`
- Test: `tests/python/test_autosync_chunk.py`

**Interfaces:**
- Consumes: `Verdict` (Task 1).
- Produces:
  - `chunk.chunk_diff(diff_text: str, budget_bytes: int, max_chunks: int) -> ChunkPlan` with `.chunks: list[str]`, `.pathological: bool`.
  - `chunk.combine_verdicts(verdicts: list[str]) -> str` (any `FLAG` or `ERROR` -> `FLAG`; empty -> `PASS`; else `PASS`).

- [ ] **Step 1: Write failing tests** (Review Focus):
  - `test_small_diff_single_chunk` - a diff under budget yields one chunk, `pathological is False`, and the concatenation of chunks covers every added line (no byte dropped).
  - `test_large_diff_splits_on_file_boundaries_and_covers_all` - a multi-file diff over budget splits into several chunks whose union is the whole diff.
  - `test_single_file_over_budget_is_pathological` - one file larger than budget sets `pathological is True`.
  - `test_too_many_chunks_is_pathological` - exceeding `max_chunks` sets `pathological is True`.
  - `test_combine_any_flag_flags` and `test_combine_all_pass_passes`.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `chunk_diff` (split on file boundaries, never mid-file; flag pathological) and `combine_verdicts`.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): diff chunking and verdict combination`

---

### Task 7: AI adjudication driver + threat-model doc

**Files:**
- Create: `tools/autosync/adjudicate.py`, `SECURITY-AUDIT.md`
- Test: `tests/python/test_autosync_adjudicate.py`
- Reference: `tools/review_pr.py` (mirror its `claude -p --output-format json` invocation and `--claude-bin`/`$CLAUDE_BIN` test hook)

**Interfaces:**
- Consumes: `chunk.chunk_diff`, `chunk.combine_verdicts`, `Verdict` (Tasks 1, 6).
- Produces:
  - `adjudicate.build_prompt(chunk_diff: str, signals: dict, threat_model: str) -> str`
  - `adjudicate.parse_verdict(stdout: str) -> str` (reads the JSON schema result; unparseable -> `ERROR`)
  - `adjudicate.run_claude(prompt: str, claude_bin: str, model: str, timeout: int) -> str`
  - `adjudicate.adjudicate(diff_text: str, signals: dict, threat_model_path: Path, *, claude_bin: str, model: str, budget_bytes: int, max_chunks: int, runner=run_claude) -> AdjudicationResult` with `.verdict: str`, `.summary: str`, `.manual_fallback: bool`.

- [ ] **Step 1: Write failing tests** (fake `claude` via `runner`/`--claude-bin`):
  - `test_all_chunks_pass_gives_pass`.
  - `test_any_chunk_flag_gives_flag`.
  - `test_claude_error_or_timeout_is_flag` (Review Focus) - `runner` raising `OSError`/`TimeoutExpired` yields `verdict == FLAG`, never `PASS`.
  - `test_unparseable_output_is_flag` (Review Focus) - garbage stdout -> `FLAG`.
  - `test_pathological_diff_sets_manual_fallback` (Review Focus) - a pathological `ChunkPlan` returns `manual_fallback is True` without claiming PASS.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `adjudicate.py` mirroring `review_pr.py`'s invocation; loop chunks, combine, map errors to `FLAG`, set `manual_fallback` on pathological. Write `SECURITY-AUDIT.md` as the threat model (backdoor / hidden-script / exfiltration / supply-chain), modeled on `REVIEW.md`, instructing a PASS/FLAG JSON verdict with a short rationale.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): AI adjudication driver and threat model`

---

### Task 8: Sync decision logic

**Files:**
- Create: `tools/autosync/decide.py`
- Test: `tests/python/test_autosync_decide.py`

**Interfaces:**
- Produces:
  - `decide.Action` dataclass: `kind: str` (`NOOP` | `ISSUE` | `PR_AUTOMERGE`), `reason: str`, `paths: list[str]`.
  - `decide.decide_action(*, has_upstream_changes: bool, merge_conflicted: bool, gate_own_touched: list[str], deterministic_pass: bool, ai_verdict: str, manual_fallback: bool, has_open_sync: bool) -> Action`.

- [ ] **Step 1: Write failing tests:**
  - `test_no_changes_is_noop`.
  - `test_open_sync_exists_is_noop` - queue, do not pile up.
  - `test_conflict_is_issue`.
  - `test_gate_own_touched_is_issue_even_when_audit_clean` (Review Focus) - gate-own paths force `ISSUE` though `deterministic_pass` and `ai_verdict == PASS`.
  - `test_deterministic_fail_is_issue` and `test_ai_flag_is_issue` and `test_manual_fallback_is_issue`.
  - `test_all_clean_is_pr_automerge`.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `decide_action` as a pure precedence ladder (noop -> conflict -> gate-own -> deterministic fail -> ai flag/fallback -> PR).

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): sync decision logic`

---

### Task 9: Sync orchestrator wiring

**Files:**
- Create: `tools/autosync/github_ops.py`, `tools/autosync/sync_upstream.py`
- Test: `tests/python/test_autosync_sync_upstream.py`

**Interfaces:**
- Consumes: all prior tasks.
- Produces:
  - `github_ops.GitHubOps` protocol: `find_open_sync() -> bool`, `create_branch_from_merge(upstream, branch) -> MergeOutcome` (`.conflicted`, `.has_changes`, `.changed_paths`, `.added_files`, `.diff_text`, `.merge_dir`), `open_issue(title, body, labels, assignee) -> str`, `open_pr(title, body, labels, assignee) -> int`, `post_check_status(sha, name, conclusion, summary) -> None`, `enable_automerge(pr_number) -> None`.
  - `github_ops.GhCli(GitHubOps)` - real impl over `git` + `gh` + the Checks API using the PAT.
  - `sync_upstream.run(ops: GitHubOps, cfg: Config) -> Action` - the end-to-end orchestration; `main()` builds `GhCli` from env and calls `run`. Supports `--dry-run`.
  - `Config`: the dependency-injection container holding the callables and params `run` uses - `scan_fn` (defaults to `scan.run_scanners`), `adjudicate_fn` (defaults to `adjudicate.adjudicate`), `allowlist_path`, `threat_model_path`, `upstream_remote`, `claude_bin`, `model`, `budget_bytes`, `max_chunks`. Tests pass fakes for `scan_fn`/`adjudicate_fn`.

- [ ] **Step 1: Write failing tests** (fake `GitHubOps`, fake scan/adjudicate injected via `cfg`):
  - `test_clean_run_opens_pr_posts_status_enables_automerge` - asserts `open_pr`, `post_check_status(conclusion="success")`, `enable_automerge` all called, no `open_issue`.
  - `test_audit_flag_opens_issue_no_pr_no_execution` - asserts `open_issue` called with findings, `open_pr`/`enable_automerge` not called (honors Q1: no PR -> CI never runs upstream code).
  - `test_conflict_opens_issue`.
  - `test_gate_own_touched_opens_issue`.
  - `test_open_sync_exists_noop` and `test_no_changes_noop`.

- [ ] **Step 2: Run, verify fail.**

- [ ] **Step 3: Implement** `github_ops.py` (real `git`/`gh` behind the protocol) and `sync_upstream.run` wiring merge -> `classify_paths` -> `run_scanners` -> `adjudicate` -> `decide_action` -> execute via `ops`. The audit runs over `merge_dir`/diff only; the branch is never imported or executed.

- [ ] **Step 4: Run, verify pass.**

- [ ] **Step 5: Commit.** `feat(autosync): sync orchestrator wiring`

---

### Task 10: `sync-upstream.yml` workflow

**Files:**
- Create: `.github/workflows/sync-upstream.yml`
- Verify with: `actionlint` (pinned)

**Interfaces:**
- Consumes: `tools/autosync/sync_upstream.py`; secrets `SYNC_PAT` (fine-grained PAT) and `ANTHROPIC_API_KEY`; optional var `REVIEW_MODEL`.

- [ ] **Step 1: Write the workflow.** `on: schedule` (daily cron at an off-peak, non-:00 minute) + `workflow_dispatch`. One job on `ubuntu-latest`: checkout `main` (`persist-credentials: false`), set up Python and the project `.venv`, install the pinned scanners (`gitleaks`, `semgrep`, `bandit`, `osv-scanner`), then run `python tools/autosync/sync_upstream.py` with `GH_TOKEN: ${{ secrets.SYNC_PAT }}`, `ANTHROPIC_API_KEY`, `UPSTREAM_REMOTE=https://git.javisos.com/javis-os.git`. Pin every external action by SHA. Add a header comment stating the PAT (not `GITHUB_TOKEN`) is mandatory so the opened PR triggers CI + review.

- [ ] **Step 2: Lint.** Run: `actionlint .github/workflows/sync-upstream.yml` - Expected: no errors.

- [ ] **Step 3: Dry-run the orchestrator locally** against the real upstream with `--dry-run` (no writes) to confirm merge + audit execute and print the intended `Action`. Expected: prints `PR_AUTOMERGE` or `ISSUE`/`NOOP`, no GitHub mutation.

- [ ] **Step 4: Commit.** `feat(autosync): scheduled upstream-sync workflow`

---

### Task 11: One-time setup doc + changelog entry

**Files:**
- Create: `docs/upstream-autosync-setup.md`, `changelog.d/upstream-autosync.md`

- [ ] **Step 1: Write `docs/upstream-autosync-setup.md`** covering the one-time manual setup the automation depends on:
  - Create a **fine-grained PAT** (this repo only; Contents + Pull-requests: write) and store it as secret `SYNC_PAT`; store `ANTHROPIC_API_KEY`. State plainly that without the PAT the sync PR will not trigger CI/review (Review Focus item).
  - Create labels `upstream-sync`, `sync-conflict`, `needs-review`.
  - **Branch protection on `main`:** required status checks = the CI PR check names + `Claude review` + `Security audit`; required approving reviews = **0**; enable **Allow auto-merge** and **Automatically delete head branches**.
  - Set the repo **default workflow token to read-only** (Settings -> Actions).
  - A **first-run verification** step: trigger the workflow via `workflow_dispatch`, confirm the opened PR shows CI + Claude review + Security audit checks running (proves the PAT triggers them), then confirm a clean PR auto-merges.
- [ ] **Step 2: Write `changelog.d/upstream-autosync.md`** with `bump: minor`, a `title:`, and `## vi` / `## en` sections describing the auto-sync + security gate. Do not touch `VERSION`/`CHANGELOG*`.
- [ ] **Step 3: Commit.** `docs(autosync): setup guide and changelog entry`

---

## Notes for the executor

- The whole gate rests on the PAT opening the PR; Task 11's first-run verification is the only place that property is observable, so do not skip it.
- The audit must only ever read the sync branch as data. If any task's implementation imports or executes a file from the merged branch, that is a defect against the core safety property, regardless of passing tests.
