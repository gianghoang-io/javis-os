"""End-to-end orchestrator for the upstream-sync security gate.

Wires together all earlier components:
  merge -> classify_paths -> run_scanners -> adjudicate -> decide_action -> execute

Security invariant: scan_fn and adjudicate_fn operate only on merge_dir and
diff_text from the MergeOutcome. The merge branch is never imported or
executed during the audit.

Public API
----------
Config      - dependency-injection container for the orchestrator
run(ops, cfg) -> Action
main()      - entry point; builds GhCli from env and calls run; supports --dry-run
"""
from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from autosync.adjudicate import adjudicate, AdjudicationResult
from autosync.decide import Action, decide_action
from autosync.github_ops import GhCli, GitHubOps, MergeOutcome
from autosync.paths import classify_paths
from autosync.scan import run_scanners, ScanResult


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

@dataclass
class Config:
    """Dependency-injection container for the sync orchestrator.

    All mutable behaviour is injected here so that tests can replace
    scan_fn and adjudicate_fn with deterministic fakes without touching
    any real Claude binary or external scanner.
    """

    scan_fn: Callable = field(default_factory=lambda: run_scanners)
    """Callable with the same signature as scan.run_scanners."""

    adjudicate_fn: Callable = field(default_factory=lambda: adjudicate)
    """Callable with the same signature as adjudicate.adjudicate."""

    allowlist_path: Path = field(default_factory=lambda: Path("tools/autosync/egress-allowlist.txt"))
    """Path to the egress host allowlist."""

    threat_model_path: Path = field(default_factory=lambda: Path("SECURITY-AUDIT.md"))
    """Path to SECURITY-AUDIT.md used as the AI threat model prompt."""

    upstream_remote: str = "upstream"
    """Name of the git remote that tracks the upstream project."""

    claude_bin: str = field(default_factory=lambda: os.environ.get("CLAUDE_BIN", "claude"))
    """Path to the claude CLI binary."""

    model: str = ""
    """Model alias passed to claude (empty = omit --model flag)."""

    budget_bytes: int = 60_000
    """Maximum byte size per diff chunk sent to the AI."""

    max_chunks: int = 10
    """Maximum number of chunks before the plan is considered pathological."""

    sync_label: str = "upstream-sync"
    """GitHub label applied to sync PRs and used to find open ones."""

    assignee: str = field(default_factory=lambda: os.environ.get("GITHUB_ACTOR", ""))
    """GitHub login to assign issues and PRs to."""

    check_name: str = "upstream-autosync"
    """Name for the GitHub Checks API status."""

    head_sha: str = field(default_factory=lambda: os.environ.get("GITHUB_SHA", ""))
    """Commit SHA for the check status (empty = skip check status)."""


# ---------------------------------------------------------------------------
# Branch name helper
# ---------------------------------------------------------------------------

def _sync_branch_name() -> str:
    """Return a timestamped branch name for the sync PR."""
    now = datetime.now(tz=timezone.utc)
    return f"sync/upstream-{now.strftime('%Y-%m-%d-%H%M%S')}"


# ---------------------------------------------------------------------------
# Issue / PR body formatters
# ---------------------------------------------------------------------------

def _issue_body(action: Action, scan_result: Optional[ScanResult], adj_result: Optional[AdjudicationResult]) -> str:
    """Format the GitHub issue body for a blocked sync."""
    lines = [
        "## Upstream sync blocked",
        "",
        f"**Reason:** {action.reason}",
        "",
    ]

    if action.paths:
        lines += [
            "**Gate-protected files touched:**",
            "",
        ]
        for p in action.paths:
            lines.append(f"- `{p}`")
        lines.append("")

    if scan_result and scan_result.findings:
        tripwires = [f for f in scan_result.findings if f.hard_tripwire]
        if tripwires:
            lines += [
                f"**Deterministic findings ({len(tripwires)}):**",
                "",
            ]
            for f in tripwires[:10]:
                lines.append(f"- `{f.path}` [{f.scanner}] {f.detail}")
            if len(tripwires) > 10:
                lines.append(f"- ... and {len(tripwires) - 10} more")
            lines.append("")

    if adj_result and adj_result.verdict != "PASS":
        lines += [
            "**AI adjudication:**",
            "",
            adj_result.summary,
            "",
        ]

    lines += [
        "---",
        "Review the upstream diff manually and merge or close this issue.",
    ]

    return "\n".join(lines)


def _pr_body(action: Action, adj_result: Optional[AdjudicationResult]) -> str:
    """Format the GitHub PR body for an auto-merge PR."""
    lines = [
        "## Upstream sync",
        "",
        "This PR was opened automatically by the upstream-autosync gate.",
        "",
        f"**Audit result:** {action.reason}",
        "",
    ]

    if adj_result:
        lines += [
            "**AI adjudication summary:**",
            "",
            adj_result.summary,
            "",
        ]

    lines += [
        "---",
        "Auto-merge is enabled. The PR will merge automatically once CI passes.",
    ]

    return "\n".join(lines)


def _conflict_pr_body(action: Action, outcome: MergeOutcome, branch_name: str = "") -> str:
    """Format the GitHub PR body for a merge conflict requiring manual resolution."""
    lines = [
        "## Upstream sync - merge conflicts",
        "",
        "This PR was opened automatically. The upstream merge produced conflicts that need manual resolution.",
        "",
        f"**Reason:** {action.reason}",
        "",
    ]

    if outcome.conflicted_paths:
        lines += [
            "**Conflicted files:**",
            "",
        ]
        for p in outcome.conflicted_paths:
            lines.append(f"- `{p}`")
        lines.append("")

    checkout_ref = branch_name or "<branch>"
    lines += [
        "**Steps to resolve locally:**",
        "",
        "```",
        "git fetch origin",
        f"git checkout {checkout_ref}",
        "# resolve conflicts in your editor",
        "git add -A",
        'git commit -m "Resolve upstream sync conflicts"',
        "git push",
        "# then mark this PR ready for review",
        "```",
    ]

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# End-to-end orchestration
# ---------------------------------------------------------------------------

def run(ops: GitHubOps, cfg: Config) -> Action:
    """Execute the full upstream-sync gate pipeline.

    Parameters
    ----------
    ops:
        A GitHubOps implementation (real GhCli or fake for testing).
    cfg:
        Configuration and injectable callables.

    Returns
    -------
    Action
        The final decision: NOOP, ISSUE, or PR_AUTOMERGE.

    Flow
    ----
    1. Check for existing open sync PR -> NOOP if found.
    2. Create a branch by merging upstream -> MergeOutcome.
    3. If no changes -> NOOP.
    4. Classify changed paths.
    5. Run scanners (pure + external) over the merge dir.
    6. AI adjudication over the diff text.
    7. decide_action() -> Action.
    8. Execute: ISSUE -> open_issue + post_check(failure);
       PR_AUTOMERGE -> open_pr + post_check(success) + enable_automerge.
    """
    # Step 1: bail if a sync PR is already open.
    if ops.find_open_sync():
        return Action(kind="NOOP", reason="Sync PR already open")

    # Step 2: test-merge upstream into a fresh branch (no push yet - push happens after audit passes).
    branch = _sync_branch_name()
    outcome: MergeOutcome = ops.create_branch_from_merge(cfg.upstream_remote, branch, skip_push=True)

    # Step 3: no upstream changes.
    if not outcome.has_changes:
        return Action(kind="NOOP", reason="No upstream changes")

    # Step 3b: short-circuit on conflict - skip scanners and AI adjudication.
    # Classify paths so the gate-own tamper check still fires even on a conflicted merge.
    if outcome.conflicted:
        path_classes = classify_paths(outcome.changed_paths)
        action = decide_action(
            has_upstream_changes=outcome.has_changes,
            merge_conflicted=outcome.conflicted,
            gate_own_touched=path_classes.gate_own,
            high_priv_touched=path_classes.high_priv,
            deterministic_pass=True,   # placeholder: gate-own or conflict decides first
            ai_verdict="PASS",         # placeholder
            manual_fallback=False,     # placeholder
            has_open_sync=False,       # already checked in step 1
        )
        sha = outcome.sync_head_sha or cfg.head_sha
        _execute(ops, cfg, action, None, None, branch, sha, outcome=outcome)
        return action

    # Step 4: classify changed paths.
    path_classes = classify_paths(outcome.changed_paths)

    # Step 5: run scanners over the merge directory (data only - never executed).
    from autosync.diffutil import parse_unified_diff
    files = parse_unified_diff(outcome.diff_text)
    scan_result: ScanResult = cfg.scan_fn(
        outcome.merge_dir,
        files,
        outcome.added_files,
        cfg.allowlist_path,
        changed_paths=frozenset(outcome.changed_paths),
    )

    # Step 6: AI adjudication over the diff text.
    adj_result: AdjudicationResult = cfg.adjudicate_fn(
        outcome.diff_text,
        scan_result.signals,
        cfg.threat_model_path,
        claude_bin=cfg.claude_bin,
        model=cfg.model,
        budget_bytes=cfg.budget_bytes,
        max_chunks=cfg.max_chunks,
    )

    # Step 7: decide action.
    action = decide_action(
        has_upstream_changes=outcome.has_changes,
        merge_conflicted=outcome.conflicted,
        gate_own_touched=path_classes.gate_own,
        deterministic_pass=scan_result.deterministic_pass,
        ai_verdict=adj_result.verdict,
        manual_fallback=adj_result.manual_fallback,
        has_open_sync=False,  # already checked in step 1
    )

    # Step 8: execute the action.
    # Use the sync branch HEAD SHA for the check-run annotation so that
    # branch protection can detect it on the sync branch, not on main.
    sha = outcome.sync_head_sha or cfg.head_sha
    _execute(ops, cfg, action, scan_result, adj_result, branch, sha)

    return action


def _execute(
    ops: GitHubOps,
    cfg: Config,
    action: Action,
    scan_result: Optional[ScanResult],
    adj_result: Optional[AdjudicationResult],
    branch: str,
    sha: str,
    outcome: Optional[MergeOutcome] = None,
) -> None:
    """Execute the action by calling the appropriate ops methods."""
    if action.kind == "NOOP":
        return

    if action.kind == "ISSUE":
        body = _issue_body(action, scan_result, adj_result)
        ops.open_issue(
            title=f"[autosync] Upstream sync blocked: {action.reason[:100]}",
            body=body,
            labels=[cfg.sync_label],
            assignee=cfg.assignee,
        )
        ops.post_check_status(
            sha=sha,
            name=cfg.check_name,
            conclusion="failure",
            summary=action.reason,
        )
        return

    if action.kind == "PR_CONFLICT":
        assert outcome is not None, "PR_CONFLICT requires a MergeOutcome"
        # Push the branch now - run() suppresses the push inside create_branch_from_merge
        # via skip_push=True (same pattern as PR_AUTOMERGE). The branch must exist on GitHub
        # before open_pr can reference it.
        ops.push_branch(branch)
        body = _conflict_pr_body(action, outcome, branch_name=branch)
        ops.open_pr(
            title=f"[autosync] CONFLICTS - pull and resolve locally ({branch})",
            body=body,
            labels=[cfg.sync_label],
            assignee=cfg.assignee,
            draft=True,
        )
        ops.post_check_status(
            sha=sha,
            name=cfg.check_name,
            conclusion="failure",
            summary=action.reason,
        )
        return

    if action.kind == "PR_AUTOMERGE":
        # Push the branch AFTER the audit passes so upstream workflow files
        # do not trigger GitHub Actions before the security gate clears.
        ops.push_branch(branch)
        body = _pr_body(action, adj_result)
        pr_number = ops.open_pr(
            title=f"[autosync] Merge upstream changes ({branch})",
            body=body,
            labels=[cfg.sync_label],
            assignee=cfg.assignee,
        )
        ops.post_check_status(
            sha=sha,
            name=cfg.check_name,
            conclusion="success",
            summary=action.reason,
        )
        ops.enable_automerge(pr_number)
        return


# ---------------------------------------------------------------------------
# Dry-run wrapper
# ---------------------------------------------------------------------------

class _DryRunOps(GitHubOps):
    """Wraps a real GitHubOps and replaces all mutating calls with no-ops.

    The merge+commit pipeline still runs (via skip_push=True) so that
    external scanners audit the actual upstream content, but nothing is
    pushed, no issues/PRs are opened, and no check statuses are posted.
    """

    def __init__(self, inner: GhCli) -> None:
        self._inner = inner

    def find_open_sync(self) -> bool:
        return self._inner.find_open_sync()

    def create_branch_from_merge(self, upstream: str, branch: str, *, skip_push: bool = False) -> "MergeOutcome":
        # Always skip push in dry-run mode regardless of the caller's skip_push value.
        return self._inner.create_branch_from_merge(upstream, branch, skip_push=True)

    def open_issue(self, title: str, body: str, labels: list, assignee: str) -> str:
        print(f"[dry-run] Would open issue: {title!r}")
        return "dry-run"

    def open_pr(self, title: str, body: str, labels: list, assignee: str, *, draft: bool = False) -> int:
        draft_str = " (draft)" if draft else ""
        print(f"[dry-run] Would open PR{draft_str}: {title!r}")
        return 0

    def post_check_status(self, sha: str, name: str, conclusion: str, summary: str) -> None:
        print(f"[dry-run] Would post check: {name}={conclusion}")

    def enable_automerge(self, pr_number: int) -> None:
        print(f"[dry-run] Would enable automerge on PR #{pr_number}")

    def push_branch(self, branch: str) -> None:
        print(f"[dry-run] Would push branch {branch!r} to origin")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Build GhCli from environment variables and run the sync gate.

    Environment variables used:
        GITHUB_REPOSITORY   owner/repo slug
        GITHUB_SHA          commit SHA for check status
        GITHUB_ACTOR        GitHub login for assignee
        GITHUB_BASE_REF     base branch name
        CLAUDE_BIN          path to the claude binary
        UPSTREAM_REMOTE     upstream remote name (default: upstream)
        ALLOWLIST_PATH      path to egress allowlist
        THREAT_MODEL_PATH   path to SECURITY-AUDIT.md
    """
    parser = argparse.ArgumentParser(description="Upstream-sync gate orchestrator")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the action that would be taken without opening issues or PRs",
    )
    args = parser.parse_args()

    # Resolve paths relative to the repository root (assumed to be CWD)
    repo_root = Path.cwd()

    cfg = Config(
        allowlist_path=Path(os.environ.get("ALLOWLIST_PATH",
                            str(repo_root / "tools/autosync/egress-allowlist.txt"))),
        threat_model_path=Path(os.environ.get("THREAT_MODEL_PATH",
                               str(repo_root / "SECURITY-AUDIT.md"))),
        upstream_remote=os.environ.get("UPSTREAM_REMOTE", "upstream"),
        claude_bin=os.environ.get("CLAUDE_BIN", "claude"),
        model=os.environ.get("REVIEW_MODEL", os.environ.get("CLAUDE_MODEL", "")),
        budget_bytes=int(os.environ.get("BUDGET_BYTES", "60000")),
        max_chunks=int(os.environ.get("MAX_CHUNKS", "10")),
        assignee=os.environ.get("GITHUB_ACTOR", ""),
        head_sha=os.environ.get("GITHUB_SHA", ""),
    )

    if args.dry_run:
        real_ops = GhCli()
        ops = _DryRunOps(real_ops)
        action = run(ops, cfg)
        print(f"[dry-run] Sync gate result: {action.kind} - {action.reason}")
        sys.exit(0)

    ops = GhCli()
    action = run(ops, cfg)

    print(f"Sync gate result: {action.kind} - {action.reason}")
    if action.kind == "ISSUE":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
