"""GitHub and git operations for the upstream-sync gate.

Provides:
- MergeOutcome   - dataclass describing the result of a test-merge
- GitHubOps      - abstract protocol / interface
- GhCli          - real implementation using git + gh CLI

Security invariant: GhCli never imports or executes files from the merge
branch. The merge tree is only read as data (paths, diff text, raw bytes).

Public API
----------
MergeOutcome   - conflicted, has_changes, changed_paths, added_files, diff_text, merge_dir
GitHubOps      - abstract base class / protocol
GhCli          - implementation over git and gh CLI
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class MergeOutcome:
    """Describes the result of a test-merge from the upstream remote."""

    conflicted: bool
    """True when git detected merge conflicts."""

    has_changes: bool
    """True when upstream has commits the base branch does not."""

    changed_paths: list[str]
    """List of changed file paths in the merge (empty when no changes)."""

    added_files: list[tuple[str, bytes]]
    """List of (path, first_bytes) for newly-added files (for blob scanner)."""

    diff_text: str
    """Full unified diff of the merge (empty string when no changes or conflicted)."""

    merge_dir: Path
    """Temporary directory holding the merged file tree (data only, never executed)."""

    sync_head_sha: str = ""
    """SHA of the sync branch HEAD after committing the merge (empty only when has_changes=False)."""

    conflicted_paths: list[str] = field(default_factory=list)
    """Paths that had merge conflicts (--diff-filter=U), for the PR body."""


# ---------------------------------------------------------------------------
# Protocol / abstract base class
# ---------------------------------------------------------------------------

class GitHubOps(ABC):
    """Abstract interface for GitHub/git operations.

    All side-effecting calls are routed through this interface so that tests
    can inject a fake implementation without touching any real git repository
    or GitHub API.
    """

    @abstractmethod
    def find_open_sync(self) -> bool:
        """Return True when a sync PR is already open.

        Prevents piling up multiple open sync PRs. When this returns True
        the orchestrator exits with NOOP without creating anything.
        """

    @abstractmethod
    def create_branch_from_merge(self, upstream: str, branch: str, *, skip_push: bool = False) -> MergeOutcome:
        """Create a new branch by merging *upstream* into the base branch.

        Parameters
        ----------
        upstream:
            Name of the upstream remote or a URL to fetch
            (e.g. ``"upstream"`` or ``"https://git.example.com/repo.git"``).
        branch:
            Name for the new branch to create (e.g.
            ``"sync/upstream-YYYY-MM-DD"``).
        skip_push:
            When True the branch is committed locally but NOT pushed to the
            remote. Used by the dry-run wrapper so the full merge+audit
            pipeline runs without touching the remote.

        Returns
        -------
        MergeOutcome
            The result of the test-merge. When conflicted=True the conflict
            markers are committed and the branch is pushed (unless skip_push=True),
            so the caller can open a human-review PR; when has_changes=False
            nothing is created.
        """

    @abstractmethod
    def open_issue(self, title: str, body: str, labels: list[str], assignee: str) -> str:
        """Open a GitHub issue and return its URL."""

    @abstractmethod
    def open_pr(self, title: str, body: str, labels: list[str], assignee: str, *, draft: bool = False) -> int:
        """Open a GitHub pull request and return its PR number."""

    @abstractmethod
    def post_check_status(self, sha: str, name: str, conclusion: str, summary: str) -> None:
        """Post a commit status via the commit-status API (not the Checks API).

        Uses ``repos/{repo}/statuses/{sha}`` which works with a fine-grained PAT.
        The Checks API (``check-runs``) requires a GitHub App installation token
        and returns 403 when given a PAT.

        Parameters
        ----------
        sha:
            The commit SHA to annotate.
        name:
            Status context shown in the GitHub UI (used in branch-protection rules).
        conclusion:
            ``"success"`` or ``"failure"``; anything else maps to ``"error"``.
        summary:
            Short description truncated to 140 chars.
        """

    @abstractmethod
    def enable_automerge(self, pr_number: int) -> None:
        """Enable GitHub auto-merge on the given PR number."""

    @abstractmethod
    def push_branch(self, branch: str) -> None:
        """Push a local branch to origin.

        Called by the orchestrator AFTER the audit passes, so upstream workflow
        files in the branch only hit GitHub Actions once the security gate is
        satisfied.  Any push failure must be raised (not swallowed) so the
        caller knows whether a PR can be opened.
        """


# ---------------------------------------------------------------------------
# Real implementation over git + gh CLI
# ---------------------------------------------------------------------------

class GhCli(GitHubOps):
    """GitHub operations implemented via the ``git`` and ``gh`` CLI tools.

    Parameters
    ----------
    repo:
        ``owner/repo`` slug. Defaults to ``$GITHUB_REPOSITORY`` env var.
    base_branch:
        Branch to merge upstream into. Defaults to ``$GITHUB_BASE_REF``
        or ``"main"``.
    sync_label:
        Label that marks a PR as an upstream-sync PR (used to find open ones).
    assignee:
        GitHub login to assign issues and PRs to. Defaults to
        ``$GITHUB_ACTOR`` env var.
    head_sha:
        SHA for check status. Defaults to ``$GITHUB_SHA`` env var.
    """

    def __init__(
        self,
        repo: str = "",
        base_branch: str = "",
        sync_label: str = "upstream-sync",
        assignee: str = "",
        head_sha: str = "",
    ) -> None:
        self.repo = repo or os.environ.get("GITHUB_REPOSITORY", "")
        self.base_branch = (
            base_branch
            or os.environ.get("GITHUB_BASE_REF", "")
            or os.environ.get("GITHUB_REF_NAME", "")
            or "main"
        )
        self.sync_label = sync_label
        self.assignee = assignee or os.environ.get("GITHUB_ACTOR", "")
        self.head_sha = head_sha or os.environ.get("GITHUB_SHA", "")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _run(
        self,
        args: list[str],
        *,
        cwd: Optional[str] = None,
        check: bool = True,
        input: Optional[str] = None,
    ) -> subprocess.CompletedProcess:
        """Run a command and return the CompletedProcess; raises on non-zero by default.

        Parameters
        ----------
        input:
            Optional string to pass to the subprocess via stdin.
        """
        return subprocess.run(
            args,
            cwd=cwd,
            input=input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=check,
        )

    # ------------------------------------------------------------------
    # Protocol implementation
    # ------------------------------------------------------------------

    def find_open_sync(self) -> bool:
        """Return True when a sync PR OR issue labelled with sync_label is already open.

        Checking issues too stops a daily blocked sync from opening a fresh issue (and pushing a fresh
        branch) every run while the previous one is still open and unaddressed."""
        try:
            for kind in ("pr", "issue"):
                proc = self._run([
                    "gh", kind, "list",
                    "--repo", self.repo,
                    "--label", self.sync_label,
                    "--state", "open",
                    "--json", "number",
                ])
                if len(json.loads(proc.stdout)) > 0:
                    return True
            return False
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
            # Fail open: if we cannot check, allow proceeding (might create duplicate)
            return False

    def create_branch_from_merge(self, upstream: str, branch: str, *, skip_push: bool = False) -> MergeOutcome:
        """Fetch upstream, test-merge into base, commit, capture diff and file tree."""
        # merge_dir points to the repo root (CWD) where git operates.
        # Files are read as data only - never imported or executed.
        merge_dir = Path.cwd()

        try:
            # Fetch the upstream remote and resolve the upstream SHA.
            # When upstream is a URL (https://, http://, git://) use FETCH_HEAD;
            # when it is a named remote, resolve via the remote tracking ref.
            if upstream.startswith(("https://", "http://", "git://")):
                self._run(["git", "fetch", upstream])
                proc = self._run(["git", "rev-parse", "FETCH_HEAD"])
                upstream_sha = proc.stdout.strip()
            else:
                self._run(["git", "fetch", upstream])
                upstream_ref = f"{upstream}/HEAD"
                try:
                    proc = self._run(["git", "rev-parse", upstream_ref])
                    upstream_sha = proc.stdout.strip()
                except subprocess.CalledProcessError:
                    # Try fetching all remote branches
                    self._run(["git", "fetch", "--all"])
                    proc = self._run(["git", "rev-parse", upstream_ref])
                    upstream_sha = proc.stdout.strip()

            # Check whether upstream has any new commits
            proc = self._run(
                ["git", "rev-list", "--count", f"{self.base_branch}..{upstream_sha}"],
                check=False,
            )
            commit_count = int(proc.stdout.strip() or "0")
            if commit_count == 0:
                return MergeOutcome(
                    conflicted=False,
                    has_changes=False,
                    changed_paths=[],
                    added_files=[],
                    diff_text="",
                    merge_dir=merge_dir,
                )

            # Create and switch to the new branch
            self._run(["git", "checkout", "-b", branch, self.base_branch])

            # Register the 'ours' merge driver so .gitattributes merge=ours keeps the
            # fork's version automatically (no conflict raised) for fork-owned files.
            self._run(["git", "config", "merge.ours.driver", "true"])

            # Attempt the merge (staged but not yet committed)
            merge_proc = self._run(
                ["git", "merge", "--no-commit", "--no-ff", upstream_sha],
                check=False,
            )

            conflicted = merge_proc.returncode != 0

            if conflicted:
                # Genuine conflicts remain after merge=ours resolved owned files.
                # Commit the conflict markers so the branch can be pushed for a human-review PR.
                cp = self._run(["git", "diff", "--name-only", "--diff-filter=U"], check=False)
                conflict_paths = [p for p in cp.stdout.splitlines() if p.strip()]

                self._run(["git", "add", "-A"], check=False)
                self._run(
                    ["git", "commit", "-m",
                     f"chore: merge upstream into {branch} (CONFLICTS to resolve)"],
                    check=False,
                )

                proc = self._run(["git", "rev-parse", "HEAD"], check=False)
                sync_head_sha = proc.stdout.strip()

                # Compute full base..HEAD diff so the tamper check can see gate files
                # that cleanly merged in alongside the conflicted ones.
                proc = self._run(
                    ["git", "diff", "--name-only", self.base_branch, "HEAD"], check=False
                )
                changed_paths = [p for p in proc.stdout.splitlines() if p.strip()]
                proc = self._run(["git", "diff", self.base_branch, "HEAD"], check=False)
                diff_text = proc.stdout

                if not skip_push:
                    push = self._run(["git", "push", "-u", "origin", branch], check=False)
                    if push.returncode != 0:
                        raise RuntimeError(
                            f"git push failed (need push creds / SYNC_PAT): {push.stderr.strip()[:300]}"
                        )

                return MergeOutcome(
                    conflicted=True,
                    has_changes=True,
                    changed_paths=changed_paths,
                    added_files=[],
                    diff_text=diff_text,
                    merge_dir=merge_dir,
                    sync_head_sha=sync_head_sha,
                    conflicted_paths=conflict_paths,
                )

            # Commit the merge so the branch contains the merged tree.
            # External scanners run against this committed tree.
            self._run(["git", "commit", "--no-edit", "-m", f"chore: merge upstream into {branch}"])

            # Capture the sync branch HEAD SHA for the commit-status annotation.
            proc = self._run(["git", "rev-parse", "HEAD"])
            sync_head_sha = proc.stdout.strip()

            # What this merge INTRODUCES relative to base - the real upstream changes. A base<->upstream
            # tree diff would instead show every fork-only file as removed and flag the gate on every run.
            proc = self._run(["git", "diff", "--name-only", self.base_branch, "HEAD"], check=False)
            changed_paths = [p for p in proc.stdout.splitlines() if p.strip()]
            proc = self._run(["git", "diff", self.base_branch, "HEAD"], check=False)
            diff_text = proc.stdout

            # Collect added/changed files (first 4 KB each) for the blob scanner, from the merged tree.
            added_files: list[tuple[str, bytes]] = []
            for path in changed_paths:
                full_path = merge_dir / path
                if full_path.exists() and full_path.is_file():
                    try:
                        added_files.append((path, full_path.read_bytes()[:4096]))
                    except OSError:
                        pass

            # Push the branch for PR creation later (unless the caller skips it). A push failure is fatal:
            # without the branch on the remote there is no PR to open, so fail loud instead of silently.
            if not skip_push:
                push = self._run(["git", "push", "-u", "origin", branch], check=False)
                if push.returncode != 0:
                    raise RuntimeError(f"git push failed (need push creds / SYNC_PAT): {push.stderr.strip()[:300]}")

            # Leave the working tree on the sync branch with the committed merge content.
            return MergeOutcome(
                conflicted=False,
                has_changes=True,
                changed_paths=changed_paths,
                added_files=added_files,
                diff_text=diff_text,
                merge_dir=merge_dir,
                sync_head_sha=sync_head_sha,
            )

        except subprocess.CalledProcessError:
            # Unexpected git failure: treat as conflict requiring human review
            return MergeOutcome(
                conflicted=True,
                has_changes=True,
                changed_paths=[],
                added_files=[],
                diff_text="",
                merge_dir=merge_dir,
            )

    def open_issue(self, title: str, body: str, labels: list[str], assignee: str) -> str:
        """Open a GitHub issue and return its URL."""
        args = [
            "gh", "issue", "create",
            "--repo", self.repo,
            "--title", title,
            "--body", body,
        ]
        for label in labels:
            args += ["--label", label]
        if assignee:
            args += ["--assignee", assignee]

        try:
            proc = self._run(args)
            # gh outputs the issue URL on stdout
            return proc.stdout.strip()
        except (subprocess.CalledProcessError, OSError) as exc:
            # Best effort: a failed issue post must not crash the whole gate run,
            # but log it loudly so the owner sees it in the Actions log.
            print(
                f"open_issue: failed to create issue (check SYNC_PAT has Issues:write): {exc}",
                file=sys.stderr,
            )
            return ""

    def open_pr(self, title: str, body: str, labels: list[str], assignee: str, *, draft: bool = False) -> int:
        """Open a GitHub pull request and return its PR number."""
        args = [
            "gh", "pr", "create",
            "--repo", self.repo,
            "--title", title,
            "--body", body,
            "--base", self.base_branch,
        ]
        if draft:
            args.append("--draft")
        for label in labels:
            args += ["--label", label]
        if assignee:
            args += ["--assignee", assignee]

        proc = self._run(args)
        pr_url = proc.stdout.strip()

        # Extract PR number from the URL (e.g. .../pull/42)
        try:
            return int(pr_url.rstrip("/").split("/")[-1])
        except (ValueError, IndexError):
            # Try to query by URL
            try:
                info_proc = self._run([
                    "gh", "pr", "view", pr_url,
                    "--repo", self.repo,
                    "--json", "number",
                ])
                return int(json.loads(info_proc.stdout)["number"])
            except Exception:
                return 0

    def post_check_status(self, sha: str, name: str, conclusion: str, summary: str) -> None:
        """Post a commit status via the gh CLI (commit-status API).

        Uses repos/{repo}/statuses/{sha}, NOT the Checks API (check-runs): the status API works with a
        fine-grained PAT, while check-runs needs a GitHub App installation token and 403s on a PAT. `name`
        becomes the status context, which branch protection can require as `upstream-autosync`."""
        if not sha:
            return
        state = {"success": "success", "failure": "failure"}.get(conclusion, "error")
        payload = json.dumps({
            "state": state,
            "context": name,
            "description": (summary or "")[:140],
        })
        try:
            self._run(
                [
                    "gh", "api",
                    "--method", "POST",
                    f"repos/{self.repo}/statuses/{sha}",
                    "--input", "-",
                ],
                input=payload,
            )
        except (subprocess.CalledProcessError, OSError):
            # Best effort: a status-post failure must not block the PR
            pass

    def enable_automerge(self, pr_number: int) -> None:
        """Enable auto-merge on the given PR number via the gh CLI."""
        try:
            self._run([
                "gh", "pr", "merge",
                "--repo", self.repo,
                str(pr_number),
                "--auto",
                "--merge",
            ])
        except (subprocess.CalledProcessError, OSError):
            # Best effort: auto-merge may not be available on all repos
            pass

    def push_branch(self, branch: str) -> None:
        """Push a local branch to origin after the audit passes."""
        push = self._run(["git", "push", "-u", "origin", branch], check=False)
        if push.returncode != 0:
            raise RuntimeError(
                f"git push failed (need SYNC_PAT with Contents write): {push.stderr.strip()[:300]}"
            )
