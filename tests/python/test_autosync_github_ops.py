"""Tests for tools/autosync/github_ops.py.

Covers:
- #4  create_branch_from_merge computes changed_paths from the post-merge diff
      (fork-only files must NOT appear; upstream-new files MUST appear).
- #6  post_check_status uses repos/{repo}/statuses/{sha} (not check-runs).
      Conclusion mapping: success->success, failure->failure, anything else->error.
- nit enable_automerge passes --merge, not --squash.

The git-integration test (#4) creates a real temp git repo so the merge
machinery runs for real.
"""
from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

_fails: list[str] = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("ok   " if cond else "FAIL ") + name + (("  [" + str(extra) + "]") if extra and not cond else ""))
    if not cond:
        _fails.append(name)


# ---------------------------------------------------------------------------
# Source-level assertions (no subprocess, instant)
# ---------------------------------------------------------------------------

def test_post_check_status_uses_statuses_api():
    """post_check_status must call repos/{repo}/statuses/{sha}, NOT check-runs."""
    from autosync.github_ops import GhCli
    src = inspect.getsource(GhCli.post_check_status)

    check("post_check_status calls statuses/{sha} endpoint",
          "statuses" in src,
          "statuses endpoint not found")
    check("post_check_status maps conclusion to state",
          '"state"' in src or "'state'" in src,
          "state field not found in payload construction")
    check("post_check_status maps success correctly",
          '"success"' in src,
          "'success' literal not found")
    check("post_check_status maps failure correctly",
          '"failure"' in src,
          "'failure' literal not found")
    check("post_check_status uses context key (not name)",
          '"context"' in src or "'context'" in src,
          "context field missing - statuses API uses 'context', not 'name'")
    check("post_check_status truncates description to 140 chars",
          "140" in src,
          "140-char truncation not found")


def test_post_check_status_skips_empty_sha():
    """post_check_status must return early when sha is empty."""
    src = inspect.getsource(__import__("autosync.github_ops", fromlist=["GhCli"]).GhCli.post_check_status)
    check("post_check_status guards against empty sha",
          "if not sha" in src or "if not sha:" in src,
          "no early return for empty sha - would POST to repos/{repo}/statuses/")


def test_enable_automerge_uses_merge_not_squash():
    """enable_automerge must pass --merge, not --squash."""
    from autosync.github_ops import GhCli
    src = inspect.getsource(GhCli.enable_automerge)

    check("enable_automerge passes --merge flag",
          '"--merge"' in src or "'--merge'" in src,
          "--merge not found")
    check("enable_automerge does NOT pass --squash",
          "--squash" not in src,
          "--squash still present - should use --merge for linear history")


def test_abstract_docstring_says_statuses_not_check_runs():
    """Abstract GitHubOps.post_check_status docstring must describe statuses API."""
    from autosync.github_ops import GitHubOps
    doc = GitHubOps.post_check_status.__doc__ or ""
    check("abstract docstring mentions statuses API",
          "statuses" in doc.lower() or "commit-status" in doc.lower(),
          "docstring still describes check-runs")
    check("abstract docstring warns about PAT vs App token",
          "pat" in doc.lower() or "app" in doc.lower() or "403" in doc.lower(),
          "docstring doesn't explain the PAT vs App token constraint")


# ---------------------------------------------------------------------------
# Git integration test for #4: diff computed from post-merge HEAD, not tree-to-tree
# ---------------------------------------------------------------------------

def _git(cwd: str, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=cwd, text=True,
                                   stderr=subprocess.DEVNULL)


def _git_run(cwd: str, *args: str) -> None:
    subprocess.check_call(["git", *args], cwd=cwd,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def test_create_branch_from_merge_excludes_fork_only_files():
    """Fork-local files (not in upstream) must not appear in changed_paths or diff_text.

    Setup:
    - base (main) has: shared.py, fork_only.py
    - upstream advances: adds upstream_new.py, modifies shared.py
    - fork_only.py is never in upstream (fork-only customization)

    After merge of upstream into base, only shared.py and upstream_new.py
    were introduced by the merge. fork_only.py was already in base and must
    NOT appear in changed_paths.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        # ------------------------------------------------------------------ #
        # 1. Create the "upstream" bare/plain repo
        upstream_dir = os.path.join(tmpdir, "upstream")
        os.makedirs(upstream_dir)
        # Use -b main explicitly so the branch name is "main" regardless of
        # the system's init.defaultBranch config (CI runners may default to "master").
        _git_run(upstream_dir, "init", "-b", "main")
        _git_run(upstream_dir, "config", "user.email", "test@test.com")
        _git_run(upstream_dir, "config", "user.name", "Test")

        # Initial commit on upstream: shared.py
        Path(os.path.join(upstream_dir, "shared.py")).write_text("# shared\n")
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "init")

        # ------------------------------------------------------------------ #
        # 2. Clone to simulate the fork (base)
        fork_dir = os.path.join(tmpdir, "fork")
        subprocess.check_call(["git", "clone", upstream_dir, fork_dir],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _git_run(fork_dir, "config", "user.email", "test@test.com")
        _git_run(fork_dir, "config", "user.name", "Test")

        # Add fork-only file
        Path(os.path.join(fork_dir, "fork_only.py")).write_text("# fork customization\n")
        _git_run(fork_dir, "add", "fork_only.py")
        _git_run(fork_dir, "commit", "-m", "add fork-only file")

        # ------------------------------------------------------------------ #
        # 3. Advance upstream: modify shared.py and add upstream_new.py
        Path(os.path.join(upstream_dir, "shared.py")).write_text("# shared v2\n")
        Path(os.path.join(upstream_dir, "upstream_new.py")).write_text("# new from upstream\n")
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "upstream advances")

        # ------------------------------------------------------------------ #
        # 4. Add upstream remote to fork and fetch
        _git_run(fork_dir, "remote", "add", "upstream", upstream_dir)
        _git_run(fork_dir, "fetch", "upstream")

        # Get the upstream SHA (HEAD of upstream)
        upstream_sha = _git(upstream_dir, "rev-parse", "HEAD").strip()

        # ------------------------------------------------------------------ #
        # 5. Run GhCli.create_branch_from_merge via a subclass that bypasses gh CLI.
        #    We override _run so only git commands run; gh commands return empty strings.
        from autosync.github_ops import GhCli

        class LocalGhCli(GhCli):
            """GhCli wired to our temp fork dir; gh calls are no-ops."""

            def _run(self, cmd: list, **kwargs) -> subprocess.CompletedProcess:
                if cmd[0] == "gh":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                # Run git commands inside the fork directory
                run_kwargs = {k: v for k, v in kwargs.items() if k not in ("cwd",)}
                run_kwargs["cwd"] = fork_dir
                return subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    **run_kwargs,
                )

        import uuid
        sync_branch = f"sync-upstream-{uuid.uuid4().hex[:8]}"
        ops = LocalGhCli(repo="org/repo", base_branch="main")

        # Run from the fork directory so git commands work
        old_cwd = os.getcwd()
        os.chdir(fork_dir)
        try:
            outcome = ops.create_branch_from_merge(
                upstream="upstream",
                branch=sync_branch,
            )
        finally:
            os.chdir(old_cwd)

        # ------------------------------------------------------------------ #
        # 6. Assertions
        check("#4 merge succeeded without conflict",
              not outcome.conflicted,
              f"unexpected conflict: {outcome}")

        check("#4 upstream_new.py appears in changed_paths (introduced by merge)",
              "upstream_new.py" in outcome.changed_paths,
              f"changed_paths={outcome.changed_paths}")

        check("#4 shared.py appears in changed_paths (modified by merge)",
              "shared.py" in outcome.changed_paths,
              f"changed_paths={outcome.changed_paths}")

        check("#4 fork_only.py NOT in changed_paths (pre-existed on base)",
              "fork_only.py" not in outcome.changed_paths,
              f"changed_paths={outcome.changed_paths} - fork-only file wrongly flagged")

        check("#4 diff_text contains upstream_new.py",
              "upstream_new.py" in outcome.diff_text,
              "upstream_new.py not in diff_text")

        check("#4 diff_text does NOT contain fork_only.py",
              "fork_only.py" not in outcome.diff_text,
              "fork_only.py in diff_text - would generate false security alerts")


# ---------------------------------------------------------------------------
# Workflow content: sync-upstream.yml checkout requirements (#5)
# ---------------------------------------------------------------------------

def test_sync_upstream_workflow_checkout():
    """sync-upstream.yml checkout must fetch full history and authenticate push."""
    wf = (ROOT / ".github" / "workflows" / "sync-upstream.yml").read_text()

    check("#5 sync-upstream checkout uses fetch-depth: 0 (full history for merge-base)",
          "fetch-depth: 0" in wf,
          "fetch-depth: 0 missing - shallow checkout breaks git merge-base and diff")
    check("#5 sync-upstream checkout authenticates git push via SYNC_PAT token",
          "token: ${{ secrets.SYNC_PAT }}" in wf,
          "token: SYNC_PAT missing from checkout - git push inside the action will fail")
    check("#5 sync-upstream no longer uses persist-credentials: false (conflicts with token:)",
          "persist-credentials: false" not in wf,
          "persist-credentials: false conflicts with token: - remove it")


# ---------------------------------------------------------------------------
# Integration test: merge=ours driver auto-resolves owned-file conflicts
# ---------------------------------------------------------------------------

def test_owned_file_conflict_auto_resolves():
    """docker-compose.yml conflict must be silently resolved by merge=ours driver.

    Setup:
    - upstream base: docker-compose.yml (upstream content)
    - fork: docker-compose.yml replaced with fork content + .gitattributes setting merge=ours
    - upstream advances: docker-compose.yml modified differently, unrelated.py added

    After merge, docker-compose.yml must keep the fork's content (ours driver) and the
    merge must NOT be reported as conflicted.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        upstream_dir = os.path.join(tmpdir, "upstream")
        os.makedirs(upstream_dir)
        _git_run(upstream_dir, "init", "-b", "main")
        _git_run(upstream_dir, "config", "user.email", "test@test.com")
        _git_run(upstream_dir, "config", "user.name", "Test")

        Path(os.path.join(upstream_dir, "docker-compose.yml")).write_text(
            "image: upstream/image:latest\n"
        )
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "init")

        fork_dir = os.path.join(tmpdir, "fork")
        subprocess.check_call(["git", "clone", upstream_dir, fork_dir],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _git_run(fork_dir, "config", "user.email", "test@test.com")
        _git_run(fork_dir, "config", "user.name", "Test")

        # Fork customizes docker-compose.yml and locks it with merge=ours
        Path(os.path.join(fork_dir, "docker-compose.yml")).write_text(
            "image: ghcr.io/gianghoang-io/javis-os:latest\n"
        )
        Path(os.path.join(fork_dir, ".gitattributes")).write_text(
            "docker-compose.yml merge=ours\n"
        )
        _git_run(fork_dir, "add", "docker-compose.yml", ".gitattributes")
        _git_run(fork_dir, "commit", "-m", "fork: customize docker-compose")

        # Upstream advances: changes docker-compose.yml differently, adds unrelated.py
        Path(os.path.join(upstream_dir, "docker-compose.yml")).write_text(
            "image: upstream/image:v2\n"
        )
        Path(os.path.join(upstream_dir, "unrelated.py")).write_text(
            "# new upstream module\n"
        )
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "upstream: update docker-compose, add unrelated.py")

        _git_run(fork_dir, "remote", "add", "upstream", upstream_dir)
        _git_run(fork_dir, "fetch", "upstream")

        from autosync.github_ops import GhCli

        class LocalGhCli(GhCli):
            def _run(self, cmd: list, **kwargs):
                if cmd[0] == "gh":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                run_kwargs = {k: v for k, v in kwargs.items() if k not in ("cwd",)}
                run_kwargs["cwd"] = fork_dir
                return subprocess.run(cmd, capture_output=True, text=True, **run_kwargs)

        import uuid
        sync_branch = f"sync-ours-{uuid.uuid4().hex[:8]}"
        ops = LocalGhCli(repo="org/repo", base_branch="main")

        old_cwd = os.getcwd()
        os.chdir(fork_dir)
        try:
            outcome = ops.create_branch_from_merge(upstream="upstream", branch=sync_branch)
        finally:
            os.chdir(old_cwd)

        check("owned-file-conflict: merge=ours resolves without conflict",
              not outcome.conflicted,
              f"unexpected conflict: {outcome}")

        dc_content = Path(os.path.join(fork_dir, "docker-compose.yml")).read_text()
        check("owned-file-conflict: docker-compose.yml retains fork content",
              "ghcr.io/gianghoang-io" in dc_content,
              f"content={dc_content!r}")

        check("owned-file-conflict: unrelated.py in changed_paths",
              "unrelated.py" in outcome.changed_paths,
              f"changed_paths={outcome.changed_paths}")


# ---------------------------------------------------------------------------
# Integration test: genuine conflict is committed and handed over (not aborted)
# ---------------------------------------------------------------------------

def test_genuine_conflict_hands_over():
    """A conflict on a non-owned file must be committed and returned as conflicted=True.

    Setup:
    - upstream base: server/updater.py (shared content)
    - fork: modifies server/updater.py (fork-specific lines on shared region)
    - upstream advances: modifies same lines of server/updater.py (genuine conflict),
      AND cleanly adds .semgrepignore

    After create_branch_from_merge:
    - outcome.conflicted is True  (conflict remains)
    - server/updater.py in outcome.conflicted_paths
    - .semgrepignore in outcome.changed_paths  (full base..HEAD diff includes it)
    - outcome.sync_head_sha is non-empty  (merge was committed, not aborted)
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        upstream_dir = os.path.join(tmpdir, "upstream")
        os.makedirs(upstream_dir)
        _git_run(upstream_dir, "init", "-b", "main")
        _git_run(upstream_dir, "config", "user.email", "test@test.com")
        _git_run(upstream_dir, "config", "user.name", "Test")

        server_dir_up = os.path.join(upstream_dir, "server")
        os.makedirs(server_dir_up)
        Path(os.path.join(server_dir_up, "updater.py")).write_text(
            "line1\nshared_line\nline3\n"
        )
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "init")

        fork_dir = os.path.join(tmpdir, "fork")
        subprocess.check_call(["git", "clone", upstream_dir, fork_dir],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _git_run(fork_dir, "config", "user.email", "test@test.com")
        _git_run(fork_dir, "config", "user.name", "Test")

        # Fork modifies the shared line
        Path(os.path.join(fork_dir, "server", "updater.py")).write_text(
            "line1\nfork_specific_line\nline3\n"
        )
        _git_run(fork_dir, "add", "server/updater.py")
        _git_run(fork_dir, "commit", "-m", "fork: customize updater.py")

        # Upstream advances: modifies same line differently, adds .semgrepignore
        Path(os.path.join(server_dir_up, "updater.py")).write_text(
            "line1\nupstream_specific_line\nline3\n"
        )
        Path(os.path.join(upstream_dir, ".semgrepignore")).write_text(
            "# semgrep ignore\n"
        )
        _git_run(upstream_dir, "add", ".")
        _git_run(upstream_dir, "commit", "-m", "upstream: conflict on updater.py, add .semgrepignore")

        _git_run(fork_dir, "remote", "add", "upstream", upstream_dir)
        _git_run(fork_dir, "fetch", "upstream")

        from autosync.github_ops import GhCli

        class LocalGhCli(GhCli):
            def _run(self, cmd: list, **kwargs):
                if cmd[0] == "gh":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                run_kwargs = {k: v for k, v in kwargs.items() if k not in ("cwd",)}
                run_kwargs["cwd"] = fork_dir
                return subprocess.run(cmd, capture_output=True, text=True, **run_kwargs)

        import uuid
        sync_branch = f"sync-conflict-{uuid.uuid4().hex[:8]}"
        ops = LocalGhCli(repo="org/repo", base_branch="main")

        old_cwd = os.getcwd()
        os.chdir(fork_dir)
        try:
            outcome = ops.create_branch_from_merge(upstream="upstream", branch=sync_branch)
        finally:
            os.chdir(old_cwd)

        check("genuine-conflict: outcome.conflicted is True",
              outcome.conflicted is True,
              f"outcome={outcome}")

        check("genuine-conflict: server/updater.py in conflicted_paths",
              "server/updater.py" in outcome.conflicted_paths,
              f"conflicted_paths={outcome.conflicted_paths}")

        check("genuine-conflict: .semgrepignore in changed_paths (full base..HEAD diff)",
              ".semgrepignore" in outcome.changed_paths,
              f"changed_paths={outcome.changed_paths}")

        check("genuine-conflict: sync_head_sha is non-empty (merge committed, not aborted)",
              bool(outcome.sync_head_sha),
              f"sync_head_sha={outcome.sync_head_sha!r}")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_post_check_status_uses_statuses_api()
    test_post_check_status_skips_empty_sha()
    test_enable_automerge_uses_merge_not_squash()
    test_abstract_docstring_says_statuses_not_check_runs()
    test_create_branch_from_merge_excludes_fork_only_files()
    test_sync_upstream_workflow_checkout()
    test_owned_file_conflict_auto_resolves()
    test_genuine_conflict_hands_over()

    if _fails:
        print(f"\n{len(_fails)} test(s) FAILED: {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll tests passed.")
        sys.exit(0)
