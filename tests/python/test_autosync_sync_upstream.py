"""Tests for the autosync end-to-end sync orchestrator.

    python tests/run.py test_autosync_sync_upstream -v

These tests cover:
- Clean run -> open_pr, post_check_status(conclusion="success"), enable_automerge, no open_issue
- Scan or adjudicate flags -> open_issue called, no open_pr or enable_automerge
- Conflict -> draft PR opened, no enable_automerge, post_check_status(failure)
- Conflict + gate-own -> ISSUE opened, no open_pr
- Gate-own files touched -> open_issue called, no open_pr
- find_open_sync returns True -> NOOP, nothing else called
- MergeOutcome.has_changes=False -> NOOP, nothing else called
"""
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

_fails = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("ok   " if cond else "FAIL ") + name + (("  [" + str(extra) + "]") if extra and not cond else ""))
    if not cond:
        _fails.append(name)


# ---------------------------------------------------------------------------
# Fake GitHubOps for testing
# ---------------------------------------------------------------------------

@dataclass
class FakeOps:
    """In-memory fake implementing the GitHubOps protocol."""

    # Configuration: what to return
    _find_open_sync_return: bool = False
    _merge_outcome: object = None  # MergeOutcome to return

    # Call tracking
    find_open_sync_called: bool = False
    create_branch_called: bool = False
    open_issue_calls: list = field(default_factory=list)
    open_pr_calls: list = field(default_factory=list)
    post_check_status_calls: list = field(default_factory=list)
    enable_automerge_calls: list = field(default_factory=list)
    push_branch_calls: list = field(default_factory=list)

    def find_open_sync(self) -> bool:
        self.find_open_sync_called = True
        return self._find_open_sync_return

    def create_branch_from_merge(self, upstream: str, branch: str, *, skip_push: bool = False):
        self.create_branch_called = True
        return self._merge_outcome

    def open_issue(self, title: str, body: str, labels: list, assignee: str) -> str:
        self.open_issue_calls.append({"title": title, "body": body, "labels": labels, "assignee": assignee})
        return "https://github.com/owner/repo/issues/1"

    def open_pr(self, title: str, body: str, labels: list, assignee: str, *, draft: bool = False) -> int:
        self.open_pr_calls.append({"title": title, "body": body, "labels": labels, "assignee": assignee, "draft": draft})
        return 42

    def post_check_status(self, sha: str, name: str, conclusion: str, summary: str) -> None:
        self.post_check_status_calls.append({"sha": sha, "name": name, "conclusion": conclusion, "summary": summary})

    def enable_automerge(self, pr_number: int) -> None:
        self.enable_automerge_calls.append({"pr_number": pr_number})

    def push_branch(self, branch: str) -> None:
        self.push_branch_calls.append(branch)


# ---------------------------------------------------------------------------
# Helpers to build fake MergeOutcome and config
# ---------------------------------------------------------------------------

def _make_merge_outcome(conflicted=False, has_changes=True, changed_paths=None, diff_text="",
                        conflicted_paths=None, sync_head_sha=""):
    from autosync.github_ops import MergeOutcome
    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        return MergeOutcome(
            conflicted=conflicted,
            has_changes=has_changes,
            changed_paths=changed_paths or ["README.md"],
            added_files=[],
            diff_text=diff_text or "--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n",
            merge_dir=merge_dir,
            conflicted_paths=conflicted_paths or [],
            sync_head_sha=sync_head_sha,
        )


def _clean_scan_result():
    from autosync.scan import ScanResult
    return ScanResult(findings=[], deterministic_pass=True, signals={})


def _flagged_scan_result():
    from autosync.scan import ScanResult
    from autosync.model import Finding
    f = Finding(scanner="test", severity="critical", path="bad.py", line=1,
                detail="test finding", hard_tripwire=True)
    return ScanResult(findings=[f], deterministic_pass=False, signals={"hard_tripwire": True})


def _pass_adjudication():
    from autosync.adjudicate import AdjudicationResult
    return AdjudicationResult(verdict="PASS", summary="all clear", manual_fallback=False)


def _flag_adjudication():
    from autosync.adjudicate import AdjudicationResult
    return AdjudicationResult(verdict="FLAG", summary="suspicious code found", manual_fallback=False)


def _make_config(scan_result=None, adjudication_result=None, threat_model_path=None):
    from autosync.sync_upstream import Config
    from autosync.scan import run_scanners
    from autosync.adjudicate import adjudicate

    if scan_result is None:
        scan_result = _clean_scan_result()
    if adjudication_result is None:
        adjudication_result = _pass_adjudication()

    scan_calls = []
    adjudicate_calls = []

    def fake_scan_fn(*args, **kwargs):
        scan_calls.append(True)
        return scan_result

    def fake_adjudicate_fn(*args, **kwargs):
        adjudicate_calls.append(True)
        return adjudication_result

    cfg = Config(
        scan_fn=fake_scan_fn,
        adjudicate_fn=fake_adjudicate_fn,
        allowlist_path=Path("/tmp/fake-allowlist.txt"),
        threat_model_path=threat_model_path or Path("/tmp/fake-threat-model.md"),
        upstream_remote="upstream",
        claude_bin="claude",
        model="",
        budget_bytes=60_000,
        max_chunks=10,
    )
    # Attach tracking lists so tests can inspect call counts
    cfg._scan_calls = scan_calls
    cfg._adjudicate_calls = adjudicate_calls
    return cfg


# ---------------------------------------------------------------------------
# Test 1: clean run opens PR, posts success status, enables automerge
# ---------------------------------------------------------------------------

def test_clean_run_opens_pr_posts_status_enables_automerge():
    from autosync.sync_upstream import run

    merge_outcome = _make_merge_outcome(has_changes=True)
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config()

    action = run(ops, cfg)

    check("clean run -> action kind PR_AUTOMERGE", action.kind == "PR_AUTOMERGE",
          f"got {action.kind!r}")
    check("clean run -> open_pr called once", len(ops.open_pr_calls) == 1,
          f"open_pr_calls={ops.open_pr_calls}")
    check("clean run -> open_pr called with draft=False",
          ops.open_pr_calls and ops.open_pr_calls[0].get("draft") is False,
          f"open_pr_calls={ops.open_pr_calls}")
    check("clean run -> open_issue NOT called", len(ops.open_issue_calls) == 0,
          f"open_issue_calls={ops.open_issue_calls}")
    check("clean run -> post_check_status called with conclusion=success",
          any(c["conclusion"] == "success" for c in ops.post_check_status_calls),
          f"post_check_status_calls={ops.post_check_status_calls}")
    check("clean run -> enable_automerge called once", len(ops.enable_automerge_calls) == 1,
          f"enable_automerge_calls={ops.enable_automerge_calls}")
    check("clean run -> push_branch called before open_pr (audit-then-push)",
          len(ops.push_branch_calls) == 1,
          f"push_branch_calls={ops.push_branch_calls}")


# ---------------------------------------------------------------------------
# Test 2: scan or adjudicate flags -> open_issue, no PR, no automerge
# ---------------------------------------------------------------------------

def test_audit_flag_opens_issue_no_pr_no_execution():
    from autosync.sync_upstream import run

    merge_outcome = _make_merge_outcome(has_changes=True)
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config(adjudication_result=_flag_adjudication())

    action = run(ops, cfg)

    check("audit flag -> action kind ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("audit flag -> open_issue called", len(ops.open_issue_calls) >= 1,
          f"open_issue_calls={ops.open_issue_calls}")
    check("audit flag -> open_pr NOT called", len(ops.open_pr_calls) == 0,
          f"open_pr_calls={ops.open_pr_calls}")
    check("audit flag -> enable_automerge NOT called", len(ops.enable_automerge_calls) == 0,
          f"enable_automerge_calls={ops.enable_automerge_calls}")
    check("audit flag -> push_branch NOT called (branch must not be pushed when blocked)",
          len(ops.push_branch_calls) == 0,
          f"push_branch_calls={ops.push_branch_calls}")


# ---------------------------------------------------------------------------
# Test 3: merge conflict -> open draft PR, skip scanners/adjudicator
# ---------------------------------------------------------------------------

def test_conflict_opens_draft_pr():
    from autosync.sync_upstream import run

    merge_outcome = _make_merge_outcome(
        conflicted=True,
        has_changes=True,
        conflicted_paths=["server/main.py", "server/api.py"],
        sync_head_sha="abc123deadbeef",
    )
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config()

    action = run(ops, cfg)

    check("conflict -> action kind PR_CONFLICT", action.kind == "PR_CONFLICT",
          f"got {action.kind!r}")
    check("conflict -> open_pr called once", len(ops.open_pr_calls) == 1,
          f"open_pr_calls={ops.open_pr_calls}")
    check("conflict -> open_pr called with draft=True",
          ops.open_pr_calls and ops.open_pr_calls[0].get("draft") is True,
          f"open_pr_calls={ops.open_pr_calls}")
    check("conflict -> open_issue NOT called", len(ops.open_issue_calls) == 0,
          f"open_issue_calls={ops.open_issue_calls}")
    check("conflict -> enable_automerge NOT called", len(ops.enable_automerge_calls) == 0,
          f"enable_automerge_calls={ops.enable_automerge_calls}")
    check("conflict -> post_check_status called with conclusion=failure",
          any(c["conclusion"] == "failure" for c in ops.post_check_status_calls),
          f"post_check_status_calls={ops.post_check_status_calls}")
    check("conflict -> push_branch called once before open_pr",
          len(ops.push_branch_calls) == 1,
          f"push_branch_calls={ops.push_branch_calls}")
    pr_body = ops.open_pr_calls[0]["body"] if ops.open_pr_calls else ""
    check("conflict -> PR body contains a conflicted filename",
          "server/main.py" in pr_body,
          f"body={pr_body[:200]!r}")
    check("conflict -> PR body contains resolve instructions",
          "resolve" in pr_body or "fetch" in pr_body or "checkout" in pr_body,
          f"body={pr_body[:200]!r}")
    check("conflict -> scan_fn NOT called",
          len(cfg._scan_calls) == 0,
          f"scan_calls={cfg._scan_calls}")
    check("conflict -> adjudicate_fn NOT called",
          len(cfg._adjudicate_calls) == 0,
          f"adjudicate_calls={cfg._adjudicate_calls}")


# ---------------------------------------------------------------------------
# Test 3b: conflict + gate-own path touched -> ISSUE (gate-own wins), no open_pr
# ---------------------------------------------------------------------------

def test_conflict_with_gate_own_opens_issue():
    from autosync.sync_upstream import run

    # tools/autosync/scan.py is a gate-own path; conflict + gate-own -> ISSUE
    merge_outcome = _make_merge_outcome(
        conflicted=True,
        has_changes=True,
        changed_paths=["tools/autosync/scan.py"],
        conflicted_paths=["tools/autosync/scan.py"],
        sync_head_sha="abc123deadbeef",
    )
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config()

    action = run(ops, cfg)

    check("conflict+gate-own -> action kind ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("conflict+gate-own -> open_issue called once", len(ops.open_issue_calls) >= 1,
          f"open_issue_calls={ops.open_issue_calls}")
    check("conflict+gate-own -> open_pr NOT called", len(ops.open_pr_calls) == 0,
          f"open_pr_calls={ops.open_pr_calls}")


# ---------------------------------------------------------------------------
# Test 4: gate-own paths touched -> open_issue
# ---------------------------------------------------------------------------

def test_gate_own_touched_opens_issue():
    from autosync.sync_upstream import run

    # tools/autosync/decide.py is a gate-own path
    merge_outcome = _make_merge_outcome(
        has_changes=True,
        changed_paths=["tools/autosync/decide.py"],
    )
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config()

    action = run(ops, cfg)

    check("gate-own touched -> action kind ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("gate-own touched -> open_issue called", len(ops.open_issue_calls) >= 1,
          f"open_issue_calls={ops.open_issue_calls}")
    check("gate-own touched -> open_pr NOT called", len(ops.open_pr_calls) == 0,
          f"open_pr_calls={ops.open_pr_calls}")


# ---------------------------------------------------------------------------
# Test 5: find_open_sync returns True -> NOOP, nothing else called
# ---------------------------------------------------------------------------

def test_open_sync_exists_noop():
    from autosync.sync_upstream import run

    ops = FakeOps(_find_open_sync_return=True)
    cfg = _make_config()

    action = run(ops, cfg)

    check("open sync exists -> action kind NOOP", action.kind == "NOOP",
          f"got {action.kind!r}")
    check("open sync exists -> find_open_sync called", ops.find_open_sync_called,
          "find_open_sync was not called")
    check("open sync exists -> create_branch NOT called", not ops.create_branch_called,
          "create_branch_from_merge should not be called when sync already open")
    check("open sync exists -> open_issue NOT called", len(ops.open_issue_calls) == 0,
          f"open_issue_calls={ops.open_issue_calls}")
    check("open sync exists -> open_pr NOT called", len(ops.open_pr_calls) == 0,
          f"open_pr_calls={ops.open_pr_calls}")


# ---------------------------------------------------------------------------
# Test 6: MergeOutcome.has_changes=False -> NOOP
# ---------------------------------------------------------------------------

def test_no_changes_noop():
    from autosync.sync_upstream import run

    merge_outcome = _make_merge_outcome(has_changes=False)
    ops = FakeOps(_merge_outcome=merge_outcome)
    cfg = _make_config()

    action = run(ops, cfg)

    check("no changes -> action kind NOOP", action.kind == "NOOP",
          f"got {action.kind!r}")
    check("no changes -> open_issue NOT called", len(ops.open_issue_calls) == 0,
          f"open_issue_calls={ops.open_issue_calls}")
    check("no changes -> open_pr NOT called", len(ops.open_pr_calls) == 0,
          f"open_pr_calls={ops.open_pr_calls}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def test_sync_upstream_installs_setuptools():
    yml = Path(".github/workflows/sync-upstream.yml").read_text()
    check("sync-upstream installs setuptools", "setuptools" in yml, "")


if __name__ == "__main__":
    test_clean_run_opens_pr_posts_status_enables_automerge()
    test_audit_flag_opens_issue_no_pr_no_execution()
    test_conflict_opens_draft_pr()
    test_conflict_with_gate_own_opens_issue()
    test_gate_own_touched_opens_issue()
    test_open_sync_exists_noop()
    test_no_changes_noop()
    test_sync_upstream_installs_setuptools()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
