"""Tests for the autosync sync decision logic.

    python tests/run.py test_autosync_decide -v

These tests cover:
- No upstream changes -> NOOP
- Open sync PR already exists -> NOOP
- Merge conflict -> PR_CONFLICT
- Gate-own paths touched AND merge conflict -> ISSUE (gate-own wins)
- Gate-own paths touched -> ISSUE even when deterministic_pass=True and ai_verdict=PASS
- Deterministic scanner failed -> ISSUE
- AI flagged -> ISSUE
- Manual fallback (diff too large) -> ISSUE
- All clear -> PR_AUTOMERGE
"""
import sys
from pathlib import Path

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
# Test 1: no upstream changes -> NOOP
# ---------------------------------------------------------------------------

def test_no_changes_is_noop():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=False,
        merge_conflicted=False,
        gate_own_touched=[],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("no upstream changes -> kind=NOOP", action.kind == "NOOP",
          f"got {action.kind!r}")
    check("no upstream changes -> reason mentions 'No upstream changes'",
          "No upstream changes" in action.reason,
          f"got {action.reason!r}")
    check("no upstream changes -> paths is empty list", action.paths == [],
          f"got {action.paths!r}")


# ---------------------------------------------------------------------------
# Test 2: open sync PR exists -> NOOP (do not pile up)
# ---------------------------------------------------------------------------

def test_open_sync_exists_is_noop():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=False,
        gate_own_touched=[],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=True,
    )

    check("open sync PR -> kind=NOOP", action.kind == "NOOP",
          f"got {action.kind!r}")
    check("open sync PR -> reason mentions sync PR",
          "open" in action.reason.lower() or "sync" in action.reason.lower(),
          f"got {action.reason!r}")


# ---------------------------------------------------------------------------
# Test 3: merge conflict -> PR_CONFLICT
# ---------------------------------------------------------------------------

def test_conflict_is_pr_conflict():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=True,
        gate_own_touched=[],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("merge conflict -> kind=PR_CONFLICT", action.kind == "PR_CONFLICT",
          f"got {action.kind!r}")
    check("merge conflict -> reason mentions conflict",
          "conflict" in action.reason.lower(),
          f"got {action.reason!r}")


# ---------------------------------------------------------------------------
# Test 3b: gate-own AND merge conflict -> ISSUE (gate-own outranks conflict)
# ---------------------------------------------------------------------------

def test_gate_own_and_conflict_is_issue():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=True,
        gate_own_touched=["tools/autosync/scan.py"],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("gate-own + conflict -> kind=ISSUE (gate-own wins)", action.kind == "ISSUE",
          f"got {action.kind!r}")


# ---------------------------------------------------------------------------
# Test 3c: high-priv AND merge conflict -> ISSUE (unscanned code must not reach CI)
# ---------------------------------------------------------------------------

def test_conflict_with_high_priv_is_issue():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=True,
        gate_own_touched=[],
        high_priv_touched=[".github/workflows/desktop-installers.yml"],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("conflict + high-priv -> kind=ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("conflict + high-priv -> reason mentions high-privilege paths",
          "high-privilege" in action.reason.lower() or "high_priv" in action.reason.lower(),
          f"got {action.reason!r}")
    check("conflict + high-priv -> paths contains the high-priv path",
          ".github/workflows/desktop-installers.yml" in action.paths,
          f"got {action.paths!r}")


# ---------------------------------------------------------------------------
# Test 4 (Review Focus): gate-own paths touched -> ISSUE even with clean audit
# ---------------------------------------------------------------------------

def test_gate_own_touched_is_issue_even_when_audit_clean():
    from autosync.decide import decide_action

    touched = ["tools/autosync/decide.py", "server/updater.py"]

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=False,
        gate_own_touched=touched,
        deterministic_pass=True,   # audit is clean
        ai_verdict="PASS",         # AI also says clean
        manual_fallback=False,
        has_open_sync=False,
    )

    check("gate-own touched -> kind=ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("gate-own touched -> reason mentions 'Gate files modified'",
          "Gate files modified" in action.reason or "gate" in action.reason.lower(),
          f"got {action.reason!r}")
    check("gate-own touched -> paths contains the touched paths",
          set(touched).issubset(set(action.paths)),
          f"got {action.paths!r}, expected subset of {touched}")
    check("gate-own touched -> even deterministic_pass=True still ISSUE",
          action.kind == "ISSUE",
          "deterministic_pass and ai PASS should not override gate-own block")


# ---------------------------------------------------------------------------
# Test 5: deterministic scanner failed -> ISSUE
# ---------------------------------------------------------------------------

def test_deterministic_fail_is_issue():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=False,
        gate_own_touched=[],
        deterministic_pass=False,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("deterministic fail -> kind=ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("deterministic fail -> reason mentions scanner blocked",
          "scanner" in action.reason.lower() or "Deterministic" in action.reason,
          f"got {action.reason!r}")


# ---------------------------------------------------------------------------
# Test 6: AI flagged -> ISSUE
# ---------------------------------------------------------------------------

def test_ai_flag_is_issue():
    from autosync.decide import decide_action

    for verdict in ("FLAG", "ERROR"):
        action = decide_action(
            has_upstream_changes=True,
            merge_conflicted=False,
            gate_own_touched=[],
            deterministic_pass=True,
            ai_verdict=verdict,
            manual_fallback=False,
            has_open_sync=False,
        )

        check(f"ai_verdict={verdict!r} -> kind=ISSUE", action.kind == "ISSUE",
              f"got {action.kind!r}")
        check(f"ai_verdict={verdict!r} -> reason mentions AI",
              "AI" in action.reason or "ai" in action.reason.lower() or "flag" in action.reason.lower(),
              f"got {action.reason!r}")


# ---------------------------------------------------------------------------
# Test 7: manual fallback (diff too large) -> ISSUE
# ---------------------------------------------------------------------------

def test_manual_fallback_is_issue():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=False,
        gate_own_touched=[],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=True,
        has_open_sync=False,
    )

    check("manual fallback -> kind=ISSUE", action.kind == "ISSUE",
          f"got {action.kind!r}")
    check("manual fallback -> reason mentions diff too large or manual",
          "large" in action.reason.lower() or "manual" in action.reason.lower() or "Diff" in action.reason,
          f"got {action.reason!r}")


# ---------------------------------------------------------------------------
# Test 8: all clear -> PR_AUTOMERGE
# ---------------------------------------------------------------------------

def test_all_clean_is_pr_automerge():
    from autosync.decide import decide_action

    action = decide_action(
        has_upstream_changes=True,
        merge_conflicted=False,
        gate_own_touched=[],
        deterministic_pass=True,
        ai_verdict="PASS",
        manual_fallback=False,
        has_open_sync=False,
    )

    check("all clean -> kind=PR_AUTOMERGE", action.kind == "PR_AUTOMERGE",
          f"got {action.kind!r}")
    check("all clean -> reason mentions audit passed",
          "passed" in action.reason.lower() or "Audit passed" in action.reason,
          f"got {action.reason!r}")
    check("all clean -> paths is empty list", action.paths == [],
          f"got {action.paths!r}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_no_changes_is_noop()
    test_open_sync_exists_is_noop()
    test_conflict_is_pr_conflict()
    test_gate_own_and_conflict_is_issue()
    test_conflict_with_high_priv_is_issue()
    test_gate_own_touched_is_issue_even_when_audit_clean()
    test_deterministic_fail_is_issue()
    test_ai_flag_is_issue()
    test_manual_fallback_is_issue()
    test_all_clean_is_pr_automerge()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
