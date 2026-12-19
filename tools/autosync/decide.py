"""Sync decision logic for the upstream-autosync gate.

Maps scan/audit results to a concrete action with no side effects.
This is a pure function - it only reads its arguments and returns an Action.

Decision precedence ladder (checked in order):
1. not has_upstream_changes -> NOOP
2. has_open_sync -> NOOP
3. gate_own_touched is non-empty -> ISSUE (even when audit is clean)
4. merge_conflicted AND high_priv_touched -> ISSUE (unscanned code must not reach CI)
5. merge_conflicted -> PR_CONFLICT
6. not deterministic_pass -> ISSUE
7. ai_verdict != "PASS" -> ISSUE
8. manual_fallback -> ISSUE
9. All clear -> PR_AUTOMERGE

Public API
----------
Action   - dataclass with kind, reason, paths
decide_action(**kwargs) -> Action
"""
from __future__ import annotations

from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data type
# ---------------------------------------------------------------------------

@dataclass
class Action:
    """The decision produced by the sync gate for a given upstream diff."""

    kind: str
    """One of: NOOP, ISSUE, PR_CONFLICT, PR_AUTOMERGE."""

    reason: str
    """Human-readable explanation of the decision."""

    paths: list[str] = field(default_factory=list)
    """Relevant file paths (non-empty for gate-own-touched ISSUE)."""


# ---------------------------------------------------------------------------
# Decision function
# ---------------------------------------------------------------------------

def decide_action(
    *,
    has_upstream_changes: bool,
    merge_conflicted: bool,
    gate_own_touched: list[str],
    high_priv_touched: "list[str] | None" = None,
    deterministic_pass: bool,
    ai_verdict: str,
    manual_fallback: bool,
    has_open_sync: bool,
) -> Action:
    """Map audit inputs to a sync action following the precedence ladder.

    Parameters
    ----------
    has_upstream_changes:
        True when the upstream ref differs from the base branch.
    merge_conflicted:
        True when a test-merge produced git conflicts.
    gate_own_touched:
        List of gate-protected paths that appear in the diff.
        A non-empty list forces ISSUE even when the audit is clean.
    high_priv_touched:
        List of high-privilege paths (CI workflows, install scripts, Dockerfiles)
        that appear in the diff. When non-empty and the merge conflicted, the
        conflict path is escalated to ISSUE: unscanned upstream code must not
        reach GitHub Actions with secrets before the security gate runs.
    deterministic_pass:
        True when no deterministic hard-tripwire scanner fired.
    ai_verdict:
        "PASS", "FLAG", or "ERROR" from the AI adjudication stage.
    manual_fallback:
        True when the diff was too large to chunk safely.
    has_open_sync:
        True when a sync PR is already open (do not pile up).

    Returns
    -------
    Action
        A pure, side-effect-free decision.
    """
    # 1. No upstream changes -> nothing to do.
    if not has_upstream_changes:
        return Action(kind="NOOP", reason="No upstream changes")

    # 2. A sync PR is already open -> wait for it to close first.
    if has_open_sync:
        return Action(kind="NOOP", reason="Sync PR already open")

    # 3. Gate-own paths are in the diff -> must be human-reviewed regardless
    #    of scan outcome.  Return paths so the issue can cite them.
    if gate_own_touched:
        paths_str = ", ".join(gate_own_touched)
        return Action(
            kind="ISSUE",
            reason=f"Gate files modified: {paths_str}",
            paths=list(gate_own_touched),
        )

    # 4. Conflict + high-privilege paths: pushing unscanned upstream code that
    #    includes CI workflows or install scripts would let it run with repo
    #    secrets before the security gate audits it.  Escalate to ISSUE instead
    #    of opening a draft PR so nothing reaches GitHub Actions unscanned.
    _high_priv = high_priv_touched or []
    if merge_conflicted and _high_priv:
        paths_str = ", ".join(_high_priv)
        return Action(
            kind="ISSUE",
            reason=f"Merge conflict with high-privilege paths: {paths_str}",
            paths=list(_high_priv),
        )

    # 5. Test-merge produced git conflicts -> open a PR for human resolution.
    if merge_conflicted:
        return Action(kind="PR_CONFLICT", reason="Merge conflict")

    # 6. Deterministic scanner found a hard tripwire.
    if not deterministic_pass:
        return Action(kind="ISSUE", reason="Deterministic scanner blocked")

    # 7. AI adjudication flagged or errored.
    if ai_verdict != "PASS":
        return Action(kind="ISSUE", reason=f"AI flagged or errored (verdict={ai_verdict})")

    # 8. Diff was too large for automated audit - route to manual review.
    if manual_fallback:
        return Action(kind="ISSUE", reason="Diff too large for automated audit")

    # 9. All checks clear - safe to auto-merge.
    return Action(kind="PR_AUTOMERGE", reason="Audit passed")
