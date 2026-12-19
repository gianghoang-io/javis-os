"""Tests that ci.yml and review.yml handle draft PRs correctly.

    python tests/run.py test_autosync_ci_draft_skip -v

These tests cover:
- ci.yml has ready_for_review in pull_request types
- ci.yml does NOT have frozen draft guards (re-run attack vector - removed)
- review.yml has ready_for_review in pull_request types (already present)
- review.yml gate step contains draft guard logic using live API
- review.yml draft skip exits 1 (not 0) so the check shows red on drafts
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_fails = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("ok   " if cond else "FAIL ") + name + (("  [" + str(extra) + "]") if extra and not cond else ""))
    if not cond:
        _fails.append(name)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Test 1: ci.yml has ready_for_review in pull_request types
# ---------------------------------------------------------------------------

def test_ci_has_ready_for_review_type():
    ci = _read(ROOT / ".github/workflows/ci.yml")
    check(
        "ci.yml: pull_request types includes ready_for_review",
        "ready_for_review" in ci,
    )


# ---------------------------------------------------------------------------
# Test 2: ci.yml does NOT contain frozen draft guards (re-run attack vector)
# Draft guards that read github.event.pull_request.draft use the frozen event
# payload and can be bypassed by re-running a job after marking ready_for_review.
# CI runs on all PRs including drafts; review.yml uses the live API instead.
# ---------------------------------------------------------------------------

def test_ci_no_frozen_draft_guard():
    ci = _read(ROOT / ".github/workflows/ci.yml")
    check(
        "ci.yml: does NOT contain frozen draft guard 'pull_request.draft'",
        "pull_request.draft" not in ci,
    )


# ---------------------------------------------------------------------------
# Test 4: review.yml has ready_for_review in pull_request types
# ---------------------------------------------------------------------------

def test_review_has_ready_for_review_type():
    review = _read(ROOT / ".github/workflows/review.yml")
    check(
        "review.yml: pull_request types includes ready_for_review",
        "ready_for_review" in review,
    )


# ---------------------------------------------------------------------------
# Test 5: review.yml gate step contains draft guard logic
# ---------------------------------------------------------------------------

def test_review_gate_has_draft_guard():
    review = _read(ROOT / ".github/workflows/review.yml")
    # The draft guard uses a live API call (not the frozen event payload) so a re-run after
    # ready_for_review still sees the current draft state rather than the state at trigger time.
    check(
        "review.yml: gate step reads draft state via live API (isDraft)",
        "isDraft" in review and "is_draft" in review,
    )
    # The gate step should exit early when draft is true
    check(
        "review.yml: gate step sets run=false for draft PRs",
        "run=false" in review and "is_draft" in review,
    )


# ---------------------------------------------------------------------------
# Test 6: review.yml draft skip uses exit 1 so check shows red on drafts
# ---------------------------------------------------------------------------

def test_review_draft_exits_nonzero():
    review = _read(ROOT / ".github/workflows/review.yml")
    # exit 0 would make the Claude review check show green even though no review ran.
    # exit 1 is required so the check shows red until the PR is marked ready.
    check(
        "review.yml: draft skip does NOT use exit 0 (would silently pass the check)",
        "exit 0" not in review,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_ci_has_ready_for_review_type()
    test_ci_no_frozen_draft_guard()
    test_review_has_ready_for_review_type()
    test_review_gate_has_draft_guard()
    test_review_draft_exits_nonzero()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
