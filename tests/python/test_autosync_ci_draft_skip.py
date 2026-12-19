"""Tests that ci.yml and review.yml skip draft PRs correctly.

    python tests/run.py test_autosync_ci_draft_skip -v

These tests cover:
- ci.yml has ready_for_review in pull_request types
- ci.yml has the draft guard on every job
- review.yml has ready_for_review in pull_request types (already present)
- review.yml gate step contains draft guard logic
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


def _job_names_from_yaml(text: str) -> list:
    """Return top-level job keys by parsing lines under 'jobs:'."""
    import re
    # Find the jobs: block and extract job keys (4-space or 2-space indented identifiers)
    in_jobs = False
    names = []
    for line in text.splitlines():
        if re.match(r'^jobs\s*:', line):
            in_jobs = True
            continue
        if in_jobs:
            # A top-level key inside jobs: is indented with exactly 2 spaces
            m = re.match(r'^  ([a-zA-Z0-9_-]+)\s*:', line)
            if m:
                names.append(m.group(1))
            # A top-level (non-indented) keyword that is not a continuation ends jobs:
            elif re.match(r'^[a-zA-Z]', line):
                in_jobs = False
    return names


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
# Test 2: ci.yml has the draft guard string somewhere
# ---------------------------------------------------------------------------

def test_ci_has_draft_guard_string():
    ci = _read(ROOT / ".github/workflows/ci.yml")
    check(
        "ci.yml: contains 'github.event.pull_request.draft == false'",
        "github.event.pull_request.draft == false" in ci,
    )


# ---------------------------------------------------------------------------
# Test 3: every job in ci.yml has the draft guard if: condition
# ---------------------------------------------------------------------------

def test_ci_every_job_has_draft_guard():
    ci = _read(ROOT / ".github/workflows/ci.yml")
    job_names = _job_names_from_yaml(ci)
    check(
        "ci.yml: found at least one job",
        len(job_names) > 0,
        f"got {job_names!r}",
    )

    draft_guard = "github.event.pull_request.draft == false"

    # Split the YAML text into per-job sections so we can check each one
    # individually. We rely on the fact that each job starts at "  <name>:\n"
    # and ends at the next "  <name>:\n" or end-of-file.
    import re
    job_positions = []
    for name in job_names:
        # Find the position of "  <name>:\n" in the text
        pattern = rf'\n  {re.escape(name)}\s*:'
        m = re.search(pattern, ci)
        if m:
            job_positions.append((name, m.start()))

    for idx, (name, start) in enumerate(job_positions):
        end = job_positions[idx + 1][1] if idx + 1 < len(job_positions) else len(ci)
        job_block = ci[start:end]
        check(
            f"ci.yml: job '{name}' has draft guard if:",
            draft_guard in job_block,
            f"block snippet: {job_block[:300]!r}",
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
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_ci_has_ready_for_review_type()
    test_ci_has_draft_guard_string()
    test_ci_every_job_has_draft_guard()
    test_review_has_ready_for_review_type()
    test_review_gate_has_draft_guard()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
