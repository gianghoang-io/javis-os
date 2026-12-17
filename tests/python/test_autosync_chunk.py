"""Tests for the autosync diff chunker and verdict combiner.

    python tests/run.py test_autosync_chunk -v

These tests cover:
- Small diff under budget yields one chunk, pathological=False, full coverage
- Large multi-file diff splits on file boundaries and covers all bytes
- Single file over budget is pathological
- Exceeding max_chunks is pathological
- combine_verdicts: any FLAG/ERROR -> FLAG
- combine_verdicts: all PASS or empty -> PASS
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
# Helpers
# ---------------------------------------------------------------------------

def _make_file_diff(filename: str, content_lines: int = 10) -> str:
    """Build a minimal git diff hunk for one file."""
    header = f"diff --git a/{filename} b/{filename}\n"
    header += f"--- a/{filename}\n"
    header += f"+++ b/{filename}\n"
    header += "@@ -0,0 +1,{count} @@\n".format(count=content_lines)
    lines = "".join(f"+line {i} in {filename}\n" for i in range(content_lines))
    return header + lines


# ---------------------------------------------------------------------------
# Test 1: small diff under budget -> one chunk, pathological=False, full coverage
# ---------------------------------------------------------------------------

def test_small_diff_single_chunk():
    from autosync.chunk import chunk_diff

    diff = _make_file_diff("server/util.py", content_lines=5)
    budget = len(diff.encode()) + 1000  # well above the diff size

    plan = chunk_diff(diff, budget_bytes=budget, max_chunks=10)

    check("small diff -> exactly one chunk", len(plan.chunks) == 1,
          f"got {len(plan.chunks)} chunks")
    check("small diff -> pathological is False", plan.pathological is False,
          f"got pathological={plan.pathological}")

    # Review Focus: concatenation must equal the full diff - no byte dropped
    concatenated = "".join(plan.chunks)
    check("small diff -> chunks concatenation equals full diff (no byte dropped)",
          concatenated == diff,
          f"concatenated len={len(concatenated)}, diff len={len(diff)}")


# ---------------------------------------------------------------------------
# Test 2: large multi-file diff -> splits on file boundaries, covers ALL bytes
# ---------------------------------------------------------------------------

def test_large_diff_splits_on_file_boundaries_and_covers_all():
    from autosync.chunk import chunk_diff

    # Build a diff with 5 files, each of moderate size
    file_diffs = [_make_file_diff(f"server/module_{i}.py", content_lines=50) for i in range(5)]
    full_diff = "".join(file_diffs)

    # Budget: slightly larger than one file diff but well under the total
    single_file_size = len(file_diffs[0].encode())
    budget = single_file_size + 200  # fits ~1 file per chunk

    plan = chunk_diff(full_diff, budget_bytes=budget, max_chunks=20)

    # Must have split into more than one chunk
    check("multi-file diff splits into >1 chunk", len(plan.chunks) > 1,
          f"got {len(plan.chunks)} chunks")

    # Review Focus: union of all chunks must equal the original diff
    concatenated = "".join(plan.chunks)
    check("multi-file diff -> chunks union covers entire diff (no byte dropped)",
          concatenated == full_diff,
          f"concatenated len={len(concatenated)}, full_diff len={len(full_diff)}")

    check("multi-file split is not pathological (stays within max_chunks)",
          plan.pathological is False,
          f"got pathological={plan.pathological}")


# ---------------------------------------------------------------------------
# Test 3: single file larger than budget -> pathological
# ---------------------------------------------------------------------------

def test_single_file_over_budget_is_pathological():
    from autosync.chunk import chunk_diff

    # Build one large file diff
    diff = _make_file_diff("server/giant.py", content_lines=200)
    budget = len(diff.encode()) // 2  # budget is half the file size

    plan = chunk_diff(diff, budget_bytes=budget, max_chunks=10)

    check("single file over budget -> pathological is True",
          plan.pathological is True,
          f"got pathological={plan.pathological}")


# ---------------------------------------------------------------------------
# Test 4: exceeding max_chunks -> pathological
# ---------------------------------------------------------------------------

def test_too_many_chunks_is_pathological():
    from autosync.chunk import chunk_diff

    # Build a diff with 10 files
    file_diffs = [_make_file_diff(f"server/svc_{i}.py", content_lines=30) for i in range(10)]
    full_diff = "".join(file_diffs)

    # Budget: just large enough for one file, so we need 10 chunks
    single_file_size = len(file_diffs[0].encode())
    budget = single_file_size + 100

    # max_chunks of 3 means we'll need more chunks than allowed
    plan = chunk_diff(full_diff, budget_bytes=budget, max_chunks=3)

    check("exceeding max_chunks -> pathological is True",
          plan.pathological is True,
          f"got pathological={plan.pathological}")


# ---------------------------------------------------------------------------
# Test 5: combine_verdicts - any FLAG or ERROR -> FLAG
# ---------------------------------------------------------------------------

def test_combine_any_flag_flags():
    from autosync.chunk import combine_verdicts
    from autosync.model import Verdict

    check("FLAG alone -> FLAG",
          combine_verdicts([Verdict.FLAG]) == Verdict.FLAG)
    check("ERROR alone -> FLAG",
          combine_verdicts([Verdict.ERROR]) == Verdict.FLAG)
    check("PASS + FLAG -> FLAG",
          combine_verdicts([Verdict.PASS, Verdict.FLAG]) == Verdict.FLAG)
    check("PASS + ERROR -> FLAG",
          combine_verdicts([Verdict.PASS, Verdict.ERROR]) == Verdict.FLAG)
    check("FLAG + FLAG -> FLAG",
          combine_verdicts([Verdict.FLAG, Verdict.FLAG]) == Verdict.FLAG)
    check("PASS + FLAG + PASS -> FLAG",
          combine_verdicts([Verdict.PASS, Verdict.FLAG, Verdict.PASS]) == Verdict.FLAG)


# ---------------------------------------------------------------------------
# Test 6: combine_verdicts - all PASS or empty -> PASS
# ---------------------------------------------------------------------------

def test_combine_all_pass_passes():
    from autosync.chunk import combine_verdicts
    from autosync.model import Verdict

    check("empty list -> PASS",
          combine_verdicts([]) == Verdict.PASS)
    check("single PASS -> PASS",
          combine_verdicts([Verdict.PASS]) == Verdict.PASS)
    check("all PASS -> PASS",
          combine_verdicts([Verdict.PASS, Verdict.PASS, Verdict.PASS]) == Verdict.PASS)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_small_diff_single_chunk()
    test_large_diff_splits_on_file_boundaries_and_covers_all()
    test_single_file_over_budget_is_pathological()
    test_too_many_chunks_is_pathological()
    test_combine_any_flag_flags()
    test_combine_all_pass_passes()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
