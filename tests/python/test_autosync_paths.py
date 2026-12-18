"""Tests for the autosync path classifier.

    python tests/run.py test_autosync_paths -v

These tests cover:
- Gate-own file detection: any file inside tools/autosync/ or the sync workflow
  must land in .gate_own so the decision layer can hard-block the PR.
- High-privilege surface detection: install/update scripts, Dockerfiles,
  docker-compose files, and all GitHub Actions workflows.
- Ordinary files that belong in neither category.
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
# Test 1: gate-own files are detected
# ---------------------------------------------------------------------------

def test_gate_own_files_detected():
    from autosync.paths import classify_paths

    gate_own_candidates = [
        "tools/autosync/scan.py",
        "SECURITY-AUDIT.md",
        ".github/workflows/sync-upstream.yml",
        "tools/autosync/egress-allowlist.txt",
        "tools/autosync/paths.py",
        "tools/autosync/model.py",
        "tools/autosync/__init__.py",
        # PR review gate files - an upstream sync that modifies these could bypass review
        ".github/workflows/review.yml",
        "REVIEW.md",
        "tools/review_pr.py",
        # Scanner ignore/config files - upstream must not add these to suppress findings
        ".gitleaksignore",
        ".semgrepignore",
        ".bandit",
        "bandit.yaml",
        "bandit.yml",
    ]
    result = classify_paths(gate_own_candidates)

    for path in gate_own_candidates:
        check(
            f"test_gate_own_files_detected: {path} in gate_own",
            path in result.gate_own,
            f"gate_own={result.gate_own}",
        )


# ---------------------------------------------------------------------------
# Test 2: high-privilege surfaces are detected
# ---------------------------------------------------------------------------

def test_high_priv_surfaces_detected():
    from autosync.paths import classify_paths

    high_priv_candidates = [
        "install.sh",
        "update.sh",
        "watchdog.py",
        "Dockerfile",
        "docker-compose.prod.yml",
        ".github/workflows/ci.yml",
    ]
    result = classify_paths(high_priv_candidates)

    for path in high_priv_candidates:
        check(
            f"test_high_priv_surfaces_detected: {path} in high_priv",
            path in result.high_priv,
            f"high_priv={result.high_priv}",
        )


# ---------------------------------------------------------------------------
# Test 3: ordinary files land in neither category
# ---------------------------------------------------------------------------

def test_ordinary_file_in_neither():
    from autosync.paths import classify_paths

    ordinary = ["server/foo.py"]
    result = classify_paths(ordinary)

    check(
        "test_ordinary_file_in_neither: server/foo.py not in gate_own",
        "server/foo.py" not in result.gate_own,
        f"gate_own={result.gate_own}",
    )
    check(
        "test_ordinary_file_in_neither: server/foo.py not in high_priv",
        "server/foo.py" not in result.high_priv,
        f"high_priv={result.high_priv}",
    )


# ---------------------------------------------------------------------------
# Test 4: globs are exposed as module-level constants (interface contract)
# ---------------------------------------------------------------------------

def test_glob_constants_exported():
    from autosync import paths

    check(
        "test_glob_constants_exported: GATE_OWN_GLOBS is a tuple",
        isinstance(paths.GATE_OWN_GLOBS, tuple),
    )
    check(
        "test_glob_constants_exported: GATE_OWN_GLOBS non-empty",
        len(paths.GATE_OWN_GLOBS) > 0,
    )
    check(
        "test_glob_constants_exported: HIGH_PRIV_GLOBS is a tuple",
        isinstance(paths.HIGH_PRIV_GLOBS, tuple),
    )
    check(
        "test_glob_constants_exported: HIGH_PRIV_GLOBS non-empty",
        len(paths.HIGH_PRIV_GLOBS) > 0,
    )


# ---------------------------------------------------------------------------
# Test 5: a file can be in both categories (gate-own AND high-priv) - edge case
# but tools/autosync/ files matching high-priv globs should be gate_own too
# ---------------------------------------------------------------------------

def test_mixed_list_classified_correctly():
    from autosync.paths import classify_paths

    mixed = [
        "tools/autosync/scan.py",   # gate_own
        "install.sh",               # high_priv
        "server/api.py",            # neither
        "SECURITY-AUDIT.md",        # gate_own
        "docker-compose.yml",       # high_priv
        ".github/workflows/sync-upstream.yml",  # gate_own AND high_priv
    ]
    result = classify_paths(mixed)

    check("test_mixed_list: tools/autosync/scan.py in gate_own", "tools/autosync/scan.py" in result.gate_own)
    check("test_mixed_list: install.sh in high_priv", "install.sh" in result.high_priv)
    check("test_mixed_list: server/api.py not in gate_own", "server/api.py" not in result.gate_own)
    check("test_mixed_list: server/api.py not in high_priv", "server/api.py" not in result.high_priv)
    check("test_mixed_list: SECURITY-AUDIT.md in gate_own", "SECURITY-AUDIT.md" in result.gate_own)
    check("test_mixed_list: docker-compose.yml in high_priv", "docker-compose.yml" in result.high_priv)
    # sync-upstream.yml must land in gate_own (the more critical category)
    check("test_mixed_list: sync-upstream.yml in gate_own", ".github/workflows/sync-upstream.yml" in result.gate_own)



# ---------------------------------------------------------------------------
# Test 6: .gitattributes is gate-own (merge-driver config must be protected)
# ---------------------------------------------------------------------------

def test_gitattributes_is_gate_own():
    from autosync.paths import classify_paths
    result = classify_paths([".gitattributes"])
    check("gitattributes in gate_own", ".gitattributes" in result.gate_own, result)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_gate_own_files_detected()
    test_high_priv_surfaces_detected()
    test_ordinary_file_in_neither()
    test_glob_constants_exported()
    test_mixed_list_classified_correctly()
    test_gitattributes_is_gate_own()

    if _fails:
        print(f"\n{len(_fails)} FAILED: {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll tests passed.")
        sys.exit(0)
