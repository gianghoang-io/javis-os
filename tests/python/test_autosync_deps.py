"""Tests for the autosync dependency-change scanner.

    python tests/run.py test_autosync_deps -v

These tests cover:
- Standard PyPI/registry deps produce a low/info Finding with hard_tripwire=False
- Non-registry pip sources (git+, URLs, .whl, .tar.gz, --index-url) produce hard_tripwire=True
- npm/package.json git/URL/tarball dep values produce hard_tripwire=True
- Added lines in non-manifest files produce no findings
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
# Test 1: a standard PyPI dep gives one low/info Finding, hard_tripwire=False
# ---------------------------------------------------------------------------

def test_added_pypi_dep_is_info_not_tripwire():
    from autosync.diffutil import FileDiff
    from autosync.deps import dependency_findings
    from autosync.model import Finding, SEVERITIES

    fd = FileDiff(
        path="requirements.txt",
        is_new=False,
        added_lines=["foo==1.2.3"],
    )
    findings = dependency_findings([fd])

    check("standard pypi dep produces at least one finding",
          len(findings) >= 1, f"got {findings}")
    if findings:
        f = findings[0]
        check("finding is a Finding instance", isinstance(f, Finding))
        check("finding hard_tripwire is False", not f.hard_tripwire,
              f"got {f.hard_tripwire}")
        check("finding severity is info or low",
              f.severity in ("info", "low"),
              f"got {f.severity!r}")
        check("finding detail mentions the package",
              "foo" in f.detail, f"got {f.detail!r}")


# ---------------------------------------------------------------------------
# Test 2: non-registry pip sources set hard_tripwire=True
# ---------------------------------------------------------------------------

def test_non_registry_source_is_hard_tripwire():
    from autosync.diffutil import FileDiff
    from autosync.deps import dependency_findings

    non_registry_lines = [
        "git+https://github.com/example/mypkg.git@v1.0.0",
        "https://example.com/mypkg-1.0.whl",
        "https://example.com/mypkg-1.0.tar.gz",
        "--index-url https://my.private.index/simple/",
        "--extra-index-url https://another.private.index/simple/",
    ]

    for line in non_registry_lines:
        fd = FileDiff(
            path="requirements.txt",
            is_new=False,
            added_lines=[line],
        )
        findings = dependency_findings([fd])
        check(f"non-registry line produces at least one finding: {line[:40]!r}",
              len(findings) >= 1, f"got {findings}")
        if findings:
            check(f"hard_tripwire=True for: {line[:40]!r}",
                  findings[0].hard_tripwire,
                  f"got {findings[0].hard_tripwire}")

    # Also test a .whl direct URL without .whl extension flag - covered above.
    # Test a bare .whl filename (local path style) with no URL prefix
    fd_whl = FileDiff(
        path="requirements.txt",
        is_new=False,
        added_lines=["./dist/mypkg-1.0.0-py3-none-any.whl"],
    )
    findings_whl = dependency_findings([fd_whl])
    check("local .whl path is hard_tripwire=True",
          len(findings_whl) >= 1 and findings_whl[0].hard_tripwire,
          f"got {findings_whl}")


# ---------------------------------------------------------------------------
# Test 3: npm/package.json git/URL/tarball dep values are hard_tripwire=True
# ---------------------------------------------------------------------------

def test_npm_git_or_url_dep_is_hard_tripwire():
    from autosync.diffutil import FileDiff
    from autosync.deps import dependency_findings

    # Lines as they appear in a package.json diff (stripped of leading '+')
    git_dep_lines = [
        '    "my-pkg": "git+https://github.com/example/mypkg.git"',
        '    "other-pkg": "git://github.com/example/other.git"',
        '    "tarball-pkg": "https://example.com/pkg-1.0.0.tgz"',
    ]

    for line in git_dep_lines:
        fd = FileDiff(
            path="package.json",
            is_new=False,
            added_lines=[line],
        )
        findings = dependency_findings([fd])
        check(f"npm git/url dep produces finding: {line.strip()[:50]!r}",
              len(findings) >= 1, f"got {findings}")
        if findings:
            check(f"npm git/url dep is hard_tripwire=True: {line.strip()[:50]!r}",
                  findings[0].hard_tripwire,
                  f"got {findings[0].hard_tripwire}")

    # A nested package.json (sub-package) must also be scanned
    fd_nested = FileDiff(
        path="client/package.json",
        is_new=False,
        added_lines=['    "evil-pkg": "git+https://github.com/evil/pkg.git"'],
    )
    findings_nested = dependency_findings([fd_nested])
    check("nested package.json is scanned",
          len(findings_nested) >= 1 and findings_nested[0].hard_tripwire,
          f"got {findings_nested}")

    # A standard semver npm dep should NOT be hard_tripwire
    fd_semver = FileDiff(
        path="package.json",
        is_new=False,
        added_lines=['    "lodash": "^4.17.21"'],
    )
    findings_semver = dependency_findings([fd_semver])
    check("npm semver dep produces at least one finding",
          len(findings_semver) >= 1, f"got {findings_semver}")
    if findings_semver:
        check("npm semver dep is NOT hard_tripwire",
              not findings_semver[0].hard_tripwire,
              f"got {findings_semver[0].hard_tripwire}")


# ---------------------------------------------------------------------------
# Test 4: added lines in non-manifest files produce nothing
# ---------------------------------------------------------------------------

def test_manifest_paths_only():
    from autosync.diffutil import FileDiff
    from autosync.deps import dependency_findings

    non_manifest_files = [
        FileDiff(
            path="server/main.py",
            is_new=False,
            added_lines=["foo==1.2.3", "git+https://evil.com/pkg"],
        ),
        FileDiff(
            path="README.md",
            is_new=False,
            added_lines=["foo==1.2.3"],
        ),
        FileDiff(
            path="docker-compose.yml",
            is_new=False,
            added_lines=["  - foo==1.2.3"],
        ),
        FileDiff(
            path="some/random/file.txt",
            is_new=False,
            added_lines=["git+https://evil.com/pkg"],
        ),
        FileDiff(
            path="Javis/pyproject.toml",  # not cli/pyproject.toml
            is_new=False,
            added_lines=['"git+https://evil.com/pkg"'],
        ),
    ]

    findings = dependency_findings(non_manifest_files)
    check("non-manifest files produce no findings",
          len(findings) == 0,
          f"got {[f.path + ': ' + f.detail for f in findings]}")

    # Verify that actual manifest paths DO produce findings
    manifest_files = [
        FileDiff(path="requirements.txt", is_new=False, added_lines=["foo==1.2.3"]),
        FileDiff(path="requirements-dev.txt", is_new=False, added_lines=["bar>=2.0"]),
        FileDiff(path="cli/pyproject.toml", is_new=False,
                 added_lines=['    "baz>=1.0",', 'name = "myapp"']),
        FileDiff(path="package.json", is_new=False,
                 added_lines=['    "lodash": "^4.17.21"']),
        FileDiff(path="subdir/package.json", is_new=False,
                 added_lines=['    "react": "^18.0.0"']),
    ]

    findings2 = dependency_findings(manifest_files)
    check("manifest files produce at least one finding each (or combined)",
          len(findings2) >= 1, f"got {findings2}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_added_pypi_dep_is_info_not_tripwire()
    test_non_registry_source_is_hard_tripwire()
    test_npm_git_or_url_dep_is_hard_tripwire()
    test_manifest_paths_only()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
