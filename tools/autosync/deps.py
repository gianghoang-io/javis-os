"""Dependency-change scanner for the upstream-sync security gate.

Inspects added lines in package manifest files and emits a Finding for
every new dependency entry. Non-registry sources (git refs, direct URLs,
alternate index directives, wheel/tarball paths) are flagged as
hard_tripwire=True to block the merge without AI adjudication.

Manifest paths inspected:
- requirements*.txt
- cli/pyproject.toml
- **/package.json  (any depth)
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import PurePosixPath

from autosync.diffutil import FileDiff
from autosync.model import Finding

_SCANNER = "deps"


# ---------------------------------------------------------------------------
# Manifest path detection
# ---------------------------------------------------------------------------

def _is_manifest(path: str) -> bool:
    """Return True when this file path is a manifest we must inspect."""
    name = PurePosixPath(path).name
    if fnmatch.fnmatch(name, "requirements*.txt"):
        return True
    if path == "cli/pyproject.toml":
        return True
    if name == "package.json":
        return True
    return False


def _is_package_json(path: str) -> bool:
    return PurePosixPath(path).name == "package.json"


# ---------------------------------------------------------------------------
# Non-registry pattern detection for pip/requirements style
# ---------------------------------------------------------------------------

# Matches git+ scheme (VCS references)
_RE_GIT_PLUS = re.compile(r"^git\+", re.IGNORECASE)

# Matches direct HTTP/HTTPS URL (direct URL references)
_RE_DIRECT_URL = re.compile(r"^https?://", re.IGNORECASE)

# Matches local or URL paths ending with a wheel archive
_RE_WHEEL = re.compile(r"\.whl\b", re.IGNORECASE)

# Matches tarball archive suffixes
_RE_TARBALL = re.compile(r"\.(tar\.gz|tgz)\b", re.IGNORECASE)

# Matches alternate index directives
_RE_INDEX = re.compile(r"^--(?:extra-)?index-url\b", re.IGNORECASE)


def _pip_is_non_registry(dep: str) -> bool:
    """Return True if the dep string points to a non-registry source."""
    s = dep.strip()
    return bool(
        _RE_INDEX.match(s)
        or _RE_GIT_PLUS.match(s)
        or _RE_DIRECT_URL.match(s)
        or _RE_WHEEL.search(s)
        or _RE_TARBALL.search(s)
    )


def _pip_looks_like_dep(line: str) -> bool:
    """Return True when this requirements/toml line contains a dep value."""
    s = line.strip()
    if not s or s.startswith("#"):
        return False
    # Index directives are always dep-related
    if _RE_INDEX.match(s):
        return True
    # In requirements.txt each non-comment, non-empty line is a dep spec.
    # In pyproject.toml we extract quoted string contents (see caller).
    return True


# ---------------------------------------------------------------------------
# Non-registry pattern detection for npm/package.json
# ---------------------------------------------------------------------------

# npm supports these non-registry value forms:
#   git+https://...   git+ssh://...   git://...
#   github:user/repo  gitlab:user/repo  bitbucket:user/repo
#   file:../local     (not semver - block it)
#   https?://.../*.tgz  (tarball URL)
_RE_NPM_NON_REGISTRY = re.compile(
    r"^(?:"
    r"git[+:]|"              # git+https://, git+ssh://, git:
    r"git://|"               # git://
    r"github:|"              # github:user/repo
    r"gitlab:|"              # gitlab:user/repo
    r"bitbucket:|"           # bitbucket:user/repo
    r"file:|"                # file:../local
    r"https?://.*\.(?:tgz|tar\.gz)|"   # tarball URL
    r"https?://.*\.whl"      # wheel URL
    r")",
    re.IGNORECASE,
)


def _npm_is_non_registry(value: str) -> bool:
    """Return True when this npm dependency value is a non-registry source."""
    return bool(_RE_NPM_NON_REGISTRY.match(value.strip()))


# Pattern to find "key": "value" in a package.json added line
_RE_NPM_DEP_LINE = re.compile(r'^\s*"([^"]+)"\s*:\s*"([^"]+)"')


# ---------------------------------------------------------------------------
# Scanners per manifest type
# ---------------------------------------------------------------------------

def _scan_requirements_lines(path: str, added_lines: list[str]) -> list[Finding]:
    """Emit one Finding per non-trivial added line in a requirements-style file."""
    findings: list[Finding] = []
    for i, raw_line in enumerate(added_lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        tripwire = _pip_is_non_registry(line)
        severity = "high" if tripwire else "low"
        detail = f"new dependency added: {line!r}"
        if tripwire:
            detail += " (non-registry source)"

        findings.append(Finding(
            scanner=_SCANNER,
            severity=severity,
            path=path,
            line=i,
            detail=detail,
            hard_tripwire=tripwire,
        ))
    return findings


def _extract_toml_dep_value(line: str) -> str | None:
    """Extract a PEP-508 dep string from a pyproject.toml added line.

    Returns the unquoted dep value if the line looks like a quoted dep entry
    inside a TOML array (e.g. '    "requests>=2.0",'), or the bare value for
    inline dep strings. Returns None for structural lines like section headers
    or key=value pairs that do not carry a dep string.
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return None

    # Quoted string value: strip surrounding quotes and trailing comma/whitespace
    if s.startswith('"') or s.startswith("'"):
        inner = s.strip("\"'").rstrip(",").strip()
        return inner if inner else None

    # Index directives like --index-url (plain, no quoting needed)
    if _RE_INDEX.match(s):
        return s

    # Bare dep in a TOML inline value is unusual but handle it
    # (e.g. a dependencies.foo = "git+https://..." line) - extract the RHS
    if "=" in s:
        # Only parse if the RHS looks like a dep string
        _, _, rhs = s.partition("=")
        rhs_clean = rhs.strip().strip('"\'').rstrip(",").strip()
        if rhs_clean and (
            _pip_is_non_registry(rhs_clean)
            or any(op in rhs_clean for op in (">=", "<=", "==", "!=", "~=", ">", "<"))
        ):
            return rhs_clean

    return None


def _scan_pyproject_toml_lines(path: str, added_lines: list[str]) -> list[Finding]:
    """Emit Findings for dep entries added in a pyproject.toml file."""
    findings: list[Finding] = []
    for i, raw_line in enumerate(added_lines, 1):
        dep = _extract_toml_dep_value(raw_line)
        if dep is None:
            continue

        tripwire = _pip_is_non_registry(dep)
        severity = "high" if tripwire else "low"
        detail = f"new dependency added: {dep!r}"
        if tripwire:
            detail += " (non-registry source)"

        findings.append(Finding(
            scanner=_SCANNER,
            severity=severity,
            path=path,
            line=i,
            detail=detail,
            hard_tripwire=tripwire,
        ))
    return findings


def _scan_package_json_lines(path: str, added_lines: list[str]) -> list[Finding]:
    """Emit Findings for dep entries added in a package.json diff."""
    findings: list[Finding] = []
    for i, raw_line in enumerate(added_lines, 1):
        m = _RE_NPM_DEP_LINE.match(raw_line)
        if not m:
            continue

        pkg_name = m.group(1)
        pkg_value = m.group(2)

        tripwire = _npm_is_non_registry(pkg_value)
        severity = "high" if tripwire else "low"
        detail = f"new npm dependency: {pkg_name!r} -> {pkg_value!r}"
        if tripwire:
            detail += " (non-registry source)"

        findings.append(Finding(
            scanner=_SCANNER,
            severity=severity,
            path=path,
            line=i,
            detail=detail,
            hard_tripwire=tripwire,
        ))
    return findings


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def dependency_findings(files: list[FileDiff]) -> list[Finding]:
    """Return one Finding per new dependency entry found in manifest files.

    Non-manifest files are silently skipped. Non-registry sources in
    manifest files always set hard_tripwire=True to block the merge.
    """
    results: list[Finding] = []

    for fd in files:
        if not _is_manifest(fd.path):
            continue

        path = fd.path
        name = PurePosixPath(path).name

        if name == "package.json":
            results.extend(_scan_package_json_lines(path, fd.added_lines))
        elif path == "cli/pyproject.toml":
            results.extend(_scan_pyproject_toml_lines(path, fd.added_lines))
        else:
            # requirements*.txt
            results.extend(_scan_requirements_lines(path, fd.added_lines))

    return results
