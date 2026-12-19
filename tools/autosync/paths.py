"""Path classifier for the upstream-sync security gate.

Provides two glob tuples and a classifier function that labels each changed
path as either "gate-own" (the gate's own audit code) or "high-privilege"
(install scripts, Dockerfiles, CI workflows, etc.).

Security property: any PR that modifies a gate-own path MUST be hard-blocked
regardless of the audit result. The decision layer (Task 8) enforces this by
inspecting PathClasses.gate_own after every classification.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Glob sets
# ---------------------------------------------------------------------------

GATE_OWN_GLOBS: tuple[str, ...] = (
    # Everything inside the gate's own tooling directory
    "tools/autosync",
    "tools/autosync/*",
    "tools/autosync/**",
    # The security-audit report the gate produces
    "SECURITY-AUDIT.md",
    # The sync workflow that drives the gate
    ".github/workflows/sync-upstream.yml",
    # The egress allowlist the gate enforces
    "tools/autosync/egress-allowlist.txt",
    # The PR review gate: a sync PR that edits these could bypass review entirely
    ".github/workflows/review.yml",
    "REVIEW.md",
    "tools/review_pr.py",
    # Scanner ignore/config files: upstream must not add these to suppress findings
    # (.gitleaksignore is read from --source regardless of --config)
    ".gitleaksignore",
    ".semgrepignore",
    ".bandit",
    "bandit.yaml",
    "bandit.yml",
    # The merge-driver config: upstream must not change which files get auto-resolved
    ".gitattributes",
)

HIGH_PRIV_GLOBS: tuple[str, ...] = (
    # Install / update / watchdog scripts at any depth
    "install*.sh",
    "*/install*.sh",
    "update*.sh",
    "*/update*.sh",
    "watchdog*",
    "*/watchdog*",
    # Container definitions
    "Dockerfile",
    "*/Dockerfile",
    "Dockerfile.*",
    "*/Dockerfile.*",
    # Docker-compose variants
    "docker-compose*.yml",
    "*/docker-compose*.yml",
    # ALL GitHub Actions workflows
    ".github/workflows/*",
    # Packaging directory (triggers desktop-installers.yml on upstream)
    "packaging",
    "packaging/*",
    "packaging/**",
    # Executable scripts in bin/
    "bin/*.sh",
    # Translation check script (executed by translations.yml on upstream)
    "tools/check_translations.py",
)


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class PathClasses:
    """Classification result for a list of changed paths."""

    gate_own: list[str] = field(default_factory=list)
    """Paths that modify the gate's own audit code or workflow."""

    high_priv: list[str] = field(default_factory=list)
    """Paths that touch high-privilege surfaces (scripts, containers, CI)."""


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

def _matches_any(path: str, globs: tuple[str, ...]) -> bool:
    """Return True if *path* matches at least one glob in *globs*.

    Uses fnmatch for shell-style matching. The comparison is performed against
    both the full path and the basename to handle top-level files correctly.
    """
    name = path.split("/")[-1]  # basename
    for pattern in globs:
        if fnmatch.fnmatch(path, pattern):
            return True
        # Also match against basename so e.g. "Dockerfile" matches a top-level file
        if "/" not in pattern and fnmatch.fnmatch(name, pattern):
            return True
    return False


def classify_paths(changed: list[str]) -> PathClasses:
    """Classify each path in *changed* as gate-own or high-privilege (or neither).

    Args:
        changed: List of file paths relative to the repo root.

    Returns:
        A PathClasses instance. A path can appear in both lists when it
        matches globs from each set (e.g. a workflow file that is also
        part of the gate's own code).
    """
    result = PathClasses()
    for path in changed:
        if _matches_any(path, GATE_OWN_GLOBS):
            result.gate_own.append(path)
        if _matches_any(path, HIGH_PRIV_GLOBS):
            result.high_priv.append(path)
    return result
