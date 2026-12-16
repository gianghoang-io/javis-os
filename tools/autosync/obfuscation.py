"""Obfuscation heuristics scanner for the upstream-sync security gate.

obfuscation_findings(files) -> list[Finding]
PRIVILEGED_SCRIPT_GLOBS: tuple[str, ...]

Flags two classes of suspicious patterns in diff added lines:

1. MEDIUM / non-tripwire (AI adjudicates):
   - eval(   - dynamic code execution
   - exec(   - dynamic code execution
   - atob(   - base64 decode (JavaScript)
   - fromCharCode - char-code obfuscation
   - Long base64 blob: 100+ continuous base64 characters

2. HIGH / hard_tripwire (always blocks):
   - curl ... | bash  patterns added INSIDE a privileged script
   - irm  ... | iex   patterns added INSIDE a privileged script
   The same patterns in a Markdown file (.md) are ordinary documentation
   and are NOT treated as tripwires (they produce a medium non-tripwire
   finding if at all, but the current implementation skips them entirely
   to avoid false positives in docs).
"""
from __future__ import annotations

import fnmatch
import re

from autosync.diffutil import FileDiff
from autosync.model import Finding

# ---------------------------------------------------------------------------
# Privileged script globs
# Any file whose path matches one of these globs (basename match) is considered
# a privileged script: install, update, watchdog, autostart, service, entrypoint.
# ---------------------------------------------------------------------------

PRIVILEGED_SCRIPT_GLOBS: tuple[str, ...] = (
    "install*.sh",
    "update*.sh",
    "watchdog*.sh",
    "watchdog*.py",
    "autostart*.sh",
    "*.service",
    "entrypoint*.sh",
    "bootstrap*.sh",
    "setup*.sh",
)

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Matches eval(, exec(, atob(, fromCharCode anywhere in a line.
_EVAL_EXEC = re.compile(r"\beval\(|\bexec\(|\batob\(|\bfromCharCode")

# Matches a continuous run of base64 characters (A-Za-z0-9+/=) of 100 or more.
_LONG_BASE64 = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")

# Matches curl ... | bash  (any flags between curl and |)
_CURL_PIPE_BASH = re.compile(r"\bcurl\b.{0,200}\|\s*bash\b", re.DOTALL)

# Matches irm ... | iex  (PowerShell download-and-execute)
_IRM_PIPE_IEX = re.compile(r"\birm\b.{0,200}\|\s*iex\b", re.DOTALL)


def _is_privileged_script(path: str) -> bool:
    """Return True if the file's basename matches any PRIVILEGED_SCRIPT_GLOBS."""
    # We match against the full path AND the basename to cover paths like
    # scripts/install.sh as well as bare install.sh.
    import os
    basename = os.path.basename(path)
    for glob in PRIVILEGED_SCRIPT_GLOBS:
        if fnmatch.fnmatch(basename, glob) or fnmatch.fnmatch(path, glob):
            return True
    return False


def _is_markdown(path: str) -> bool:
    """Return True for Markdown files (should not be treated as executable)."""
    return path.lower().endswith(".md")


def obfuscation_findings(files: list[FileDiff]) -> list[Finding]:
    """Scan added lines for obfuscation patterns.

    Parameters
    ----------
    files:
        A list of FileDiff objects (from diffutil.parse_unified_diff).

    Returns
    -------
    list[Finding]
        Findings for every suspicious added line.
    """
    findings: list[Finding] = []
    privileged = _is_privileged_script

    for fd in files:
        is_md = _is_markdown(fd.path)
        is_priv = privileged(fd.path)

        for line_no, line in enumerate(fd.added_lines, start=1):

            # --- curl|bash / irm|iex tripwire ---
            # Only a tripwire inside a privileged script.
            # In Markdown, these are documentation - skip entirely.
            if _CURL_PIPE_BASH.search(line) or _IRM_PIPE_IEX.search(line):
                if not is_md:
                    findings.append(Finding(
                        scanner="obfuscation",
                        severity="high",
                        path=fd.path,
                        line=line_no,
                        detail=(
                            f"Pipe-to-shell pattern (curl|bash or irm|iex) in "
                            f"{'privileged script' if is_priv else 'script'}: "
                            f"{line.strip()!r}"
                        ),
                        hard_tripwire=is_priv,
                    ))
                # Skip the remaining pattern checks for this line to avoid
                # double-reporting.
                continue

            # --- eval/exec/atob/fromCharCode ---
            if _EVAL_EXEC.search(line):
                findings.append(Finding(
                    scanner="obfuscation",
                    severity="medium",
                    path=fd.path,
                    line=line_no,
                    detail=f"Dynamic code execution pattern in added line: {line.strip()!r}",
                    hard_tripwire=False,
                ))
                continue

            # --- Long base64 blob ---
            m = _LONG_BASE64.search(line)
            if m:
                blob = m.group(0)
                findings.append(Finding(
                    scanner="obfuscation",
                    severity="medium",
                    path=fd.path,
                    line=line_no,
                    detail=(
                        f"Long base64 blob ({len(blob)} chars) in added line of "
                        f"{fd.path}: {blob[:40]!r}..."
                    ),
                    hard_tripwire=False,
                ))

    return findings
