"""Scan orchestrator for the upstream-sync security gate.

Calls all pure scanners (egress, deps, blobs, obfuscation) and four
external tools (gitleaks, semgrep, bandit, osv-scanner), aggregates their
results into a ScanResult, and serialises the audit-signals.json payload.

Public API
----------
ToolResult  - dataclass for a finished subprocess call (returncode, stdout).
ScanResult  - dataclass holding all findings, deterministic_pass flag, and
              the signals dict ready for JSON output.
run_tool(name, args, cwd) -> ToolResult
    Default tool_runner: fork a subprocess, return stdout as string.
run_scanners(merge_dir, files, added_files, allowlist_path, *, tool_runner)
    -> ScanResult
write_signals(result, path) -> None
EXTERNAL_TOOLS  - pinned version strings for each external scanner.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from autosync.blobs import binary_findings
from autosync.deps import dependency_findings
from autosync.diffutil import FileDiff
from autosync.egress import load_allowlist, new_egress_findings
from autosync.model import Finding, SEVERITIES
from autosync.obfuscation import obfuscation_findings

# ---------------------------------------------------------------------------
# Pinned external tool versions
# ---------------------------------------------------------------------------

EXTERNAL_TOOLS: dict[str, str] = {
    "gitleaks": "8.18.4",
    "semgrep": "1.84.1",
    "bandit": "1.7.10",
    "osv-scanner": "1.9.1",
}

# Timeout in seconds for each external scanner tool subprocess.
# Override with the SCAN_TOOL_TIMEOUT environment variable.
_TOOL_TIMEOUT = int(os.environ.get("SCAN_TOOL_TIMEOUT", "300"))

# Environment variables that must NOT reach scanner subprocesses.
# PYTHONPATH is stripped so that upstream code in `tools/` cannot shadow
# stdlib modules and run during `semgrep`/`bandit` import resolution.
# The credential keys are stripped for defence-in-depth: even if some other
# vector executes upstream code, it cannot read them from the environment.
_SCANNER_STRIP_ENV: frozenset[str] = frozenset({
    "PYTHONPATH",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
})

# Exit codes that mean "ran successfully, here are the findings" for each
# external tool. Any *other* non-zero exit code is treated as a tool error
# and fails closed (hard_tripwire=True, severity=critical).
_TOOL_FINDINGS_EXITCODES: dict[str, frozenset[int]] = {
    "gitleaks": frozenset({0, 1}),   # 0=clean, 1=leaks found (--exit-code 1)
    "semgrep": frozenset({0, 1}),    # 0=clean, 1=findings found (requires --error flag)
    "bandit": frozenset({0, 1}),     # 0=no issues, 1=issues found
    "osv-scanner": frozenset({0, 1}),  # 0=clean, 1=vulns found
}

# Tools whose JSON output must be parsed even on exit 0 (defence-in-depth).
# semgrep is included because --error makes exit 1 mean findings, but some
# result categories (e.g. nosemgrep-suppressed rules re-enabled by
# --disable-nosem) may not increment the exit code in all semgrep versions.
_TOOLS_PARSE_ON_EXIT_ZERO: frozenset[str] = frozenset({"semgrep"})


# ---------------------------------------------------------------------------
# ToolResult
# ---------------------------------------------------------------------------

@dataclass
class ToolResult:
    """The result of running one external scanner binary."""

    returncode: int
    """The exit code returned by the tool process."""

    stdout: str
    """Full standard output of the tool (UTF-8)."""


# ---------------------------------------------------------------------------
# ScanResult
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    """Aggregated output from all scanners for one upstream diff."""

    findings: list[Finding]
    """All findings surfaced, from both pure and external scanners."""

    deterministic_pass: bool
    """False iff any finding has hard_tripwire=True."""

    signals: dict
    """The audit-signals.json body, ready for json.dumps."""


# ---------------------------------------------------------------------------
# Default tool runner
# ---------------------------------------------------------------------------

def run_tool(name: str, args: list[str], cwd: Path) -> ToolResult:
    """Run an external binary and return its exit code and stdout.

    Parameters
    ----------
    name:
        Human-readable tool name (used only for error reporting).
    args:
        Full command as a list, e.g. ``["gitleaks", "detect", ...]``.
    cwd:
        Working directory to pass to the subprocess.

    Returns
    -------
    ToolResult
        The finished process's returncode and captured stdout.

    Notes
    -----
    stderr is not captured so that diagnostic output from the tool reaches
    the operator's terminal directly.  stdout is decoded as UTF-8 with
    ``errors="replace"`` to handle any mojibake in tool output.

    Credentials and PYTHONPATH are stripped from the subprocess environment
    (see ``_SCANNER_STRIP_ENV``) so that upstream code in ``tools/`` cannot
    shadow stdlib modules and run inside the scanner, and so that credentials
    are not reachable if some other vector executes upstream code during the
    scan.
    """
    clean_env = {k: v for k, v in os.environ.items() if k not in _SCANNER_STRIP_ENV}
    proc = subprocess.run(
        args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        env=clean_env,
        timeout=_TOOL_TIMEOUT,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace")
    return ToolResult(returncode=proc.returncode, stdout=stdout)


# ---------------------------------------------------------------------------
# External-tool finding parsers
# ---------------------------------------------------------------------------

def _parse_gitleaks(stdout: str, _cwd: Path) -> list[Finding]:
    """Map gitleaks JSON output to Finding objects.

    gitleaks returns a JSON array; each element has at minimum:
    ``{"RuleID": str, "Secret": str, "File": str, "Line": int, ...}``.
    Every hit is a critical hard_tripwire finding.
    """
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError:
        items = []
    if not isinstance(items, list):
        items = []

    findings: list[Finding] = []
    for item in items:
        path = item.get("File") or item.get("file") or "unknown"
        line = item.get("Line") or item.get("line")
        try:
            line = int(line) if line is not None else None
        except (TypeError, ValueError):
            line = None
        rule = item.get("RuleID") or item.get("ruleID") or item.get("rule_id") or "secret"
        secret = item.get("Secret") or item.get("secret") or ""
        detail = f"gitleaks: {rule} - secret detected"
        if secret:
            # Redact the actual secret in the detail for safety
            redacted = secret[:4] + "****" if len(secret) > 4 else "****"
            detail += f" (redacted: {redacted})"
        findings.append(Finding(
            scanner="gitleaks",
            severity="critical",
            path=path,
            line=line,
            detail=detail,
            hard_tripwire=True,
        ))
    return findings


def _semgrep_severity_to_tripwire(severity: str) -> tuple[str, bool]:
    """Map a semgrep severity string to (finding_severity, hard_tripwire).

    semgrep uses: ERROR, WARNING, INFO (and sometimes CRITICAL in newer rulesets).
    - ERROR/CRITICAL -> critical, hard_tripwire=True
    - WARNING        -> high, hard_tripwire=False
    - INFO/NOTE      -> info, hard_tripwire=False
    """
    sev_upper = severity.upper()
    if sev_upper in ("ERROR", "CRITICAL"):
        return "critical", True
    if sev_upper in ("WARNING", "WARN"):
        return "high", False
    return "info", False


def _parse_semgrep(stdout: str, _cwd: Path) -> list[Finding]:
    """Map semgrep JSON output to Finding objects.

    semgrep ``--json`` returns::

        {"results": [{"check_id": str, "path": str,
                      "start": {"line": int},
                      "extra": {"severity": str, "message": str}}]}
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        data = {}

    findings: list[Finding] = []
    for item in data.get("results", []):
        path = item.get("path") or "unknown"
        start = item.get("start") or {}
        line = start.get("line")
        try:
            line = int(line) if line is not None else None
        except (TypeError, ValueError):
            line = None
        extra = item.get("extra") or {}
        raw_sev = extra.get("severity") or "WARNING"
        message = extra.get("message") or item.get("check_id") or "semgrep finding"
        check_id = item.get("check_id") or "unknown-rule"

        sev, tripwire = _semgrep_severity_to_tripwire(raw_sev)
        findings.append(Finding(
            scanner="semgrep",
            severity=sev,
            path=path,
            line=line,
            detail=f"semgrep [{check_id}]: {message}",
            hard_tripwire=tripwire,
        ))
    return findings


def _bandit_is_tripwire(issue_severity: str, issue_confidence: str) -> bool:
    """Return True when a bandit issue should block the merge.

    Block when BOTH severity and confidence are HIGH, or when
    either is CRITICAL (bandit sometimes uses that label).
    """
    sev = issue_severity.upper()
    conf = issue_confidence.upper()
    if "CRITICAL" in (sev, conf):
        return True
    return sev == "HIGH" and conf == "HIGH"


def _bandit_severity(issue_severity: str) -> str:
    """Map bandit's issue_severity string to a SEVERITIES value."""
    mapping = {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
    }
    return mapping.get(issue_severity.upper(), "info")


def _parse_bandit(stdout: str, _cwd: Path) -> list[Finding]:
    """Map bandit JSON output to Finding objects.

    bandit ``-f json`` returns::

        {"results": [{"filename": str, "line_number": int,
                      "issue_severity": str, "issue_confidence": str,
                      "issue_text": str}]}
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        data = {}

    findings: list[Finding] = []
    for item in data.get("results", []):
        path = item.get("filename") or "unknown"
        line = item.get("line_number")
        try:
            line = int(line) if line is not None else None
        except (TypeError, ValueError):
            line = None
        issue_sev = item.get("issue_severity") or "LOW"
        issue_conf = item.get("issue_confidence") or "LOW"
        issue_text = item.get("issue_text") or "bandit finding"
        test_id = item.get("test_id") or ""

        sev = _bandit_severity(issue_sev)
        tripwire = _bandit_is_tripwire(issue_sev, issue_conf)
        label = f"[{test_id}] " if test_id else ""
        findings.append(Finding(
            scanner="bandit",
            severity=sev,
            path=path,
            line=line,
            detail=f"bandit {label}{issue_text} (severity={issue_sev}, confidence={issue_conf})",
            hard_tripwire=tripwire,
        ))
    return findings


def _osv_database_severity(vuln: dict) -> str:
    """Extract the database_specific severity label from an OSV vulnerability entry.

    Checks ``database_specific.severity`` first, then falls back to
    the highest CVSS score present in the ``severity`` list.
    """
    db_specific = vuln.get("database_specific") or {}
    db_sev = db_specific.get("severity") or ""
    if db_sev.upper() in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        return db_sev.upper()

    # Fall back to the highest severity level found in the severity array
    sev_list = vuln.get("severity") or []
    # Look for a CVSS rating inside the severity entries
    for entry in sev_list:
        score_str = entry.get("score") or ""
        # CVSS base rating is embedded in the vector as /... - try to find
        # a known qualifier. This is a best-effort heuristic.
        if "CVSS" in str(entry.get("type", "")):
            upper = score_str.upper()
            for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if label in upper:
                    return label
    return "UNKNOWN"


def _parse_osv_scanner(stdout: str, _cwd: Path) -> list[Finding]:
    """Map osv-scanner JSON output to Finding objects.

    osv-scanner ``--json`` returns::

        {"results": [{"source": {"path": str},
                      "packages": [{"package": {"name": str, "version": str},
                                    "vulnerabilities": [{...}]}]}]}

    CRITICAL or HIGH CVSS severity -> hard_tripwire=True.
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        data = {}

    findings: list[Finding] = []
    for result in data.get("results", []):
        source = result.get("source") or {}
        source_path = source.get("path") or "unknown"
        for pkg_entry in result.get("packages", []):
            pkg = pkg_entry.get("package") or {}
            pkg_name = pkg.get("name") or "unknown"
            pkg_version = pkg.get("version") or "unknown"
            for vuln in pkg_entry.get("vulnerabilities", []):
                vuln_id = vuln.get("id") or "unknown"
                db_sev = _osv_database_severity(vuln)
                tripwire = db_sev in ("CRITICAL", "HIGH")
                sev = "critical" if db_sev == "CRITICAL" else (
                    "high" if db_sev in ("HIGH",) else
                    "medium" if db_sev in ("MODERATE", "MEDIUM") else
                    "low"
                )
                findings.append(Finding(
                    scanner="osv-scanner",
                    severity=sev,
                    path=source_path,
                    line=None,
                    detail=(
                        f"osv-scanner: {vuln_id} in {pkg_name}@{pkg_version} "
                        f"(CVSS severity: {db_sev})"
                    ),
                    hard_tripwire=tripwire,
                ))
    return findings


# ---------------------------------------------------------------------------
# External tool call dispatch
# ---------------------------------------------------------------------------

_EXTERNAL_TOOL_SPECS: list[tuple[str, list[str], Callable]] = [
    # (tool_name, args_template_with_placeholder, parser_fn)
    # merge_dir is substituted as a string where "MERGE_DIR" appears
    (
        "gitleaks",
        ["gitleaks", "detect", "--no-git", "--source", "MERGE_DIR",
         "--config", "GITLEAKS_CONFIG",
         # --report-path is required in gitleaks v8 to write JSON to stdout;
         # without it the report is silently dropped and stdout is always empty.
         "--report-format", "json", "--report-path", "/dev/stdout", "--exit-code", "1"],
        _parse_gitleaks,
    ),
    (
        "semgrep",
        ["semgrep",
         "--config", "p/security-audit",
         "--config", "p/secrets",
         "--config", "p/python",
         "--config", "p/javascript",
         # Disable inline # nosemgrep suppressions so upstream code cannot silence findings
         "--disable-nosem",
         # Exit 1 when findings are present, so _TOOL_FINDINGS_EXITCODES(semgrep)={0,1} is correct.
         # Without this flag semgrep always exits 0 and every finding is silently dropped.
         "--error",
         "--json", "MERGE_DIR"],
        _parse_semgrep,
    ),
    (
        "bandit",
        ["bandit", "-r", "MERGE_DIR", "-f", "json"],
        _parse_bandit,
    ),
    (
        "osv-scanner",
        ["osv-scanner", "--json", "MERGE_DIR"],
        _parse_osv_scanner,
    ),
]


def _run_one_external_tool(
    tool_name: str,
    args_template: list[str],
    parser_fn: Callable[[str, Path], list[Finding]],
    merge_dir: Path,
    tool_runner: Callable[[str, list[str], Path], ToolResult],
    gitleaks_config: str = "",
) -> list[Finding]:
    """Run one external tool and return its findings.

    If the tool raises, times out, or returns an unexpected non-zero exit
    code, return a single critical hard_tripwire Finding (fail closed).
    """
    args = [
        a.replace("MERGE_DIR", str(merge_dir)).replace("GITLEAKS_CONFIG", gitleaks_config)
        for a in args_template
    ]
    ok_codes = _TOOL_FINDINGS_EXITCODES.get(tool_name, frozenset({0, 1}))

    try:
        result = tool_runner(tool_name, args, merge_dir)
    except Exception as exc:
        return [Finding(
            scanner=tool_name,
            severity="critical",
            path="",
            line=None,
            detail=(
                f"Tool error: {tool_name} raised {type(exc).__name__}: {exc}; "
                "merge blocked (fail closed)"
            ),
            hard_tripwire=True,
        )]

    if result.returncode not in ok_codes:
        return [Finding(
            scanner=tool_name,
            severity="critical",
            path="",
            line=None,
            detail=(
                f"Tool error: {tool_name} exited with code {result.returncode} "
                f"(expected one of {sorted(ok_codes)}); merge blocked (fail closed)"
            ),
            hard_tripwire=True,
        )]

    # returncode is in ok_codes - safe to parse
    if result.returncode == 0:
        if tool_name in _TOOLS_PARSE_ON_EXIT_ZERO:
            # Defence-in-depth: parse JSON even on exit 0 so findings are never
            # silently dropped if the exit-code contract changes across versions.
            return parser_fn(result.stdout, merge_dir) if result.stdout.strip() else []
        # 0 always means clean (no findings) for all other tools
        return []

    # Non-zero ok_code means "findings found"; empty stdout here means the
    # tool reported an issue but produced no parseable output - treat as a
    # tool error rather than "no findings" so the gate fails closed.
    if not result.stdout.strip():
        return [Finding(
            scanner=tool_name,
            severity="critical",
            path="",
            line=None,
            detail=(
                f"Tool error: {tool_name} exited with code {result.returncode} "
                "but produced no output; this would suppress real findings - "
                "merge blocked (fail closed)"
            ),
            hard_tripwire=True,
        )]

    return parser_fn(result.stdout, merge_dir)


# ---------------------------------------------------------------------------
# Signals builder
# ---------------------------------------------------------------------------

def _build_signals(findings: list[Finding]) -> dict:
    """Construct the audit-signals.json body from a list of Finding objects."""
    counts: dict[str, int] = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    any_tripwire = any(f.hard_tripwire for f in findings)

    return {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "counts_by_severity": counts,
        "hard_tripwire": any_tripwire,
        "findings": [
            {
                "scanner": f.scanner,
                "severity": f.severity,
                "path": f.path,
                "line": f.line,
                "detail": f.detail,
                "hard_tripwire": f.hard_tripwire,
            }
            for f in findings
        ],
    }


def _rel_path(path: str, base: Path) -> str:
    """Return *path* relative to *base*; return *path* as-is if not under *base*.

    External tools are run with cwd equal to merge_dir (an absolute path), so
    they report absolute paths in their output.  changed_paths holds repo-
    relative names from ``git diff --name-only``.  This helper normalises the
    absolute path so the two sets can be compared.
    """
    try:
        return str(Path(path).relative_to(base))
    except ValueError:
        return path


# ---------------------------------------------------------------------------
# Main entry points
# ---------------------------------------------------------------------------

def run_scanners(
    merge_dir: Path,
    files: list[FileDiff],
    added_files: list[tuple[str, bytes]],
    allowlist_path: Path,
    *,
    tool_runner: Callable[[str, list[str], Path], ToolResult] = run_tool,
    gitleaks_config_dir: Path | None = None,
    changed_paths: frozenset[str] | None = None,
) -> ScanResult:
    """Run all pure and external scanners and return aggregated results.

    Parameters
    ----------
    merge_dir:
        Path to a directory containing the merged/extracted upstream files.
        External tools are pointed at this directory.
    files:
        A list of FileDiff objects produced by parse_unified_diff.  Used by
        the pure scanners (egress, deps, obfuscation).
    added_files:
        A list of (path, first_bytes) tuples for newly-added files.  Used
        by the blobs scanner.
    allowlist_path:
        Path to the egress host allowlist file.
    tool_runner:
        Injectable callable with signature
        ``(name: str, args: list[str], cwd: Path) -> ToolResult``.
        Defaults to the real subprocess-based ``run_tool``.
    gitleaks_config_dir:
        Directory that contains the gate-owned ``.gitleaks.toml`` config.
        Defaults to the directory of this file (the ``tools/autosync/`` folder),
        which keeps upstream from supplying a permissive config in the repo root.
    changed_paths:
        When provided, external-tool findings are filtered to only those whose
        path appears in this set. Tool-error findings (empty path) always pass
        through. This prevents pre-existing issues in the fork from blocking
        every sync - only findings in files the upstream diff actually changed
        are treated as hard tripwires.

    Returns
    -------
    ScanResult
        All findings, deterministic_pass flag, and the signals dict.
    """
    if gitleaks_config_dir is None:
        gitleaks_config_dir = Path(__file__).parent

    gitleaks_config = str(gitleaks_config_dir / ".gitleaks.toml")

    all_findings: list[Finding] = []

    # --- Pure scanners (deterministic, no subprocess) ---
    allowlist = load_allowlist(allowlist_path)
    all_findings.extend(new_egress_findings(files, allowlist))
    all_findings.extend(dependency_findings(files))
    all_findings.extend(binary_findings(added_files))
    all_findings.extend(obfuscation_findings(files))

    # --- External tools ---
    for tool_name, args_template, parser_fn in _EXTERNAL_TOOL_SPECS:
        tool_findings = _run_one_external_tool(
            tool_name, args_template, parser_fn, merge_dir, tool_runner,
            gitleaks_config=gitleaks_config,
        )
        # Scope to changed paths: skip findings in files that upstream did not
        # touch so pre-existing fork issues do not block every sync.
        # External tools are run with cwd=merge_dir (an absolute path), so they
        # report absolute paths (e.g. /home/runner/work/.../server/x.py).
        # changed_paths holds repo-relative names from `git diff --name-only`
        # (e.g. server/x.py).  Normalise before comparing.
        if changed_paths is not None:
            tool_findings = [
                f for f in tool_findings
                if not f.path or _rel_path(f.path, merge_dir) in changed_paths
            ]
        all_findings.extend(tool_findings)

    deterministic_pass = not any(f.hard_tripwire for f in all_findings)
    signals = _build_signals(all_findings)

    return ScanResult(
        findings=all_findings,
        deterministic_pass=deterministic_pass,
        signals=signals,
    )


def write_signals(result: ScanResult, path: Path) -> None:
    """Write the audit-signals.json body to *path* as indented JSON.

    Parameters
    ----------
    result:
        The ScanResult whose ``signals`` dict is serialised.
    path:
        Destination file path; parent directories must already exist.
    """
    path.write_text(
        json.dumps(result.signals, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
