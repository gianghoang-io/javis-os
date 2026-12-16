"""Egress-host scanner for the upstream-sync security gate.

Public API
----------
load_allowlist(path: Path) -> set[str]
    Read one host / glob per line from an allowlist file.

extract_hosts(lines: Iterable[str]) -> set[str]
    Pull every hostname that appears in a list of source lines.

new_egress_findings(files: list[FileDiff], allowlist: set[str]) -> list[Finding]
    For each added line in each FileDiff, flag hosts not covered by the
    allowlist.  Returns non-tripwire 'high' Findings (AI adjudicates).

Design notes
------------
- extract_hosts handles BOTH full URLs (https://host/path) and bare-host
  patterns (host: hostname, ENV=hostname, etc.).
- Private/loopback IPs and placeholder globs (.example, .test,
  example.invalid) are NEVER flagged, even if absent from the allowlist.
- Glob matching: '*.foo.com' in the allowlist covers 'api.foo.com' but not
  'a.b.foo.com' (single label wildcard).
- All host comparisons are case-insensitive (lowercased before comparison).
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterable

from autosync.diffutil import FileDiff
from autosync.model import Finding

# ---------------------------------------------------------------------------
# Regex to extract hostnames from both URLs and bare-host patterns.
#
# Strategy: try the URL form first (scheme://host[/...]), then fall back to
# looking for a valid hostname that appears after common assignment/YAML
# separators or as a standalone value on the line.
# ---------------------------------------------------------------------------

# Full URL: captures the host (and optional port) from scheme://host[:port]/
_URL_RE = re.compile(
    r"https?://([a-zA-Z0-9*._-]+(?::[0-9]+)?)",
    re.IGNORECASE,
)

# Bare hostname after separators: '= ', ': ', '=', etc.  Accepts labels with
# hyphens and dots; must start with a letter or digit; optionally has a port.
_BARE_HOST_RE = re.compile(
    r"(?:^|[\s=:\"',(])"       # preceded by start, whitespace, or punctuation
    r"([a-zA-Z0-9*][a-zA-Z0-9*._-]{2,})"  # the hostname itself (>= 3 chars)
    r"(?::[0-9]+)?(?:$|[/\s\"',)])",       # optional port, then end/delim
)

# Placeholder / test domain suffixes - never flag these regardless of allowlist.
_PLACEHOLDER_SUFFIXES = (".example", ".test", ".invalid")
_PLACEHOLDER_EXACT = {"example.invalid", "localhost", "0.0.0.0"}

# Loopback / link-local IPs - never flag.
_LOOPBACK_PREFIXES = ("127.", "169.254.")
_LOOPBACK_EXACT = {"::1", "0.0.0.0"}


def load_allowlist(path: Path) -> set[str]:
    """Return the set of allowed hosts/globs from *path*.

    Lines starting with '#' and blank lines are ignored.
    Entries are lowercased for case-insensitive matching.
    """
    result: set[str] = set()
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        result.add(entry.lower())
    return result


def _is_private_ip(host: str) -> bool:
    """Return True if *host* is a private or loopback IP address."""
    h = host.lower()
    if h in _LOOPBACK_EXACT:
        return True
    for prefix in _LOOPBACK_PREFIXES:
        if h.startswith(prefix):
            return True
    # Try parsing as IP
    try:
        addr = ipaddress.ip_address(h)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _is_placeholder(host: str) -> bool:
    """Return True if *host* is a placeholder/test domain that should never be flagged."""
    h = host.lower()
    if h in _PLACEHOLDER_EXACT:
        return True
    for suffix in _PLACEHOLDER_SUFFIXES:
        if h.endswith(suffix):
            return True
    return False


def _strip_port(host: str) -> str:
    """Remove ':port' suffix from a host string."""
    if ":" in host and not host.startswith("["):
        return host.rsplit(":", 1)[0]
    # IPv6 literal: [::1]:port -> [::1]
    if host.startswith("["):
        return host.split("]")[0].lstrip("[")
    return host


def extract_hosts(lines: Iterable[str]) -> set[str]:
    """Extract all hostnames mentioned in *lines*.

    Handles both full URLs and bare-host patterns (YAML values, env vars,
    Docker FROM/RUN lines, etc.).  Returns lowercase hostnames.
    """
    found: set[str] = set()
    for line in lines:
        # URL form - highest priority: captures exact host from scheme://host
        for m in _URL_RE.finditer(line):
            host = _strip_port(m.group(1)).lower()
            if host:
                found.add(host)
        # Bare-host form - catches YAML/env var patterns not in URL form
        for m in _BARE_HOST_RE.finditer(line):
            candidate = m.group(1).lower()
            # Must contain at least one dot to be a hostname (avoids single
            # words like 'localhost' being mismatched by partial patterns -
            # 'localhost' is handled via exact match in _is_placeholder).
            if "." in candidate:
                host = _strip_port(candidate)
                found.add(host)
    return found


def _host_allowed(host: str, allowlist: set[str]) -> bool:
    """Return True if *host* is in the allowlist (exact or glob match).

    Glob rule: '*.foo.com' in allowlist matches 'api.foo.com' (one label
    wildcard) but NOT 'a.b.foo.com'.
    """
    h = host.lower()
    if h in allowlist:
        return True
    # Check single-label wildcard entries: *.zdn.vn covers chat.zdn.vn
    parts = h.split(".", 1)
    if len(parts) == 2:
        wildcard = "*." + parts[1]
        if wildcard in allowlist:
            return True
    return False


def new_egress_findings(
    files: list[FileDiff],
    allowlist: set[str],
) -> list[Finding]:
    """Scan added lines in *files* and return egress-host findings.

    A finding is emitted for each unique (file, host) pair where the host:
    - is not a private/loopback IP,
    - is not a placeholder domain (.example, .test, example.invalid),
    - is not covered by the allowlist.

    Findings have severity='high' and hard_tripwire=False (AI adjudicates).
    """
    findings: list[Finding] = []

    for fdiff in files:
        # Track (host, line_index) pairs seen in this file to avoid duplicates
        # for the same host across multiple lines in the same file.
        seen_hosts_in_file: set[str] = set()

        for idx, line in enumerate(fdiff.added_lines, start=1):
            hosts = extract_hosts([line])
            for host in hosts:
                if _is_private_ip(host):
                    continue
                if _is_placeholder(host):
                    continue
                if _host_allowed(host, allowlist):
                    continue
                # De-duplicate: only one finding per host per file
                if host in seen_hosts_in_file:
                    continue
                seen_hosts_in_file.add(host)
                findings.append(Finding(
                    scanner="egress",
                    severity="high",
                    path=fdiff.path,
                    line=idx,
                    detail=(
                        f"unknown egress host {host!r} added in "
                        f"{fdiff.path!r} - not in allowlist; "
                        "review before merging"
                    ),
                    hard_tripwire=False,
                ))

    return findings
