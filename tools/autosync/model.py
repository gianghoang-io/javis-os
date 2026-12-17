"""Data model for the upstream-sync security gate.

All audit logic is self-contained in tools/autosync/; nothing from the
sync branch is imported, built, or executed during the audit.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Ordered from most to least severe.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    """A single security concern surfaced by a scanner."""

    scanner: str
    """Short name of the scanner that produced this finding (e.g. 'egress')."""

    severity: str
    """One of SEVERITIES."""

    path: str
    """File path relative to the repo root."""

    line: int | None
    """1-based line number in the diff added_lines list, or None."""

    detail: str
    """Human-readable explanation, including the offending value."""

    hard_tripwire: bool
    """True means the finding is deterministic and always blocks the merge.
    False means AI adjudication is used (e.g. egress-host findings)."""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(
                f"severity {self.severity!r} not in SEVERITIES {SEVERITIES}"
            )


class Verdict:
    """String constants used for the overall audit verdict."""

    PASS = "PASS"
    FLAG = "FLAG"
    ERROR = "ERROR"
