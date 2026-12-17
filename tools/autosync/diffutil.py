"""Unified diff parser for the upstream-sync security gate.

parse_unified_diff(text) -> list[FileDiff]

Each FileDiff contains only the lines added in that file's hunks; removed
lines (starting with '-') and context lines (starting with ' ') are dropped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Matches the '+++' header that names the new (b-side) file in a unified diff.
# Groups: (path)  -  the path after the b/ prefix, stopping before tab or end.
_B_HEADER = re.compile(r"^\+\+\+ b/(.+?)(?:\t|$)")

# Matches '/dev/null' on the b-side (meaning the file was deleted, not added).
_B_DEV_NULL = re.compile(r"^\+\+\+ /dev/null")

# Matches the '---' header to detect new files ('/dev/null' on the a-side).
_A_HEADER = re.compile(r"^--- (.+?)(?:\t|$)")

# Matches 'new file mode' in git extended headers.
_NEW_FILE = re.compile(r"^new file mode")


@dataclass
class FileDiff:
    """The added lines from one file in a unified diff."""

    path: str
    """File path relative to the repo root (b-side path)."""

    is_new: bool
    """True when the file did not exist before this diff (new file)."""

    added_lines: list[str] = field(default_factory=list)
    """Lines added in this diff ('+' prefix stripped, context removed)."""


def parse_unified_diff(text: str) -> list[FileDiff]:
    """Parse a unified diff and return one FileDiff per changed file.

    Only '+' lines (additions) are captured per hunk; '-' and ' ' lines are
    discarded.  The special '+++ /dev/null' (deletion) is skipped entirely
    since there are no added lines to audit.
    """
    files: list[FileDiff] = []
    current: FileDiff | None = None
    is_new_file = False

    for raw_line in text.splitlines():
        # --- Extended git header: 'new file mode ...' ---
        if _NEW_FILE.match(raw_line):
            is_new_file = True
            continue

        # --- Diff header line: 'diff --git ...' ---
        if raw_line.startswith("diff --git "):
            # Reset per-file state; the actual FileDiff is created when we
            # see the +++ header below.
            current = None
            is_new_file = False
            continue

        # --- a-side header: detect '/dev/null' (new file marker) ---
        m = _A_HEADER.match(raw_line)
        if m:
            if m.group(1) == "/dev/null":
                is_new_file = True
            continue

        # --- b-side header: '/dev/null' means deletion, skip ---
        if _B_DEV_NULL.match(raw_line):
            current = None
            continue

        m = _B_HEADER.match(raw_line)
        if m:
            path = m.group(1)
            current = FileDiff(path=path, is_new=is_new_file)
            files.append(current)
            is_new_file = False
            continue

        # --- Hunk header '@@ ...' ---
        if raw_line.startswith("@@"):
            continue

        # --- Content lines ---
        if current is None:
            continue

        if raw_line.startswith("+"):
            current.added_lines.append(raw_line[1:])
        # '-' and ' ' lines are ignored

    return files
