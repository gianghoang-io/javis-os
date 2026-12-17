"""Diff chunker and verdict combiner for the upstream-sync security gate.

Splits large unified diffs on file boundaries so each chunk can be sent to
an AI reviewer within a token budget.  Combines the per-chunk verdicts into
a single overall verdict.

Safety invariant: the concatenation of all chunks in a ChunkPlan MUST equal
the original diff text byte-for-byte.  Callers that need every byte covered
should check ``not plan.pathological`` before trusting the chunks list.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

from autosync.model import Verdict


# Pattern that marks the start of each per-file section in a unified diff.
_FILE_BOUNDARY = re.compile(r"(?=^diff --git )", re.MULTILINE)


@dataclass
class ChunkPlan:
    """Result of :func:`chunk_diff`."""

    chunks: List[str]
    """Ordered list of diff fragments.  Concatenating them in order reproduces
    the original diff exactly (when ``pathological`` is False)."""

    pathological: bool
    """True when the diff cannot be split cleanly within the given budget and
    max-chunk constraints.  The caller should route to a manual fallback
    rather than treating a missing chunk as PASS."""


def chunk_diff(diff_text: str, budget_bytes: int, max_chunks: int) -> ChunkPlan:
    """Split *diff_text* into chunks, each at most *budget_bytes* bytes.

    Splitting is performed only on ``diff --git`` file boundaries - never
    mid-file.  The result is ``pathological=True`` when:

    - Any single file section exceeds *budget_bytes* (cannot split further).
    - The greedy split would need more than *max_chunks* chunks.

    When ``pathological`` is True the ``.chunks`` list may be empty or
    partial; the caller MUST route to a manual fallback.

    When ``pathological`` is False, ``"".join(plan.chunks) == diff_text`` is
    guaranteed (every byte is covered).
    """
    if not diff_text:
        return ChunkPlan(chunks=[], pathological=False)

    total_bytes = len(diff_text.encode("utf-8", errors="surrogateescape"))

    # Fast path: entire diff fits in one chunk.
    if total_bytes <= budget_bytes:
        return ChunkPlan(chunks=[diff_text], pathological=False)

    # Split into per-file sections.
    file_sections = _FILE_BOUNDARY.split(diff_text)
    # The regex may produce an empty leading string if the diff starts with
    # "diff --git" (which is the normal case).
    if file_sections and file_sections[0] == "":
        file_sections = file_sections[1:]

    # Safety: if any single section exceeds the budget we cannot split further.
    for section in file_sections:
        if len(section.encode("utf-8", errors="surrogateescape")) > budget_bytes:
            # Cannot guarantee coverage - mark pathological with no chunks.
            return ChunkPlan(chunks=[], pathological=True)

    # Greedy bin-packing: accumulate sections until the next one would exceed
    # the budget, then start a new chunk.
    chunks: list[str] = []
    current_parts: list[str] = []
    current_bytes = 0

    for section in file_sections:
        section_bytes = len(section.encode("utf-8", errors="surrogateescape"))
        if current_parts and current_bytes + section_bytes > budget_bytes:
            chunks.append("".join(current_parts))
            current_parts = [section]
            current_bytes = section_bytes
        else:
            current_parts.append(section)
            current_bytes += section_bytes

    if current_parts:
        chunks.append("".join(current_parts))

    # Check chunk count limit.
    if len(chunks) > max_chunks:
        return ChunkPlan(chunks=[], pathological=True)

    # Verify the safety invariant before returning.
    assert "".join(chunks) == diff_text, (
        "BUG in chunk_diff: concatenation of chunks does not equal original diff"
    )

    return ChunkPlan(chunks=chunks, pathological=False)


def combine_verdicts(verdicts: list[str]) -> str:
    """Combine per-chunk verdicts into a single overall verdict.

    Rules:
    - Empty list -> PASS  (no chunks to audit means nothing flagged)
    - Any FLAG or ERROR -> FLAG
    - All PASS -> PASS
    """
    if not verdicts:
        return Verdict.PASS
    for v in verdicts:
        if v in (Verdict.FLAG, Verdict.ERROR):
            return Verdict.FLAG
    return Verdict.PASS
