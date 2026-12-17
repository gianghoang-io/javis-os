"""Binary-blob detection scanner for the upstream-sync security gate.

binary_findings(added_files) -> list[Finding]

Checks newly-added files for binary content via magic bytes or file extension.
Any binary blob committed to the repo is a hard tripwire: it cannot be audited
by reading the diff text, so the merge is blocked unconditionally.

Covered formats (magic bytes):
  ELF       \x7fELF  (Linux executables and shared objects)
  Mach-O    \xfe\xed\xfa\xce / \xfe\xed\xfa\xcf (big-endian 32/64-bit)
             \xce\xfa\xed\xfe / \xcf\xfa\xed\xfe (little-endian 32/64-bit)
  PE        MZ  (Windows executables and DLLs)
  WASM      \x00asm  (WebAssembly modules)

Covered extensions (regardless of magic bytes):
  .so  .dylib  .wasm  .exe  .dll
"""
from __future__ import annotations

from pathlib import PurePosixPath

from autosync.model import Finding

# ---------------------------------------------------------------------------
# Magic-byte signatures - each is (prefix_bytes, label)
# ---------------------------------------------------------------------------

_MAGIC: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF (Linux executable/shared object)"),
    (b"\xfe\xed\xfa\xce", "Mach-O (big-endian 32-bit)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O (big-endian 64-bit)"),
    (b"\xce\xfa\xed\xfe", "Mach-O (little-endian 32-bit)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O (little-endian 64-bit)"),
    (b"MZ", "PE (Windows executable/DLL)"),
    (b"\x00asm", "WASM (WebAssembly module)"),
]

# ---------------------------------------------------------------------------
# Binary file extensions
# ---------------------------------------------------------------------------

_BINARY_EXTENSIONS: frozenset[str] = frozenset({
    ".so", ".dylib", ".wasm", ".exe", ".dll",
})


def _detect_magic(first_bytes: bytes) -> str | None:
    """Return a human-readable label if first_bytes match a known binary magic,
    or None if no magic matches."""
    for magic, label in _MAGIC:
        if first_bytes.startswith(magic):
            return label
    return None


def binary_findings(added_files: list[tuple[str, bytes]]) -> list[Finding]:
    """Scan newly-added files for binary content.

    Parameters
    ----------
    added_files:
        A list of (path, first_bytes) tuples for every file that is new in the
        upstream diff.  ``first_bytes`` is the raw leading bytes of the file
        (at minimum the first 8 bytes; more is fine).

    Returns
    -------
    list[Finding]
        One Finding per binary file detected.  Each finding has
        ``hard_tripwire=True`` and ``severity="critical"``.
    """
    findings: list[Finding] = []

    for path, first_bytes in added_files:
        ext = PurePosixPath(path).suffix.lower()

        # Magic-byte check
        magic_label = _detect_magic(first_bytes)
        if magic_label is not None:
            findings.append(Finding(
                scanner="blobs",
                severity="critical",
                path=path,
                line=None,
                detail=f"Binary blob detected ({magic_label}): {path}",
                hard_tripwire=True,
            ))
            continue

        # Extension-based check (even if magic bytes look textual)
        if ext in _BINARY_EXTENSIONS:
            findings.append(Finding(
                scanner="blobs",
                severity="critical",
                path=path,
                line=None,
                detail=f"Binary file extension '{ext}' in added file: {path}",
                hard_tripwire=True,
            ))

    return findings
