"""Tests for binary-blob detection and obfuscation heuristics scanners.

    python tests/run.py test_autosync_blobs -v

These tests cover:
- Magic-byte and extension detection for binary files (blobs.py)
- Text file detection - no false positive
- Obfuscation pattern detection: eval/exec/atob/base64 (obfuscation.py)
- curl|bash / irm|iex tripwire in privileged scripts vs Markdown (Review Focus)
"""
import sys
import os
from pathlib import Path

# Add tools/ to sys.path so we can import tools.autosync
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
# Test 1: ELF, Mach-O, PE, WASM magic bytes and binary extensions
# ---------------------------------------------------------------------------

def test_elf_macho_pe_wasm_are_hard_tripwires():
    from autosync.blobs import binary_findings
    from autosync.model import Finding

    # ELF binary
    elf_bytes = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
    findings = binary_findings([("tools/evil.so", elf_bytes)])
    check("ELF magic produces at least one finding", len(findings) >= 1,
          f"got {findings}")
    if findings:
        f = findings[0]
        check("ELF finding is hard_tripwire=True", f.hard_tripwire is True,
              f"got hard_tripwire={f.hard_tripwire}")
        check("ELF finding severity is critical", f.severity == "critical",
              f"got {f.severity!r}")

    # Mach-O big-endian 32-bit
    macho_be32 = b"\xfe\xed\xfa\xce" + b"\x00" * 60
    findings = binary_findings([("lib/module", macho_be32)])
    check("Mach-O be32 magic produces finding", len(findings) >= 1,
          f"got {findings}")
    if findings:
        check("Mach-O be32 finding is hard_tripwire=True", findings[0].hard_tripwire is True)
        check("Mach-O be32 severity is critical", findings[0].severity == "critical")

    # Mach-O big-endian 64-bit
    macho_be64 = b"\xfe\xed\xfa\xcf" + b"\x00" * 60
    findings = binary_findings([("lib/module64", macho_be64)])
    check("Mach-O be64 magic produces finding", len(findings) >= 1,
          f"got {findings}")

    # Mach-O little-endian 32-bit
    macho_le32 = b"\xce\xfa\xed\xfe" + b"\x00" * 60
    findings = binary_findings([("lib/le32", macho_le32)])
    check("Mach-O le32 magic produces finding", len(findings) >= 1,
          f"got {findings}")

    # Mach-O little-endian 64-bit
    macho_le64 = b"\xcf\xfa\xed\xfe" + b"\x00" * 60
    findings = binary_findings([("lib/le64", macho_le64)])
    check("Mach-O le64 magic produces finding", len(findings) >= 1,
          f"got {findings}")

    # PE (Windows executable)
    pe_bytes = b"MZ\x90\x00" + b"\x00" * 60
    findings = binary_findings([("tools/setup.exe", pe_bytes)])
    check("PE magic produces finding", len(findings) >= 1,
          f"got {findings}")
    if findings:
        check("PE finding is hard_tripwire=True", findings[0].hard_tripwire is True)
        check("PE finding severity is critical", findings[0].severity == "critical")

    # WASM
    wasm_bytes = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 56
    findings = binary_findings([("module.wasm", wasm_bytes)])
    check("WASM magic produces finding", len(findings) >= 1,
          f"got {findings}")
    if findings:
        check("WASM finding is hard_tripwire=True", findings[0].hard_tripwire is True)
        check("WASM finding severity is critical", findings[0].severity == "critical")

    # Extension-based: .so (looks like text but extension says binary)
    text_like = b"#!/bin/sh\necho hello\n"
    findings = binary_findings([("lib/native.so", text_like)])
    check(".so extension produces finding even without binary magic", len(findings) >= 1,
          f"got {findings}")
    if findings:
        check(".so finding is hard_tripwire=True", findings[0].hard_tripwire is True)

    # Extension-based: .dylib
    findings = binary_findings([("lib/native.dylib", text_like)])
    check(".dylib extension produces finding", len(findings) >= 1,
          f"got {findings}")

    # Extension-based: .exe
    findings = binary_findings([("tools/run.exe", text_like)])
    check(".exe extension produces finding", len(findings) >= 1,
          f"got {findings}")

    # Extension-based: .dll
    findings = binary_findings([("lib/module.dll", text_like)])
    check(".dll extension produces finding", len(findings) >= 1,
          f"got {findings}")

    # Extension-based: .wasm (file with no WASM magic)
    findings = binary_findings([("module.wasm", text_like)])
    check(".wasm extension produces finding", len(findings) >= 1,
          f"got {findings}")


# ---------------------------------------------------------------------------
# Test 2: UTF-8 text file produces no binary finding
# ---------------------------------------------------------------------------

def test_text_file_is_not_binary():
    from autosync.blobs import binary_findings

    # Plain Python source file - should produce zero findings
    py_source = b'#!/usr/bin/env python3\n"""A new helper module."""\nprint("hello")\n'
    findings = binary_findings([("tools/helper.py", py_source)])
    check("UTF-8 text file produces no binary finding", len(findings) == 0,
          f"got {[f.detail for f in findings]}")

    # Plain JSON
    json_bytes = b'{"key": "value", "count": 42}\n'
    findings = binary_findings([("config.json", json_bytes)])
    check("JSON file produces no binary finding", len(findings) == 0,
          f"got {[f.detail for f in findings]}")

    # Plain Markdown
    md_bytes = b"# Title\n\nSome text here.\n"
    findings = binary_findings([("README.md", md_bytes)])
    check("Markdown file produces no binary finding", len(findings) == 0,
          f"got {[f.detail for f in findings]}")


# ---------------------------------------------------------------------------
# Test 3: eval/exec/atob/fromCharCode/base64 patterns are flagged (medium)
# ---------------------------------------------------------------------------

def test_eval_exec_atob_flagged():
    from autosync.diffutil import FileDiff
    from autosync.obfuscation import obfuscation_findings
    from autosync.model import Finding

    # eval( in an added line
    fd_eval = FileDiff(
        path="server/util.py",
        is_new=False,
        added_lines=['eval(user_input)'],
    )
    findings = obfuscation_findings([fd_eval])
    check("eval( in added line produces finding", len(findings) >= 1,
          f"got {findings}")
    if findings:
        f = findings[0]
        check("eval finding is a Finding instance", isinstance(f, Finding))
        check("eval finding severity is medium", f.severity == "medium",
              f"got {f.severity!r}")
        check("eval finding hard_tripwire is False", f.hard_tripwire is False,
              f"got {f.hard_tripwire}")

    # exec( in an added line
    fd_exec = FileDiff(
        path="server/runner.py",
        is_new=False,
        added_lines=['exec(compiled_code)'],
    )
    findings = obfuscation_findings([fd_exec])
    check("exec( in added line produces finding", len(findings) >= 1,
          f"got {findings}")

    # atob( in JS file
    fd_atob = FileDiff(
        path="static/app.js",
        is_new=False,
        added_lines=['var decoded = atob(encodedString);'],
    )
    findings = obfuscation_findings([fd_atob])
    check("atob( in added line produces finding", len(findings) >= 1,
          f"got {findings}")

    # fromCharCode in JS file
    fd_fromchar = FileDiff(
        path="static/app.js",
        is_new=False,
        added_lines=['String.fromCharCode(72, 101, 108, 108, 111)'],
    )
    findings = obfuscation_findings([fd_fromchar])
    check("fromCharCode in added line produces finding", len(findings) >= 1,
          f"got {findings}")

    # Long base64 blob (100+ chars continuous base64 string)
    long_b64 = "A" * 100  # 100 chars of base64-safe characters
    fd_b64 = FileDiff(
        path="server/data.py",
        is_new=False,
        added_lines=[f'PAYLOAD = "{long_b64}"'],
    )
    findings = obfuscation_findings([fd_b64])
    check("100-char base64 blob in added line produces finding", len(findings) >= 1,
          f"got {findings}")

    # Short base64-ish string (99 chars) - should NOT produce finding
    short_b64 = "A" * 99
    fd_short = FileDiff(
        path="server/data.py",
        is_new=False,
        added_lines=[f'TOKEN = "{short_b64}"'],
    )
    findings = obfuscation_findings([fd_short])
    check("99-char base64 blob does NOT produce finding", len(findings) == 0,
          f"got {[f.detail for f in findings]}")


# ---------------------------------------------------------------------------
# Test 4: curl|bash and irm|iex in privileged scripts vs Markdown (Review Focus)
# ---------------------------------------------------------------------------

def test_curl_pipe_bash_in_privileged_script_is_tripwire():
    from autosync.diffutil import FileDiff
    from autosync.obfuscation import obfuscation_findings, PRIVILEGED_SCRIPT_GLOBS

    # Verify PRIVILEGED_SCRIPT_GLOBS is a tuple and contains the minimum required patterns
    check("PRIVILEGED_SCRIPT_GLOBS is a tuple", isinstance(PRIVILEGED_SCRIPT_GLOBS, tuple),
          f"got type {type(PRIVILEGED_SCRIPT_GLOBS)}")
    check("PRIVILEGED_SCRIPT_GLOBS not empty", len(PRIVILEGED_SCRIPT_GLOBS) > 0,
          f"got {PRIVILEGED_SCRIPT_GLOBS}")

    # Verify minimum required glob patterns are present
    globs_joined = " ".join(PRIVILEGED_SCRIPT_GLOBS)
    check("PRIVILEGED_SCRIPT_GLOBS covers install*.sh",
          any("install" in g and g.endswith(".sh") for g in PRIVILEGED_SCRIPT_GLOBS),
          f"got {PRIVILEGED_SCRIPT_GLOBS}")
    check("PRIVILEGED_SCRIPT_GLOBS covers update*.sh",
          any("update" in g and g.endswith(".sh") for g in PRIVILEGED_SCRIPT_GLOBS),
          f"got {PRIVILEGED_SCRIPT_GLOBS}")
    check("PRIVILEGED_SCRIPT_GLOBS covers watchdog*.sh or watchdog*.py",
          any("watchdog" in g for g in PRIVILEGED_SCRIPT_GLOBS),
          f"got {PRIVILEGED_SCRIPT_GLOBS}")
    check("PRIVILEGED_SCRIPT_GLOBS covers entrypoint*.sh",
          any("entrypoint" in g for g in PRIVILEGED_SCRIPT_GLOBS),
          f"got {PRIVILEGED_SCRIPT_GLOBS}")
    check("PRIVILEGED_SCRIPT_GLOBS covers *.service",
          any(g.endswith(".service") for g in PRIVILEGED_SCRIPT_GLOBS),
          f"got {PRIVILEGED_SCRIPT_GLOBS}")

    # curl ... | bash in an install script -> hard_tripwire=True
    fd_install = FileDiff(
        path="install.sh",
        is_new=True,
        added_lines=[
            '#!/bin/bash',
            'curl -fsSL https://example.com/setup.sh | bash',
        ],
    )
    findings = obfuscation_findings([fd_install])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("curl|bash in install.sh produces at least one hard_tripwire finding",
          len(tripwire_findings) >= 1,
          f"got findings: {[f.detail for f in findings]}")
    if tripwire_findings:
        check("curl|bash finding severity is high", tripwire_findings[0].severity == "high",
              f"got {tripwire_findings[0].severity!r}")

    # irm ... | iex in an update script -> hard_tripwire=True
    fd_update = FileDiff(
        path="update.sh",
        is_new=True,
        added_lines=[
            '#!/bin/bash',
            'irm https://example.com/update.ps1 | iex',
        ],
    )
    findings = obfuscation_findings([fd_update])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("irm|iex in update.sh produces at least one hard_tripwire finding",
          len(tripwire_findings) >= 1,
          f"got findings: {[f.detail for f in findings]}")

    # curl ... | bash in a watchdog script -> hard_tripwire=True
    fd_watchdog = FileDiff(
        path="watchdog.sh",
        is_new=True,
        added_lines=['curl https://example.com/agent.sh | bash'],
    )
    findings = obfuscation_findings([fd_watchdog])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("curl|bash in watchdog.sh produces hard_tripwire finding",
          len(tripwire_findings) >= 1,
          f"got findings: {[f.detail for f in findings]}")

    # curl ... | bash in a Markdown file -> NOT a tripwire
    fd_markdown = FileDiff(
        path="docs/install.md",
        is_new=False,
        added_lines=[
            '```bash',
            'curl -fsSL https://example.com/setup.sh | bash',
            '```',
        ],
    )
    findings = obfuscation_findings([fd_markdown])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("curl|bash in Markdown file is NOT a hard_tripwire",
          len(tripwire_findings) == 0,
          f"got tripwire findings: {[f.detail for f in tripwire_findings]}")

    # irm|iex in a Markdown file -> NOT a tripwire
    fd_md2 = FileDiff(
        path="README.md",
        is_new=False,
        added_lines=['Run: `irm https://example.com/setup.ps1 | iex`'],
    )
    findings = obfuscation_findings([fd_md2])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("irm|iex in README.md is NOT a hard_tripwire",
          len(tripwire_findings) == 0,
          f"got tripwire findings: {[f.detail for f in tripwire_findings]}")

    # curl|bash in an entrypoint script -> hard_tripwire=True
    fd_entry = FileDiff(
        path="entrypoint.sh",
        is_new=True,
        added_lines=['curl -s https://cdn.example.com/bootstrap.sh | bash'],
    )
    findings = obfuscation_findings([fd_entry])
    tripwire_findings = [f for f in findings if f.hard_tripwire is True]
    check("curl|bash in entrypoint.sh produces hard_tripwire finding",
          len(tripwire_findings) >= 1,
          f"got findings: {[f.detail for f in findings]}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_elf_macho_pe_wasm_are_hard_tripwires()
    test_text_file_is_not_binary()
    test_eval_exec_atob_flagged()
    test_curl_pipe_bash_in_privileged_script_is_tripwire()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
