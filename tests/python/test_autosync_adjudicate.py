"""Tests for the autosync AI adjudication driver.

    python tests/run.py test_autosync_adjudicate -v

These tests cover:
- All chunks return PASS -> overall verdict is PASS
- Any chunk returns FLAG -> overall verdict is FLAG
- Runner raises OSError or TimeoutExpired -> verdict is FLAG, never PASS (Review Focus)
- Garbage / unparseable stdout from runner -> verdict is FLAG (Review Focus)
- Pathological ChunkPlan -> manual_fallback=True, verdict FLAG, never PASS (Review Focus)
"""
import json
import subprocess
import sys
from pathlib import Path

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
# Helpers
# ---------------------------------------------------------------------------

def _make_file_diff(filename: str, lines: int = 5) -> str:
    header = f"diff --git a/{filename} b/{filename}\n"
    header += f"--- a/{filename}\n"
    header += f"+++ b/{filename}\n"
    header += f"@@ -0,0 +1,{lines} @@\n"
    body = "".join(f"+line {i}\n" for i in range(lines))
    return header + body


def _pass_json() -> str:
    """Fake claude stdout for a PASS verdict."""
    return json.dumps({"result": {"verdict": "PASS", "rationale": "looks clean"}})


def _flag_json() -> str:
    """Fake claude stdout for a FLAG verdict."""
    return json.dumps({"result": {"verdict": "FLAG", "rationale": "suspicious egress found"}})


def _make_runner(verdict_sequence: list):
    """Return a runner function that yields verdicts from *verdict_sequence* in order.

    Each element is either a str (the raw stdout to return) or an Exception
    instance to raise.
    """
    calls = iter(verdict_sequence)

    def runner(prompt: str, claude_bin: str, model: str, timeout: int) -> str:
        result = next(calls)
        if isinstance(result, BaseException):
            raise result
        return result

    return runner


SIGNALS: dict = {}
THREAT_MODEL_PATH = ROOT / "SECURITY-AUDIT.md"


# ---------------------------------------------------------------------------
# Test 1: all chunks PASS -> verdict PASS
# ---------------------------------------------------------------------------

def test_all_chunks_pass_gives_pass():
    from autosync.adjudicate import adjudicate

    diff = _make_file_diff("server/util.py") + _make_file_diff("server/app.py")
    runner = _make_runner([_pass_json(), _pass_json()])

    result = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=200_000,
        max_chunks=20,
        runner=runner,
    )

    check("all PASS -> verdict PASS", result.verdict == "PASS",
          f"got verdict={result.verdict!r}")
    check("all PASS -> manual_fallback False", result.manual_fallback is False,
          f"got manual_fallback={result.manual_fallback}")


# ---------------------------------------------------------------------------
# Test 2: any chunk FLAG -> verdict FLAG
# ---------------------------------------------------------------------------

def test_any_chunk_flag_gives_flag():
    from autosync.adjudicate import adjudicate

    # Build two file diffs and use a small budget to force two separate chunks.
    diff_a = _make_file_diff("server/util.py", lines=20)
    diff_b = _make_file_diff("server/app.py", lines=20)
    diff = diff_a + diff_b
    # Budget: fits one file diff but not both, ensuring two chunks.
    budget = len(diff_a.encode("utf-8")) + 50

    # First chunk PASS, second FLAG
    runner = _make_runner([_pass_json(), _flag_json()])

    result = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=budget,
        max_chunks=20,
        runner=runner,
    )

    check("any FLAG -> verdict FLAG", result.verdict == "FLAG",
          f"got verdict={result.verdict!r}")


# ---------------------------------------------------------------------------
# Test 3 (Review Focus): runner raises OSError or TimeoutExpired -> FLAG, never PASS
# ---------------------------------------------------------------------------

def test_claude_error_or_timeout_is_flag():
    from autosync.adjudicate import adjudicate

    diff = _make_file_diff("server/util.py")

    # OSError path
    runner_oserr = _make_runner([OSError("binary not found")])
    result_os = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=200_000,
        max_chunks=20,
        runner=runner_oserr,
    )
    check("OSError -> verdict FLAG (never PASS)", result_os.verdict == "FLAG",
          f"got verdict={result_os.verdict!r}")

    # TimeoutExpired path
    runner_timeout = _make_runner([subprocess.TimeoutExpired(cmd="claude", timeout=120)])
    result_to = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=200_000,
        max_chunks=20,
        runner=runner_timeout,
    )
    check("TimeoutExpired -> verdict FLAG (never PASS)", result_to.verdict == "FLAG",
          f"got verdict={result_to.verdict!r}")


# ---------------------------------------------------------------------------
# Test 4 (Review Focus): unparseable stdout -> FLAG
# ---------------------------------------------------------------------------

def test_unparseable_output_is_flag():
    from autosync.adjudicate import adjudicate, parse_verdict

    diff = _make_file_diff("server/util.py")

    garbage_cases = [
        "",
        "not json at all",
        "{}",
        json.dumps({"verdict": "MAYBE"}),
        json.dumps({"result": {"rationale": "no verdict field here"}}),
        json.dumps({"result": {"verdict": "UNKNOWN"}}),
    ]

    for raw in garbage_cases:
        pv = parse_verdict(raw)
        check(f"parse_verdict({raw[:40]!r}) returns ERROR",
              pv == "ERROR",
              f"got {pv!r}")

    # End-to-end: garbage stdout through adjudicate -> FLAG
    runner_garbage = _make_runner(["this is definitely not json"])
    result = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=200_000,
        max_chunks=20,
        runner=runner_garbage,
    )
    check("garbage stdout -> verdict FLAG (never PASS)", result.verdict == "FLAG",
          f"got verdict={result.verdict!r}")


# ---------------------------------------------------------------------------
# Test 5 (Review Focus): pathological ChunkPlan -> manual_fallback=True, verdict FLAG
# ---------------------------------------------------------------------------

def test_pathological_diff_sets_manual_fallback():
    from autosync.adjudicate import adjudicate

    # Build a single-file diff that is larger than the budget so it is pathological
    diff = _make_file_diff("server/giant.py", lines=1000)
    # Budget is half the diff size, forcing pathological=True
    budget = len(diff.encode("utf-8")) // 2

    # The runner should NEVER be called for a pathological plan
    called = []

    def _never_runner(prompt: str, claude_bin: str, model: str, timeout: int) -> str:
        called.append(True)
        return _pass_json()

    result = adjudicate(
        diff,
        SIGNALS,
        THREAT_MODEL_PATH,
        claude_bin="claude",
        model="",
        budget_bytes=budget,
        max_chunks=20,
        runner=_never_runner,
    )

    check("pathological -> manual_fallback is True",
          result.manual_fallback is True,
          f"got manual_fallback={result.manual_fallback}")
    check("pathological -> verdict FLAG (not PASS)",
          result.verdict == "FLAG",
          f"got verdict={result.verdict!r}")
    check("pathological -> runner never called",
          called == [],
          f"runner called {len(called)} times")


# ---------------------------------------------------------------------------
# Test 6: build_prompt includes chunk diff and signals
# ---------------------------------------------------------------------------

def test_build_prompt_contains_key_sections():
    from autosync.adjudicate import build_prompt

    chunk_diff = _make_file_diff("server/util.py")
    signals = {"egress": ["example.com"], "deps": ["requests>=3.0"]}
    threat_model = "You are a security reviewer. Respond with JSON only."

    prompt = build_prompt(chunk_diff, signals, threat_model)

    check("prompt contains threat model text",
          "security reviewer" in prompt or "Respond with JSON" in prompt,
          "threat model not embedded")
    check("prompt contains the chunk diff",
          "server/util.py" in prompt,
          "diff not in prompt")
    check("diff section is marked as UNTRUSTED DATA",
          "UNTRUSTED" in prompt,
          "diff not marked untrusted - upstream content could inject instructions")
    check("untrusted marker appears before the diff content",
          prompt.index("UNTRUSTED") < prompt.index("server/util.py"),
          "untrusted marker must precede the diff lines")


# ---------------------------------------------------------------------------
# Test 8: run_claude includes --restricted, --safe-mode, --strict-mcp-config,
#          and --tools Read,Grep,Glob to prevent side-effects from adversarial diff.
# ---------------------------------------------------------------------------

def test_run_claude_command_has_security_flags():
    """run_claude must pass restriction flags so adversarial diff content cannot
    trigger side-effects (network calls, shell commands, etc.) via tool use."""
    import inspect
    from autosync.adjudicate import run_claude

    # Inspect the source to check the flag literals are present. This is
    # intentionally a source-level check: we cannot subprocess-intercept the
    # real binary, and we want to guard the flag list from accidental deletion.
    src = inspect.getsource(run_claude)
    check("run_claude passes --restricted flag",
          '"--restricted"' in src or "'--restricted'" in src,
          "--restricted missing from run_claude cmd construction")
    check("run_claude passes --safe-mode flag",
          '"--safe-mode"' in src or "'--safe-mode'" in src,
          "--safe-mode missing")
    check("run_claude passes --strict-mcp-config flag",
          '"--strict-mcp-config"' in src or "'--strict-mcp-config'" in src,
          "--strict-mcp-config missing")
    check("run_claude restricts tools to Read,Grep,Glob",
          '"Read,Grep,Glob"' in src or "'Read,Grep,Glob'" in src,
          "--tools Read,Grep,Glob missing")
    check("run_claude runs in an isolated tempdir (not repo root with .git/config)",
          "TemporaryDirectory" in src or "tmpdir" in src or "mkdtemp" in src,
          "cwd isolation missing - SYNC_PAT in .git/config would be reachable")


# ---------------------------------------------------------------------------
# Test 7: parse_verdict handles valid PASS and FLAG
# ---------------------------------------------------------------------------

def test_parse_verdict_valid_cases():
    from autosync.adjudicate import parse_verdict

    # Top-level result.verdict
    check("PASS in result.verdict",
          parse_verdict(json.dumps({"result": {"verdict": "PASS", "rationale": "ok"}})) == "PASS")
    check("FLAG in result.verdict",
          parse_verdict(json.dumps({"result": {"verdict": "FLAG", "rationale": "bad"}})) == "FLAG")

    # Flat top-level verdict
    check("PASS at top level",
          parse_verdict(json.dumps({"verdict": "PASS"})) == "PASS")
    check("FLAG at top level",
          parse_verdict(json.dumps({"verdict": "FLAG"})) == "FLAG")


# ---------------------------------------------------------------------------
# Test 9: parse_verdict handles real claude -p --output-format json envelope
#   where "result" is a JSON string, not a dict
# ---------------------------------------------------------------------------

def test_parse_verdict_real_claude_envelope():
    """Real claude -p output: {"type":"result","subtype":"success","result":"{...}"}
    The inner 'result' value is a JSON string, not a dict."""
    from autosync.adjudicate import parse_verdict

    # PASS via real envelope
    inner_pass = json.dumps({"verdict": "PASS", "rationale": "looks clean"})
    envelope_pass = json.dumps({
        "type": "result",
        "subtype": "success",
        "result": inner_pass,
    })
    check("real envelope PASS",
          parse_verdict(envelope_pass) == "PASS",
          f"got {parse_verdict(envelope_pass)!r}")

    # FLAG via real envelope
    inner_flag = json.dumps({"verdict": "FLAG", "rationale": "suspicious egress"})
    envelope_flag = json.dumps({
        "type": "result",
        "subtype": "success",
        "result": inner_flag,
    })
    check("real envelope FLAG",
          parse_verdict(envelope_flag) == "FLAG",
          f"got {parse_verdict(envelope_flag)!r}")

    # Malformed inner JSON is ERROR (never PASS)
    envelope_bad_inner = json.dumps({
        "type": "result",
        "subtype": "success",
        "result": "not valid json at all",
    })
    check("real envelope bad inner JSON -> ERROR",
          parse_verdict(envelope_bad_inner) == "ERROR",
          f"got {parse_verdict(envelope_bad_inner)!r}")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    test_all_chunks_pass_gives_pass()
    test_any_chunk_flag_gives_flag()
    test_claude_error_or_timeout_is_flag()
    test_unparseable_output_is_flag()
    test_pathological_diff_sets_manual_fallback()
    test_build_prompt_contains_key_sections()
    test_parse_verdict_valid_cases()
    test_parse_verdict_real_claude_envelope()
    test_run_claude_command_has_security_flags()

    if _fails:
        print(f"\n{len(_fails)} test(s) FAILED: {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll tests passed.")
        sys.exit(0)
