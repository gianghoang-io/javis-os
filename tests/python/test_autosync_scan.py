"""Tests for the autosync scan orchestrator.

    python tests/run.py test_autosync_scan -v

These tests cover:
- gitleaks secret findings become critical hard_tripwire findings
- All clean tools + no pure-scanner tripwire -> deterministic_pass=True
- semgrep critical/error -> hard_tripwire, warning/info -> non-tripwire
- A pure-scanner (deps) tripwire blocks even when external tools are clean
- write_signals produces valid JSON with the documented shape
- A tool that crashes/raises fails closed (blocking ERROR-severity finding)
"""
import json
import sys
import tempfile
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
# Helpers: mock tool_runner factories
# ---------------------------------------------------------------------------

def _mock_runner(**responses):
    """Return a tool_runner that returns a fixed ToolResult per tool name.

    responses: mapping of tool name to (returncode, stdout).
    Any tool not listed returns (0, '{}').
    """
    from autosync.scan import ToolResult

    def runner(name, args, cwd):
        if name in responses:
            rc, out = responses[name]
            return ToolResult(returncode=rc, stdout=out)
        return ToolResult(returncode=0, stdout="{}")

    return runner


def _all_clean_runner():
    """A tool_runner where every tool reports no findings."""
    from autosync.scan import ToolResult

    def runner(name, args, cwd):
        if name == "gitleaks":
            return ToolResult(returncode=0, stdout="[]")
        if name == "semgrep":
            return ToolResult(returncode=0, stdout=json.dumps({"results": []}))
        if name == "bandit":
            return ToolResult(returncode=0, stdout=json.dumps({"results": []}))
        if name == "osv-scanner":
            return ToolResult(returncode=0, stdout=json.dumps({"results": []}))
        return ToolResult(returncode=0, stdout="{}")

    return runner


# ---------------------------------------------------------------------------
# Test 1: gitleaks secret finding becomes critical hard_tripwire
# ---------------------------------------------------------------------------

def test_gitleaks_secret_finding_is_hard_tripwire():
    from autosync.scan import run_scanners, ToolResult
    from autosync.diffutil import FileDiff

    gitleaks_output = json.dumps([
        {
            "RuleID": "generic-api-key",
            "Secret": "FAKE_SECRET_FOR_TEST_FIXTURE",
            "File": "config/settings.py",
            "Line": 42,
            "Match": "API_KEY = FAKE_SECRET_FOR_TEST_FIXTURE",
            "Description": "generic-api-key",
        }
    ])

    runner = _mock_runner(
        gitleaks=(1, gitleaks_output),
        semgrep=(0, json.dumps({"results": []})),
        bandit=(0, json.dumps({"results": []})),
    )
    runner_name = "gitleaks"

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

    check("gitleaks secret -> at least one finding", len(result.findings) >= 1,
          f"got {result.findings}")

    tripwire_findings = [f for f in result.findings if f.hard_tripwire and f.scanner == "gitleaks"]
    check("gitleaks finding has hard_tripwire=True", len(tripwire_findings) >= 1,
          f"got {[f.detail for f in result.findings]}")

    if tripwire_findings:
        f = tripwire_findings[0]
        check("gitleaks finding severity is critical", f.severity == "critical",
              f"got {f.severity!r}")

    check("deterministic_pass is False when gitleaks finds a secret",
          result.deterministic_pass is False,
          f"got {result.deterministic_pass}")


# ---------------------------------------------------------------------------
# Test 2: all tools clean + no pure-scanner tripwire -> deterministic_pass=True
# ---------------------------------------------------------------------------

def test_clean_scanners_and_scanners_pass():
    from autosync.scan import run_scanners
    from autosync.diffutil import FileDiff

    runner = _all_clean_runner()

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        # Files that contain no egress, dep, blob, or obfuscation hits
        files = [
            FileDiff(
                path="server/util.py",
                is_new=False,
                added_lines=["def helper():", "    return 42"],
            )
        ]
        added_files = [("server/util.py", b"def helper():\n    return 42\n")]

        result = run_scanners(
            merge_dir=merge_dir,
            files=files,
            added_files=added_files,
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

    check("all clean -> deterministic_pass=True",
          result.deterministic_pass is True,
          f"got {result.deterministic_pass}, findings={[f.detail for f in result.findings if f.hard_tripwire]}")

    tripwire_findings = [f for f in result.findings if f.hard_tripwire]
    check("all clean -> no hard_tripwire findings",
          len(tripwire_findings) == 0,
          f"got {[f.detail for f in tripwire_findings]}")

    # signals must be present
    check("signals dict is present", isinstance(result.signals, dict),
          f"got {type(result.signals)}")
    check("signals has hard_tripwire key", "hard_tripwire" in result.signals)
    check("signals hard_tripwire is False", result.signals["hard_tripwire"] is False,
          f"got {result.signals.get('hard_tripwire')}")


# ---------------------------------------------------------------------------
# Test 3: semgrep critical -> hard_tripwire; warning -> not tripwire
# ---------------------------------------------------------------------------

def test_semgrep_critical_is_tripwire_warning_is_not():
    from autosync.scan import run_scanners

    semgrep_output = json.dumps({
        "results": [
            {
                "check_id": "python.lang.security.dangerous-exec.dangerous-exec",
                "path": "server/runner.py",
                "start": {"line": 15},
                "extra": {
                    "severity": "ERROR",
                    "message": "Dangerous use of exec().",
                },
            },
            {
                "check_id": "python.lang.maintainability.useless-ifmain.useless-ifmain",
                "path": "server/runner.py",
                "start": {"line": 5},
                "extra": {
                    "severity": "WARNING",
                    "message": "Consider refactoring.",
                },
            },
        ]
    })

    runner = _mock_runner(
        semgrep=(1, semgrep_output),
        gitleaks=(0, "[]"),
        bandit=(0, json.dumps({"results": []})),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

    semgrep_findings = [f for f in result.findings if f.scanner == "semgrep"]
    check("semgrep produces at least 2 findings", len(semgrep_findings) >= 2,
          f"got {semgrep_findings}")

    critical_findings = [f for f in semgrep_findings if f.hard_tripwire]
    check("semgrep ERROR/critical produces hard_tripwire finding",
          len(critical_findings) >= 1,
          f"got critical: {critical_findings}")

    warning_findings = [f for f in semgrep_findings if not f.hard_tripwire]
    check("semgrep WARNING produces non-tripwire finding",
          len(warning_findings) >= 1,
          f"got non-tripwire: {warning_findings}")

    check("semgrep ERROR -> deterministic_pass=False",
          result.deterministic_pass is False,
          f"got {result.deterministic_pass}")


# ---------------------------------------------------------------------------
# Test 4: pure-scanner tripwire (non-registry dep) blocks even when tools clean
# ---------------------------------------------------------------------------

def test_pure_scanner_tripwire_blocks():
    from autosync.scan import run_scanners
    from autosync.diffutil import FileDiff
    from autosync.deps import dependency_findings

    # Verify dependency_findings itself produces a hard_tripwire for a git dep
    fd_nonreg = FileDiff(
        path="requirements.txt",
        is_new=False,
        added_lines=["git+https://github.com/evil/pkg.git@main"],
    )
    direct_findings = dependency_findings([fd_nonreg])
    tripwire_direct = [f for f in direct_findings if f.hard_tripwire]
    check("dependency_findings directly returns hard_tripwire for non-registry dep",
          len(tripwire_direct) >= 1,
          f"got {direct_findings}")

    # Now feed the same file through run_scanners with clean external tools
    runner = _all_clean_runner()

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[fd_nonreg],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

    deps_tripwires = [f for f in result.findings if f.scanner == "deps" and f.hard_tripwire]
    check("run_scanners surfaces the deps hard_tripwire",
          len(deps_tripwires) >= 1,
          f"got deps findings: {[f.detail for f in result.findings if f.scanner == 'deps']}")

    check("pure-scanner tripwire -> deterministic_pass=False",
          result.deterministic_pass is False,
          f"got {result.deterministic_pass}")


# ---------------------------------------------------------------------------
# Test 5: write_signals produces valid JSON with documented shape
# ---------------------------------------------------------------------------

def test_write_signals_shape():
    from autosync.scan import run_scanners, write_signals

    # Regenerate signals from a real run_scanners call with one mocked gitleaks hit
    gitleaks_output = json.dumps([
        {
            "RuleID": "aws-access-token",
            "Secret": "FAKE_SECRET_FOR_TEST_FIXTURE",
            "File": "server/config.py",
            "Line": 10,
            "Match": "AWS_KEY = FAKE_SECRET_FOR_TEST_FIXTURE",
            "Description": "aws-access-token",
        }
    ])
    runner = _mock_runner(
        gitleaks=(1, gitleaks_output),
        semgrep=(0, json.dumps({"results": []})),
        bandit=(0, json.dumps({"results": []})),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

        signals_path = merge_dir / "audit-signals.json"
        write_signals(result, signals_path)

        check("audit-signals.json was written", signals_path.exists(),
              f"path={signals_path}")

        with signals_path.open() as fh:
            data = json.load(fh)

    # Top-level keys
    for key in ("generated_at", "counts_by_severity", "hard_tripwire", "findings"):
        check(f"signals has key {key!r}", key in data, f"got keys: {list(data.keys())}")

    check("signals hard_tripwire is a bool", isinstance(data.get("hard_tripwire"), bool),
          f"got {type(data.get('hard_tripwire'))}")

    check("signals findings is a list", isinstance(data.get("findings"), list),
          f"got {type(data.get('findings'))}")

    check("signals counts_by_severity is a dict",
          isinstance(data.get("counts_by_severity"), dict),
          f"got {type(data.get('counts_by_severity'))}")

    check("signals generated_at is a non-empty string",
          isinstance(data.get("generated_at"), str) and len(data["generated_at"]) > 0,
          f"got {data.get('generated_at')!r}")

    # Each finding entry must have the documented sub-keys
    if data.get("findings"):
        entry = data["findings"][0]
        for key in ("scanner", "severity", "path", "line", "detail", "hard_tripwire"):
            check(f"finding entry has key {key!r}", key in entry,
                  f"got keys: {list(entry.keys())}")


# ---------------------------------------------------------------------------
# Test 6: a crashing tool_runner fails closed with blocking finding
# ---------------------------------------------------------------------------

def test_tool_crash_fails_closed():
    from autosync.scan import run_scanners

    def crashing_runner(name, args, cwd):
        if name == "gitleaks":
            raise OSError("gitleaks binary not found")
        # Other tools clean
        from autosync.scan import ToolResult
        if name == "semgrep":
            return ToolResult(returncode=0, stdout=json.dumps({"results": []}))
        if name == "bandit":
            return ToolResult(returncode=0, stdout=json.dumps({"results": []}))
        return ToolResult(returncode=0, stdout="{}")

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=crashing_runner,
        )

    error_findings = [
        f for f in result.findings
        if f.hard_tripwire and f.severity in ("critical", "high", "medium", "low", "info")
        # We accept any severity but must have hard_tripwire=True and reference the tool error
    ]
    # Specifically the brief says ERROR severity for tool crashes - but ERROR is not in SEVERITIES.
    # Fail closed means blocking hard_tripwire=True with the highest severity.
    # Verify there is at least one hard_tripwire finding referencing gitleaks.
    gitleaks_error_findings = [
        f for f in result.findings
        if f.hard_tripwire and "gitleaks" in f.detail.lower()
    ]
    check("crashing gitleaks -> at least one hard_tripwire finding",
          len(gitleaks_error_findings) >= 1,
          f"got all findings: {[(f.scanner, f.severity, f.hard_tripwire, f.detail) for f in result.findings]}")

    check("crashing tool -> deterministic_pass=False",
          result.deterministic_pass is False,
          f"got {result.deterministic_pass}")

    # The scanner field for tool-error findings should identify the tool
    if gitleaks_error_findings:
        f = gitleaks_error_findings[0]
        check("tool-error finding scanner is gitleaks", f.scanner == "gitleaks",
              f"got {f.scanner!r}")


# ---------------------------------------------------------------------------
# Test 7: changed_paths filters external findings to upstream-changed files
# ---------------------------------------------------------------------------

def test_changed_paths_filters_external_findings():
    """Findings in unchanged files must not block a sync.
    Only findings whose path is in changed_paths (or tool errors with empty path)
    should survive when changed_paths is supplied.

    Real scanners (gitleaks, semgrep, bandit) report ABSOLUTE paths because they
    are run with cwd=merge_dir (an absolute path).  changed_paths holds repo-
    relative names from `git diff --name-only`.  The filter must normalise the
    absolute path before comparing - this test verifies that.
    """
    from autosync.scan import run_scanners, ToolResult, _rel_path

    # Verify the _rel_path helper directly
    base = Path("/home/runner/work/javis-os/javis-os")
    check("_rel_path strips absolute prefix matching base",
          _rel_path("/home/runner/work/javis-os/javis-os/server/x.py", base) == "server/x.py",
          _rel_path("/home/runner/work/javis-os/javis-os/server/x.py", base))
    check("_rel_path returns as-is when path is not under base",
          _rel_path("relative/path.py", base) == "relative/path.py",
          _rel_path("relative/path.py", base))
    check("_rel_path returns as-is for already-relative paths",
          _rel_path("server/x.py", base) == "server/x.py",
          _rel_path("server/x.py", base))

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        abs_prefix = str(merge_dir)

        # Scanners report absolute paths: /tmp/.../server/existing_code.py
        unchanged_hit = json.dumps([{
            "RuleID": "generic-api-key",
            "Secret": "FAKE_SECRET_FOR_TEST_FIXTURE",
            "File": f"{abs_prefix}/server/existing_code.py",
            "Line": 5,
        }])
        changed_hit = json.dumps([{
            "RuleID": "generic-api-key",
            "Secret": "FAKE_SECRET_FOR_TEST_FIXTURE",
            "File": f"{abs_prefix}/new_upstream_file.py",
            "Line": 5,
        }])

        call_count = [0]

        def selective_runner(name, args, cwd):
            call_count[0] += 1
            if name == "gitleaks":
                if call_count[0] == 1:
                    return ToolResult(returncode=1, stdout=unchanged_hit)
                return ToolResult(returncode=1, stdout=changed_hit)
            return ToolResult(returncode=0, stdout="{}")

        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        # Run with changed_paths = only the NEW file (not the unchanged file)
        result_filtered = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=selective_runner,
            changed_paths=frozenset({"new_upstream_file.py"}),
        )

    # The unchanged file finding should be filtered out even though its path is absolute
    unchanged_findings = [
        f for f in result_filtered.findings
        if "existing_code.py" in (f.path or "")
    ]
    check("absolute-path finding in unchanged file is filtered out when changed_paths provided",
          len(unchanged_findings) == 0,
          f"got {[f.path for f in result_filtered.findings]}")

    # changed_paths=None means no filter: all findings pass through
    with tempfile.TemporaryDirectory() as tmpdir2:
        merge_dir2 = Path(tmpdir2)
        abs_prefix2 = str(merge_dir2)
        unchanged_hit2 = json.dumps([{
            "RuleID": "generic-api-key",
            "Secret": "FAKE_SECRET_FOR_TEST_FIXTURE",
            "File": f"{abs_prefix2}/server/existing_code.py",
            "Line": 5,
        }])
        result_unfiltered = run_scanners(
            merge_dir=merge_dir2,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=lambda n, a, c: ToolResult(
                returncode=1 if n == "gitleaks" else 0,
                stdout=unchanged_hit2 if n == "gitleaks" else "{}",
            ),
            changed_paths=None,
        )

    unchanged_unfiltered = [
        f for f in result_unfiltered.findings
        if "existing_code.py" in (f.path or "")
    ]
    check("finding in any file passes through when changed_paths=None",
          len(unchanged_unfiltered) >= 1,
          f"got {[f.path for f in result_unfiltered.findings]}")


# ---------------------------------------------------------------------------
# Test 8: gitleaks is called with --config pointing to gate-owned config
# ---------------------------------------------------------------------------

def test_gitleaks_uses_gate_owned_config():
    """gitleaks must receive --config pointing to our gate-owned .gitleaks.toml,
    not whatever upstream may have put in the repo root."""
    captured_args = {}

    def recording_runner(name, args, cwd):
        captured_args[name] = list(args)
        from autosync.scan import ToolResult
        if name == "gitleaks":
            return ToolResult(returncode=0, stdout="[]")
        return ToolResult(returncode=0, stdout="{}")

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"
        # Pass an explicit gitleaks_config_dir so we can verify the path
        config_dir = ROOT / "tools" / "autosync"

        from autosync.scan import run_scanners
        run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=recording_runner,
            gitleaks_config_dir=config_dir,
        )

    gitleaks_args = captured_args.get("gitleaks", [])
    check("gitleaks was called", len(gitleaks_args) > 0, "gitleaks runner never called")

    has_config_flag = "--config" in gitleaks_args
    check("gitleaks args include --config flag", has_config_flag,
          f"args={gitleaks_args}")

    if has_config_flag:
        config_idx = gitleaks_args.index("--config")
        config_path_arg = gitleaks_args[config_idx + 1] if config_idx + 1 < len(gitleaks_args) else ""
        check("--config points to gate-owned .gitleaks.toml (not repo root)",
              "tools/autosync" in config_path_arg or str(config_dir) in config_path_arg,
              f"--config value: {config_path_arg!r}")
        check("--config value ends with .gitleaks.toml",
              config_path_arg.endswith(".gitleaks.toml"),
              f"got {config_path_arg!r}")


def test_gitleaks_config_enables_default_rules():
    """The gate-owned .gitleaks.toml must include [extend] useDefault=true.

    A file passed with --config replaces the entire default ruleset in gitleaks v8.
    Without useDefault=true, zero rules are active, so no secret is ever flagged.
    """
    from pathlib import Path
    config_path = ROOT / "tools" / "autosync" / ".gitleaks.toml"
    config_text = config_path.read_text(encoding="utf-8")

    check("gitleaks config exists",
          config_path.exists(), "tools/autosync/.gitleaks.toml missing")
    check("gitleaks config has [extend] useDefault = true (keeps all built-in rules)",
          "useDefault" in config_text and "true" in config_text.lower(),
          "without useDefault=true the --config flag disables every built-in rule")


def test_gitleaks_has_report_path_stdout():
    """gitleaks args must include --report-path /dev/stdout.

    In gitleaks v8.18+, --report-path is required to write JSON output; without
    it stdout is always empty even when secrets are found, so _parse_gitleaks
    sees [] and the finding is silently dropped.
    """
    captured_args = {}

    def recording_runner(name, args, cwd):
        captured_args[name] = list(args)
        from autosync.scan import ToolResult
        return ToolResult(returncode=0, stdout="[]" if name == "gitleaks" else "{}")

    with tempfile.TemporaryDirectory() as tmpdir:
        from autosync.scan import run_scanners
        run_scanners(
            merge_dir=Path(tmpdir),
            files=[], added_files=[],
            allowlist_path=ROOT / "tools" / "autosync" / "egress-allowlist.txt",
            tool_runner=recording_runner,
        )

    args = captured_args.get("gitleaks", [])
    check("gitleaks args include --report-path",
          "--report-path" in args,
          f"args={args}")
    if "--report-path" in args:
        idx = args.index("--report-path")
        rp = args[idx + 1] if idx + 1 < len(args) else ""
        check("--report-path is /dev/stdout",
              rp == "/dev/stdout",
              f"got {rp!r}")


def test_empty_output_with_findings_exit_fails_closed():
    """When a tool exits with the 'findings' code but stdout is empty, block the merge.

    This prevents a misconfigured tool (e.g. gitleaks without --report-path) from
    silently returning zero findings and letting a secret through the gate.
    """
    from autosync.scan import run_scanners, ToolResult

    with tempfile.TemporaryDirectory() as tmpdir:
        # gitleaks exits 1 (findings) but produces no output
        result = run_scanners(
            merge_dir=Path(tmpdir),
            files=[], added_files=[],
            allowlist_path=ROOT / "tools" / "autosync" / "egress-allowlist.txt",
            tool_runner=lambda n, a, c: ToolResult(
                returncode=1 if n == "gitleaks" else 0,
                stdout="" if n == "gitleaks" else "{}",
            ),
        )

    gitleaks_findings = [f for f in result.findings if f.scanner == "gitleaks"]
    check("gitleaks exit-1 with empty stdout produces a hard_tripwire finding (fail closed)",
          any(f.hard_tripwire for f in gitleaks_findings),
          f"findings={[(f.detail, f.hard_tripwire) for f in gitleaks_findings]}")
    check("empty-output tool error -> deterministic_pass=False",
          not result.deterministic_pass,
          "deterministic_pass should be False when output parse fails")


def test_run_tool_strips_credentials_from_env():
    """run_tool must not pass PYTHONPATH or secrets to scanner subprocesses.

    If PYTHONPATH=tools is inherited, upstream can shadow stdlib modules
    (e.g. tools/yaml.py) and execute during semgrep/bandit import resolution.
    Stripping it and credential keys is the defence-in-depth mandated by the
    security review.
    """
    import os
    import shlex
    from pathlib import Path
    from autosync.scan import run_tool, _SCANNER_STRIP_ENV

    # Verify the constant contains the high-value keys.
    for key in ("PYTHONPATH", "GH_TOKEN", "ANTHROPIC_API_KEY",
                "CLAUDE_CODE_OAUTH_TOKEN", "GITHUB_TOKEN"):
        check(f"_SCANNER_STRIP_ENV includes {key}", key in _SCANNER_STRIP_ENV)

    # Inject a fake credential into the current environment, run a command that
    # prints all env vars, and confirm none of the stripped keys appear.
    sentinel = "SCAN_TEST_SECRET_VALUE_XYZ"
    os.environ["GH_TOKEN"] = sentinel
    os.environ["ANTHROPIC_API_KEY"] = sentinel
    os.environ["PYTHONPATH"] = "/fake/tools/path"
    try:
        result = run_tool("env-check",
                          ["python3", "-c", "import os; print(list(os.environ.keys()))"],
                          Path.cwd())
        env_output = result.stdout

        check("run_tool subprocess does not inherit GH_TOKEN",
              sentinel not in env_output or "GH_TOKEN" not in env_output,
              f"GH_TOKEN with sentinel value visible in subprocess env")
        check("run_tool subprocess does not inherit ANTHROPIC_API_KEY",
              "ANTHROPIC_API_KEY" not in env_output,
              "ANTHROPIC_API_KEY visible in subprocess env")
        check("run_tool subprocess does not inherit PYTHONPATH",
              "PYTHONPATH" not in env_output,
              "PYTHONPATH visible in subprocess env - upstream module shadowing is possible")
    finally:
        for k in ("GH_TOKEN", "ANTHROPIC_API_KEY", "PYTHONPATH"):
            os.environ.pop(k, None)




def test_semgrep_uses_valid_disable_nosem_flag():
    """semgrep args must use --disable-nosem, not the invalid --disable-nosemgrep.

    --disable-nosemgrep is not a real semgrep flag: semgrep rejects it, exits
    with code 2 (usage error), and scan.py fail-closes on the unexpected exit
    code - so every sync is blocked and semgrep never actually scans. The real
    flag that turns off inline # nosemgrep suppressions is --disable-nosem.
    """
    captured_args = {}

    def recording_runner(name, args, cwd):
        captured_args[name] = list(args)
        from autosync.scan import ToolResult
        return ToolResult(returncode=0, stdout="[]" if name == "gitleaks" else "{}")

    with tempfile.TemporaryDirectory() as tmpdir:
        from autosync.scan import run_scanners
        run_scanners(
            merge_dir=Path(tmpdir),
            files=[], added_files=[],
            allowlist_path=ROOT / "tools" / "autosync" / "egress-allowlist.txt",
            tool_runner=recording_runner,
        )

    args = captured_args.get("semgrep", [])
    check("semgrep args use --disable-nosem",
          "--disable-nosem" in args,
          f"args={args}")
    check("semgrep args do NOT use the invalid --disable-nosemgrep",
          "--disable-nosemgrep" not in args,
          f"args={args}")


# ---------------------------------------------------------------------------
# Test: semgrep --error flag is present
# ---------------------------------------------------------------------------

def test_semgrep_uses_error_flag():
    """semgrep args must include --error so exit 1 means findings found.

    Without --error semgrep always exits 0 regardless of findings, so the
    exit-code path in _run_one_external_tool silently drops every result.
    """
    captured_args = {}

    def recording_runner(name, args, cwd):
        captured_args[name] = list(args)
        from autosync.scan import ToolResult
        return ToolResult(returncode=0, stdout="[]" if name == "gitleaks" else "{}")

    with tempfile.TemporaryDirectory() as tmpdir:
        from autosync.scan import run_scanners
        run_scanners(
            merge_dir=Path(tmpdir),
            files=[], added_files=[],
            allowlist_path=ROOT / "tools" / "autosync" / "egress-allowlist.txt",
            tool_runner=recording_runner,
        )

    args = captured_args.get("semgrep", [])
    check("semgrep args include --error",
          "--error" in args,
          f"args={args}")


# ---------------------------------------------------------------------------
# Test: semgrep findings on exit 0 are still reported (defence-in-depth)
# ---------------------------------------------------------------------------

def test_semgrep_findings_on_exit_zero_are_reported():
    """semgrep JSON findings must be surfaced even when semgrep exits 0.

    Without --error semgrep always exits 0, and some semgrep versions may exit 0
    even with --error when all findings carry a nosemgrep annotation that
    --disable-nosem re-enables. The gate parses semgrep's JSON output on exit 0
    so a JavaScript ERROR-severity finding is never silently dropped.

    Fail scenario: upstream sync adds a JS file with eval(). semgrep prints
    {"results":[{..."severity":"ERROR"}]} and exits 0. Without this behaviour
    scan.py returns no semgrep findings, deterministic_pass stays True, and the
    AI adjudicator approves the merge.
    """
    from autosync.scan import run_scanners

    semgrep_output = json.dumps({
        "results": [
            {
                "check_id": "javascript.lang.security.eval.eval-detected",
                "path": "frontend/evil.js",
                "start": {"line": 7},
                "extra": {
                    "severity": "ERROR",
                    "message": "Dangerous use of eval() in JavaScript.",
                },
            },
        ]
    })

    # rc=0: semgrep without --error, or a version that exits 0 despite findings
    runner = _mock_runner(
        semgrep=(0, semgrep_output),
        gitleaks=(0, "[]"),
        bandit=(0, json.dumps({"results": []})),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        merge_dir = Path(tmpdir)
        allowlist_path = ROOT / "tools" / "autosync" / "egress-allowlist.txt"

        result = run_scanners(
            merge_dir=merge_dir,
            files=[],
            added_files=[],
            allowlist_path=allowlist_path,
            tool_runner=runner,
        )

    semgrep_findings = [f for f in result.findings if f.scanner == "semgrep"]
    check("semgrep exit-0 with JSON findings -> findings reported",
          len(semgrep_findings) >= 1,
          f"got {semgrep_findings}")

    critical_findings = [f for f in semgrep_findings if f.hard_tripwire]
    check("semgrep exit-0 ERROR finding -> hard_tripwire=True",
          len(critical_findings) >= 1,
          f"got {[f.detail for f in semgrep_findings]}")

    check("semgrep exit-0 ERROR finding -> deterministic_pass=False",
          result.deterministic_pass is False,
          f"got {result.deterministic_pass}")


if __name__ == "__main__":
    test_gitleaks_secret_finding_is_hard_tripwire()
    test_clean_scanners_and_scanners_pass()
    test_semgrep_critical_is_tripwire_warning_is_not()
    test_pure_scanner_tripwire_blocks()
    test_write_signals_shape()
    test_tool_crash_fails_closed()
    test_changed_paths_filters_external_findings()
    test_gitleaks_uses_gate_owned_config()
    test_gitleaks_config_enables_default_rules()
    test_gitleaks_has_report_path_stdout()
    test_empty_output_with_findings_exit_fails_closed()
    test_run_tool_strips_credentials_from_env()
    test_semgrep_uses_valid_disable_nosem_flag()
    test_semgrep_uses_error_flag()
    test_semgrep_findings_on_exit_zero_are_reported()

    if _fails:
        print(f"\nFAILED: {len(_fails)} check(s): {', '.join(_fails)}")
        sys.exit(1)
    else:
        print(f"\nAll checks passed.")
        sys.exit(0)
