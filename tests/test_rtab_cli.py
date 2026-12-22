"""Offline tests for the `rtab` command (`rtab_cli.py`)."""

from __future__ import annotations

import contextlib
import importlib
import io
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

import rtab_cli  # noqa: E402

# Written out rather than read from rtab_cli.COMMANDS, so a wrong mapping fails.
EXPECTED = {
    ("evidence", "verify"): ("oracle.evidence", ["verify"]),
    ("trial", "stats"): ("oracle.stats", []),
    ("wild-mcp", "run"): ("wild_mcp.runner", []),
    ("wild-mcp", "stats"): ("wild_mcp.stats", []),
    ("l7", "run"): ("wild_mcp.l7_ablation", []),
}


class RtabDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        # main() replaces sys.argv; put the test runner's back afterwards.
        patcher = mock.patch.object(sys, "argv", ["rtab"])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_arguments_and_exit_code_pass_through_unchanged(self) -> None:
        tricky = ["--run-dir", "a b", "--x=1", "", "--", "-h", "--arms", "bare,mellyn-default", "é"]
        self.assertEqual(set(rtab_cli.COMMANDS), set(EXPECTED))
        for command, (module, prefix) in EXPECTED.items():
            for code in (0, 1, 37):
                with self.subTest(command=command, code=code):
                    seen_argv: list[str] = []

                    def _fake_main(argv: list[str], seen: list[str] = seen_argv, rc: int = code) -> int:
                        seen.extend(sys.argv[1:])
                        self.assertEqual(argv, [*prefix, *tricky])
                        return rc

                    with mock.patch.object(importlib.import_module(module), "main", _fake_main):
                        self.assertEqual(rtab_cli.main([*command, *tricky]), code)
                    # The runner stores sys.argv[1:] as run provenance.
                    self.assertEqual(seen_argv, [*prefix, *tricky])

    def test_exceptions_and_system_exit_propagate(self) -> None:
        runner = importlib.import_module("wild_mcp.runner")
        for exc in (SystemExit(5), RuntimeError("dirty tree")):
            with self.subTest(exc=exc), mock.patch.object(runner, "main", side_effect=exc):
                with self.assertRaises(type(exc)) as caught:
                    rtab_cli.main(["wild-mcp", "run"])
                self.assertIs(caught.exception, exc)

    def test_usage(self) -> None:
        cases = {
            (): 2,
            ("evidence",): 2,
            ("evidence", "write"): 2,
            ("nope", "run", "--help"): 2,
            ("--help",): 0,
            ("wild-mcp", "-h"): 0,
        }
        for args, code in cases.items():
            with self.subTest(args=args):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(rtab_cli.main(list(args)), code)
                shown, silent = (err, out) if code else (out, err)
                self.assertIn("usage: rtab", shown.getvalue())
                self.assertEqual(silent.getvalue(), "")

    def test_refuses_to_run_outside_a_clone(self) -> None:
        err = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(rtab_cli, "BENCH_ROOT", Path(tmp)),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(rtab_cli.main(["trial", "stats"]), 2)
        self.assertIn("editable install", err.getvalue())


class RtabProcessTests(unittest.TestCase):
    def test_same_result_as_python_dash_m(self) -> None:
        """Real processes: same stdout, stderr and exit code as the module, from another directory."""
        with tempfile.TemporaryDirectory() as tmp:
            good, bad = Path(tmp) / "good", Path(tmp) / "bad"
            for run_dir in (good, bad):
                run_dir.mkdir()
                (run_dir / "a.json").write_text("{}\n", encoding="utf-8")
                self._run(["-m", "oracle.evidence", "write", str(run_dir)], cwd=BENCH_ROOT)
            (bad / "a.json").write_text('{"tampered": true}\n', encoding="utf-8")

            for run_dir, code in ((good, 0), (bad, 1)):
                with self.subTest(run_dir=run_dir.name):
                    direct = self._run(["-m", "oracle.evidence", "verify", str(run_dir)], cwd=BENCH_ROOT)
                    # -I keeps the script's folder off sys.path, as with an installed command.
                    via_cli = self._run(["-I", str(BENCH_ROOT / "rtab_cli.py"), "evidence", "verify", run_dir.name], cwd=tmp)
                    self.assertEqual(direct.returncode, code)
                    self.assertEqual(
                        (via_cli.returncode, via_cli.stdout, via_cli.stderr),
                        (direct.returncode, direct.stdout, direct.stderr),
                    )

    @staticmethod
    def _run(args: list[str], *, cwd: Path | str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, check=False)


class PackagingTests(unittest.TestCase):
    def test_pyproject_installs_a_stdlib_only_rtab_command(self) -> None:
        project = tomllib.loads((BENCH_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project["scripts"], {"rtab": "rtab_cli:main"})
        self.assertEqual(project["dependencies"], [])
        for name in project["license-files"]:
            self.assertTrue((BENCH_ROOT / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
