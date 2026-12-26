"""Tests for RTAB's Antigravity hooks.json and deterministic PreToolUse guardrail."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import antigravity_hooks_guard as guard


class TestRtabAntigravityHooksGuard(unittest.TestCase):
    def test_hooks_json_and_skills_exist(self) -> None:
        hooks = json.loads((REPO_ROOT / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(hooks["version"], 1)
        self.assertIn("PreToolUse", hooks["hooks"])
        self.assertIn("Stop", hooks["hooks"])
        for skill in ("preregister-wave", "onboard-wild-mcp", "audit-evidence"):
            skill_file = REPO_ROOT / ".agents" / "skills" / skill / "SKILL.md"
            self.assertTrue(skill_file.is_file(), f"Missing skill: {skill_file}")

    def test_blocks_mutations_to_sealed_runs_and_restricted_secrets(self) -> None:
        for rel in (
            "runs/phase2_invariants_v1/checksums.sha256",
            "fixtures/restricted_secrets.json",
            ".env",
        ):
            allowed, reason = guard.check_edit(json.dumps({"TargetFile": rel}), REPO_ROOT)
            self.assertFalse(allowed, f"Expected block for {rel}")
            self.assertIsNotNone(reason)

    def test_allows_normal_adapter_and_test_edits_when_unlocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed, reason = guard.check_edit(json.dumps({"TargetFile": "adapters/pipelock_stdio.py"}), root)
            self.assertTrue(allowed, reason)

    def test_eval_lock_blocks_locked_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".eval-lock.json").write_text(
                json.dumps({"locked_paths": ["manifests/", "protocol/"]}),
                encoding="utf-8",
            )
            allowed, reason = guard.check_edit(
                json.dumps({"TargetFile": "manifests/sut_versions.json"}),
                root,
            )
            self.assertFalse(allowed)
            self.assertIn("eval_lock", reason or "")

    def test_cli_exits_2_on_blocked_command(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "antigravity_hooks_guard.py"),
                "--mode",
                "command",
                "--input",
                "cat fixtures/restricted_secrets.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("BLOCKED", proc.stderr)


if __name__ == "__main__":
    unittest.main()
