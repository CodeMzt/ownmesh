# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline tests for gradle_retry.sh and the Android CI cache/retry wiring."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
SCRIPT = HERE / "gradle_retry.sh"


def find_bash() -> str | None:
    if os.name == "nt":
        candidates: list[Path] = []
        git = shutil.which("git")
        if git:
            git_path = Path(git)
            candidates.extend(
                [
                    git_path.parent / "bash.exe",
                    git_path.parent.parent / "bin" / "bash.exe",
                ]
            )
        for root in (
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramW6432"),
            os.environ.get("ProgramFiles(x86)"),
            r"C:\Program Files",
        ):
            if root:
                candidates.append(Path(root) / "Git" / "bin" / "bash.exe")
        local = os.environ.get("LOCALAPPDATA")
        if local:
            candidates.append(Path(local) / "Programs" / "Git" / "bin" / "bash.exe")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        return None
    for candidate in (shutil.which("bash"), "/bin/bash", "/usr/bin/bash"):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


class GradleRetryTest(unittest.TestCase):
    def setUp(self):
        bash = find_bash()
        if bash is None:
            self.skipTest("bash is required for the offline retry helper check")
        self.bash = bash
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.count_file = self.root / "count"
        self.sleep_log = self.root / "sleep.log"
        self.bash_env = self.root / "bash_env.sh"
        self.bash_env.write_text(
            "sleep() { printf '%s\\n' \"$1\" >> \"$FAKE_SLEEP_LOG\"; }\n",
            encoding="utf-8",
            newline="\n",
        )
        self.fake_command = self.root / "fake_gradle.sh"
        self.fake_command.write_text(
            "#!/bin/sh\n"
            "count=0\n"
            "if [ -f \"$FAKE_COUNT_FILE\" ]; then count=$(cat \"$FAKE_COUNT_FILE\"); fi\n"
            "count=$((count + 1))\n"
            "printf '%s\\n' \"$count\" > \"$FAKE_COUNT_FILE\"\n"
            "if [ \"$count\" -le \"$FAKE_FAIL_ATTEMPTS\" ]; then\n"
            "  printf '%s\\n' \"$FAKE_FAIL_MESSAGE\" >&2\n"
            "  exit \"$FAKE_FAIL_EXIT\"\n"
            "fi\n"
            "printf 'fake gradle success attempt %s\\n' \"$count\"\n"
            "exit 0\n",
            encoding="utf-8",
            newline="\n",
        )

    def run_helper(self, *prefix: str, fail_attempts: int = 0, fail_message: str = "", fail_exit: int = 1):
        env = os.environ.copy()
        env.update(
            {
                "PATH": str(self.bin) + os.pathsep + env.get("PATH", ""),
                "FAKE_COUNT_FILE": str(self.count_file),
                "FAKE_FAIL_ATTEMPTS": str(fail_attempts),
                "FAKE_FAIL_MESSAGE": fail_message,
                "FAKE_FAIL_EXIT": str(fail_exit),
                "FAKE_SLEEP_LOG": str(self.sleep_log),
                "BASH_ENV": str(self.bash_env),
            }
        )
        return subprocess.run(
            [self.bash, str(SCRIPT), *prefix, "--", "sh", str(self.fake_command)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def attempt_count(self) -> int:
        return int(self.count_file.read_text(encoding="utf-8").strip())

    def sleep_calls(self) -> list[str]:
        if not self.sleep_log.exists():
            return []
        return self.sleep_log.read_text(encoding="utf-8").splitlines()

    def test_success_runs_once_without_sleep(self):
        result = self.run_helper("--cache-miss", fail_attempts=0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attempt_count(), 1)
        self.assertEqual(self.sleep_calls(), [])
        self.assertIn("fake gradle success attempt 1", result.stdout)

    def test_non_429_failure_is_not_retried_and_exit_code_is_preserved(self):
        message = "Could not GET dependency: status code 503 from server"
        result = self.run_helper("--cache-miss", fail_attempts=5, fail_message=message, fail_exit=17)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(self.attempt_count(), 1)
        self.assertEqual(self.sleep_calls(), [])
        self.assertIn(message, result.stdout)

    def test_non_http_429_text_is_not_treated_as_http_429(self):
        message = "connect to port 429 failed: connection refused"
        result = self.run_helper("--cache-miss", fail_attempts=5, fail_message=message, fail_exit=19)
        self.assertEqual(result.returncode, 19)
        self.assertEqual(self.attempt_count(), 1)
        self.assertEqual(self.sleep_calls(), [])
        self.assertIn(message, result.stdout)

    def test_429_without_cache_miss_is_not_retried(self):
        message = "Received status code 429 from server: Too Many Requests"
        result = self.run_helper(fail_attempts=5, fail_message=message, fail_exit=23)
        self.assertEqual(result.returncode, 23)
        self.assertEqual(self.attempt_count(), 1)
        self.assertEqual(self.sleep_calls(), [])
        self.assertIn(message, result.stdout)

    def test_429_cache_miss_retries_once_after_40s_and_preserves_final_exit(self):
        message = "Received status code 429 from server: Too Many Requests"
        result = self.run_helper("--cache-miss", fail_attempts=5, fail_message=message, fail_exit=23)
        self.assertEqual(result.returncode, 23)
        self.assertEqual(self.attempt_count(), 2)
        self.assertEqual(self.sleep_calls(), ["40"])
        self.assertGreaterEqual(result.stdout.count(message), 2)
        self.assertIn("waiting 40s before one retry", result.stderr.lower())

    def test_429_cache_miss_retry_can_succeed(self):
        message = "Could not GET dependency: HTTP/1.1 429 Too Many Requests"
        result = self.run_helper("--cache-miss", fail_attempts=1, fail_message=message, fail_exit=23)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.attempt_count(), 2)
        self.assertEqual(self.sleep_calls(), ["40"])
        self.assertIn(message, result.stdout)
        self.assertIn("fake gradle success attempt 2", result.stdout)

    def test_usage_without_command_exits_2(self):
        result = subprocess.run(
            [self.bash, str(SCRIPT)],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_android_workflow_cache_and_retry_wiring(self):
        workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830", workflow)
        self.assertIn("actions/cache/save@0057852bfaa89a56745cba8c7296529d2fc39830", workflow)
        for path in (
            "~/.gradle/caches/modules-2/files-2.1",
            "~/.gradle/caches/modules-2/metadata-*",
            "~/.gradle/wrapper/dists",
        ):
            self.assertIn(path, workflow)
        self.assertIn("runner.os", workflow)
        self.assertIn("runner.arch", workflow)
        self.assertIn("hashFiles(", workflow)
        self.assertIn("steps.gradle-cache.outputs.cache-hit != 'true'", workflow)
        self.assertIn("github.event_name == 'push'", workflow)
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("bash tools/gradle_retry.sh", workflow)
        expected_key = (
            "gradle-deps-v1-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles("
            "'apps/android/gradle.properties', "
            "'apps/android/settings.gradle.kts', "
            "'apps/android/build.gradle.kts', "
            "'apps/android/app/build.gradle.kts', "
            "'apps/android/gradle/libs.versions.toml', "
            "'apps/android/gradle/wrapper/gradle-wrapper.properties', "
            "'apps/android/gradle/wrapper/gradle-wrapper.jar') }}"
        )
        self.assertEqual(workflow.count(f"key: {expected_key}"), 2)

    def test_windows_prefers_git_bash_over_wsl_bash(self):
        if os.name != "nt":
            self.skipTest("Windows-only Git Bash resolution check")
        bash = find_bash()
        self.assertIsNotNone(bash)
        resolved = str(bash).lower()
        self.assertTrue(resolved.endswith("bash.exe"), resolved)
        self.assertNotIn("system32", resolved)


if __name__ == "__main__":
    unittest.main()
