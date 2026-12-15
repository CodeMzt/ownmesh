# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression test for libbox build-tree permissions; no Go, SDK, device or network."""

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libbox


class LibboxCopySourceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "module"
        (self.source / "nested" / "deep").mkdir(parents=True)
        (self.source / "go.mod").write_text("module example.invalid/libbox\n", "utf-8")
        (self.source / "go.sum").write_text("", "utf-8")
        (self.source / "nested" / "deep" / "main.go").write_text("package deep\n", "utf-8")
        self.addCleanup(self._make_source_writable)
        for path in sorted(self.source.rglob("*"), reverse=True):
            path.chmod(0o555 if path.is_dir() else 0o444)
        self.source.chmod(0o555)

    def _make_source_writable(self):
        for path in [self.source, *self.source.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)

    def test_readonly_cache_copy_keeps_source_and_exec_bits(self):
        before = {path: stat.S_IMODE(path.lstat().st_mode)
                  for path in [self.source, *self.source.rglob("*")]}
        tree = self.root / "src"
        libbox.copy_source(self.source, tree)

        after = {path: stat.S_IMODE(path.lstat().st_mode)
                 for path in [self.source, *self.source.rglob("*")]}
        self.assertEqual(before, after)
        self.assertFalse(before[self.source] & stat.S_IWUSR)

        dirs = (tree, tree / "nested", tree / "nested" / "deep")
        for path in dirs:
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertTrue(mode & stat.S_IWUSR, path)
            self.assertTrue(mode & stat.S_IXUSR, path)
            if os.name != "nt":
                self.assertEqual(mode, 0o755, path)
        for name in ("go.mod", "go.sum"):
            path = tree / name
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertTrue(mode & stat.S_IWUSR, path)
            if os.name != "nt":
                self.assertEqual(mode, 0o644, path)
        untouched = tree / "nested" / "deep" / "main.go"
        self.assertFalse(stat.S_IMODE(untouched.stat().st_mode) & stat.S_IWUSR)
        # gomobile bind creates src/build in the copied module root.
        build = tree / "build"
        build.mkdir()
        (build / "generated.go").write_text("package build\n", "utf-8")


if __name__ == "__main__":
    unittest.main()
