# SPDX-License-Identifier: GPL-3.0-or-later
"""No SDK, device, credentials or Go module downloads are needed for these tests."""

import base64
import hashlib
import re
import stat
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import native_closure
import source_archive
from source_archive import Sources, digest, go_sum, name_check
from source_embeds import MODULE, inspect_gzip
from source_sbom import sbom


class TestSourceArchive(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "native.zip"
        self.bundle = Sources([self.root])
        self.bundle.add("vendor/package/file.go", b"package hello\n")
        self.bundle.add("LICENSE", b"license\n")

    def test_repeated_writes_are_deterministic_and_order_independent(self):
        other = Sources()
        for name, data in reversed(self.bundle.files.items()):
            other.add(name, data)
        self.bundle.write(self.path)
        data = self.path.read_bytes()
        other.write(self.path)
        self.assertEqual(data, self.path.read_bytes())
        self.bundle.verify(self.path, digest(data))
        with self.assertRaises(SystemExit):
            self.bundle.verify(self.path, "0" * 64)

    def test_names(self):
        for name in (
            "",
            "/",
            "../escape",
            "safe/./file",
            "bad\0name",
            "bad\rname",
            "C:bad",
            "/etc/myfile",
            "//bad/share",
            r"x\name",
            "A//b",
            "x/NUL.txt",
            "COM1",
            "x/.env",
            "test.",
            "x/thing.so",
            "x/key.pem",
            ".git/config",
            "x/stream:data",
            "nested/../../outside",
            "a" * 231,
        ):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                name_check(name)
        with self.assertRaises(SystemExit):
            self.bundle.add("license", b"collision")
        with self.assertRaises(SystemExit):
            self.bundle.add("sha256sums", b"collision")
        self.bundle.add("LICENSE/subdir", b"shadow")
        with self.assertRaises(SystemExit):
            self.bundle.write(self.path)

    def test_tamper_and_omission_rejected_even_with_new_digest_and_index(self):
        for name, body in (
            ("vendor/package/file.go", b"package changed"),
            ("other.go", b"package hello\n"),
            (None, b""),
        ):
            other = Sources()
            other.add("LICENSE", b"license\n")
            if name:
                other.add(name, body)
            other.write(self.path)
            with self.assertRaises(SystemExit):
                self.bundle.verify(self.path, digest(self.path.read_bytes()))

    def test_embed_requires_both_npm_bytes_and_upstream_integrity(self):
        payload = b"fixture"
        z = zlib.compressobj(wbits=31)
        data = z.compress(payload) + z.flush(zlib.Z_SYNC_FLUSH)
        sri = base64.b64encode(hashlib.sha384(payload).digest()).decode()
        generator = f'fetchHashed("https://unpkg.com/test@1", "{sri}")'
        self.assertEqual(inspect_gzip(data, payload, generator, "test@1"), sri)
        for raw, expected, origin in (
            (data[:-1], payload, generator),
            (data, payload + b"!", generator),
            (data, payload, generator.replace(sri, "bad")),
        ):
            with self.assertRaises(SystemExit):
                inspect_gzip(raw, expected, origin, "test@1")

    def test_sbom_references_close_over_native_and_embedded_dependencies(self):
        role = {
            "targets": {
                "arm64-v8a": {
                    "dependencies": [(MODULE, "v1", "h1:test")],
                    "core": "go.so",
                    "elf": {"go.so": "a" * 64, "napi.so": "b" * 64},
                }
            }
        }
        result = sbom(
            {
                "kernel-check": role,
                "verifier": role,
                "embedded": {
                    "js": {
                        "version": "1",
                        "payload_sha384": "test",
                        "asset_sha256": "x",
                    }
                },
            }
        )
        refs = {obj["bom-ref"] for obj in result["components"]}
        refs.add(result["metadata"]["component"]["bom-ref"])
        edges = {obj["ref"]: obj["dependsOn"] for obj in result["dependencies"]}
        self.assertEqual(set(edges), refs)
        self.assertTrue(all(set(children) <= refs for children in edges.values()))
        self.assertEqual(edges[f"kernel-check:{MODULE}@v1"], ["pkg:npm/js@1"])

    def test_symlink_metadata_is_rejected(self):
        self.bundle.write(self.path)
        with zipfile.ZipFile(self.path, "a") as archive:
            archive.getinfo("LICENSE").external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.comment = b""
        with self.assertRaises(SystemExit):
            self.bundle.verify(self.path, digest(self.path.read_bytes()))

    def test_private_bytes_size_and_file_count(self):
        for value in (str(self.root).encode(), b"-" * 5 + b"BEGIN PRIVATE KEY"):
            with self.assertRaises(SystemExit):
                Sources([self.root]).add("source.go", value)
        for key in ("MAX_BYTES", "MAX_FILE", "MAX_COUNT"):
            with patch.object(source_archive, key, 0), self.assertRaises(SystemExit):
                Sources().add("ok.go", b"1")

    def test_module_checksums_cover_unselected_files_and_unpacked_sources(self):
        mod = b"module example.org/sample\n"
        prefix = "example.org/sample@v1.0.0/"
        files = {
            "LICENSE": b"text",
            "main.go": b"package main",
            "unused.go": b"// skip",
        }
        expected = go_sum(
            {prefix + n: hashlib.sha256(b).hexdigest() for n, b in files.items()}
        )
        checksum = go_sum({"go.mod": digest(mod)})
        module = {
            "Path": "example.org/sample",
            "Version": "v1.0.0",
            "Sum": expected,
            "GoModSum": checksum,
        }
        sums = {
            f"example.org/sample v1.0.0 {expected}",
            f"example.org/sample v1.0.0/go.mod {checksum}",
        }
        cache = self.root / "cache/download/example.org/sample/@v"
        cache.mkdir(parents=True)
        (cache / "v1.0.0.mod").write_bytes(mod)
        source = self.root / "main.go"
        source.write_bytes(files["main.go"])

        def run():
            with zipfile.ZipFile(cache / "v1.0.0.zip", "w") as archive:
                for name, data in files.items():
                    archive.writestr(prefix + name, data)
            bundle = Sources()
            with patch.object(native_closure, "CACHE", self.root):
                native_closure.module_files(
                    bundle, "kernel", module, {"main.go": source}, sums
                )
            self.assertIn("kernel/vendor/example.org/sample/LICENSE", bundle.files)
            self.assertNotIn("kernel/vendor/example.org/sample/unused.go", bundle.files)

        run()
        source.write_bytes(b"package forged")
        with self.assertRaises(SystemExit):
            run()
        source.write_bytes(files["main.go"])
        files["unused.go"] = b"// forged"
        with self.assertRaises(SystemExit):
            run()


class TestRfbNativeBoundary(unittest.TestCase):
    """Static checks for the 8.5b HarmonyOS NAPI/presenter build inputs."""

    def setUp(self):
        self.app = Path(__file__).resolve().parents[1]
        self.cpp = self.app / "entry/src/main/cpp"
        self.tools = self.app / "tools"
        self.index = (self.cpp / "types/libownmeshremote/Index.d.ts").read_text(encoding="utf-8")

    def test_w11_sources_and_build_script_are_pinned(self):
        for name in ("CMakeLists.txt", "ownmesh_napi.cpp", "presenter.cpp", "presenter.h"):
            self.assertTrue((self.cpp / name).is_file(), name)
        self.assertTrue((self.tools / "build-native.ps1").is_file())
        cmake = (self.cpp / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn("ownmesh_napi.cpp", cmake)
        self.assertIn("presenter.cpp", cmake)
        self.assertIn("libace_napi.z.so", cmake)
        script = (self.tools / "build-native.ps1").read_text(encoding="utf-8")
        self.assertIn("rev-parse HEAD", script)
        self.assertIn("mesh_*", script)
        self.assertIn("ownmesh-rfbfixture-transport-tcp-v1", script)
        self.assertIn("-Tags", script)
        napi = (self.cpp / "ownmesh_napi.cpp").read_text(encoding="utf-8")
        self.assertIn("napi_create_async_work", napi)
        self.assertIn("napi_create_threadsafe_function", napi)
        presenter = (self.cpp / "presenter.cpp").read_text(encoding="utf-8")
        self.assertIn("OH_NativeWindow_CreateNativeWindowFromSurfaceId", presenter)
        self.assertIn("NATIVEBUFFER_PIXEL_FMT_RGBA_8888", presenter)
        self.assertIn("mesh_poll_frame", presenter)
        self.assertIn("mesh_copy_frame", presenter)

    def test_index_declarations_match_napi_exports(self):
        declared = set(re.findall(r"export function (\w+)\s*\(", self.index))
        napi = (self.cpp / "ownmesh_napi.cpp").read_text(encoding="utf-8")
        exported = set(re.findall(r'\{"(\w+)", nullptr, \w+, nullptr, nullptr, nullptr, napi_default', napi))
        self.assertEqual(declared, exported)
        self.assertIn("attachSurface", declared)
        self.assertIn("surfaceStatus", declared)
        self.assertIn("detachSurface", declared)
        self.assertIn("remoteFrameStats", declared)
        self.assertNotIn("onFrame", self.index)
        self.assertNotIn("ArrayBuffer", self.index)
        self.assertIn("RGBA", self.index)
        self.assertNotIn("RGBX", self.index)

    def test_fixture_hap_builder_reuses_locked_helpers(self):
        builder = (self.tools / "build-rfb-fixture-hap.py").read_text(encoding="utf-8")
        self.assertIn("from kernel_case import notices", builder)
        self.assertIn("from ohos_build import sha", builder)
        self.assertIn("libownmeshremote.so", builder)
        driver = (self.tools / "emulator-rfb-test.py").read_text(encoding="utf-8")
        self.assertIn("rport", driver)
        self.assertIn("snapshot_display", driver)
        self.assertIn("SHA256SUMS", driver)
        self.assertIn("PASS HarmonyOS API 24 RFB", driver)
        self.assertNotIn("personal-network", driver)
        self.assertNotIn("native_lab.py", driver)

    def test_lifecycle_cancel_and_password_invariants(self):
        presenter = (self.cpp / "presenter.cpp").read_text(encoding="utf-8")
        self.assertIn("OH_NativeWindow_NativeObjectReference", presenter)
        self.assertIn("OH_NativeWindow_NativeObjectUnreference", presenter)
        self.assertIn("StopCurrentLocked", presenter)
        self.assertIn("stats_.erase(session)", presenter)
        self.assertIn("kStopped", presenter)
        self.assertIn("stopped.load()", presenter)
        napi = (self.cpp / "ownmesh_napi.cpp").read_text(encoding="utf-8")
        self.assertIn("RemoveTopLevelStringField", napi)
        self.assertIn("opening", napi)
        self.assertIn("ClearString", napi)
        self.assertIn("record.params = baseParams", napi)
        self.assertNotIn("record.params = request", napi)
        script = (self.tools / "build-native.ps1").read_text(encoding="utf-8")
        self.assertIn("Fixture builds (-Tags rfbfixture) require an explicit separate -Out directory.", script)
        self.assertIn("marker scan", script)
        driver = (self.tools / "emulator-rfb-test.py").read_text(encoding="utf-8")
        self.assertIn("OWNMESH_HARMONY_TOOLS", driver)
        self.assertIn("MultiFixture", driver)
        self.assertIn("close reopen OK", driver)
        self.assertIn("surface rebuild OK", driver)
        page = (self.tools / "rfb-fixture-page.ets").read_text(encoding="utf-8")
        self.assertIn("CloseReopen", page)
        self.assertIn("RebuildSurface", page)


if __name__ == "__main__":
    unittest.main()
