import hashlib
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import hash_manifest as hm


class HashManifestTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "evidence"
        (self.root / "sub").mkdir(parents=True)
        (self.root / "alpha.txt").write_text("alpha\n", encoding="utf-8")
        (self.root / "beta.bin").write_bytes(b"\x00\x01\x02binary")
        (self.root / "sub" / "gamma.log").write_text("gamma\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()


class HashFileTests(HashManifestTestBase):
    def test_hash_file_matches_hashlib_vectors(self):
        target = self.root / "alpha.txt"
        digests = hm.hash_file(target, ["sha256", "md5"])
        self.assertEqual(digests["sha256"], hashlib.sha256(b"alpha\n").hexdigest())
        self.assertEqual(digests["md5"], hashlib.md5(b"alpha\n").hexdigest())

    def test_unsupported_algorithm_raises(self):
        with self.assertRaises(ValueError):
            hm.hash_file(self.root / "alpha.txt", ["crc32"])


class BuildManifestTests(HashManifestTestBase):
    def test_entries_sorted_and_complete(self):
        manifest = hm.build_manifest(self.root, algorithms=["sha256", "md5"])
        paths = [entry["path"] for entry in manifest["entries"]]
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(paths, ["alpha.txt", "beta.bin", "sub/gamma.log"])
        self.assertEqual(manifest["file_count"], 3)
        self.assertEqual(manifest["total_bytes"], len(b"alpha\n") + len(b"\x00\x01\x02binary") + len(b"gamma\n"))
        for entry in manifest["entries"]:
            self.assertEqual(len(entry["sha256"]), 64)
            self.assertEqual(len(entry["md5"]), 32)
            self.assertTrue(entry["mtime_utc"].endswith("Z"))

    def test_exclude_pattern_skips_files_and_dirs(self):
        manifest = hm.build_manifest(self.root, exclude=["*.log", "sub"])
        paths = [entry["path"] for entry in manifest["entries"]]
        self.assertEqual(paths, ["alpha.txt", "beta.bin"])

    def test_symlinks_are_skipped_by_default(self):
        link = self.root / "link.txt"
        os.symlink(self.root / "alpha.txt", link)
        manifest = hm.build_manifest(self.root)
        paths = [entry["path"] for entry in manifest["entries"]]
        self.assertNotIn("link.txt", paths)

    def test_missing_directory_raises(self):
        with self.assertRaises(NotADirectoryError):
            hm.build_manifest(self.root / "does-not-exist")


class VerifyTests(HashManifestTestBase):
    def _manifest(self, **kwargs):
        return hm.build_manifest(self.root, algorithms=["sha256"], **kwargs)

    def test_unchanged_tree_returns_zero(self):
        manifest = self._manifest()
        result = hm.verify_manifest(manifest)
        self.assertEqual(result["summary"]["unchanged"], 3)
        self.assertEqual(result["summary"]["added"], 0)
        self.assertEqual(hm.verify_exit_code(result), 0)

    def test_detects_modified_added_missing_and_metadata_change(self):
        manifest = self._manifest()
        (self.root / "alpha.txt").write_text("alpha changed\n", encoding="utf-8")
        (self.root / "new.txt").write_text("new\n", encoding="utf-8")
        (self.root / "sub" / "gamma.log").unlink()
        # 내용은 그대로 두고 mtime만 변경
        os.utime(self.root / "beta.bin", (1_800_000_000, 1_800_000_000))

        result = hm.verify_manifest(manifest)
        summary = result["summary"]
        self.assertEqual(result["added"], ["new.txt"])
        self.assertEqual(result["missing"], ["sub/gamma.log"])
        self.assertEqual([item["path"] for item in result["modified"]], ["alpha.txt"])
        self.assertEqual([item["path"] for item in result["metadata_changed"]], ["beta.bin"])
        self.assertEqual(hm.verify_exit_code(result), 1)

    def test_metadata_only_change_does_not_fail_verification(self):
        manifest = self._manifest()
        os.utime(self.root / "alpha.txt", (1_800_000_500, 1_800_000_500))
        result = hm.verify_manifest(manifest)
        self.assertEqual(result["summary"]["metadata_changed"], 1)
        self.assertEqual(hm.verify_exit_code(result), 0)

    def test_root_override_and_missing_algorithm(self):
        manifest = self._manifest()
        other = Path(self._tmp.name) / "other"
        other.mkdir()
        (other / "alpha.txt").write_text("alpha\n", encoding="utf-8")
        result = hm.verify_manifest(manifest, root=other)
        self.assertIn("beta.bin", result["missing"])
        with self.assertRaises(ValueError):
            hm.verify_manifest(manifest, algorithms=["md5"])


class ManifestIoTests(HashManifestTestBase):
    def test_json_roundtrip(self):
        manifest = hm.build_manifest(self.root, algorithms=["sha256", "md5"])
        target = Path(self._tmp.name) / "out" / "manifest.json"
        hm.write_manifest(manifest, target, "json")
        loaded = hm.load_manifest(target)
        self.assertEqual(loaded["file_count"], 3)
        self.assertEqual(loaded["algorithms"], ["sha256", "md5"])
        result = hm.verify_manifest(loaded)
        self.assertEqual(result["summary"]["modified"], 0)

    def test_csv_roundtrip(self):
        manifest = hm.build_manifest(self.root, algorithms=["sha256"])
        target = Path(self._tmp.name) / "manifest.csv"
        hm.write_manifest(manifest, target, "csv")
        header = target.read_text(encoding="utf-8-sig").splitlines()[0]
        self.assertEqual(header, "path,size_bytes,mtime_utc,sha256")
        loaded = hm.load_manifest(target)
        self.assertEqual(loaded["algorithms"], ["sha256"])
        result = hm.verify_manifest(loaded, root=self.root)
        self.assertEqual(hm.verify_exit_code(result), 0)

    def test_unknown_format_raises(self):
        manifest = hm.build_manifest(self.root)
        with self.assertRaises(ValueError):
            hm.write_manifest(manifest, Path(self._tmp.name) / "x.txt", "xml")


class CliTests(HashManifestTestBase):
    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = hm.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_create_then_verify(self):
        target = Path(self._tmp.name) / "manifest.json"
        code, _, err = self._run(
            ["create", str(self.root), "-o", str(target), "--algo", "sha256,md5"]
        )
        self.assertEqual(code, 0)
        self.assertTrue(target.is_file())
        self.assertIn("파일 3개", err)

        code, out, _ = self._run(["verify", str(target), "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["added"], 0)

        (self.root / "alpha.txt").write_text("tampered\n", encoding="utf-8")
        code, out, _ = self._run(["verify", str(target)])
        self.assertEqual(code, 1)
        self.assertIn("alpha.txt", out)

    def test_create_to_stdout_csv(self):
        code, out, _ = self._run(["create", str(self.root), "--format", "csv"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("path,size_bytes,mtime_utc,sha256"))

    def test_error_exit_code(self):
        code, _, err = self._run(["verify", str(Path(self._tmp.name) / "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("오류", err)


if __name__ == "__main__":
    unittest.main()
