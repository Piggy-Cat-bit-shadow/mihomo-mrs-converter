import os
import tempfile
import unittest
from pathlib import Path

from converter.identifiers import ensure_path_within, is_valid_artifact_id, validate_artifact_id, windows_path_key


class IdentifiersTest(unittest.TestCase):
    def test_valid_artifact_identifiers(self):
        valid_cases = [
            "valid-name",
            "China-domain",
            "segment-01-ip",
            "provider.123",
            "A_B_C",
            "v1.0.0",
        ]
        for name in valid_cases:
            self.assertTrue(is_valid_artifact_id(name), f"expected valid: {name}")
            self.assertEqual(validate_artifact_id(name), name)

    def test_windows_path_key_rejects_ads_and_keeps_ordinal_case(self):
        with self.assertRaisesRegex(ValueError, "alternate data streams"):
            windows_path_key("A.mrs::")
        self.assertNotEqual(windows_path_key(r"ruleset/straße.mrs"), windows_path_key(r"ruleset/strasse.mrs"))
        self.assertNotEqual(windows_path_key(r"\\server\share\x"), windows_path_key(r"\server\share\x"))
        self.assertEqual(windows_path_key(r"\\server\\share\x"), windows_path_key(r"\\server\share\x"))
        self.assertEqual(windows_path_key(r"\\\server\share\x"), windows_path_key(r"\\server\share\x"))
        self.assertNotEqual(windows_path_key(r"..\r\a"), windows_path_key(r"r\a"))
        self.assertNotEqual(windows_path_key("ruleset/ǅ.mrs"), windows_path_key("ruleset/ǆ.mrs"))
        self.assertEqual(windows_path_key("\\\\server\\share\\.."), windows_path_key("\\\\server\\share"))
        self.assertEqual(windows_path_key("\\\\server\\share\\..\\x"), windows_path_key("\\\\server\\share\\x"))
        self.assertEqual(windows_path_key("\\..\\file"), windows_path_key("\\file"))
        self.assertNotEqual(windows_path_key("ruleset/ß.mrs"), windows_path_key("ruleset/ẞ.mrs"))
        self.assertEqual(windows_path_key("ruleset/Σ.mrs"), windows_path_key("ruleset/σ.mrs"))
        self.assertNotEqual(windows_path_key("ruleset/İ.mrs"), windows_path_key("ruleset/i\u0307.mrs"))
        self.assertEqual(windows_path_key(r"ruleset//A.mrs."), windows_path_key(r"ruleset/a.mrs"))
        self.assertEqual(windows_path_key("C:/path/A.mrs"), windows_path_key(r"c:\path\a.mrs"))
        self.assertNotEqual(windows_path_key("C:/path/A.mrs"), windows_path_key("D:/path/A.mrs"))
        self.assertEqual(windows_path_key("C://path/A.mrs"), windows_path_key("C:/path/A.mrs"))
        self.assertNotEqual(windows_path_key("ruleset/\u212a.mrs"), windows_path_key("ruleset/k.mrs"))

    def test_invalid_artifact_identifiers(self):
        invalid_cases = [
            "",
            ".",
            "..",
            "../escape",
            "foo/bar",
            "foo\\bar",
            "name with spaces",
            "name\x00null",
            "name\nnewline",
            "name\ttab",
            "/absolute",
            "colon:test",
            "semi;test",
            "wild*card",
            "question?mark",
        ]
        for name in invalid_cases:
            self.assertFalse(is_valid_artifact_id(name), f"expected invalid: {name}")
            with self.assertRaises(SystemExit):
                validate_artifact_id(name)

    def test_ensure_path_within(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            inside = base / "domain" / "valid.mrs"
            resolved = ensure_path_within(inside, base)
            self.assertEqual(resolved, inside.resolve())

            outside = base.parent / "escape.txt"
            with self.assertRaises(SystemExit):
                ensure_path_within(outside, base)

            traversal = base / "domain" / ".." / ".." / "escape.txt"
            with self.assertRaises(SystemExit):
                ensure_path_within(traversal, base)

    def test_ensure_path_within_symlink_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            outside = Path(tempfile.mkdtemp()).resolve()
            secret_file = outside / "secret.txt"
            secret_file.write_text("secret")

            symlink_dir = base / "linked"
            try:
                os.symlink(outside, symlink_dir)
            except OSError as exc:
                self.skipTest(f"symlink creation is not permitted here: {exc}")

            target = symlink_dir / "secret.txt"
            with self.assertRaises(SystemExit):
                ensure_path_within(target, base)


if __name__ == "__main__":
    unittest.main()
