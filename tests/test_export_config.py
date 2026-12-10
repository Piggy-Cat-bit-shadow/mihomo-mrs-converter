import tempfile
import unittest
from pathlib import Path

import yaml

from converter.export_config import load_export_profile


class ExportConfigTest(unittest.TestCase):
    def test_dns_group_names_are_case_insensitively_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "export.yaml"
            path.write_text(yaml.safe_dump({
                "dns": {"groups": {"Zone": {"roles": ["direct"]}, "zone": {"roles": ["china"]}}},
            }), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "case-insensitively"):
                load_export_profile(path)
