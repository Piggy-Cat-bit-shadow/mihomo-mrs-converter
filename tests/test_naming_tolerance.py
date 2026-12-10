"""Naming rules: derived <first-rule-set>-<Role>, explicit override, local failures."""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from converter.model import BuildConfig, PlannedBlock
from converter.optimize import optimize_config
from converter.pipeline import build
from converter.preflight import PreflightError, run_preflight
from converter.state import read_managed_manifest
from tests.support import normalized, semantic_config


def block(rules, role="global", name=None):
    value = {"role": role, "rules": list(rules)}
    if name:
        value["name"] = name
    return {"segment": value}


class NamingBuildTest(unittest.TestCase):
    def setUp(self):
        if not shutil.which("mihomo"):
            self.skipTest("real mihomo binary is required")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dist = self.root / "dist"
        self.input = self.root / "rules.yaml"
        self.export = self.root / "export.yaml"
        self.export.write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct"]}, "Global": {"roles": ["global"]}}},
        }), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write_rules(self, rules):
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "A": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/a"},
                "B": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/b"},
            },
            "rules": rules,
        }), encoding="utf-8")

    def build(self):
        no_op = {"route": {}}
        def fetch(url, headers, cache):
            return "payload:\n- example.com\n"
        with patch("converter.net.fetch_text", side_effect=fetch), \
             patch("converter.pipeline.export_egern", return_value=no_op), \
             patch("converter.pipeline.export_loon", return_value=no_op), \
             patch("converter.pipeline.export_singbox", return_value=no_op), \
             patch("converter.pipeline.export_singbox_dns", return_value=no_op):
            return build(BuildConfig(
                self.input, self.dist, "https://example.invalid/repo/main", shutil.which("mihomo"), None,
                export_config=self.export,
            ))

    def test_artifacts_use_first_rule_set_and_role(self):
        self.write_rules([
            block(["RULE-SET,A,DIRECT"], role="direct"),
            block(["RULE-SET,B,Proxy"], role="global"),
            "MATCH,DIRECT",
        ])
        run_preflight(self.input, self.export)
        self.build()
        manifest = read_managed_manifest(self.dist)
        self.assertEqual(sorted(manifest["providers"]), ["A-Direct-domain", "B-Global-domain"])
        self.assertTrue((self.dist / "domain" / "A-Direct-domain.mrs").exists())
        self.assertTrue((self.dist / "domain" / "B-Global-domain.mrs").exists())

    def test_explicit_name_controls_the_artifact(self):
        self.write_rules([
            block(["RULE-SET,A,DIRECT"], role="direct", name="Custom"),
            block(["RULE-SET,B,Proxy"], role="global"),
            "MATCH,DIRECT",
        ])
        run_preflight(self.input, self.export)
        self.build()
        self.assertTrue((self.dist / "domain" / "Custom-domain.mrs").exists())

    def test_duplicate_names_fail_locally(self):
        self.write_rules([
            block(["RULE-SET,A,DIRECT"], role="direct", name="Same"),
            block(["RULE-SET,B,Proxy"], role="global", name="same"),
            "MATCH,DIRECT",
        ])
        with self.assertRaisesRegex(PreflightError, "duplicates segment name"):
            run_preflight(self.input, self.export)

    def test_rule_set_outside_a_block_fails_locally(self):
        self.write_rules([block(["RULE-SET,A,DIRECT"], role="direct"), "RULE-SET,B,Proxy", "MATCH,DIRECT"])
        with self.assertRaisesRegex(PreflightError, "must be declared inside a segment block"):
            run_preflight(self.input, self.export)


class ExplicitBlockBoundaryTest(unittest.TestCase):
    def test_adjacent_same_policy_blocks_are_not_merged(self):
        semantic = semantic_config(
            providers=[
                normalized("A", "A", "domain", ["a.example"]),
                normalized("B", "B", "domain", ["b.example"]),
            ],
            rules=["RULE-SET,A,Proxy", "RULE-SET,B,Proxy"],
            blocks=[
                PlannedBlock(0, 1, ("RULE-SET", "Proxy"), ("", ""), ("A",), "A-Global", "A-Global", "global"),
                PlannedBlock(1, 2, ("RULE-SET", "Proxy"), ("", ""), ("B",), "B-Global", "B-Global", "global"),
            ],
        )
        final = optimize_config(semantic)
        self.assertEqual([provider.name for provider in final.providers], ["A-Global-domain", "B-Global-domain"])
        self.assertEqual(final.rules, ("RULE-SET,A-Global-domain,Proxy", "RULE-SET,B-Global-domain,Proxy"))

    def test_derived_name_keeps_one_source(self):
        semantic = semantic_config(
            providers=[normalized("Lan", "Lan-domain", "domain", ["a.example"])],
            rules=["RULE-SET,Lan-domain,DIRECT"],
            blocks=[PlannedBlock(0, 1, ("RULE-SET", "DIRECT"), ("", ""), ("Lan-domain",), "Lan-Direct", "Lan-Direct", "direct")],
        )
        final = optimize_config(semantic)
        self.assertEqual([provider.name for provider in final.providers], ["Lan-Direct-domain"])


if __name__ == "__main__":
    unittest.main()
