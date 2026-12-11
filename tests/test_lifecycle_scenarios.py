import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from converter.model import BuildConfig
from converter.pipeline import build
from converter.state import read_managed_manifest


def block(name, role, rules):
    return {"segment": {"name": name, "role": role, "rules": list(rules)}}


class LifecycleScenariosTest(unittest.TestCase):
    def setUp(self):
        self.mihomo = shutil.which("mihomo")
        if not self.mihomo:
            self.skipTest("real mihomo binary is required")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.input = self.root / "input.yaml"
        self.dist = self.root / "dist"

    def tearDown(self):
        self._tmp.cleanup()

    def fetch(self, url, headers, cache):
        name = url.rsplit("/", 1)[-1]
        return f"payload:\n- {name}.example\n"

    def build(self, **kwargs):
        no_op = {"route": {}}
        with patch("converter.net.fetch_text", side_effect=self.fetch), \
             patch("converter.pipeline.export_egern", return_value=no_op), \
             patch("converter.pipeline.export_loon", return_value=no_op), \
             patch("converter.pipeline.export_singbox", return_value=no_op), \
             patch("converter.pipeline.export_singbox_dns", return_value=no_op), \
             patch("converter.pipeline.export_dns", return_value=no_op):
            return build(BuildConfig(
                self.input, self.dist, "https://example.invalid/repo/main", self.mihomo, None, **kwargs,
            ))

    def test_scenario_a_managed_lifecycle_refresh_rename_delete(self):
        complete = self.root / "complete.yaml"
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"},
                "Scholar": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/scholar"},
            },
            "rules": [
                "DOMAIN,generated.example,DIRECT",
                block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]),
                block("Global", "global", ["RULE-SET,Scholar,Proxy"]),
                "MATCH,DIRECT",
            ],
        }))
        self.build()
        manifest = read_managed_manifest(self.dist)
        self.assertIsNotNone(manifest)
        self.assertIn("Direct-domain", manifest["providers"])
        self.assertIn("Global-domain", manifest["providers"])

        first_generated = yaml.safe_load((self.dist / "generated" / "mihomo-rules.yaml").read_text(encoding="utf-8"))
        complete.write_text(yaml.safe_dump({
            "rule-providers": {
                "Direct-domain": first_generated["rule-providers"]["Direct-domain"],
                "Global-domain": first_generated["rule-providers"]["Global-domain"],
                "UserCustom": {"type": "file", "behavior": "classical", "path": "./custom.yaml"},
            },
            "rules": [
                "DOMAIN,generated.example,DIRECT",
                "DOMAIN,user-first.com,DIRECT",
                "RULE-SET,Direct-domain,DIRECT",
                "RULE-SET,Global-domain,Proxy",
                "DOMAIN,user-last.com,Proxy",
                "MATCH,Proxy",
            ],
        }))

        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"},
                "me-pure": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/ai"},
            },
            "rules": [
                "DOMAIN,generated.example,DIRECT",
                block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]),
                block("AI", "ai", ["RULE-SET,me-pure,Proxy"]),
                "MATCH,DIRECT",
            ],
        }))
        self.build(complete_config=complete, bootstrap_managed=True)
        refreshed = yaml.safe_load(complete.read_text(encoding="utf-8"))
        self.assertIn("UserCustom", refreshed["rule-providers"])
        self.assertIn("Direct-domain", refreshed["rule-providers"])
        self.assertIn("AI-domain", refreshed["rule-providers"])
        self.assertNotIn("Global-domain", refreshed["rule-providers"])
        self.assertEqual(refreshed["rules"], [
            "DOMAIN,generated.example,DIRECT",
            "DOMAIN,user-first.com,DIRECT",
            "RULE-SET,Direct-domain,DIRECT",
            "RULE-SET,AI-domain,Proxy",
            "DOMAIN,user-last.com,Proxy",
            "MATCH,Proxy",
        ])
        self.build(complete_config=complete)
        rerun = yaml.safe_load(complete.read_text(encoding="utf-8"))
        self.assertEqual(rerun["rules"], refreshed["rules"])
        self.assertEqual(rerun["managed-baseline"], refreshed["managed-baseline"])

    def test_scenario_a_no_state_requires_bootstrap_before_provider_collision(self):
        complete = self.root / "complete.yaml"
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"},
            },
            "rules": [block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]), "MATCH,DIRECT"],
        }))
        self.build()
        generated = yaml.safe_load((self.dist / "generated" / "mihomo-rules.yaml").read_text(encoding="utf-8"))
        provider = generated["rule-providers"]["Direct-domain"]
        complete.write_text(yaml.safe_dump({
            "rule-providers": {"Direct-domain": provider},
            "rules": ["RULE-SET,Direct-domain,DIRECT", "MATCH,DIRECT"],
        }))
        shutil.rmtree(self.dist.parent / ".state")
        with self.assertRaisesRegex(SystemExit, "no managed state.*bootstrap-managed"):
            self.build(complete_config=complete)

    def test_scenario_b_atomic_publish_rollback_on_export_failure(self):
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {"Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"}},
            "rules": [block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]), "MATCH,DIRECT"],
        }))
        self.build()
        generation = (self.dist / ".generation").read_text(encoding="utf-8")
        state_file = self.dist.parent / ".state" / "managed-state.yaml"
        state = state_file.read_text(encoding="utf-8")

        def failing_export(*args):
            raise RuntimeError("simulated exporter crash")

        no_op = {"route": {}}
        with patch("converter.net.fetch_text", side_effect=self.fetch), \
             patch("converter.pipeline.export_egern", side_effect=failing_export), \
             patch("converter.pipeline.export_loon", return_value=no_op), \
             patch("converter.pipeline.export_singbox", return_value=no_op), \
             patch("converter.pipeline.export_singbox_dns", return_value=no_op), \
             patch("converter.pipeline.export_dns", return_value=no_op):
            with self.assertRaisesRegex(RuntimeError, "simulated exporter crash"):
                build(BuildConfig(self.input, self.dist, "https://example.invalid/repo/main", self.mihomo, None))
        self.assertEqual((self.dist / ".generation").read_text(encoding="utf-8"), generation)
        self.assertEqual(state_file.read_text(encoding="utf-8"), state)

    def test_scenario_c_first_build_rollback_on_manifest_write_failure(self):
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {"Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"}},
            "rules": [block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]), "MATCH,DIRECT"],
        }))
        no_op = {"route": {}}

        def failing_manifest_write(*args, **kwargs):
            raise RuntimeError("simulated manifest write failure")

        with patch("converter.net.fetch_text", side_effect=self.fetch), \
             patch("converter.pipeline.export_egern", return_value=no_op), \
             patch("converter.pipeline.export_loon", return_value=no_op), \
             patch("converter.pipeline.export_singbox", return_value=no_op), \
             patch("converter.pipeline.export_singbox_dns", return_value=no_op), \
             patch("converter.pipeline.export_dns", return_value=no_op), \
             patch("converter.pipeline.write_managed_manifest", side_effect=failing_manifest_write):
            with self.assertRaisesRegex(RuntimeError, "simulated manifest write failure"):
                self.build()
        self.assertFalse(self.dist.exists())
        self.assertFalse((self.dist.parent / ".state" / "managed-state.yaml").exists())
        self.assertFalse(self.dist.with_name(f".{self.dist.name}.previous").exists())

    def test_scenario_d_first_build_rollback_on_complete_config_write_failure(self):
        complete_input = self.root / "complete_in.yaml"
        complete_output = self.root / "complete_out.yaml"
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {"Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"}},
            "rules": [block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]), "MATCH,DIRECT"],
        }))
        complete_input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Direct-domain": {"type": "http", "behavior": "domain", "format": "mrs", "url": "https://example.invalid/repo/main/dist/domain/Direct-domain.mrs", "path": "./ruleset/Direct-domain.mrs"},
            },
            "rules": ["RULE-SET,Direct-domain,DIRECT", "MATCH,DIRECT"],
        }))
        from converter.artifacts import write_yaml_atomic
        real_write = write_yaml_atomic

        def selective_fail_write(path, data):
            if Path(path) == complete_output:
                raise RuntimeError("simulated complete output write crash")
            return real_write(path, data)

        with patch("converter.pipeline.write_yaml_atomic", side_effect=selective_fail_write):
            with self.assertRaisesRegex(RuntimeError, "simulated complete output write crash"):
                self.build(complete_config=complete_input, complete_output=complete_output, bootstrap_managed=True)
        self.assertFalse(self.dist.exists())
        self.assertFalse((self.dist.parent / ".state" / "managed-state.yaml").exists())
        self.assertFalse(complete_output.exists())

    def test_scenario_e_subsequent_build_rollback_on_complete_config_write_failure(self):
        complete = self.root / "complete.yaml"
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {"Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"}},
            "rules": [block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]), "MATCH,DIRECT"],
        }))
        self.build()
        complete.write_text((self.dist / "generated" / "mihomo-rules.yaml").read_text(encoding="utf-8"))
        generation = (self.dist / ".generation").read_text(encoding="utf-8")
        state_file = self.dist.parent / ".state" / "managed-state.yaml"
        state = state_file.read_bytes()
        complete_before = complete.read_bytes()

        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"},
                "Wan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/wan"},
            },
            "rules": [
                block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]),
                block("Global", "global", ["RULE-SET,Wan,Proxy"]),
                "MATCH,DIRECT",
            ],
        }))
        from converter.artifacts import write_yaml_atomic
        real_write = write_yaml_atomic

        def selective_fail_write(path, data):
            if Path(path) == complete:
                raise RuntimeError("simulated complete write failure in build 2")
            return real_write(path, data)

        with patch("converter.pipeline.write_yaml_atomic", side_effect=selective_fail_write):
            with self.assertRaisesRegex(RuntimeError, "simulated complete write failure in build 2"):
                self.build(complete_config=complete, bootstrap_managed=True)
        self.assertTrue(self.dist.exists())
        self.assertEqual((self.dist / ".generation").read_text(encoding="utf-8"), generation)
        self.assertEqual(state_file.read_bytes(), state)
        self.assertEqual(complete.read_bytes(), complete_before)
        self.assertFalse(self.dist.with_name(f".{self.dist.name}.previous").exists())


if __name__ == "__main__":
    unittest.main()
