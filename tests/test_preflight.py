import tempfile
import unittest
from pathlib import Path

import yaml

from converter.preflight import PreflightError, run_preflight


def block(rules, role, **extra):
    return {"segment": {"role": role, "rules": list(rules), **extra}}


class PreflightTest(unittest.TestCase):
    def make_config(
        self,
        root: Path,
        rules: list | None = None,
        sub_rules: dict | None = None,
        providers: dict | None = None,
        export_config: dict | None = None,
    ) -> tuple[Path, Path]:
        input_path = root / "rules.yaml"
        export_path = root / "export.yaml"

        default_providers = {
            "BlockHttpDNS": {"type": "http", "behavior": "classical", "format": "yaml", "url": "https://example.test/dns.yaml"},
            "Lan": {"type": "http", "behavior": "classical", "format": "yaml", "url": "https://example.test/lan.yaml"},
            "me-pure": {"type": "http", "behavior": "classical", "format": "yaml", "url": "https://example.test/ai.yaml"},
            "Scholar-Foreign": {"type": "http", "behavior": "classical", "format": "yaml", "url": "https://example.test/global.yaml"},
            "apple": {"type": "http", "behavior": "classical", "format": "yaml", "url": "https://example.test/china.yaml"},
        }
        default_sub_rules = {"AI-Routing": ["NETWORK,UDP,REJECT", "MATCH,🤖 AI"]}
        default_rules = [
            block(["RULE-SET,BlockHttpDNS,REJECT"], "reject", **{"reject-mode": "reject"}),
            block(["RULE-SET,Lan,DIRECT"], "direct"),
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"),
            block(["RULE-SET,Scholar-Foreign,🌍 国外流量"], "global"),
            block(["RULE-SET,apple,DIRECT"], "china"),
            "MATCH,🌍 国外流量",
        ]
        default_export = {
            "egern": {"policy-map": {"🏠 国内流量": "DIRECT"}},
            "singbox": {"policy-map": {"🏠 国内流量": "direct"}},
            "dns": {
                "groups": {
                    "China": {"roles": ["direct", "china"]},
                    "Global": {"roles": ["ai", "global"]},
                }
            },
        }

        input_path.write_text(yaml.safe_dump({
            "rule-providers": providers if providers is not None else default_providers,
            "sub-rules": sub_rules if sub_rules is not None else default_sub_rules,
            "rules": rules if rules is not None else default_rules,
        }, allow_unicode=True), encoding="utf-8")
        export_path.write_text(yaml.safe_dump(
            export_config if export_config is not None else default_export,
            allow_unicode=True
        ), encoding="utf-8")
        return input_path, export_path

    def test_valid_config_passes_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path, export_path = self.make_config(Path(tmp))
            run_preflight(input_path, export_path)

    def test_missing_provider_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["RULE-SET,NonExistentProvider,DIRECT"], "direct"), "MATCH,DIRECT"]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "missing provider"):
                run_preflight(input_path, export_path)

    def test_ruleset_without_policy_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["RULE-SET,Lan"], "direct"), "MATCH,DIRECT"]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "no policy"):
                run_preflight(input_path, export_path)

    def test_reject_mode_mismatch_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [
                block(["RULE-SET,BlockHttpDNS,REJECT"], "reject", **{"reject-mode": "drop"}),
                "MATCH,DIRECT",
            ]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "expected REJECT-DROP"):
                run_preflight(input_path, export_path)

    def test_subrule_non_terminal_match_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub_rules = {"AI-Routing": ["MATCH,🤖 AI", "NETWORK,UDP,REJECT"]}
            input_path, export_path = self.make_config(Path(tmp), sub_rules=sub_rules)
            with self.assertRaisesRegex(PreflightError, "MATCH must be terminal"):
                run_preflight(input_path, export_path)

    def test_export_config_invalid_singbox_policy_map_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            export_config = {
                "singbox": {"policy-map": {"CUSTOM_ROUTE": "REJECT-DROP"}},
                "dns": {"groups": {"China": {"roles": ["direct", "china"]}}},
            }
            input_path, export_path = self.make_config(Path(tmp), export_config=export_config)
            with self.assertRaisesRegex(PreflightError, "cannot introduce intrinsic rejection policy"):
                run_preflight(input_path, export_path)

    def test_export_config_dns_group_unknown_role_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            export_config = {"dns": {"groups": {"China": {"roles": ["direct", "unknown_role"]}}}}
            input_path, export_path = self.make_config(Path(tmp), export_config=export_config)
            with self.assertRaisesRegex(PreflightError, "not assigned to any segment block"):
                run_preflight(input_path, export_path)

    def test_missing_terminal_match_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["RULE-SET,Lan,DIRECT"], "direct")]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "MATCH rule must be the final rule"):
                run_preflight(input_path, export_path)

    def test_undefined_sub_rule_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["SUB-RULE,(RULE-SET,Lan),Missing"], "ai"), "MATCH,DIRECT"]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "SUB-RULE 'Missing' is not defined"):
                run_preflight(input_path, export_path)

    def test_unsupported_rule_wrapper_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["NOT,(RULE-SET,Lan),DIRECT"], "direct"), "MATCH,DIRECT"]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "unsupported RULE-SET wrapper"):
                run_preflight(input_path, export_path)

    def test_invalid_role_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = [block(["RULE-SET,Lan,DIRECT"], "invalid_role"), "MATCH,DIRECT"]
            input_path, export_path = self.make_config(Path(tmp), rules=rules)
            with self.assertRaisesRegex(PreflightError, "requires role"):
                run_preflight(input_path, export_path)

    def test_rules_only_validation_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            input_path, _ = self.make_config(Path(tmp))
            run_preflight(input_path)

    def test_export_only_validation_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, export_path = self.make_config(Path(tmp))
            run_preflight(None, export_path)

    def test_export_only_invalid_policy_map_fails_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_exp = Path(tmp) / "bad-exp.yaml"
            bad_exp.write_text(yaml.safe_dump({
                "singbox": {"policy-map": {"FOO": "REJECT-DROP"}},
                "dns": {"groups": {"China": {"roles": ["direct"]}}},
            }))
            with self.assertRaisesRegex(PreflightError, "cannot introduce intrinsic rejection policy"):
                run_preflight(None, bad_exp)


if __name__ == "__main__":
    unittest.main()
