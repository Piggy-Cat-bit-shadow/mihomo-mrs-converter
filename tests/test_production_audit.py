import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from converter.model import BuildConfig
from converter.pipeline import build
from converter.preflight import PreflightError, run_preflight
from converter.production_audit import audit_production


def block(rules, role, name=None):
    value = {"role": role, "rules": list(rules)}
    if name:
        value["name"] = name
    return {"segment": value}


class ProductionAuditTest(unittest.TestCase):
    def setUp(self):
        self.mihomo = shutil.which("mihomo")
        self.sing_box = shutil.which("sing-box")
        if not self.mihomo or not self.sing_box:
            self.skipTest("real exporter binaries are required")
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dist = self.root / "dist"
        self.input = self.root / "rules.yaml"
        self.export = self.root / "export.yaml"
        self.export.write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct", "china"]}, "Global": {"roles": ["ai", "global"]}}},
        }), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rules=None, name_null=False):
        rules = rules or [
            block(["RULE-SET,Lan,DIRECT"], "direct"),
            block(["RULE-SET,apple,DIRECT"], "china"),
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"),
            block(["RULE-SET,Scholar,🌍 国外流量"], "global"),
            "MATCH,🌍 国外流量",
        ]
        if name_null:
            rules[0]["segment"]["name"] = None
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "Lan": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/lan"},
                "apple": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/apple"},
                "me-pure": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/ai"},
                "Scholar": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/global"},
            },
            "sub-rules": {"AI-Routing": ["NETWORK,UDP,REJECT", "MATCH,🤖 AI"]},
            "rules": rules,
        }, allow_unicode=True), encoding="utf-8")

    def build(self):
        def fetch(url, headers, cache):
            return "payload:\n- example.com\n"
        with patch("converter.net.fetch_text", side_effect=fetch):
            return build(BuildConfig(
                self.input, self.dist, "https://example.invalid/repo/main", self.mihomo, self.sing_box,
                export_config=self.export,
            ))

    def audit(self):
        audit_production(self.dist, input_path=self.input)

    def test_clean_build_passes(self):
        self.write()
        self.build()
        self.audit()

    def test_input_order_must_match(self):
        self.write()
        self.build()
        source = yaml.safe_load(self.input.read_text(encoding="utf-8"))
        source["rules"][0], source["rules"][1] = source["rules"][1], source["rules"][0]
        self.input.write_text(yaml.safe_dump(source, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "order differs from input blocks"):
            self.audit()

    def test_mihomo_provider_moved_to_another_segment_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/mihomo-rules.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data["rules"].pop(0)
        data["rules"].insert(-1, "RULE-SET,Lan-Direct-domain,DIRECT")
        path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Mihomo segment order"):
            self.audit()

    def test_egern_udp_branch_after_fallback_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/egern-rules.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        and_index = next(i for i, item in enumerate(data["rules"]) if "and" in item)
        branch = data["rules"].pop(and_index)
        ai_index = next(i for i, item in enumerate(data["rules"]) if "ai" in item["rule_set"]["match"])
        data["rules"].insert(ai_index + 1, branch)
        path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Egern rules differ"):
            self.audit()

    def test_loon_udp_branch_after_fallback_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/loon-rules.conf"
        lines = path.read_text(encoding="utf-8").splitlines()
        udp = next(i for i, line in enumerate(lines) if "-udp.lsr" in line)
        branch = lines.pop(udp)
        ai = next(i for i, line in enumerate(lines) if "me-pure-AI.lsr" in line)
        lines.insert(ai + 1, branch)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Loon remote rules differ"):
            self.audit()

    def test_singbox_udp_branch_after_fallback_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/singbox-rules.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        reject = next(i for i, rule in enumerate(data["route"]["rules"]) if rule.get("action") == "reject")
        branch = data["route"]["rules"].pop(reject)
        route_index = next(i for i, rule in enumerate(data["route"]["rules"]) if rule.get("rule_set") == ["me-pure-AI"])
        data["route"]["rules"].insert(route_index + 1, branch)
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Sing-box rules differ"):
            self.audit()

    def test_name_null_is_rejected_by_all_entries(self):
        self.write(name_null=True)
        with self.assertRaisesRegex(PreflightError, "name must be a string"):
            run_preflight(self.input, self.export)
        with self.assertRaisesRegex(ValueError, "name must be a string"):
            self.audit()

    def test_legal_name_containing_part_is_not_a_fallback(self):
        self.write(rules=[
            block(["RULE-SET,Lan,DIRECT"], "direct", name="Lan-part-Direct"),
            block(["RULE-SET,apple,DIRECT"], "china"),
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"),
            block(["RULE-SET,Scholar,🌍 国外流量"], "global"),
            "MATCH,🌍 国外流量",
        ])
        self.build()
        self.audit()

    def test_loon_conditional_name_collision_fails(self):
        self.write(rules=[
            block(["RULE-SET,me-pure,DIRECT"], "direct", name="AI"),
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai", name="AI-udp"),
            "MATCH,DIRECT",
        ])
        with self.assertRaisesRegex(PreflightError, "derived Loon conditional"):
            run_preflight(self.input, self.export)

    def test_nested_ruleset_reference_outside_a_block_fails(self):
        self.write(rules=[
            block(["RULE-SET,Lan,DIRECT"], "direct"),
            "AND,((RULE-SET,Lan,DIRECT),(NETWORK,UDP)),REJECT",
            "MATCH,DIRECT",
        ])
        with self.assertRaisesRegex(PreflightError, "must be declared inside a segment block"):
            run_preflight(self.input, self.export)


if __name__ == "__main__":
    unittest.main()
