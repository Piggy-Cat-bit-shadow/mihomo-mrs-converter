import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from converter.model import BuildConfig
from converter.net import provider_cache_path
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
        self.cache = self.root / "cache"
        self.export.write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct", "china"]}, "Global": {"roles": ["ai", "global"]}}},
        }), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rules=None, name_null=False, sub_rules=None):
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
            "sub-rules": sub_rules if sub_rules is not None else {"AI-Routing": ["NETWORK,UDP,REJECT", "MATCH,🤖 AI"]},
            "rules": rules,
        }, allow_unicode=True), encoding="utf-8")
        self.seed_cache()

    def seed_cache(self):
        body = b"payload:\n- example.com\n"
        for provider in yaml.safe_load(self.input.read_text(encoding="utf-8"))["rule-providers"].values():
            headers = provider.get("header")
            path = provider_cache_path(self.cache, provider["url"], headers if isinstance(headers, dict) else None)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            path.with_name(path.name + ".meta").write_text(
                json.dumps({"body_sha256": hashlib.sha256(body).hexdigest()}), encoding="utf-8"
            )

    def fetch(self, *args, **kwargs):
        return "payload:\n- example.com\n"

    def build(self):
        with patch("converter.net.fetch_text", side_effect=self.fetch):
            return build(BuildConfig(
                self.input, self.dist, "https://example.invalid/repo/main", self.mihomo, self.sing_box,
                export_config=self.export, provider_cache=self.cache,
            ))

    def audit(self):
        with patch("converter.net.fetch_text", side_effect=self.fetch):
            audit_production(
                self.dist,
                export_config=self.export,
                input_path=self.input,
                mihomo_bin=self.mihomo,
                sing_box_bin=self.sing_box,
                provider_cache=self.cache,
            )

    def test_clean_build_passes(self):
        self.write()
        self.build()
        self.audit()

    def test_plain_rules_are_supported(self):
        self.write(rules=[
            "DOMAIN,extra.example,DIRECT",
            "NETWORK,UDP,DIRECT",
            block(["RULE-SET,Lan,DIRECT"], "direct"),
            block(["RULE-SET,apple,DIRECT"], "china"),
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"),
            block(["RULE-SET,Scholar,🌍 国外流量"], "global"),
            "MATCH,REJECT",
        ])
        self.build()
        self.audit()

    def test_input_order_must_match_published_route(self):
        self.write()
        self.build()
        source = yaml.safe_load(self.input.read_text(encoding="utf-8"))
        source["rules"][0], source["rules"][1] = source["rules"][1], source["rules"][0]
        self.input.write_text(yaml.safe_dump(source, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_mutated_mihomo_route_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/mihomo-rules.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data["rules"].pop(0)
        path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_mutated_egern_route_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/egern-rules.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data["rules"].reverse()
        path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_disabled_loon_remote_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/loon-rules.conf"
        text = path.read_text(encoding="utf-8").replace("enabled=true", "enabled=false", 1)
        path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_mutated_singbox_route_fails(self):
        self.write()
        self.build()
        path = self.dist / "generated/singbox-rules.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["route"]["rules"].reverse()
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_overwritten_conditional_lsr_fails(self):
        self.write()
        self.build()
        base = (self.dist / "loon/Lan-Direct.lsr").read_bytes()
        udp_file = next((self.dist / "loon").glob("*-udp.lsr"))
        udp_file.write_bytes(base)
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_tampered_payload_fails(self):
        self.write()
        self.build()
        target = self.dist / "domain/Lan-Direct-domain.mrs"
        target.write_bytes(target.read_bytes() + b"tamper")
        with self.assertRaisesRegex(ValueError, "match a rebuild"):
            self.audit()

    def test_metadata_split_is_supported(self):
        self.input.write_text(yaml.safe_dump({
            "rule-providers": {
                "x": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/x", "proxy": "one"},
                "y": {"type": "http", "behavior": "domain", "format": "yaml", "url": "https://example.invalid/y", "proxy": "two"},
            },
            "rules": [
                block(["RULE-SET,x,DIRECT", "RULE-SET,y,DIRECT"], "direct"),
                "MATCH,DIRECT",
            ],
        }), encoding="utf-8")
        self.export.write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct"]}}},
        }), encoding="utf-8")
        self.seed_cache()
        self.build()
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
            block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai", name="me-pure-AI"),
            block(["RULE-SET,Lan,DIRECT"], "direct", name="me-pure-AI-udp"),
            "MATCH,DIRECT",
        ])
        with self.assertRaisesRegex(PreflightError, "collides with the Loon conditional"):
            run_preflight(self.input, self.export)

    def test_conditional_suffix_without_a_real_condition_is_allowed(self):
        self.write(rules=[
            block(["RULE-SET,Lan,DIRECT"], "direct", name="Lan-Direct"),
            block(["RULE-SET,apple,DIRECT"], "china", name="Lan-Direct-udp"),
            "MATCH,DIRECT",
        ])
        self.export.write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct", "china"]}}},
        }), encoding="utf-8")
        self.build()
        self.audit()

    def test_sub_rule_without_a_condition_fails_before_export(self):
        self.write(
            rules=[block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"), "MATCH,DIRECT"],
            sub_rules={"AI-Routing": ["MATCH,🤖 AI"]},
        )
        with self.assertRaisesRegex(PreflightError, "without a NETWORK"):
            run_preflight(self.input, self.export)

    def test_conflicting_protocol_policies_fail(self):
        self.write(
            rules=[block(["SUB-RULE,(RULE-SET,me-pure),AI-Routing"], "ai"), "MATCH,DIRECT"],
            sub_rules={"AI-Routing": ["NETWORK,UDP,REJECT", "NETWORK,UDP,DIRECT", "MATCH,🤖 AI"]},
        )
        with self.assertRaisesRegex(PreflightError, "conflicting UDP policies"):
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
