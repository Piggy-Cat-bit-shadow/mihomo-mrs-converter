import json
import tempfile
import unittest
from pathlib import Path

import yaml

from converter.production_audit import audit_production


def block(name, role, rules, reject_mode=None):
    payload = {"role": role, "name": name, "rules": list(rules)}
    if reject_mode:
        payload["reject-mode"] = reject_mode
    return {"segment": payload}


class ProductionAuditTest(unittest.TestCase):
    def make_fixture(self, root: Path, include_legacy_zero: bool = False, reject_mode: str = "reject", actual_mode: str | None = None) -> None:
        actual_policy = "REJECT-DROP" if (actual_mode or reject_mode) == "drop" else "REJECT"
        config = root / "config"
        config.mkdir(parents=True)
        (config / "rules.yaml").write_text(yaml.safe_dump({
            "rule-providers": {name: {"behavior": "domain"} for name in ("BlockHttpDNS", "Lan", "me-pure", "Scholar-Foreign", "apple")},
            "sub-rules": {"AI-Routing": ["NETWORK,UDP,REJECT", "MATCH,🤖 AI"]},
            "rules": [
                block("HTTPDNS", "reject", ["RULE-SET,BlockHttpDNS,REJECT"], reject_mode),
                block("Direct", "direct", ["RULE-SET,Lan,DIRECT"]),
                block("AI", "ai", ["SUB-RULE,(RULE-SET,me-pure),AI-Routing"]),
                block("Global", "global", ["RULE-SET,Scholar-Foreign,🌍 国外流量"]),
                block("China", "china", ["RULE-SET,apple,DIRECT"]),
                "MATCH,🌍 国外流量",
            ],
        }, allow_unicode=True, sort_keys=False), encoding="utf-8")
        (config / "export.yaml").write_text(yaml.safe_dump({
            "dns": {"groups": {"China": {"roles": ["direct", "china"]}, "Global": {"roles": ["ai", "global"]}}},
        }, allow_unicode=True), encoding="utf-8")

        generated = root / "dist/generated"
        generated.mkdir(parents=True)
        egern_rules = [{"rule_set": {"match": f"https://example.test/{name}.yaml", "policy": policy}}
            for name, policy in (("HTTPDNS", actual_policy), ("Direct", "DIRECT"), ("AI", "🤖 AI"), ("Global", "🌍 国外流量"), ("China", "DIRECT"))]
        egern_rules.extend([
            {"and": {"match": [{"rule_set": {"match": "https://example.test/AI.yaml"}}, {"protocol": {"match": "udp"}}], "policy": "REJECT"}},
            {"default": {"policy": "🌍 国外流量"}},
        ])
        if include_legacy_zero:
            egern_rules.insert(0, {"ip_cidr": {"match": "0.0.0.0/32", "policy": "REJECT-DROP"}})
        (generated / "egern-rules.yaml").write_text(yaml.safe_dump({"rules": egern_rules}, allow_unicode=True), encoding="utf-8")
        (generated / "mihomo-rules.yaml").write_text(yaml.safe_dump({"rules": [
            f"RULE-SET,HTTPDNS-domain,{actual_policy}",
            f"RULE-SET,HTTPDNS-ip,{actual_policy},no-resolve",
            "RULE-SET,Direct-domain,DIRECT",
            "RULE-SET,AI-domain,AI",
            "RULE-SET,Global-domain,GLOBAL",
            "RULE-SET,China-domain,DIRECT",
            "MATCH,🌍 国外流量",
        ]}, allow_unicode=True), encoding="utf-8")
        reject_rule = {"rule_set": ["HTTPDNS"], "action": "reject"}
        if actual_policy == "REJECT-DROP":
            reject_rule["method"] = "drop"
        route = {"route": {"rule_set": [{"tag": name} for name in ("HTTPDNS", "Direct", "AI", "Global", "China")], "rules": [reject_rule] + [{"rule_set": [name], "action": "route", "outbound": "direct"} for name in ("Direct", "AI", "Global", "China")]}}
        (generated / "singbox-rules.json").write_text(json.dumps(route), encoding="utf-8")
        (root / "dist/egern").mkdir(exist_ok=True)
        (root / "dist/singbox").mkdir(exist_ok=True)
        for name in ("HTTPDNS", "Direct", "AI", "Global", "China"):
            (root / "dist/egern" / f"{name}.yaml").write_text("{}\n", encoding="utf-8")
            (root / "dist/singbox" / f"{name}.srs").write_bytes(b"")
        (root / "dist/generated/loon-rules.conf").write_text("\n".join(
            f"https://example.test/{name}.lsr,policy={policy},tag={name},enabled=true"
            for name, policy in (("HTTPDNS", actual_policy), ("Direct", "DIRECT"), ("AI", "🤖 AI"), ("Global", "🌍 国外流量"), ("China", "DIRECT"))
        ) + "\n", encoding="utf-8")
        (root / "dist/dns/singbox").mkdir(parents=True)
        (root / "dist/dns/mihomo").mkdir(parents=True)
        (root / "dist/dns/egern").mkdir(parents=True)
        for name in ("China", "Global"):
            (root / "dist/dns/singbox" / f"{name}-domain.srs").write_bytes(b"binary")
            (root / "dist/dns/mihomo" / f"{name}-domain.mrs").write_bytes(b"binary")
            (root / "dist/dns/mihomo" / f"{name}-classical.yaml").write_text("payload: []\n", encoding="utf-8")
            (root / "dist/dns/egern" / f"{name}.yaml").write_text("{}\n", encoding="utf-8")

    def audit(self, root: Path) -> None:
        audit_production(root / "dist")

    def test_missing_dns_artifact_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            (root / "dist/dns/mihomo/China-domain.mrs").unlink()
            with self.assertRaisesRegex(ValueError, "production DNS artifact missing or empty"):
                self.audit(root)

    def test_clean_fixture_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            self.audit(root)

    def test_removed_zero_address_rules_cannot_return_to_generated_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root, include_legacy_zero=True)
            with self.assertRaisesRegex(ValueError, "removed zero-address rule"):
                self.audit(root)

    def test_reject_mode_drop_requires_drop_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root, reject_mode="drop", actual_mode="drop")
            self.audit(root)

    def test_reject_mode_mismatch_fails_for_both_modes(self):
        for metadata_mode, actual_mode in (("reject", "drop"), ("drop", "reject")):
            with self.subTest(metadata_mode=metadata_mode, actual_mode=actual_mode), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.make_fixture(root, reject_mode=metadata_mode, actual_mode=actual_mode)
                with self.assertRaisesRegex(ValueError, "reject policy mismatch|reject mode mismatch"):
                    self.audit(root)

    def test_egern_order_must_match_canonical_mihomo_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            path = root / "dist/generated/egern-rules.yaml"
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            data["rules"][0], data["rules"][1] = data["rules"][1], data["rules"][0]
            path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Egern segment order"):
                self.audit(root)

    def test_source_segment_order_is_checked_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            path = root / "config/rules.yaml"
            source = yaml.safe_load(path.read_text(encoding="utf-8"))
            source["rules"][1], source["rules"][2] = source["rules"][2], source["rules"][1]
            path.write_text(yaml.safe_dump(source, allow_unicode=True, sort_keys=False), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "differs from input"):
                self.audit(root)

    def test_extra_generated_segment_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_fixture(root)
            generated = root / "dist/generated"
            path = generated / "mihomo-rules.yaml"
            config = yaml.safe_load(path.read_text())
            config["rules"].insert(3, "RULE-SET,Extra-domain,GLOBAL")
            path.write_text(yaml.safe_dump(config))
            with self.assertRaisesRegex(ValueError, "differs from input"):
                self.audit(root)


if __name__ == "__main__":
    unittest.main()
