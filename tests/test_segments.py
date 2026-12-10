import unittest
from pathlib import Path

import yaml

from converter.rules import parse_egern_sub_rule_members
from converter.segments import (
    expected_reject_policy,
    parse_segments,
    plan_config,
    validate_reject_routing,
    validate_sub_rules,
)

PROVIDERS = {"A", "B", "C"}


def seg(rules, role="global", **extra):
    block = {"role": role, "rules": list(rules), **extra}
    return {"segment": block}


class ParseSegmentsTest(unittest.TestCase):
    def parse(self, rules, providers=PROVIDERS):
        return parse_segments(rules, providers, source="test")

    def test_name_is_derived_from_the_first_rule_set_and_role(self):
        plan = self.parse([seg(["RULE-SET,A,DIRECT", "RULE-SET,B,DIRECT"], role="direct"), "MATCH,DIRECT"])
        self.assertEqual([block.name for block in plan.blocks], ["A-Direct"])
        self.assertEqual(plan.blocks[0].providers, ("A", "B"))
        self.assertEqual(plan.blocks[0].role, "direct")
        self.assertEqual(plan.segments[0].rules, ("RULE-SET,A,DIRECT", "RULE-SET,B,DIRECT"))
        self.assertEqual(plan.rules[-1], "MATCH,DIRECT")

    def test_explicit_name_overrides_the_derived_one(self):
        plan = self.parse([seg(["RULE-SET,A,Proxy"], name="Big-Set"), "MATCH,DIRECT"])
        self.assertEqual(plan.blocks[0].name, "Big-Set")

    def test_role_is_required(self):
        with self.assertRaisesRegex(SystemExit, "requires role"):
            self.parse([{"segment": {"rules": ["RULE-SET,A,Proxy"]}}])

    def test_ruleset_rule_outside_a_block_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "must be declared inside a segment block"):
            self.parse(["RULE-SET,A,Proxy"])

    def test_plain_rules_must_precede_all_segment_blocks(self):
        plan = self.parse([
            "DOMAIN,keep.example,DIRECT",
            seg(["RULE-SET,A,Proxy"]),
            seg(["RULE-SET,B,Proxy"]),
            "MATCH,DIRECT",
        ])
        self.assertEqual([block.name for block in plan.blocks], ["A-Global", "B-Global"])
        self.assertEqual(plan.rules[0], "DOMAIN,keep.example,DIRECT")
        with self.assertRaisesRegex(SystemExit, "must precede all segment blocks"):
            self.parse([
                seg(["RULE-SET,A,Proxy"]),
                "DOMAIN,between.example,DIRECT",
                seg(["RULE-SET,B,Proxy"]),
                "MATCH,DIRECT",
            ])

    def test_unknown_block_fields_are_rejected(self):
        with self.assertRaisesRegex(SystemExit, "unknown field"):
            self.parse([{"segment": {"role": "global", "rules": ["RULE-SET,A,Proxy"], "colour": "red"}}])

    def test_undefined_provider_is_rejected_with_location(self):
        with self.assertRaisesRegex(SystemExit, r"test\[0\].*undefined provider 'Z'"):
            self.parse([seg(["RULE-SET,Z,Proxy"])])

    def test_mixed_policy_inside_one_block_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "routing/wrapper"):
            self.parse([seg(["RULE-SET,A,Proxy", "RULE-SET,B,DIRECT"])])

    def test_duplicate_segment_names_are_rejected_case_insensitively(self):
        with self.assertRaisesRegex(SystemExit, "duplicates segment name"):
            self.parse([seg(["RULE-SET,A,Proxy"], name="Same"), seg(["RULE-SET,B,Proxy"], name="same")])

    def test_unsafe_explicit_name_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "not a safe artifact id"):
            self.parse([seg(["RULE-SET,A,Proxy"], name="bad/name")])

    def test_reject_mode_is_required_and_validated(self):
        with self.assertRaisesRegex(SystemExit, "requires reject-mode"):
            self.parse([seg(["RULE-SET,A,REJECT"], role="reject"), "MATCH,DIRECT"])
        with self.assertRaisesRegex(SystemExit, "requires reject-mode"):
            self.parse([seg(["RULE-SET,A,REJECT"], role="reject", **{"reject-mode": "drop!"}), "MATCH,DIRECT"])
        plan = self.parse([seg(["RULE-SET,A,REJECT-DROP"], role="reject", **{"reject-mode": "drop"}), "MATCH,DIRECT"])
        self.assertEqual(expected_reject_policy(plan.blocks[0]), "REJECT-DROP")

    def test_reject_mode_on_non_reject_segment_is_ignored_with_a_warning(self):
        import contextlib
        import io

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            plan = self.parse([seg(["RULE-SET,A,DIRECT"], role="direct", **{"reject-mode": "drop"}), "MATCH,DIRECT"])
        self.assertIsNone(plan.blocks[0].reject_mode)
        self.assertIn("only used by reject segments", stderr.getvalue())

    def test_reject_routing_must_match_the_declared_mode(self):
        plan = self.parse([seg(["RULE-SET,A,REJECT"], role="reject", **{"reject-mode": "drop"}), "MATCH,DIRECT"])
        with self.assertRaisesRegex(ValueError, "expected REJECT-DROP"):
            validate_reject_routing(plan.blocks, {})

    def test_plan_config_uses_the_declared_blocks(self):
        plan = plan_config({
            "rule-providers": {"A": {"behavior": "domain"}},
            "rules": [seg(["RULE-SET,A,DIRECT"], role="direct"), "MATCH,DIRECT"],
        })
        self.assertEqual([block.name for block in plan.blocks], ["A-Direct"])

    def test_block_must_not_be_empty(self):
        with self.assertRaisesRegex(SystemExit, "non-empty list"):
            self.parse([{"segment": {"role": "global", "rules": []}}])

    def test_early_match_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "MATCH rule must be the final rule"):
            self.parse(["MATCH,DIRECT", seg(["RULE-SET,A,Proxy"])])

    def test_non_ruleset_sub_rule_syntax_is_rejected(self):
        with self.assertRaisesRegex(SystemExit, "must be declared inside a segment block"):
            self.parse([seg(["RULE-SET,A,Proxy"]), "SUB-RULE,(DOMAIN,plain.example),Missing", "MATCH,DIRECT"])

    def test_plain_policy_cannot_hide_a_comma(self):
        with self.assertRaisesRegex(SystemExit, "comma is not allowed"):
            self.parse(["DOMAIN,example.test,(Proxy,West)", "MATCH,DIRECT"])

    def test_c0_controls_are_rejected_in_match_and_sub_rules(self):
        with self.assertRaisesRegex(SystemExit, "no comma or quote"):
            self.parse([seg(["RULE-SET,A,Proxy"]), "MATCH,Pro\x01xy"])
        with self.assertRaisesRegex(ValueError, "control characters"):
            validate_sub_rules({"x": ["NETWORK,UDP,Pro\x01xy", "MATCH,DIRECT"]})
        with self.assertRaisesRegex(ValueError, "control characters"):
            validate_sub_rules({"x": ["NETWORK,\tUDP,Proxy", "MATCH,DIRECT"]})

    def test_block_rule_policy_control_and_comma_are_rejected(self):
        with self.assertRaisesRegex(SystemExit, "comma is not allowed"):
            self.parse([seg(["RULE-SET,A,(Proxy,West)"]), "MATCH,DIRECT"])
        with self.assertRaisesRegex(SystemExit, "control characters"):
            self.parse([seg(["RULE-SET,A,DIRECT\nEXTRA"]), "MATCH,DIRECT"])

    def test_sub_rule_match_with_parentheses_is_terminal(self):
        validate_sub_rules({"AI": ["NETWORK,UDP,REJECT", "MATCH,Proxy ("]})
        self.assertEqual(parse_egern_sub_rule_members(["NETWORK,UDP,REJECT", "MATCH,Proxy ("]), [("udp", "REJECT"), ("match", "Proxy (")])

    def test_sub_rule_match_with_comma_in_parentheses_is_rejected(self):
        self.assertIsNone(parse_egern_sub_rule_members(["MATCH,(Proxy,West)"]))
        with self.assertRaisesRegex(ValueError, "invalid MATCH"):
            validate_sub_rules({"AI": ["MATCH,(Proxy,West)"]})

    def test_plain_rule_text_and_address_family_are_validated(self):
        with self.assertRaisesRegex(SystemExit, "exactly value and policy"):
            self.parse(["DOMAIN-KEYWORD,a,DIRECT,extra", "MATCH,DIRECT"])
        with self.assertRaisesRegex(SystemExit, "control characters"):
            self.parse(["DOMAIN,a\nb,DIRECT", "MATCH,DIRECT"])
        with self.assertRaisesRegex(SystemExit, "requires an IPv4 CIDR"):
            self.parse(["IP-CIDR,2001:db8::/32,DIRECT", "MATCH,DIRECT"])
        with self.assertRaisesRegex(SystemExit, "requires an IPv6 CIDR"):
            self.parse(["IP-CIDR6,192.0.2.0/24,DIRECT", "MATCH,DIRECT"])

    def test_match_policy_parentheses_are_literal(self):
        plan = self.parse([seg(["RULE-SET,A,Proxy"]), "MATCH,Proxy (test)"])
        self.assertEqual(plan.rules[-1], "MATCH,Proxy (test)")

    def test_match_policy_free_text_is_preserved(self):
        plan = self.parse([seg(["RULE-SET,A,Proxy"]), "MATCH,Joe's Proxy"])
        self.assertEqual(plan.rules[-1], "MATCH,Joe's Proxy")
        with self.assertRaisesRegex(SystemExit, "no comma or quote"):
            self.parse([seg(["RULE-SET,A,Proxy"]), 'MATCH,"A,B"'])
        with self.assertRaisesRegex(SystemExit, "no comma or quote"):
            self.parse([seg(["RULE-SET,A,Proxy"]), "MATCH,(A,B)"])

    def test_match_must_have_exactly_one_policy(self):
        with self.assertRaisesRegex(SystemExit, "no comma or quote"):
            self.parse([seg(["RULE-SET,A,Proxy"]), "MATCH,DIRECT,EXTRA"])

    def test_whitespace_around_match_is_normalized(self):
        validate_sub_rules({"AI-Routing": ["NETWORK,UDP,REJECT", "MATCH ,DIRECT"]})

    def test_repository_config_declares_the_expected_blocks(self):
        root = Path(__file__).resolve().parents[1]
        data = yaml.safe_load((root / "config/rules.yaml").read_text(encoding="utf-8"))
        plan = plan_config(data, source="config/rules.yaml")
        self.assertEqual(
            [block.name for block in plan.blocks],
            ["Lan-Direct", "Steam-Global", "me-pure-AI", "GoogleEarth-Global", "ChinaMax-domain-China"],
        )
        self.assertEqual([block.role for block in plan.blocks], ["direct", "global", "ai", "global", "china"])

    def test_segment_block_keeps_sub_rule_wrapper(self):
        plan = self.parse([
            seg(["SUB-RULE,(RULE-SET,A),Routing"], role="ai"),
            "MATCH,DIRECT",
        ])
        self.assertEqual(plan.blocks[0].name, "A-AI")
        self.assertEqual(plan.blocks[0].wrapper, ("SUB-RULE", "Routing"))


if __name__ == "__main__":
    unittest.main()
