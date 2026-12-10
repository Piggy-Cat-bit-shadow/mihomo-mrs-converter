"""Identity tests for declared segment blocks.

Identity is the block, not an inferred survivor: renaming a block only renames
its own artifacts, and reordering blocks does not move names between them.
"""
import unittest

from converter.model import PlannedBlock
from converter.optimize import optimize_config
from converter.segments import parse_segments
from tests.support import normalized, semantic_config


def mkblock(start, end, name, role, providers, policy="Proxy"):
    return PlannedBlock(start, end, ("RULE-SET", policy), ("", ""), tuple(providers), name, name, role)


class IdentityStabilityTest(unittest.TestCase):
    @staticmethod
    def names(config) -> list[str]:
        return [provider.name for provider in config.providers]

    def test_explicit_names_survive_inserting_an_unrelated_block(self):
        baseline = semantic_config(
            providers=[
                normalized("Lan", "Lan-domain", "domain", ["lan.example"]),
                normalized("me-pure", "me-pure-domain", "domain", ["ai.example"]),
            ],
            rules=["RULE-SET,Lan-domain,DIRECT", "RULE-SET,me-pure-domain,Proxy"],
            blocks=[mkblock(0, 1, "Direct", "direct", ["Lan-domain"], "DIRECT"), mkblock(1, 2, "AI", "ai", ["me-pure-domain"])],
        )
        self.assertEqual(self.names(optimize_config(baseline)), ["Direct-domain", "AI-domain"])

        inserted = semantic_config(
            providers=[
                normalized("Extra", "Extra-domain", "domain", ["extra.example"]),
                normalized("Lan", "Lan-domain", "domain", ["lan.example"]),
                normalized("me-pure", "me-pure-domain", "domain", ["ai.example"]),
            ],
            rules=["RULE-SET,Extra-domain,REJECT", "RULE-SET,Lan-domain,DIRECT", "RULE-SET,me-pure-domain,Proxy"],
            blocks=[
                mkblock(0, 1, "Extra", "reject", ["Extra-domain"], "REJECT"),
                mkblock(1, 2, "Direct", "direct", ["Lan-domain"], "DIRECT"),
                mkblock(2, 3, "AI", "ai", ["me-pure-domain"]),
            ],
        )
        self.assertEqual(self.names(optimize_config(inserted)), ["Extra-domain", "Direct-domain", "AI-domain"])

    def test_changing_one_name_only_renames_that_artifact(self):
        providers = [
            normalized("Lan", "Lan-domain", "domain", ["lan.example"]),
            normalized("me-pure", "me-pure-domain", "domain", ["ai.example"]),
        ]
        rules = ["RULE-SET,Lan-domain,DIRECT", "RULE-SET,me-pure-domain,Proxy"]
        before = optimize_config(semantic_config(
            providers=providers, rules=rules,
            blocks=[mkblock(0, 1, "Direct", "direct", ["Lan-domain"], "DIRECT"), mkblock(1, 2, "AI", "ai", ["me-pure-domain"])],
        ))
        after = optimize_config(semantic_config(
            providers=providers, rules=rules,
            blocks=[mkblock(0, 1, "Direct", "direct", ["Lan-domain"], "DIRECT"), mkblock(1, 2, "ChatAI", "ai", ["me-pure-domain"])],
        ))
        self.assertEqual(self.names(before), ["Direct-domain", "AI-domain"])
        self.assertEqual(self.names(after), ["Direct-domain", "ChatAI-domain"])
        self.assertEqual(before.providers[0].payload, after.providers[0].payload)

    def test_reordering_blocks_keeps_each_name(self):
        providers = [
            normalized("me-foreign", "me-foreign-domain", "domain", ["foreign.example"]),
            normalized("global", "global-domain", "domain", ["global.example"]),
        ]
        forward = optimize_config(semantic_config(
            providers=providers,
            rules=["RULE-SET,me-foreign-domain,Proxy", "RULE-SET,global-domain,Proxy"],
            blocks=[mkblock(0, 1, "Global-First", "global", ["me-foreign-domain"]), mkblock(1, 2, "Global", "global", ["global-domain"])],
        ))
        backward = optimize_config(semantic_config(
            providers=providers,
            rules=["RULE-SET,global-domain,Proxy", "RULE-SET,me-foreign-domain,Proxy"],
            blocks=[mkblock(0, 1, "Global", "global", ["global-domain"]), mkblock(1, 2, "Global-First", "global", ["me-foreign-domain"])],
        ))
        self.assertEqual(self.names(forward), ["Global-First-domain", "Global-domain"])
        self.assertEqual(self.names(backward), ["Global-domain", "Global-First-domain"])

    def test_the_same_provider_under_two_policies_is_not_shared(self):
        final = optimize_config(semantic_config(
            providers=[normalized("A", "A-domain", "domain", ["shared.example", "a.example"])],
            rules=["RULE-SET,A-domain,Proxy", "RULE-SET,A-domain,DIRECT"],
            blocks=[mkblock(0, 1, "First", "global", ["A-domain"]), mkblock(1, 2, "Second", "direct", ["A-domain"], "DIRECT")],
        ))
        self.assertEqual(self.names(final), ["First-domain", "Second-domain"])
        self.assertEqual(final.providers[0].payload, final.providers[1].payload)

    def test_derived_name_follows_the_first_rule_set(self):
        first = parse_segments(
            [{"segment": {"role": "global", "rules": ["RULE-SET,B,Proxy", "RULE-SET,A,Proxy"]}}, "MATCH,DIRECT"],
            {"A", "B"},
            source="test",
        )
        second = parse_segments(
            [{"segment": {"role": "global", "rules": ["RULE-SET,A,Proxy", "RULE-SET,B,Proxy"]}}, "MATCH,DIRECT"],
            {"A", "B"},
            source="test",
        )
        self.assertEqual(first.blocks[0].name, "B-Global")
        self.assertEqual(second.blocks[0].name, "A-Global")


if __name__ == "__main__":
    unittest.main()
