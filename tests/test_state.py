import tempfile
import unittest
from pathlib import Path

from converter.state import build_managed_manifest, provider_fingerprint, read_managed_manifest, refresh_complete_config


class StateTest(unittest.TestCase):
    BASE_URL = "https://example.invalid/repo/main"

    def test_manifest_is_v2_without_suite(self):
        manifest = build_managed_manifest("https://example.invalid/repo/main", {"A": {"behavior": "domain", "url": "https://example.invalid/A.mrs", "path": "./ruleset/A.mrs"}})
        self.assertEqual(manifest["version"], 2)
        self.assertNotIn("suite", manifest)

    def test_invalid_v1_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            state = Path(tmp) / ".state"
            state.mkdir()
            (state / "managed-state.yaml").write_text("version: 1\nsuite: stage-final\nproviders: {}\n")
            with self.assertRaises(SystemExit):
                read_managed_manifest(dist)

    def _provider(self, name, marker=None):
        marker = marker or name.lower()
        return {"type": "http", "behavior": "domain", "format": "mrs", "url": f"https://example.invalid/{marker}.mrs", "path": f"./ruleset/{marker}.mrs"}

    def refresh(self, *args, **kwargs):
        kwargs.setdefault("allow_state_baseline", True)
        return refresh_complete_config(*args, **kwargs)

    def _manifest(self, providers):
        return {"version": 2, "base_url": self.BASE_URL, "providers": {
            name: {"fingerprint": provider_fingerprint(provider)} for name, provider in providers.items()
        }}

    def test_refresh_replaces_removes_adds_and_preserves_unmanaged_providers(self):
        old_a = self._provider("A", "old-a")
        old_b = self._provider("B")
        custom = {"type": "file", "behavior": "domain", "path": "./custom.yaml"}
        new_a = self._provider("A", "new-a")
        new_c = self._provider("C")
        complete = {"rule-providers": {"A": old_a, "B": old_b, "Custom": custom}, "rules": [
            "RULE-SET,A,DIRECT", "RULE-SET,B,Proxy", "MATCH,DIRECT"
        ]}
        final = {"rule-providers": {"A": new_a, "C": new_c}, "rules": [
            "RULE-SET,A,DIRECT", "RULE-SET,C,Proxy"
        ]}
        refreshed = self.refresh(complete, final, self._manifest({"A": old_a, "B": old_b}), self.BASE_URL)
        self.assertEqual(refreshed["rule-providers"], {"Custom": custom, "A": new_a, "C": new_c})
        self.assertEqual(refreshed["rules"], ["RULE-SET,A,DIRECT", "RULE-SET,C,Proxy", "MATCH,DIRECT"])

    def test_refresh_preserves_user_managed_match(self):
        old_a = self._provider("A")
        previous = self._manifest({"A": old_a})
        previous["inputs"] = {"rules": ["MATCH,Proxy"], "sub_rules": {}}
        refreshed = self.refresh(
            {"rule-providers": {"A": old_a}, "rules": ["RULE-SET,A,DIRECT", "MATCH,Proxy"]},
            {"rule-providers": {"A": self._provider("A", "new")}, "rules": ["RULE-SET,A,DIRECT", "MATCH,Other"]},
            previous, self.BASE_URL, allow_state_baseline=True,
        )
        self.assertEqual(refreshed["rules"], ["RULE-SET,A,DIRECT", "MATCH,Proxy"])
        self.assertNotIn("MATCH,Other", refreshed["managed-baseline"]["rules"])

    def test_refresh_rejects_legacy_state_without_inputs(self):
        provider = self._provider("A")
        previous = self._manifest({"A": provider})
        with self.assertRaisesRegex(SystemExit, "no managed-baseline"):
            refresh_complete_config(
                {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                previous, self.BASE_URL,
            )

    def test_refresh_adoption_rejects_empty_baseline_with_legacy_plain_rules(self):
        provider = self._provider("A")
        complete = {
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,old.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "baseline is empty"):
            refresh_complete_config(complete, final, None, self.BASE_URL)

    def test_refresh_rejects_baseline_only_sub_rule(self):
        provider = self._provider("A")
        baseline = {"version": 1, "rules": [], "sub_rules": {"Ghost": []}}
        complete = {
            "managed-baseline": baseline,
            "rule-providers": {"A": provider},
            "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "SUB-RULE set changed"):
            refresh_complete_config(complete, final, self._manifest({"A": provider}), self.BASE_URL)

    def test_refresh_rejects_new_unreferenced_generated_sub_rule(self):
        provider = self._provider("A")
        baseline = {"version": 1, "rules": [], "sub_rules": {}}
        complete = {
            "managed-baseline": baseline,
            "rule-providers": {"A": provider},
            "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {
            "rule-providers": {"A": provider},
            "sub-rules": {"New": ["MATCH,DIRECT"]},
            "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        with self.assertRaisesRegex(SystemExit, "SUB-RULE set changed"):
            refresh_complete_config(complete, final, self._manifest({"A": provider}), self.BASE_URL)

    def test_refresh_migration_rejects_empty_baseline_with_legacy_plain_rules(self):
        provider = self._provider("A")
        previous = self._manifest({"A": provider})
        complete = {
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,old.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "baseline is empty"):
            self.refresh(complete, final, previous, self.BASE_URL)

    def test_refresh_rejects_empty_baseline_with_legacy_plain_rules(self):
        provider = self._provider("A")
        complete = {
            "managed-baseline": {"version": 1, "rules": [], "sub_rules": {}},
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,old.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "baseline is empty"):
            refresh_complete_config(complete, final, self._manifest({"A": provider}), self.BASE_URL)

    def test_refresh_rejects_non_mapping_baseline(self):
        provider = self._provider("A")
        for baseline in (None, [], "bad"):
            with self.subTest(baseline=baseline), self.assertRaisesRegex(SystemExit, "must be a mapping"):
                refresh_complete_config(
                    {"managed-baseline": baseline, "rule-providers": {"A": provider},
                     "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    self._manifest({"A": provider}), self.BASE_URL, allow_state_baseline=True,
                )

    def test_refresh_rejects_invalid_baseline_fields(self):
        provider = self._provider("A")
        for baseline in (
            {"version": True, "rules": [], "sub_rules": {}},
            {"version": 1, "rules": None, "sub_rules": {}},
            {"version": 1, "rules": [], "sub_rules": None},
            {"version": 1, "rules": [], "sub_rules": {"Ghost": None}},
        ):
            with self.subTest(baseline=baseline), self.assertRaisesRegex(SystemExit, "managed-baseline"):
                refresh_complete_config(
                    {"managed-baseline": baseline, "rule-providers": {"A": provider},
                     "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    self._manifest({"A": provider}), self.BASE_URL,
                )

    def test_refresh_rejects_invalid_baseline_schema(self):
        provider = self._provider("A")
        for baseline in (
            {"version": 2, "rules": [], "sub_rules": {}},
            {"version": 1, "rules": ["MATCH,DIRECT"], "sub_rules": {}},
            {"version": 1, "rules": ["RULE-SET,A,DIRECT"], "sub_rules": {}},
        ):
            with self.subTest(baseline=baseline), self.assertRaisesRegex(SystemExit, "managed-baseline"):
                refresh_complete_config(
                    {"managed-baseline": baseline, "rule-providers": {"A": provider},
                     "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]},
                    self._manifest({"A": provider}), self.BASE_URL,
                )

    def test_refresh_requires_explicit_bootstrap_without_baseline(self):
        provider = self._provider("A")
        previous = self._manifest({"A": provider})
        previous["inputs"] = {"rules": ["MATCH,DIRECT"], "sub_rules": {}}
        complete = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        final = {"rule-providers": {"A": self._provider("A", "new")}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "no managed-baseline"):
            refresh_complete_config(complete, final, previous, self.BASE_URL)
        refreshed = self.refresh(complete, final, previous, self.BASE_URL, allow_state_baseline=True)
        self.assertEqual(refreshed["managed-baseline"]["rules"], [])

    def test_refresh_adoption_rejects_missing_generated_plain_rule(self):
        provider = self._provider("A")
        complete = {"rule-providers": {"A": provider}, "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"]}
        final = {
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,new.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        with self.assertRaisesRegex(SystemExit, "missing generated plain rule"):
            self.refresh(complete, final, None, self.BASE_URL)

    def test_refresh_rejects_reordered_managed_plain_rules(self):
        provider = self._provider("A")
        baseline = {"version": 1, "rules": ["DOMAIN,a.example,DIRECT", "DOMAIN,b.example,DIRECT"], "sub_rules": {}}
        complete = {
            "managed-baseline": baseline,
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,b.example,DIRECT", "DOMAIN,a.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {
            "rule-providers": {"A": self._provider("A", "new")},
            "rules": ["DOMAIN,a.example,DIRECT", "DOMAIN,b.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        with self.assertRaisesRegex(SystemExit, "missing or reordered"):
            self.refresh(complete, final, self._manifest({"A": provider}), self.BASE_URL)

    def test_refresh_rejects_changed_managed_plain_rules(self):
        provider = self._provider("A")
        baseline = {"version": 1, "rules": ["DOMAIN,a.example,DIRECT"], "sub_rules": {}}
        complete = {
            "managed-baseline": baseline,
            "rule-providers": {"A": provider},
            "rules": ["DOMAIN,a.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {
            "rule-providers": {"A": self._provider("A", "new")},
            "rules": ["DOMAIN,b.example,DIRECT", "RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        with self.assertRaisesRegex(SystemExit, "managed plain rules changed"):
            self.refresh(complete, final, self._manifest({"A": provider}), self.BASE_URL)

    def test_refresh_detects_casefold_path_collision(self):
        old_a = self._provider("A", "a")
        new_a = {**self._provider("A", "a"), "path": "./ruleset//a.mrs"}
        custom = {**self._provider("Custom", "a"), "path": "./ruleset/A.MRS"}
        with self.assertRaisesRegex(SystemExit, "paths collide"):
            self.refresh(
                {"rule-providers": {"A": old_a, "Custom": custom}, "rules": ["RULE-SET,A,DIRECT"]},
                {"rule-providers": {"A": new_a}, "rules": ["RULE-SET,A,DIRECT"]},
                self._manifest({"A": old_a}), self.BASE_URL,
            )

    def test_refresh_detects_windows_equivalent_provider_paths(self):
        canonical = {**self._provider("A", "a"), "path": "./ruleset/Shared.mrs"}
        variants = (
            "./ruleset//Shared.mrs",
            "./ruleset/./Shared.mrs",
            "./ruleset/Shared.mrs.",
            "./ruleset/Shared.mrs ",
            "./ruleset./Shared.mrs",
            ".\\RULESET\\shared.MRS",
        )
        for variant in variants:
            duplicate = {**self._provider("B", "b"), "path": variant}
            with self.subTest(variant=variant):
                with self.assertRaisesRegex(SystemExit, "paths collide"):
                    self.refresh(
                        {"rule-providers": {"A": canonical, "B": duplicate}, "rules": []},
                        {"rule-providers": {}, "rules": []},
                        None, self.BASE_URL,
                    )

    def test_refresh_detects_unmanaged_collision(self):
        custom = self._provider("Global-domain", "custom")
        with self.assertRaisesRegex(SystemExit, "collide with unmanaged"):
            self.refresh(
                {"rule-providers": {"Global-domain": custom}, "rules": ["MATCH,DIRECT"]},
                {"rule-providers": {"Global-domain": self._provider("Global-domain")}, "rules": ["RULE-SET,Global-domain,DIRECT"]},
                {"version": 2, "providers": {}}, self.BASE_URL,
            )

    def test_refresh_rejects_modified_managed_provider(self):
        original = self._provider("A")
        modified = {**original, "interval": 3600}
        with self.assertRaisesRegex(SystemExit, "modified outside converter"):
            self.refresh(
                {"rule-providers": {"A": modified}, "rules": ["RULE-SET,A,DIRECT"]},
                {"rule-providers": {"A": self._provider("A", "new")}, "rules": ["RULE-SET,A,DIRECT"]},
                self._manifest({"A": original}), self.BASE_URL,
            )

    def test_refresh_replaces_block_at_original_position(self):
        a, b = self._provider("A"), self._provider("B")
        complete = {"rule-providers": {"A": a, "B": b}, "rules": [
            "DOMAIN,generated.example,DIRECT", "DOMAIN,foo.com,DIRECT", "RULE-SET,A,DIRECT", "RULE-SET,B,Proxy", "IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,Proxy"
        ]}
        final = {"rule-providers": {"C": self._provider("C"), "D": self._provider("D")}, "rules": [
            "DOMAIN,generated.example,DIRECT", "RULE-SET,C,DIRECT", "RULE-SET,D,Proxy", "MATCH,DIRECT"
        ]}
        refreshed = self.refresh(complete, final, self._manifest({"A": a, "B": b}), self.BASE_URL)
        self.assertEqual(refreshed["rules"], [
            "DOMAIN,generated.example,DIRECT", "DOMAIN,foo.com,DIRECT", "RULE-SET,C,DIRECT", "RULE-SET,D,Proxy", "IP-CIDR,1.2.3.0/24,DIRECT", "MATCH,Proxy"
        ])

    def test_refresh_allows_missing_old_provider_and_cleans_its_rules(self):
        old = self._provider("A")
        final = {"rule-providers": {"B": self._provider("B")}, "rules": ["RULE-SET,B,DIRECT"]}
        refreshed = self.refresh(
            {"rule-providers": {}, "rules": ["RULE-SET,A,DIRECT", "MATCH,Proxy"]},
            final, self._manifest({"A": old}), self.BASE_URL,
        )
        self.assertEqual(refreshed["rules"], ["RULE-SET,B,DIRECT", "MATCH,Proxy"])

    def test_refresh_rejects_mixed_and_noncontiguous_managed_rules(self):
        a, b = self._provider("A"), self._provider("B")
        custom = self._provider("Custom")
        mixed = {"rule-providers": {"A": a, "B": b, "Custom": custom}, "rules": [
            "DOMAIN,generated.example,DIRECT", "AND,((RULE-SET,A,DIRECT),(RULE-SET,Custom,DIRECT)),DIRECT"
        ]}
        final = {"rule-providers": {"A": a}, "rules": ["DOMAIN,generated.example,DIRECT", "RULE-SET,A,DIRECT"]}
        with self.assertRaisesRegex(SystemExit, "mixed managed and unmanaged providers"):
            self.refresh(mixed, final, self._manifest({"A": a, "B": b}), self.BASE_URL)
        noncontiguous = {"rule-providers": {"A": a, "B": b}, "rules": [
            "DOMAIN,generated.example,DIRECT", "RULE-SET,A,DIRECT", "DOMAIN,barrier.example,DIRECT", "RULE-SET,B,Proxy"
        ]}
        with self.assertRaisesRegex(SystemExit, "not contiguous"):
            self.refresh(noncontiguous, final, self._manifest({"A": a, "B": b}), self.BASE_URL)

    def test_bootstrap_managed_manifest_success_and_type_error_fix(self):
        from converter.state import bootstrap_managed_manifest
        p_a = self._provider("A")
        p_b = self._provider("B")
        complete = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["DOMAIN,custom.com,DIRECT", "RULE-SET,A,DIRECT", "RULE-SET,B,Proxy", "MATCH,DIRECT"],
        }
        final = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "RULE-SET,B,Proxy"],
        }
        manifest = bootstrap_managed_manifest(complete, final, self.BASE_URL)
        self.assertEqual(manifest["version"], 2)
        self.assertIn("A", manifest["providers"])
        self.assertIn("B", manifest["providers"])

    def test_bootstrap_managed_manifest_rejects_candidate_length_mismatch(self):
        from converter.state import bootstrap_managed_manifest
        p_a = self._provider("A")
        p_b = self._provider("B")
        complete = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "MATCH,DIRECT"],
        }
        final = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "RULE-SET,B,Proxy"],
        }
        with self.assertRaisesRegex(SystemExit, "does not match generated rules"):
            bootstrap_managed_manifest(complete, final, self.BASE_URL)

    def test_bootstrap_managed_manifest_rejects_semantic_mismatch(self):
        from converter.state import bootstrap_managed_manifest
        p_a = self._provider("A")
        p_b = self._provider("B")
        complete = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "RULE-SET,B,REJECT"],
        }
        final = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "RULE-SET,B,Proxy"],
        }
        with self.assertRaisesRegex(SystemExit, "policy or modifier mismatch"):
            bootstrap_managed_manifest(complete, final, self.BASE_URL)

    def test_bootstrap_managed_manifest_rejects_non_contiguous_rules(self):
        from converter.state import bootstrap_managed_manifest
        p_a = self._provider("A")
        p_b = self._provider("B")
        complete = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "DOMAIN,barrier.com,DIRECT", "RULE-SET,B,Proxy"],
        }
        final = {
            "rule-providers": {"A": p_a, "B": p_b},
            "rules": ["RULE-SET,A,DIRECT", "RULE-SET,B,Proxy"],
        }
        with self.assertRaisesRegex(SystemExit, "contiguous"):
            bootstrap_managed_manifest(complete, final, self.BASE_URL)

    def test_bootstrap_managed_manifest_rejects_managed_provider_in_sub_rules(self):
        from converter.state import bootstrap_managed_manifest
        p_a = self._provider("A")
        complete = {
            "rule-providers": {"A": p_a},
            "sub-rules": {"Sub1": ["RULE-SET,A,DIRECT"]},
            "rules": ["RULE-SET,A,DIRECT"],
        }
        final = {
            "rule-providers": {"A": p_a},
            "rules": ["RULE-SET,A,DIRECT"],
        }
        with self.assertRaisesRegex(SystemExit, "managed provider appears in sub-rules"):
            bootstrap_managed_manifest(complete, final, self.BASE_URL)

    def test_generation_marker_validation_in_read_manifest(self):
        from converter.state import write_managed_manifest
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            p_a = self._provider("A")
            manifest = write_managed_manifest(dist, self.BASE_URL, {"A": p_a})
            self.assertIn("generation", manifest)
            self.assertTrue((dist / ".generation").exists())
            self.assertEqual((dist / ".generation").read_text(encoding="utf-8").strip(), manifest["generation"])

            # Valid read
            read_back = read_managed_manifest(dist)
            self.assertIsNotNone(read_back)

            # Missing .generation marker fails closed
            (dist / ".generation").unlink()
            with self.assertRaisesRegex(SystemExit, "dist/.generation marker missing"):
                read_managed_manifest(dist)

            # Mismatched .generation fails closed
            (dist / ".generation").write_text("corrupt_generation_hash\n")
            with self.assertRaisesRegex(SystemExit, "dist/state generation mismatch"):
                read_managed_manifest(dist)

    def test_read_manifest_requires_generation_field(self):
        import yaml
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            (dist / ".generation").write_text("any_gen\n")
            state_dir = Path(tmp) / ".state"
            state_dir.mkdir()
            state_file = state_dir / "managed-state.yaml"

            # Missing generation field
            state_file.write_text(yaml.safe_dump({
                "version": 2,
                "base_url": self.BASE_URL,
                "providers": {},
            }))
            with self.assertRaisesRegex(SystemExit, "requires non-empty generation field"):
                read_managed_manifest(dist)

            # Empty or whitespace generation field
            state_file.write_text(yaml.safe_dump({
                "version": 2,
                "base_url": self.BASE_URL,
                "providers": {},
                "generation": "   ",
            }))
            with self.assertRaisesRegex(SystemExit, "requires non-empty generation field"):
                read_managed_manifest(dist)

            # Non-string generation field
            state_file.write_text(yaml.safe_dump({
                "version": 2,
                "base_url": self.BASE_URL,
                "providers": {},
                "generation": 12345,
            }))
            with self.assertRaisesRegex(SystemExit, "requires non-empty generation field"):
                read_managed_manifest(dist)


if __name__ == "__main__":
    unittest.main()
