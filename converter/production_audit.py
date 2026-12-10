"""Production-profile assertions for this repository's published rules."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .export_config import load_export_profile
from .rules import find_ruleset_refs, iter_all_rules
from .segments import expected_reject_policy, plan_config
from .yamlio import load_yaml_unique

_ARTIFACT_NAME = re.compile(r"(.+?)-(domain|classical|ip)(?:-part-\d+)?\Z")


def artifact_segment(name: str) -> str:
    """Recover the segment identity of a published artifact name.

    Published artifacts are named ``<segment>-<behavior>[-part-NN]``; this is the
    only place that contract is parsed, and it is parsed for auditing output
    that no longer carries in-memory identity.
    """
    match = _ARTIFACT_NAME.fullmatch(name)
    return match.group(1) if match else name


def _canonical_route_order(config: dict, expected_names: set[str] | None = None) -> list[str]:
    order: list[str] = []
    for raw in iter_all_rules(config):
        for provider in find_ruleset_refs(raw):
            name = artifact_segment(provider)
            if (expected_names is None or name in expected_names) and name not in order:
                order.append(name)
    return order


def _assert_no_legacy_top_level_rules(root: Path) -> None:
    legacy = {"0.0.0.0/32", "::/128"}
    mihomo = load_yaml_unique(root / "generated/mihomo-rules.yaml") or {}
    for raw in mihomo.get("rules", []):
        if isinstance(raw, str):
            parts = [part.strip() for part in raw.split(",")]
            if len(parts) >= 3 and parts[0].upper() in {"IP-CIDR", "IP-CIDR6"} and parts[1] in legacy and parts[2] in {"REJECT", "REJECT-DROP"}:
                raise ValueError(f"production Mihomo route contains removed zero-address rule: {raw}")
    egern = load_yaml_unique(root / "generated/egern-rules.yaml") or {}
    for item in egern.get("rules", []):
        for key in ("ip_cidr", "ip_cidr6"):
            if isinstance(item, dict) and isinstance(item.get(key), dict) and item[key].get("match") in legacy:
                raise ValueError(f"production Egern route contains removed zero-address rule: {item}")
    loon = (root / "generated/loon-rules.conf").read_text(encoding="utf-8")
    rule_section = loon.split("[Rule]", 1)[1] if "[Rule]" in loon else ""
    if any(address in rule_section for address in legacy):
        raise ValueError("production Loon route contains removed zero-address rule")
    route = json.loads((root / "generated/singbox-rules.json").read_text(encoding="utf-8")).get("route", {})
    for item in route.get("rules", []):
        if not isinstance(item, dict):
            continue
        if any(item.get(key) in (["0.0.0.0/32"], ["::/128"], "0.0.0.0/32", "::/128") for key in ("ip_cidr", "ip_cidr6")) and item.get("action") == "reject":
            raise ValueError(f"production Sing-box route contains removed zero-address rule: {item}")


def audit_production(root: Path, export_config: Path | None = None, input_path: Path | None = None) -> None:
    input_path = input_path or root.parent / "config/rules.yaml"
    if not input_path.exists():
        raise ValueError(f"production input is missing: {input_path}")
    source = load_yaml_unique(input_path)
    plan = plan_config(source, source=str(input_path))
    expected_names = [block.name for block in plan.blocks]
    if not expected_names:
        raise ValueError(f"production input declares no segment blocks: {input_path}")
    expected_roles = {block.name: block.role for block in plan.blocks}
    expected_reject_policies = {
        block.name: expected_reject_policy(block) for block in plan.blocks if block.role == "reject"
    }
    profile_path = export_config or root.parent / "config/export.yaml"
    profile = load_export_profile(profile_path if profile_path.exists() else None)

    mihomo = load_yaml_unique(root / "generated/mihomo-rules.yaml") or {}
    providers = mihomo.get("rule-providers") or {}
    if any("-part-" in name for name in providers):
        raise ValueError("unexpected fallback provider in generated production artifacts")
    canonical_order = _canonical_route_order(mihomo)
    if not set(expected_names).issubset(canonical_order):
        raise ValueError(f"production canonical route segments mismatch: {canonical_order}")
    source_order = expected_names
    if canonical_order != source_order:
        raise ValueError(f"production segment order differs from input: {canonical_order} != {source_order}")

    egern = load_yaml_unique(root / "generated/egern-rules.yaml") or {}
    policies = {
        Path(str(item["rule_set"]["match"])).name: item["rule_set"].get("policy")
        for item in egern.get("rules", [])
        if isinstance(item, dict) and isinstance(item.get("rule_set"), dict)
    }
    egern_order = [
        Path(str(item["rule_set"]["match"])).name.removesuffix(".yaml")
        for item in egern.get("rules", [])
        if isinstance(item, dict) and isinstance(item.get("rule_set"), dict)
    ]
    expected_order = canonical_order
    for raw in mihomo.get("rules", []):
        if not isinstance(raw, str):
            continue
        refs = find_ruleset_refs(raw)
        if len(refs) != 1:
            continue
        provider = artifact_segment(refs[0])
        if provider not in expected_reject_policies:
            continue
        parts = [part.strip() for part in raw.split(",")]
        if parts[0].upper() == "RULE-SET" and len(parts) >= 3:
            actual = parts[2]
            if actual != expected_reject_policies[provider]:
                raise ValueError(
                    f"production Mihomo reject policy mismatch for {provider}: "
                    f"expected {expected_reject_policies[provider]}, got {actual}"
                )
    for name in expected_names:
        resource = f"{name}.yaml"
        if resource not in policies:
            raise ValueError(f"production Egern missing segment: {name}")
        if expected_roles[name] == "reject" and policies[resource] != expected_reject_policies[name]:
            raise ValueError(
                f"production Egern reject policy mismatch for {name}: "
                f"expected {expected_reject_policies[name]}, got {policies[resource]}"
            )
    actual_egern_order = [name for name in egern_order if name in set(expected_order)]
    if actual_egern_order != expected_order:
        raise ValueError("production Egern segment order does not match segment blocks")
    _assert_no_legacy_top_level_rules(root)
    defaults = [item["default"] for item in egern.get("rules", []) if isinstance(item, dict) and isinstance(item.get("default"), dict)]
    default_rules = [raw for raw in mihomo.get("rules", []) if isinstance(raw, str) and raw.upper().startswith("MATCH,")]
    expected_default = profile.egern_policy_map.get(default_rules[-1].split(",", 1)[1], default_rules[-1].split(",", 1)[1]) if default_rules else None
    if not defaults or expected_default is None or defaults[-1].get("policy") != expected_default:
        raise ValueError("production Egern default policy mismatch")
    loon = (root / "generated/loon-rules.conf").read_text(encoding="utf-8")
    loon_order = [
        line.split("tag=", 1)[1].split(",", 1)[0]
        for line in loon.splitlines()
        if line.startswith("http") and "tag=" in line
        and line.split("tag=", 1)[1].split(",", 1)[0] in expected_order
    ]
    if loon_order != expected_order:
        raise ValueError(f"production Loon segment order mismatch: {loon_order}")
    for name in expected_names:
        if expected_roles[name] == "reject" and f"tag={name}," in loon:
            line = next(line for line in loon.splitlines() if f"tag={name}," in line)
            expected = expected_reject_policies[name]
            if f"policy={expected}," not in line:
                raise ValueError(f"production Loon reject policy mismatch for {name}: expected {expected}")
    route = json.loads((root / "generated/singbox-rules.json").read_text(encoding="utf-8")).get("route", {})
    route_sets = route.get("rule_set", [])
    tags = [tag for item in route_sets if isinstance(item, dict) and isinstance((tag := item.get("tag")), str)]
    if len(tags) != len(set(tags)):
        raise ValueError("production Sing-box route contains duplicate SRS tags")
    if tags != expected_order:
        missing = sorted(set(expected_order) - set(tags))
        unknown = sorted(set(tags) - set(expected_order))
        raise ValueError(f"production Sing-box route segments mismatch: missing={missing}, unknown={unknown}, order={tags}")
    actual_srs = {path.name for path in (root / "singbox").glob("*.srs")}
    expected_srs = {f"{tag}.srs" for tag in tags}
    if actual_srs != expected_srs:
        raise ValueError(f"production Sing-box SRS files mismatch: missing={sorted(expected_srs - actual_srs)}, unknown={sorted(actual_srs - expected_srs)}")
    route_rules = route.get("rules", [])
    rule_positions = {
        tag: index
        for index, item in enumerate(route_rules)
        if isinstance(item, dict)
        for tag in (item.get("rule_set", []) if isinstance(item.get("rule_set"), list) else [])
    }
    if set(rule_positions) != set(expected_order):
        raise ValueError("production Sing-box route rules do not reference every declared segment")
    if any(rule_positions[expected_order[i]] > rule_positions[expected_order[i + 1]] for i in range(len(expected_order) - 1)):
        raise ValueError("production Sing-box route segment order does not match segment blocks")
    for name in expected_names:
        if expected_roles[name] == "reject":
            rule = next((item for item in route_rules if isinstance(item, dict) and name in item.get("rule_set", [])), None)
            expected = expected_reject_policies[name]
            if not rule or rule.get("action") != "reject":
                raise ValueError(f"production Sing-box reject action mismatch for {name}")
            if expected == "REJECT-DROP" and rule.get("method") != "drop":
                raise ValueError(f"production Sing-box reject mode mismatch for {name}: expected drop")
            if expected == "REJECT" and "method" in rule:
                raise ValueError(f"production Sing-box reject mode mismatch for {name}: method must be absent")
    expected_dns = {f"{group}-domain.srs" for group in profile.dns_groups}
    if {path.name for path in (root / "dns/singbox").glob("*.srs")} != expected_dns:
        raise ValueError("production DNS files do not match export profile groups")
    for group in profile.dns_groups:
        for path in (
            root / "dns" / "mihomo" / f"{group}-domain.mrs",
            root / "dns" / "mihomo" / f"{group}-classical.yaml",
            root / "dns" / "egern" / f"{group}.yaml",
            root / "dns" / "singbox" / f"{group}-domain.srs",
        ):
            if not path.exists() or path.stat().st_size == 0:
                raise ValueError(f"production DNS artifact missing or empty: {path}")
    print("converter production audit: ok")


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Audit the repository production profile.")
    parser.add_argument("root", nargs="?", type=Path, default=Path("dist"))
    parser.add_argument("--export-config", type=Path)
    parser.add_argument("--input", type=Path, help="Path to rules.yaml")
    args = parser.parse_args()
    audit_production(args.root, args.export_config, args.input)


if __name__ == "__main__":
    main()
