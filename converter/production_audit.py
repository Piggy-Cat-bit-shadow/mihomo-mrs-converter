"""Production-profile assertions for this repository's published rules."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .export_config import load_export_profile
from .rules import find_ruleset_refs, parse_egern_network_rule, parse_ruleset_reference
from .segments import SegmentBlock, expected_reject_policy, plan_config
from .spec import validate_input_schema
from .yamlio import load_yaml_unique

_ARTIFACT_NAME = re.compile(r"(.+?)-(domain|classical|ip)(?:-part-\d+)?\Z")
_FALLBACK = re.compile(r"-part-\d+\Z")


def artifact_segment(name: str) -> str:
    """Recover the segment identity of a published artifact name.

    Published artifacts are named ``<segment>-<behavior>[-part-NN]``; this is the
    only place that contract is parsed, and it is parsed for auditing output
    that no longer carries in-memory identity.
    """
    match = _ARTIFACT_NAME.fullmatch(name)
    return match.group(1) if match else name


def _route_policy(policy: str, mapping: dict[str, str]) -> str:
    return mapping.get(policy, policy)


def _singbox_action(policy: str, mapping: dict[str, str]) -> dict:
    mapped = mapping.get(policy, policy)
    if mapped == "DIRECT":
        return {"action": "route", "outbound": "direct"}
    if mapped == "REJECT":
        return {"action": "reject"}
    if mapped == "REJECT-DROP":
        return {"action": "reject", "method": "drop"}
    return {"action": "route", "outbound": mapped}


def _block_route(block: SegmentBlock, sub_rules: dict) -> tuple[str, list[tuple[str, str]]]:
    """Return the block's base policy and its declared protocol conditions."""
    if block.wrapper[0].upper() != "SUB-RULE":
        return block.routing[1], []
    members = sub_rules.get(block.routing[1]) or []
    conditions: list[tuple[str, str]] = []
    base = None
    for member in members:
        if not isinstance(member, str):
            continue
        network = parse_egern_network_rule(member)
        if network is not None:
            conditions.append(network)
        elif member.strip().upper().startswith("MATCH,"):
            base = member.split(",", 1)[1].strip()
    if base is None:
        raise ValueError(f"segment {block.name!r} sub-rule {block.routing[1]!r} has no terminal MATCH")
    return base, conditions


def _final_policy(rules) -> str:
    for raw in reversed(rules):
        if isinstance(raw, str) and raw.strip().upper().startswith("MATCH,"):
            return raw.split(",", 1)[1].strip()
    raise ValueError("production input has no terminal MATCH policy")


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


def _check_mihomo(root: Path, plan, sub_rules: dict) -> None:
    mihomo = load_yaml_unique(root / "generated/mihomo-rules.yaml") or {}
    providers = mihomo.get("rule-providers") or {}
    if any(_FALLBACK.search(name) for name in providers):
        raise ValueError("unexpected fallback provider in generated production artifacts")
    by_segment: dict[str, set[str]] = {}
    for name in providers:
        by_segment.setdefault(artifact_segment(name), set()).add(name)
    expected = [block.name for block in plan.blocks]
    if set(by_segment) != set(expected):
        raise ValueError(f"production Mihomo segments mismatch: {sorted(by_segment)} != {expected}")
    blocks = {block.name: block for block in plan.blocks}
    sequence: list[str] = []
    referenced: dict[str, set[str]] = {name: set() for name in expected}
    for raw in mihomo.get("rules", []):
        if not isinstance(raw, str):
            continue
        refs = find_ruleset_refs(raw)
        if not refs:
            continue
        if len(refs) != 1:
            raise ValueError(f"production Mihomo rule references several providers: {raw}")
        reference = parse_ruleset_reference(raw)
        if reference is None:
            raise ValueError(f"production Mihomo rule is not a plain rule-set reference: {raw}")
        segment = artifact_segment(reference.provider)
        if segment not in blocks:
            raise ValueError(f"production Mihomo rule references unknown segment: {segment}")
        block = blocks[segment]
        want_wrapper = block.wrapper[0] or "RULE-SET"
        if reference.wrapper_kind != want_wrapper or reference.policy != block.routing[1]:
            raise ValueError(
                f"production Mihomo routing mismatch for {segment}: "
                f"expected {want_wrapper}/{block.routing[1]}, got {reference.wrapper_kind}/{reference.policy}"
            )
        referenced[segment].add(reference.provider)
        if not sequence or sequence[-1] != segment:
            sequence.append(segment)
    if sequence != expected:
        raise ValueError(f"production Mihomo segment order differs from input blocks: {sequence} != {expected}")
    for segment in expected:
        if referenced[segment] != by_segment[segment]:
            raise ValueError(
                f"production Mihomo provider set mismatch for {segment}: "
                f"missing={sorted(by_segment[segment] - referenced[segment])}, "
                f"unknown={sorted(referenced[segment] - by_segment[segment])}"
            )
    for block in plan.blocks:
        if block.role == "reject":
            expected_policy = expected_reject_policy(block)
            if _block_route(block, sub_rules)[0] != expected_policy:
                raise ValueError(f"production reject segment {block.name} routes to the wrong policy")


def _check_egern(root: Path, plan, sub_rules: dict, profile) -> None:
    egern = load_yaml_unique(root / "generated/egern-rules.yaml") or {}
    expected: list[tuple] = []
    for block in plan.blocks:
        base, conditions = _block_route(block, sub_rules)
        for protocol, policy in conditions:
            expected.append(("and", block.name, protocol, _route_policy(policy, profile.egern_policy_map)))
        expected.append(("route", block.name, _route_policy(base, profile.egern_policy_map)))
    expected.append(("default", _route_policy(_final_policy(plan.rules), profile.egern_policy_map)))
    actual: list[tuple] = []
    for item in egern.get("rules", []):
        if not isinstance(item, dict):
            raise ValueError(f"production Egern rule is not a mapping: {item}")
        if "rule_set" in item:
            match = item["rule_set"].get("match")
            if not isinstance(match, str):
                raise ValueError(f"production Egern rule_set has no URL: {item}")
            actual.append(("route", Path(match).stem, item["rule_set"].get("policy")))
        elif "and" in item:
            members = item["and"].get("match") or []
            rule_sets = [member for member in members if isinstance(member, dict) and "rule_set" in member]
            protocols = [member["protocol"]["match"] for member in members if isinstance(member, dict) and "protocol" in member]
            if len(rule_sets) != 1 or len(protocols) != 1:
                raise ValueError(f"production Egern conditional branch is malformed: {item}")
            match = rule_sets[0]["rule_set"].get("match")
            if not isinstance(match, str):
                raise ValueError(f"production Egern conditional branch has no URL: {item}")
            actual.append(("and", Path(match).stem, protocols[0], item["and"].get("policy")))
        elif "default" in item:
            actual.append(("default", item["default"].get("policy")))
        else:
            raise ValueError(f"production Egern rule is not a segment rule: {item}")
    if actual != expected:
        raise ValueError(f"production Egern rules differ from input blocks: {actual} != {expected}")
    for name in [block.name for block in plan.blocks]:
        path = root / "egern" / f"{name}.yaml"
        if not path.exists() or path.stat().st_size == 0:
            raise ValueError(f"production Egern artifact missing or empty: {path}")


def _check_loon(root: Path, plan, sub_rules: dict) -> None:
    loon = (root / "generated/loon-rules.conf").read_text(encoding="utf-8")
    expected: list[tuple[str, str, str]] = []
    for block in plan.blocks:
        base, conditions = _block_route(block, sub_rules)
        condition_map = dict(conditions)
        for protocol in ("udp", "tcp"):
            if protocol in condition_map:
                expected.append((f"{block.name}-{protocol}", condition_map[protocol], f"{block.name}-{protocol}"))
        expected.append((block.name, base, block.name))
    actual: list[tuple[str, str, str]] = []
    for line in loon.splitlines():
        if not line.startswith("http") or "tag=" not in line:
            continue
        resource = line.split(",")[0].rsplit("/", 1)[-1].removesuffix(".lsr")
        policy_match = re.search(r"policy=([^,]+)", line)
        if policy_match is None:
            raise ValueError(f"production Loon remote rule has no policy: {line}")
        policy = policy_match.group(1).strip()
        tag = line.split("tag=", 1)[1].split(",", 1)[0]
        actual.append((resource, policy, tag))
    if actual != expected:
        raise ValueError(f"production Loon remote rules differ from input blocks: {actual} != {expected}")
    loon_files = {path.name.removesuffix(".lsr") for path in (root / "loon").glob("*.lsr")}
    expected_files = {item[0] for item in expected}
    if loon_files != expected_files:
        raise ValueError(f"production Loon files mismatch: {sorted(loon_files)} != {sorted(expected_files)}")
    final = _final_policy(plan.rules)
    if f"FINAL,{final}" not in loon:
        raise ValueError(f"production Loon FINAL policy mismatch: expected {final}")


def _check_singbox(root: Path, plan, sub_rules: dict, profile) -> None:
    route = json.loads((root / "generated/singbox-rules.json").read_text(encoding="utf-8")).get("route", {})
    tags = [item["tag"] for item in route.get("rule_set", [])]
    expected_names = [block.name for block in plan.blocks]
    if tags != expected_names:
        raise ValueError(f"production Sing-box tags differ from input blocks: {tags} != {expected_names}")
    expected_rules: list[dict] = []
    for block in plan.blocks:
        base, conditions = _block_route(block, sub_rules)
        for protocol, policy in conditions:
            expected_rules.append({"rule_set": [block.name], "network": [protocol], **_singbox_action(policy, profile.singbox_policy_map)})
        expected_rules.append({"rule_set": [block.name], **_singbox_action(base, profile.singbox_policy_map)})
    if route.get("rules") != expected_rules:
        raise ValueError(f"production Sing-box rules differ from input blocks: {route.get('rules')} != {expected_rules}")
    final_action = _singbox_action(_final_policy(plan.rules), profile.singbox_policy_map)
    expected_final = final_action.get("outbound")
    if route.get("final") != expected_final:
        raise ValueError(f"production Sing-box final policy mismatch: {route.get('final')} != {expected_final}")
    for item in route.get("rule_set", []):
        tag = item["tag"]
        url = item.get("url", "")
        if not url.endswith(f"/{tag}.srs"):
            raise ValueError(f"production Sing-box rule-set URL mismatch for {tag}: {url}")
        path = root / "singbox" / f"{tag}.srs"
        if not path.exists() or path.stat().st_size == 0:
            raise ValueError(f"production Sing-box artifact missing or empty: {path}")


def audit_production(root: Path, export_config: Path | None = None, input_path: Path | None = None) -> None:
    input_path = input_path or root.parent / "config/rules.yaml"
    if not input_path.exists():
        raise ValueError(f"production input is missing: {input_path}")
    source = load_yaml_unique(input_path)
    try:
        validate_input_schema(input_path, source)
    except SystemExit as exc:
        raise ValueError(f"production input schema error: {exc}") from exc
    try:
        plan = plan_config(source, source=str(input_path))
    except SystemExit as exc:
        raise ValueError(f"production input segment error: {exc}") from exc
    if not plan.blocks:
        raise ValueError(f"production input declares no segment blocks: {input_path}")
    sub_rules = source.get("sub-rules") or {}
    profile_path = export_config or root.parent / "config/export.yaml"
    profile = load_export_profile(profile_path if profile_path.exists() else None)

    _check_mihomo(root, plan, sub_rules)
    _check_egern(root, plan, sub_rules, profile)
    _check_loon(root, plan, sub_rules)
    _check_singbox(root, plan, sub_rules, profile)
    _assert_no_legacy_top_level_rules(root)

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
