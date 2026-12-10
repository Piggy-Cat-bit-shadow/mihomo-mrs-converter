"""One command for final artifact audits used locally and by CI."""

import json
import subprocess
import argparse
import tempfile
from pathlib import Path

from .artifacts import generated_artifact_path
from .rules import is_target_ip_kind, iter_all_rules, parse_match_policy, parse_rule, parse_ruleset_reference, rule_policy
from .validate import validate_final_config
from .yamlio import dump_yaml, load_yaml_unique


def validate_mihomo(binary: str, config: dict) -> None:
    policies = set(config.get("sub-rules", {}))
    for value in iter_all_rules(config):
        match_policy = parse_match_policy(value)
        if match_policy is not None:
            policies.add(match_policy)
            continue
        try:
            reference = parse_ruleset_reference(value)
        except SystemExit:
            reference = None
        if reference is None:
            parsed = parse_rule(value)
            if parsed.kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "NETWORK"} and len(parsed.parts) >= 3:
                plain_policy = parsed.parts[2] if parsed.kind in {"IP-CIDR", "IP-CIDR6", "NETWORK"} else parsed.parts[-1]
                if plain_policy and plain_policy.lower() != "no-resolve":
                    policies.add(plain_policy)
                continue
        if reference is not None:
            if reference.policy and reference.policy.lower() != "no-resolve":
                policies.add(reference.policy)
            continue
        policy = rule_policy(value)
        if policy and policy.lower() != "no-resolve":
            policies.add(policy.strip("()"))
    reserved = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
    base = "__audit_base__"
    candidate = dict(config)
    candidate["proxies"] = [{"name": base, "type": "ss", "server": "127.0.0.1", "port": 1, "cipher": "aes-128-gcm", "password": "audit"}]
    candidate["proxy-groups"] = [{"name": policy, "type": "select", "proxies": [base]} for policy in sorted(policies - reserved) if policy]
    with tempfile.TemporaryDirectory(prefix="converter-audit-") as tmp:
        path = Path(tmp) / "config.yaml"
        path.write_text(dump_yaml(candidate), encoding="utf-8", newline="\n")
        subprocess.run([binary, "-t", "-f", str(path)], check=True)


def _validate_srs(binary: str, path: Path, temporary: Path) -> None:
    output = temporary / f"{path.name}.json"
    subprocess.run([binary, "rule-set", "decompile", str(path), "-o", str(output)], check=True)
    json.loads(output.read_text(encoding="utf-8"))


def _check_provider_artifacts(root: Path, config: dict) -> None:
    """Every published provider artifact must exist, be non-empty and be readable."""
    for name, provider in (config.get("rule-providers") or {}).items():
        artifact = generated_artifact_path(root, provider)
        if artifact is None:
            raise ValueError(f"{name}: provider has no resolvable artifact URL")
        if not artifact.exists():
            raise ValueError(f"{name}: missing artifact {artifact}")
        if artifact.stat().st_size == 0:
            raise ValueError(f"{name}: empty artifact {artifact}")
        if provider.get("format") == "yaml":
            payload = (load_yaml_unique(artifact) or {}).get("payload")
            if not isinstance(payload, list) or not payload:
                raise ValueError(f"{name}: YAML artifact has no payload: {artifact}")


def _check_dns_artifacts(root: Path) -> None:
    """Each DNS group must be published in every format it is advertised for."""
    dns_root = root / "dns"
    groups = sorted(path.name.removesuffix("-domain.srs") for path in (dns_root / "singbox").glob("*-domain.srs"))
    if not groups:
        raise ValueError(f"DNS: {dns_root / 'singbox'} contains no SRS artifacts")
    required = {
        "mihomo domain MRS": lambda group: dns_root / "mihomo" / f"{group}-domain.mrs",
        "mihomo classical YAML": lambda group: dns_root / "mihomo" / f"{group}-classical.yaml",
        "Egern YAML": lambda group: dns_root / "egern" / f"{group}.yaml",
        "Sing-box SRS": lambda group: dns_root / "singbox" / f"{group}-domain.srs",
    }
    for group in groups:
        for label, resolve in required.items():
            path = resolve(group)
            if not path.exists() or path.stat().st_size == 0:
                raise ValueError(f"DNS {group}: missing or empty {label}: {path}")


def audit_dist(root: Path, mihomo: str | None = None, sing_box: str | None = None) -> None:
    mihomo_path = root / "generated/mihomo-rules.yaml"
    config = load_yaml_unique(mihomo_path)
    validate_final_config(root, config)
    rules = config.get("rules", [])
    matches = []
    for index, raw in enumerate(rules):
        if isinstance(raw, str) and raw.lstrip().upper().startswith("MATCH"):
            if parse_match_policy(raw) is None:
                raise ValueError(f"Mihomo: malformed MATCH rule: {raw!r}")
            matches.append(index)
    if not matches or matches != [len(rules) - 1]:
        raise ValueError("Mihomo: MATCH must be the unique final rule")
    for name, members in (config.get("sub-rules") or {}).items():
        terminal = []
        for index, member in enumerate(members):
            if isinstance(member, str) and member.lstrip().upper().startswith("MATCH"):
                if parse_match_policy(member) is None:
                    raise ValueError(f"Mihomo: sub-rule {name!r} has a malformed MATCH: {member!r}")
                terminal.append(index)
        if not terminal or terminal != [len(members) - 1]:
            raise ValueError(f"Mihomo: sub-rule {name!r} MATCH must be the unique final member")
    _check_provider_artifacts(root, config)
    for raw in config.get("rules", []):
        if not isinstance(raw, str): continue
        parsed = parse_rule(raw)
        if is_target_ip_kind(parsed.kind) and "no-resolve" not in {part.lower() for part in parsed.parts[2:]}:
            raise ValueError(f"destination IP rule lacks no-resolve: {raw}")
    egern_files = sorted((root / "egern").glob("*.yaml"))
    if not egern_files:
        raise ValueError(f"Egern: {root / 'egern'} contains no rule-set artifacts")
    for path in egern_files:
        data = load_yaml_unique(path) or {}
        if any(field in data for field in ("ip_cidr_set", "ip_cidr6_set", "asn_set", "geoip_set")) and data.get("no_resolve") is not True:
            raise ValueError(f"Egern: {path}: target-IP set lacks no_resolve:true")
    egern_config = load_yaml_unique(root / "generated/egern-rules.yaml") or {}
    egern_refs = {
        Path(str(item["rule_set"]["match"])).name
        for item in egern_config.get("rules", [])
        if isinstance(item, dict) and isinstance(item.get("rule_set"), dict)
    }
    actual_egern = {path.name for path in egern_files}
    if egern_refs != actual_egern:
        raise ValueError(f"Egern: rule-set references {sorted(egern_refs)} != artifacts {sorted(actual_egern)}")

    loon_files = sorted((root / "loon").glob("*.lsr"))
    if not loon_files:
        raise ValueError(f"Loon: {root / 'loon'} contains no rule resources")
    for path in loon_files:
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) != len(set(lines)):
            raise ValueError(f"Loon: {path}: duplicate rule")
        for line in lines:
            kind = line.split(",", 1)[0].upper()
            if kind in {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"} and "no-resolve" not in line.lower():
                raise ValueError(f"Loon: {path}: target-IP rule missing no-resolve: {line}")
    remote_text = (root / "generated/loon-rules.conf").read_text(encoding="utf-8")
    remote_section = remote_text.split("[Remote Rule]\n", 1)[1].split("[Rule]", 1)[0]
    remote_lines = [line for line in remote_section.splitlines() if line.strip()]
    remote_names = [Path(line.split(",", 1)[0]).name for line in remote_lines]
    if len(remote_names) != len(set(remote_names)):
        raise ValueError("Loon: generated/loon-rules.conf contains duplicate remote resources")
    if set(remote_names) != {path.name for path in loon_files}:
        raise ValueError(f"Loon: remote resources {sorted(remote_names)} != artifacts {sorted(path.name for path in loon_files)}")
    singbox = json.loads((root / "generated/singbox-rules.json").read_text(encoding="utf-8"))
    route = singbox.get("route", {})
    route_sets = route.get("rule_set", [])
    tags = [tag for item in route_sets if isinstance(item, dict) and isinstance((tag := item.get("tag")), str)]
    if len(tags) != len(set(tags)):
        raise ValueError("Sing-box: generated route contains duplicate rule-set tags")
    if any(rule.get("action") == "resolve" for rule in route.get("rules", []) if isinstance(rule, dict)):
        raise ValueError("Sing-box: route contains action: resolve")
    srs_dir = root / "singbox"
    canonical_tags = set(tags)
    actual_srs = {path.stem for path in srs_dir.glob("*.srs")}
    if actual_srs != canonical_tags:
        raise ValueError(f"Sing-box: canonical artifacts mismatch: expected {sorted(canonical_tags)}, found {sorted(actual_srs)}")
    for item in route_sets:
        if not isinstance(item, dict) or item.get("format") != "binary":
            raise ValueError(f"Sing-box: invalid rule-set declaration: {item!r}")
        artifact = srs_dir / f"{item.get('tag')}.srs"
        if not artifact.exists():
            raise ValueError(f"Sing-box: missing artifact for tag {item.get('tag')}: {artifact}")
    dns_dir = root / "dns/singbox"
    dns_files = sorted(dns_dir.glob("*.srs"))
    if not dns_files:
        raise ValueError(f"DNS: {dns_dir} contains no SRS artifacts")
    _check_dns_artifacts(root)
    if sing_box:
        with tempfile.TemporaryDirectory(prefix="converter-srs-audit-") as tmp:
            temporary = Path(tmp)
            for tag in sorted(canonical_tags):
                _validate_srs(sing_box, srs_dir / f"{tag}.srs", temporary)
            for path in dns_files:
                _validate_srs(sing_box, path, temporary)
    if mihomo:
        validate_mihomo(mihomo, config)
    print("converter audit: ok")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Audit generated artifacts without production-specific policy assumptions.")
    parser.add_argument("root", nargs="?", type=Path, default=Path("dist"))
    parser.add_argument("--mihomo")
    parser.add_argument("--sing-box")
    args = parser.parse_args(argv)
    audit_dist(args.root, args.mihomo, args.sing_box)


if __name__ == "__main__":
    main()
