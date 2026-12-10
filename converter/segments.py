"""Explicit, ordered segment blocks for ``config/rules.yaml``.

A segment is no longer inferred from contiguous rules and an optional anchor.
It is a declared block with an explicit ``role`` and its own members:

    rules:
      - segment:
          role: china
          rules:
            - RULE-SET,ChinaMax-domain,DIRECT
            - RULE-SET,ChinaMax-classical,DIRECT,no-resolve

Identity is the block itself: moving or renaming a member never changes which
segment the rules belong to, and the published name is a deterministic label
derived from the block's first rule-set plus its role.  Plain rules (``MATCH``,
``DOMAIN``, ...) stay outside blocks; a rule-set reference outside a block is
rejected instead of being silently merged into a neighbouring segment.
"""
from __future__ import annotations

import ipaddress
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .identifiers import is_valid_artifact_id
from .model import PlannedBlock
from .rules import (
    find_ruleset_refs,
    parse_egern_network_rule,
    parse_egern_sub_rule_members,
    parse_match_policy,
    parse_ruleset_reference,
    ruleset_routing_signature,
    simple_ruleset_wrapper,
    split_top_level_commas,
)

VALID_ROLES = frozenset({"direct", "ai", "global", "china", "reject"})
VALID_REJECT_MODES = frozenset({"reject", "drop"})
ROLE_SUFFIX = {"direct": "Direct", "china": "China", "ai": "AI", "global": "Global", "reject": "Reject"}
BLOCK_FIELDS = frozenset({"role", "name", "reject-mode", "rules", "label"})


@dataclass(frozen=True)
class SegmentBlock:
    """One declared segment: name, semantic role and its rule-set members."""

    name: str
    role: str
    reject_mode: str | None
    rules: tuple[str, ...]
    routing: tuple[str, str]
    wrapper: tuple[str, str]
    label: str | None = None


@dataclass(frozen=True)
class SegmentPlan:
    """Ordered rules (plain rules and blocks) plus the derived block plan."""

    items: tuple[str | SegmentBlock, ...]
    rules: tuple[str, ...]
    blocks: tuple[PlannedBlock, ...]
    segments: tuple[SegmentBlock, ...]


def warn(message: str) -> None:
    """Report a tolerated configuration problem without failing the build."""
    print(f"warning: {message}", file=sys.stderr)


def expected_reject_policy(block: SegmentBlock | PlannedBlock) -> str:
    if block.reject_mode == "reject":
        return "REJECT"
    if block.reject_mode == "drop":
        return "REJECT-DROP"
    raise ValueError(f"reject segment {block.name!r} has no valid reject-mode")


def _prefix(source: str, index: int) -> str:
    return f"{source}[{index}]"


def _validate_plain_text(value: str, context: str) -> None:
    if not value:
        raise SystemExit(f"{context}: must be non-empty")
    if any(char in value for char in "\n\r\t\x00"):
        raise SystemExit(f"{context}: control characters are not allowed")
    if '"' in value:
        raise SystemExit(f"{context}: double quotes are not allowed")
    if "," in value:
        raise SystemExit(f"{context}: comma is not allowed")


def _block_rules(
    source: str, index: int, raw: Any, providers: Collection[str]
) -> tuple[tuple[str, ...], tuple[str, str], tuple[str, str]]:
    if not isinstance(raw, list) or not raw:
        raise SystemExit(f"{_prefix(source, index)} segment.rules must be a non-empty list")
    rules: list[str] = []
    signatures: list[tuple[tuple[str, str], tuple[str, str]]] = []
    for offset, item in enumerate(raw):
        where = f"{_prefix(source, index)} segment.rules[{offset}]"
        if not isinstance(item, str):
            raise SystemExit(f"{where} must be a string")
        if any(ord(char) < 32 for char in item):
            raise SystemExit(f"{where}: control characters are not allowed")
        wrapper = simple_ruleset_wrapper(item)
        if wrapper is None:
            raise SystemExit(f"{where} must be a RULE-SET/SUB-RULE reference: {item!r}")
        try:
            reference = parse_ruleset_reference(item)
        except SystemExit as exc:
            raise SystemExit(f"{where}: {exc}") from exc
        if reference is None:
            raise SystemExit(f"{where} is not a usable RULE-SET reference: {item!r}")
        if reference.provider not in providers:
            raise SystemExit(f"{where} references undefined provider {reference.provider!r}")
        _validate_plain_text(reference.policy, f"{where} policy")
        signatures.append((ruleset_routing_signature(reference), (wrapper[1], wrapper[2])))
        rules.append(item)
    routing, wrapper_signature = signatures[0]
    for offset, signature in enumerate(signatures[1:], start=1):
        if signature != signatures[0]:
            raise SystemExit(
                f"{_prefix(source, index)} segment.rules[{offset}] has routing/wrapper "
                f"{signature[0]!r}/{signature[1]!r}, but the segment starts with "
                f"{routing!r}/{wrapper_signature!r}"
            )
    return tuple(rules), routing, wrapper_signature


def _segment_name(source: str, index: int, raw: Any, role: str, first_provider: str) -> str:
    explicit = raw.get("name")
    if explicit is None:
        name = f"{first_provider}-{ROLE_SUFFIX[role]}"
    elif not isinstance(explicit, str) or not explicit.strip():
        raise SystemExit(f"{_prefix(source, index)} segment.name must be a non-empty string")
    else:
        name = explicit
    try:
        is_valid = is_valid_artifact_id(name)
    except TypeError:
        is_valid = False
    if not is_valid:
        raise SystemExit(f"{_prefix(source, index)} segment name {name!r} is not a safe artifact id")
    return name


def _reject_mode(source: str, index: int, raw: Any, role: str) -> str | None:
    value = raw.get("reject-mode")
    if role == "reject":
        if not isinstance(value, str) or value not in VALID_REJECT_MODES:
            raise SystemExit(
                f"{_prefix(source, index)} reject segment requires reject-mode: reject or drop"
            )
        return value
    if value is not None:
        warn(f"{_prefix(source, index)} reject-mode is only used by reject segments; ignoring {value!r}")
    return None


def _label(source: str, index: int, raw: Any) -> str | None:
    value = raw.get("label")
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        warn(f"{_prefix(source, index)} label must be a non-empty string; ignoring it")
        return None
    return value


def parse_segments(
    value: Any, provider_names: Collection[str], *, source: str = "rules"
) -> SegmentPlan:
    """Parse plain rules and declared segment blocks into a deterministic plan."""
    if not isinstance(value, list):
        raise SystemExit(f"{source} must be a list")
    items: list[str | SegmentBlock] = []
    flat: list[str] = []
    blocks: list[PlannedBlock] = []
    segments: list[SegmentBlock] = []
    names: dict[str, int] = {}
    for index, item in enumerate(value):
        if isinstance(item, str):
            if item.lstrip().upper().startswith("MATCH"):
                policy = parse_match_policy(item)
                if policy is None:
                    raise SystemExit(
                        f"{_prefix(source, index)}: MATCH must be 'MATCH,<policy>' with no comma or quote in the policy"
                    )
                item = f"MATCH,{policy}"
                items.append(item)
                flat.append(item)
                continue
            if any(ord(char) < 32 for char in item):
                raise SystemExit(f"{_prefix(source, index)}: control characters are not allowed")
            parts = split_top_level_commas(item)
            kind = parts[0].strip().upper() if parts else ""
            if find_ruleset_refs(item) or kind in {"RULE-SET", "SUB-RULE"}:
                raise SystemExit(
                    f"{_prefix(source, index)}: RULE-SET/SUB-RULE rules must be declared inside a segment block"
                )
            if kind not in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "NETWORK"}:
                raise SystemExit(
                    f"{_prefix(source, index)}: plain rule kind {kind!r} is not supported across clients"
                )
            for field_index, field in enumerate(parts[1:], start=2):
                _validate_plain_text(field, f"{_prefix(source, index)} field {field_index}")
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
                if len(parts) != 3 or not parts[1] or not parts[2]:
                    raise SystemExit(f"{_prefix(source, index)}: {kind} needs exactly value and policy: {item!r}")
                _validate_plain_text(parts[1], f"{_prefix(source, index)} {kind} value")
            elif kind == "DOMAIN-KEYWORD":
                if len(parts) != 3 or not parts[1] or not parts[2]:
                    raise SystemExit(f"{_prefix(source, index)}: DOMAIN-KEYWORD needs exactly value and policy: {item!r}")
                _validate_plain_text(parts[1], f"{_prefix(source, index)} DOMAIN-KEYWORD value")
            elif kind in {"IP-CIDR", "IP-CIDR6"}:
                modifiers = [part.lower() for part in parts[3:]]
                if len(parts) < 3 or not parts[1] or not parts[2] or any(modifier != "no-resolve" for modifier in modifiers):
                    raise SystemExit(f"{_prefix(source, index)}: unsupported {kind} rule: {item!r}")
                cidr = parts[1]
                if cidr.count("/") != 1 or "%" in cidr:
                    raise SystemExit(f"{_prefix(source, index)}: {kind} requires address/prefix: {item!r}")
                address, prefix = cidr.split("/", 1)
                if not prefix.isdigit() or (len(prefix) > 1 and prefix.startswith("0")):
                    raise SystemExit(f"{_prefix(source, index)}: {kind} requires a canonical numeric prefix: {item!r}")
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except ValueError as exc:
                    raise SystemExit(f"{_prefix(source, index)}: invalid CIDR in {kind}: {item!r}") from exc
                expected_version = 4 if kind == "IP-CIDR" else 6
                if network.version != expected_version:
                    raise SystemExit(f"{_prefix(source, index)}: {kind} requires an IPv{expected_version} CIDR: {item!r}")
                if parts[2].strip().lower() in {"src", "no-resolve"}:
                    raise SystemExit(f"{_prefix(source, index)}: {kind} policy conflicts with a modifier: {item!r}")
            elif kind == "NETWORK":
                if len(parts) != 3 or parts[1].upper() not in {"TCP", "UDP"} or not parts[2]:
                    raise SystemExit(f"{_prefix(source, index)}: unsupported NETWORK rule: {item!r}")
            items.append(item)
            flat.append(item)
            continue
        if not isinstance(item, dict) or set(item) != {"segment"}:
            raise SystemExit(f"{_prefix(source, index)} must be a rule string or a segment block")
        raw = item["segment"]
        if not isinstance(raw, dict):
            raise SystemExit(f"{_prefix(source, index)} segment must be a mapping")
        unknown = sorted(set(raw) - BLOCK_FIELDS)
        if unknown:
            raise SystemExit(f"{_prefix(source, index)} segment has unknown field(s): {', '.join(unknown)}")
        role = raw.get("role")
        if role not in VALID_ROLES:
            raise SystemExit(
                f"{_prefix(source, index)} segment requires role in {sorted(VALID_ROLES)}"
            )
        rules, routing, wrapper = _block_rules(source, index, raw.get("rules"), provider_names)
        first_provider = parse_ruleset_reference(rules[0])
        assert first_provider is not None
        name = _segment_name(source, index, raw, role, first_provider.provider)
        folded = name.lower()
        if folded in names:
            raise SystemExit(
                f"{_prefix(source, index)} duplicates segment name {name!r} "
                f"(also used at {source}[{names[folded]}])"
            )
        names[folded] = index
        reject_mode = _reject_mode(source, index, raw, role)
        label = _label(source, index, raw)
        block = SegmentBlock(name, role, reject_mode, rules, routing, wrapper, label)
        start = len(flat)
        flat.extend(rules)
        blocks.append(
            PlannedBlock(
                start=start,
                end=len(flat),
                routing=routing,
                wrapper=wrapper,
                providers=tuple(
                    reference.provider
                    for reference in (parse_ruleset_reference(rule) for rule in rules)
                    if reference is not None
                ),
                segment=name,
                name=name,
                role=role,
                reject_mode=reject_mode,
            )
        )
        segments.append(block)
        items.append(block)
    first_block = min((position for position, item in enumerate(items) if isinstance(item, SegmentBlock)), default=-1)
    if first_block >= 0:
        for position, item in enumerate(items):
            if isinstance(item, str) and parse_match_policy(item) is None and position > first_block:
                raise SystemExit(
                    f"{source}: plain rules must precede all segment blocks "
                    f"(Loon evaluates local rules before remote rule sets)"
                )
    matches = [
        position for position, raw in enumerate(flat) if parse_match_policy(raw) is not None
    ]
    if not matches:
        raise SystemExit(f"{source}: rules has no terminal MATCH rule")
    if matches != [len(flat) - 1]:
        raise SystemExit(f"{source}: MATCH rule must be the final rule in rules")
    return SegmentPlan(tuple(items), tuple(flat), tuple(blocks), tuple(segments))


def validate_sub_rules(sub_rules: Mapping[str, Sequence[str]]) -> None:
    """Validate the cross-platform subset supported inside named sub-rules."""
    for name, members in sub_rules.items():
        if not members:
            raise ValueError(f"sub-rules[{name!r}] is empty")
        terminal = False
        for index, member in enumerate(members):
            if not isinstance(member, str):
                raise ValueError(f"sub-rules[{name!r}][{index}] must be a string")
            if any(ord(char) < 32 for char in member):
                raise ValueError(f"sub-rules[{name!r}][{index}]: control characters are not allowed")
            if member.lstrip().upper().startswith("MATCH"):
                if parse_match_policy(member) is None:
                    raise ValueError(f"sub-rules[{name!r}][{index}]: invalid MATCH rule: {member!r}")
                if index != len(members) - 1:
                    raise ValueError(f"sub-rules[{name!r}][{index}]: MATCH must be terminal")
                terminal = True
                continue
            parts = split_top_level_commas(member)
            kind = parts[0].strip().upper() if parts else ""
            for field_index, field in enumerate(parts[1:], start=2):
                _validate_plain_text(field, f"sub-rules[{name!r}][{index}] field {field_index}")
            if kind == "NETWORK":
                if len(parts) != 3 or parts[1].upper() not in {"TCP", "UDP"} or not parts[2]:
                    raise ValueError(f"sub-rules[{name!r}][{index}]: unsupported NETWORK rule: {member!r}")
        if parse_egern_sub_rule_members(list(members)) is None:
            raise ValueError(f"sub-rules[{name!r}] has members incompatible with the exporters")
        if not terminal:
            raise ValueError(f"sub-rules[{name!r}] has no terminal MATCH")


def validate_conditional_names(plan: SegmentPlan, sub_rules: Mapping[str, Sequence[str]]) -> None:
    """Loon derives `<segment>-udp` / `<segment>-tcp` resources from sub-rules.

    A segment with one of those derived names would overwrite the conditional
    resource of another segment, so reject the collision before any export.
    """
    names = {block.name.lower(): block.name for block in plan.blocks}
    for block in plan.blocks:
        if block.wrapper[0].upper() != "SUB-RULE":
            continue
        members = sub_rules.get(block.routing[1])
        if members is None:
            raise SystemExit(
                f"SUB-RULE {block.routing[1]!r} is not defined in sub-rules "
                f"(segment {block.name!r})"
            )
        conditions: dict[str, str] = {}
        for member in members:
            if not isinstance(member, str):
                continue
            network = parse_egern_network_rule(member)
            if network is None:
                continue
            protocol, policy = network
            if protocol in conditions and conditions[protocol] != policy:
                raise SystemExit(
                    f"segment {block.name!r} sub-rule {block.routing[1]!r} declares conflicting "
                    f"{protocol.upper()} policies: {conditions[protocol]!r} vs {policy!r}"
                )
            conditions[protocol] = policy
            derived = f"{block.name}-{protocol}".lower()
            if derived in names:
                raise SystemExit(
                    f"segment name {names[derived]!r} collides with the Loon conditional "
                    f"resource {derived!r} derived from segment {block.name!r}"
                )
        if not conditions:
            raise SystemExit(
                f"segment {block.name!r} uses SUB-RULE {block.routing[1]!r} without a "
                f"NETWORK,TCP/UDP condition; the Loon exporter cannot express it"
            )


def plan_config(config: Mapping[str, Any], *, source: str = "rules") -> SegmentPlan:
    """Parse the segment plan of a raw input config."""
    providers = config.get("rule-providers") or {}
    return parse_segments(config.get("rules") or [], set(providers), source=source)


def validate_reject_routing(
    blocks: Sequence[PlannedBlock], sub_rules: Mapping[str, Sequence[str]]
) -> None:
    """Reject segments must route to the policy their reject-mode declares."""
    for block in blocks:
        if block.role != "reject":
            continue
        expected = expected_reject_policy(block)
        wrapper, policy = block.routing
        if wrapper.upper() == "SUB-RULE":
            members = sub_rules.get(policy, [])
            terminal = []
            for member in members:
                matched = parse_match_policy(member)
                if matched is not None:
                    terminal.append(matched)
            if terminal and terminal[-1] != expected:
                raise ValueError(
                    f"reject segment {block.name!r} routes through sub-rule {policy!r} with "
                    f"terminal policy {terminal[-1]!r}; expected {expected}"
                )
        elif policy != expected:
            raise ValueError(
                f"reject segment {block.name!r} routes to {policy!r}; expected {expected} "
                f"from reject-mode {block.reject_mode!r}"
            )
