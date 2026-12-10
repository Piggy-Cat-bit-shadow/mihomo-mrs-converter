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

import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .identifiers import is_valid_artifact_id
from .model import PlannedBlock
from .rules import find_ruleset_refs, parse_ruleset_reference, ruleset_routing_signature, simple_ruleset_wrapper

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
            if find_ruleset_refs(item):
                raise SystemExit(
                    f"{_prefix(source, index)}: RULE-SET references must be declared inside a segment block"
                )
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
    lowered = {name.lower(): name for name in names}
    for folded, name in lowered.items():
        for protocol in ("udp", "tcp"):
            suffix = f"-{protocol}"
            if folded.endswith(suffix) and folded[: -len(suffix)] in lowered:
                raise SystemExit(
                    f"{source}: segment name {name!r} collides with the derived Loon conditional "
                    f"resource of segment {lowered[folded[: -len(suffix)]]!r}"
                )
    return SegmentPlan(tuple(items), tuple(flat), tuple(blocks), tuple(segments))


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
            terminal = [
                member.split(",", 1)[1].strip()
                for member in members
                if isinstance(member, str) and member.strip().upper().startswith("MATCH,")
            ]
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
