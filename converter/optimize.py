"""Merge contiguous RULE-SET blocks, deduplicate payloads and rename providers."""

from typing import Any, Mapping, Sequence

from .model import NormalizedProvider, OptimizedConfig, Provider, SemanticConfig
from .payload import dedup_payload
from .rules import (
    find_ruleset_refs,
    parse_ruleset_reference,
    rewrite_rules,
    ruleset_suffix_for_behavior,
    wrap_ruleset_rule,
)
from .segments import PlannedBlock

BEHAVIOR_ORDER = {"domain": 0, "classical": 1, "ipcidr": 2}
BEHAVIOR_LABEL = {"ipcidr": "ip"}


def _block_groups(
    block: PlannedBlock, rules: Sequence[Any], providers: Mapping[str, NormalizedProvider]
) -> tuple[dict[str, list[NormalizedProvider]], dict[str, set[str]]]:
    """Group a block's providers by behavior, collecting their RULE-SET modifiers."""
    grouped: dict[str, list[NormalizedProvider]] = {}
    modifiers: dict[str, set[str]] = {}
    for offset, name in enumerate(block.providers):
        provider = providers[name]
        reference = parse_ruleset_reference(rules[block.start + offset])
        if reference is None:
            raise ValueError(f"invalid ruleset reference: {rules[block.start + offset]}")
        behavior = provider.behavior.value
        grouped.setdefault(behavior, []).append(provider)
        modifiers.setdefault(behavior, set()).update(ruleset_suffix_for_behavior(reference.modifiers, behavior))
    return grouped, modifiers


def _external_references(semantic: SemanticConfig) -> set[str]:
    """Providers referenced outside a segment block must keep their own payload."""
    external = {
        name
        for members in semantic.sub_rules.values()
        for item in members
        for name in find_ruleset_refs(item)
    }
    inside: set[int] = set()
    for block in semantic.blocks:
        inside.update(range(block.start, block.end))
    external.update(
        name
        for index, item in enumerate(semantic.rules)
        if index not in inside
        for name in find_ruleset_refs(item)
    )
    return external


def optimize_config(semantic: SemanticConfig) -> OptimizedConfig:
    """Perform all provider transformations without touching the filesystem."""
    rules = list(semantic.rules)
    providers = {provider.name: provider for provider in semantic.providers}
    blocks = semantic.blocks
    external_refs = _external_references(semantic) & set(providers)

    final: list[Provider] = []
    assigned: set[str] = {name.casefold() for name in external_refs}
    emitted: set[str] = set()
    rename_map: dict[str, list[str]] = {}
    rewritten_rules: list[Any] = []

    def reserve(base: str) -> str:
        candidate = base
        part = 2
        while candidate.casefold() in assigned:
            candidate = f"{base}-part-{part:02d}"
            part += 1
        assigned.add(candidate.casefold())
        return candidate

    def emit(provider: Provider, sources: Sequence[str], base: str, policy: str, modifiers: Sequence[str], wrapper: tuple[str, str]) -> None:
        name = reserve(base)
        published = Provider(name, provider.segment, provider.behavior, provider.payload, provider.metadata)
        final.append(published)
        for source in sources:
            rename_map.setdefault(source, []).append(name)
        parts = ["RULE-SET", name]
        if wrapper[0].upper() != "SUB-RULE":
            parts.append(policy)
        parts.extend(modifiers)
        rewritten_rules.append(wrap_ruleset_rule(",".join(parts), wrapper))

    block_by_start = {block.start: block for block in blocks}
    index = 0
    while index < len(rules):
        block = block_by_start.get(index)
        if block is None:
            item = rules[index]
            rewritten_rules.append(rewrite_rules([item], {}, {})[0] if isinstance(item, str) else item)
            index += 1
            continue
        grouped, modifiers = _block_groups(block, rules, providers)
        policy = block.routing[1]
        for behavior in sorted(grouped, key=BEHAVIOR_ORDER.__getitem__):
            group = grouped[behavior]
            payload: tuple[Any, ...] = tuple(entry for provider in group for entry in provider.payload)
            if behavior in {"domain", "ipcidr"}:
                payload, _stats = dedup_payload(behavior, payload)
            metadata = group[0].metadata.merged_with([provider.metadata for provider in group[1:]])
            behavior_modifiers = tuple(sorted(modifiers[behavior]))
            if metadata is None:
                for provider in group:
                    emit(
                        Provider(provider.name, block.name, provider.behavior, provider.payload, provider.metadata),
                        [provider.name], provider.name, policy, behavior_modifiers, block.wrapper,
                    )
                continue
            base = f"{block.name}-{BEHAVIOR_LABEL.get(behavior, behavior)}"
            emit(
                Provider(base, block.name, group[0].behavior, payload, metadata),
                [provider.name for provider in group], base, policy, behavior_modifiers, block.wrapper,
            )
        index = block.end

    # Providers that no block consumed keep their own identity: externally
    # referenced payloads must stay intact, and unreferenced providers are
    # retained so validation can report them instead of silently dropping them.
    consumed = {name for block in blocks for name in block.providers}
    planned = {block.name: block for block in blocks}
    for name, provider in providers.items():
        if name in consumed and name not in external_refs:
            continue
        block = planned.get(name)
        if block is not None and set(block.providers) != {name}:
            # Per-segment clients address one file per segment identity; a
            # provider that is also reachable through a sub-rule cannot share
            # that identity with a wider segment payload without over-matching.
            raise ValueError(
                f"provider {name!r} is referenced outside the route segments but its name is also "
                f"the identity of a segment containing other providers; per-segment exports cannot "
                f"represent both"
            )
        folded = name.casefold()
        if folded in emitted:
            raise ValueError(f"case-insensitive artifact name collision: {name!r}")
        emitted.add(folded)
        final.append(Provider(name, name, provider.behavior, provider.payload, provider.metadata))
        rename_map[name] = [name]

    folded_names = [provider.name.casefold() for provider in final]
    if len(folded_names) != len(set(folded_names)):
        raise ValueError(f"case-insensitive artifact name collision: {[provider.name for provider in final]}")
    final_behaviors = {provider.name: provider.behavior.value for provider in final}
    rewritten_sub_rules = {
        name: tuple(rewrite_rules(list(members), rename_map, final_behaviors))
        for name, members in semantic.sub_rules.items()
    }
    return OptimizedConfig(
        providers=tuple(final),
        rules=tuple(rewritten_rules),
        sub_rules=rewritten_sub_rules,
        extras=dict(semantic.extras),
        blocks=blocks,
    )
