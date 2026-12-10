"""Shared helpers for building typed build inputs in tests."""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from converter.model import (
    Behavior,
    NormalizedProvider,
    OptimizedConfig,
    Provider,
    ProviderMetadata,
    SemanticConfig,
)
from converter.optimize import optimize_config
from converter.payload import parse_classical_payload, parse_domain_payload, parse_ipcidr_payload
from converter.rules import parse_ruleset_reference, ruleset_routing_signature, simple_ruleset_wrapper
from converter.views import DnsView, SegmentView, build_dns_views, build_segment_views
from converter.model import PlannedBlock


_PAYLOAD_PARSERS = {
    "domain": parse_domain_payload,
    "ipcidr": parse_ipcidr_payload,
    "classical": parse_classical_payload,
}


def provider(
    name: str,
    behavior: str,
    rules: Iterable[str],
    *,
    segment: str | None = None,
    metadata: ProviderMetadata | None = None,
) -> Provider:
    return Provider(
        name=name,
        segment=segment or name,
        behavior=Behavior(behavior),
        payload=_PAYLOAD_PARSERS[behavior](list(rules)),
        metadata=metadata or ProviderMetadata(),
    )


def normalized(
    source: str,
    name: str,
    behavior: str,
    rules: Iterable[str],
    *,
    metadata: ProviderMetadata | None = None,
) -> NormalizedProvider:
    return NormalizedProvider(
        name=name,
        source=source,
        behavior=Behavior(behavior),
        payload=_PAYLOAD_PARSERS[behavior](list(rules)),
        metadata=metadata or ProviderMetadata(),
    )


def infer_blocks(
    rules: Sequence[str],
    sources: Mapping[str, str] | None = None,
    mapping: Mapping[str, str] | None = None,
) -> tuple[PlannedBlock, ...]:
    """Build explicit blocks for tests from contiguous compatible rules.

    Production input declares blocks explicitly; this helper only keeps the
    unit tests focused on optimization rather than duplicating block syntax.
    It intentionally does not model anchors or positional identities.
    """
    sources = dict(sources or {})
    mapping = dict(mapping or {})
    blocks: list[PlannedBlock] = []
    index = 0
    ordinal = 0
    while index < len(rules):
        wrapper = simple_ruleset_wrapper(rules[index])
        if wrapper is None:
            index += 1
            continue
        try:
            reference = parse_ruleset_reference(rules[index])
        except SystemExit:
            index += 1
            continue
        if reference is None:
            index += 1
            continue
        routing = ruleset_routing_signature(reference)
        wrapper_signature = (wrapper[1], wrapper[2])
        providers = [reference.provider]
        anchor = mapping.get(sources.get(reference.provider, reference.provider))
        start = index
        index += 1
        while index < len(rules):
            candidate = simple_ruleset_wrapper(rules[index])
            if candidate is None:
                break
            try:
                next_reference = parse_ruleset_reference(rules[index])
            except SystemExit:
                break
            if next_reference is None:
                break
            if ruleset_routing_signature(next_reference) != routing or (candidate[1], candidate[2]) != wrapper_signature:
                break
            next_anchor = mapping.get(sources.get(next_reference.provider, next_reference.provider))
            if anchor and next_anchor and next_anchor != anchor:
                break
            anchor = anchor or next_anchor
            providers.append(next_reference.provider)
            index += 1
        ordinal += 1
        name = anchor or f"segment-{ordinal:02d}"
        blocks.append(
            PlannedBlock(
                start=start,
                end=index,
                routing=routing,
                wrapper=wrapper_signature,
                providers=tuple(providers),
                segment=name,
                name=name,
                role="global",
            )
        )
    return tuple(blocks)


def semantic_config(
    providers: Iterable[NormalizedProvider] = (),
    rules: Iterable[str] = (),
    sub_rules: Mapping[str, Sequence[str]] | None = None,
    extras: Mapping[str, Any] | None = None,
    mapping: Mapping[str, str] | None = None,
    blocks: Iterable[PlannedBlock] | None = None,
) -> SemanticConfig:
    providers = tuple(providers)
    rules = tuple(rules)
    sources = {provider.name: provider.source for provider in providers}
    return SemanticConfig(
        providers=providers,
        rules=rules,
        blocks=tuple(blocks) if blocks is not None else infer_blocks(rules, sources, mapping),
        sub_rules={name: tuple(members) for name, members in (sub_rules or {}).items()},
        extras=dict(extras or {}),
    )


def optimize(semantic: SemanticConfig, mapping: Mapping[str, str] | None = None):
    """Test helper: fill blocks when the fixture did not declare them."""
    from dataclasses import replace
    sources = {provider.name: provider.source for provider in semantic.providers}
    if semantic.blocks and mapping is None:
        return optimize_config(semantic)
    return optimize_config(replace(semantic, blocks=infer_blocks(semantic.rules, sources, mapping)))


def optimized_config(
    providers: Iterable[Provider] = (),
    rules: Iterable[str] = (),
    sub_rules: Mapping[str, Sequence[str]] | None = None,
    extras: Mapping[str, Any] | None = None,
) -> OptimizedConfig:
    return OptimizedConfig(
        providers=tuple(providers),
        rules=tuple(rules),
        sub_rules={name: tuple(members) for name, members in (sub_rules or {}).items()},
        extras=dict(extras or {}),
    )


def segment_views(config: OptimizedConfig) -> dict[str, SegmentView]:
    return build_segment_views(config.providers)


def dns_views(
    config: OptimizedConfig,
    roles: Mapping[str, str],
    groups: Mapping[str, frozenset[str]],
) -> dict[str, DnsView]:
    return build_dns_views(config.providers, roles, groups)
