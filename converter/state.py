"""Managed ownership state and complete-config refresh helpers."""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from .artifacts import write_yaml_atomic
from .identifiers import windows_path_key
from .rules import find_ruleset_refs, iter_all_rules, normalize, parse_match_policy, parse_ruleset_reference, split_top_level_commas
from .yamlio import load_yaml_unique

MANAGED_STATE_FILENAME = "managed-state.yaml"


def provider_fingerprint(provider: dict[str, Any]) -> str:
    payload = json.dumps(provider, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_managed_manifest(
    base_url: str, providers: dict[str, dict[str, Any]], inputs: dict[str, Any] | None = None
) -> dict[str, Any]:
    manifest = {
        "version": 2,
        "base_url": base_url.rstrip("/"),
        "providers": {
            name: {"name": name, "url": provider.get("url"), "path": provider.get("path"), "behavior": provider.get("behavior"), "format": provider.get("format"), "fingerprint": provider_fingerprint(provider)}
            for name, provider in providers.items()
        },
    }
    if inputs is not None:
        manifest["inputs"] = inputs
    manifest["generation"] = provider_fingerprint(
        {"base_url": manifest["base_url"], "providers": manifest["providers"], "inputs": manifest.get("inputs", {})}
    )
    return manifest


def managed_manifest_path(dist: Path) -> Path:
    return dist.parent / ".state" / MANAGED_STATE_FILENAME


def read_managed_manifest(dist: Path) -> dict[str, Any] | None:
    path = managed_manifest_path(dist)
    if not path.exists():
        return None
    manifest = load_yaml_unique(path)
    if (
        not isinstance(manifest, dict)
        or manifest.get("version") != 2
        or not isinstance(manifest.get("base_url"), str)
        or not isinstance(manifest.get("providers"), dict)
    ):
        raise SystemExit(f"{path}: invalid managed state schema")
    generation = manifest.get("generation")
    if not isinstance(generation, str) or not generation.strip():
        raise SystemExit(f"{path}: managed state v2 requires non-empty generation field")
    generation_path = dist / ".generation"
    if not generation_path.exists():
        raise SystemExit(f"{path}: dist/.generation marker missing; refusing incremental refresh")
    if generation_path.read_text(encoding="utf-8").strip() != generation:
        raise SystemExit(f"{path}: dist/state generation mismatch; refusing incremental refresh")
    for name, state in manifest["providers"].items():
        if not isinstance(name, str) or not isinstance(state, dict) or not isinstance(state.get("fingerprint"), str):
            raise SystemExit(f"{path}: invalid managed provider state")
    return manifest


def write_managed_manifest(
    dist: Path, base_url: str, providers: dict[str, dict[str, Any]], inputs: dict[str, Any] | None = None
) -> dict[str, Any]:
    manifest = build_managed_manifest(base_url, providers, inputs)
    path = managed_manifest_path(dist)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_yaml_atomic(path, manifest)
    if "generation" in manifest and dist.exists():
        (dist / ".generation").write_text(manifest["generation"] + "\n", encoding="utf-8", newline="\n")
    return manifest


def _canonical_rule(rule: Any) -> str:
    if not isinstance(rule, str):
        return repr(rule)
    match = parse_match_policy(rule)
    if match is not None:
        return f"MATCH,{match}"
    return ",".join(part.strip() for part in split_top_level_commas(rule))


def _canonical_members(members: Any) -> tuple[str, ...]:
    if not isinstance(members, list):
        return ()
    return tuple(_canonical_rule(member) for member in members)


def _plain_rules(rules: Any) -> tuple[str, ...]:
    if not isinstance(rules, list):
        return ()
    return tuple(_canonical_rule(rule) for rule in rules if isinstance(rule, str) and not find_ruleset_refs(rule))


def refresh_complete_config(
    complete_config: dict[str, Any], final_config: dict[str, Any], previous: dict[str, Any] | None, base_url: str,
    allow_state_baseline: bool = False,
) -> dict[str, Any]:
    """Synchronize converter-owned providers and their contiguous RULE-SET block.

    The complete config is user-owned, so anything outside the previous managed
    manifest is preserved. Ambiguous rule expressions and ownership changes are
    rejected instead of being rewritten partially.
    """
    old_providers = complete_config.get("rule-providers") or {}
    old_rules = complete_config.get("rules") or []
    new_providers = final_config.get("rule-providers") or {}
    new_rules = final_config.get("rules") or []
    if "managed-baseline" in complete_config and not isinstance(complete_config.get("managed-baseline"), dict):
        raise SystemExit("managed-baseline must be a mapping; rebuild the complete config")
    has_baseline = isinstance(complete_config.get("managed-baseline"), dict)
    baseline = complete_config.get("managed-baseline")
    if not has_baseline:
        if previous is not None and not allow_state_baseline:
            raise SystemExit(
                "complete config has no managed-baseline; rerun with --bootstrap-managed after verifying ownership, or rebuild the complete config"
            )
        baseline = {"version": 1, "rules": [], "sub_rules": {}}
    assert isinstance(baseline, dict)

    if not isinstance(old_providers, dict) or not isinstance(old_rules, list):
        raise SystemExit("complete config must contain rule-providers mapping and rules list")
    if not isinstance(new_providers, dict) or not isinstance(new_rules, list):
        raise SystemExit("generated config must contain rule-providers mapping and rules list")

    adoption = not has_baseline
    if not adoption:
        if type(baseline.get("version")) is not int or baseline.get("version") != 1:
            raise SystemExit("managed-baseline version is unsupported; rebuild the complete config")
        if not isinstance(baseline.get("rules"), list) or not isinstance(baseline.get("sub_rules"), dict):
            raise SystemExit("managed-baseline must contain rules list and sub_rules mapping; rebuild the complete config")
    raw_baseline_rules = cast(list[Any], baseline.get("rules") if isinstance(baseline.get("rules"), list) else [])
    if any(
        not isinstance(rule, str) or find_ruleset_refs(rule) or parse_match_policy(rule) is not None
        for rule in raw_baseline_rules
    ):
        raise SystemExit("managed-baseline contains invalid plain rule entries; rebuild the complete config")
    baseline_rules = tuple(_canonical_rule(rule) for rule in raw_baseline_rules)
    complete_plain = _plain_rules(old_rules)
    final_plain = tuple(rule for rule in _plain_rules(new_rules) if not rule.startswith("MATCH,"))
    if adoption:
        cursor = 0
        for rule in final_plain:
            try:
                cursor = complete_plain.index(rule, cursor) + 1
            except ValueError:
                raise SystemExit(
                    "complete config is missing generated plain rule(s) or their order; rebuild the complete config"
                ) from None
        baseline_rules = final_plain
    else:
        if final_plain != baseline_rules:
            raise SystemExit("generated managed plain rules changed; rebuild the complete config")
        cursor = 0
        for rule in baseline_rules:
            try:
                cursor = complete_plain.index(rule, cursor) + 1
            except ValueError:
                raise SystemExit(
                    "complete config managed plain rules are missing or reordered; rebuild the complete config"
                ) from None
    if not baseline_rules and any(not rule.startswith("MATCH,") for rule in complete_plain):
        raise SystemExit(
            "managed-baseline is empty but complete config contains plain rules; rebuild the complete config"
        )

    baseline_sub_rules = cast(
        dict[str, Any], baseline.get("sub_rules") if isinstance(baseline.get("sub_rules"), dict) else {}
    )
    final_sub_rules = final_config.get("sub-rules") or {}
    complete_sub_rules = complete_config.get("sub-rules") or {}
    if adoption:
        baseline_sub_rules = {}
        for name, definition in final_sub_rules.items():
            if not isinstance(name, str) or not isinstance(definition, list) or not all(isinstance(item, str) for item in definition):
                raise SystemExit("generated sub-rules must be string lists; rebuild the complete config")
            expected = _canonical_members(definition)
            current = complete_sub_rules.get(name) if isinstance(complete_sub_rules, dict) else None
            if expected != _canonical_members(current):
                raise SystemExit(
                    f"complete config is missing generated SUB-RULE {name!r}; rebuild the complete config"
                )
            baseline_sub_rules[name] = definition
    else:
        for name, definition in baseline_sub_rules.items():
            if not isinstance(name, str) or not isinstance(definition, list) or not all(isinstance(item, str) for item in definition):
                raise SystemExit("managed-baseline sub-rules must be string lists; rebuild the complete config")
        if set(baseline_sub_rules) != set(final_sub_rules):
            raise SystemExit("generated managed SUB-RULE set changed; rebuild the complete config")
        for name, definition in baseline_sub_rules.items():
            expected = _canonical_members(definition)
            if expected != _canonical_members(final_sub_rules.get(name)):
                raise SystemExit(f"generated managed SUB-RULE {name!r} changed; rebuild the complete config")
            current = complete_sub_rules.get(name) if isinstance(complete_sub_rules, dict) else None
            if expected != _canonical_members(current):
                raise SystemExit(
                    f"complete-config managed SUB-RULE {name!r} is missing or changed; rebuild the complete config"
                )

    managed_old_names: set[str] = set()
    if previous is not None:
        manifest_providers = previous.get("providers")
        if not isinstance(manifest_providers, dict):
            raise SystemExit("previous managed state missing providers mapping")
        for name, state in manifest_providers.items():
            if not isinstance(state, dict):
                raise SystemExit(f"previous managed state for {name} must be a mapping")
            provider = old_providers.get(name)
            if provider is None:
                managed_old_names.add(name)
                continue
            if not isinstance(provider, dict):
                raise SystemExit(f"{name}: managed provider definition must be a mapping")
            if provider_fingerprint(provider) != state.get("fingerprint"):
                raise SystemExit(
                    f"{name}: managed provider was modified outside converter; refusing to overwrite"
                )
            managed_old_names.add(name)
    else:
        managed_old_names = set()

    collisions = sorted((set(new_providers) & set(old_providers)) - managed_old_names)
    if collisions:
        raise SystemExit(
            "generated providers collide with unmanaged complete-config providers: "
            + ", ".join(collisions)
        )

    new_rulesets = [rule for rule in new_rules if find_ruleset_refs(rule)]
    managed_rule_indexes: list[int] = []
    retained_rules: list[Any] = []
    for index, rule in enumerate(old_rules):
        refs = set(find_ruleset_refs(rule))
        managed_refs = refs & managed_old_names
        if managed_refs and refs - managed_old_names:
            raise SystemExit(
                f"cannot safely refresh rule with mixed managed and unmanaged providers: {rule}"
            )
        if managed_refs:
            managed_rule_indexes.append(index)
        else:
            retained_rules.append(rule)

    if not managed_rule_indexes and new_rulesets:
        raise SystemExit("complete config contains no previous managed RULE-SET block")
    if managed_rule_indexes:
        expected_indexes = list(range(managed_rule_indexes[0], managed_rule_indexes[-1] + 1))
        if managed_rule_indexes != expected_indexes:
            raise SystemExit("complete config managed RULE-SET block is not contiguous")
        insert_at = managed_rule_indexes[0]
    else:
        insert_at = len(retained_rules)

    # Complete-config sub-rules cannot reference managed providers
    old_sub_rules = complete_config.get("sub-rules")  # type: ignore[assignment]
    if isinstance(old_sub_rules, dict):
        for sub_name, sub_members in old_sub_rules.items():
            if isinstance(sub_members, list):
                for member in sub_members:
                    sub_refs = set(find_ruleset_refs(member))
                    if sub_refs & managed_old_names or sub_refs & set(new_providers):
                        raise SystemExit(
                            f"complete-config managed provider appears in sub-rules[{sub_name!r}]; unsupported"
                        )

    refreshed_providers = {
        name: provider for name, provider in old_providers.items()
        if name not in managed_old_names and name not in new_providers
    }
    refreshed_providers.update(new_providers)
    folded_providers: set[str] = set()
    for name in refreshed_providers:
        if name.casefold() in folded_providers:
            raise SystemExit(f"complete-config provider names collide case-insensitively: {name!r}")
        folded_providers.add(name.casefold())
    refreshed = dict(complete_config)
    refreshed["rule-providers"] = refreshed_providers
    refreshed["rules"] = [
        *retained_rules[:insert_at], *new_rulesets, *retained_rules[insert_at:]
    ]

    complete_sub_rules_map = complete_config.get("sub-rules") or {}
    final_sub_rules = final_config.get("sub-rules") or {}
    sub_rule_names: set[str] = set()
    for rule in new_rulesets:
        try:
            reference = parse_ruleset_reference(rule)
        except SystemExit:
            reference = None
        if reference is not None and reference.wrapper_kind == "SUB-RULE":
            sub_rule_names.add(reference.policy)
    def canonical(members: Any) -> tuple[str, ...]:
        if not isinstance(members, list):
            return ()
        result: list[str] = []
        for member in members:
            if not isinstance(member, str):
                result.append(repr(member))
                continue
            match = parse_match_policy(member)
            if match is not None:
                result.append(f"MATCH,{match}")
                continue
            result.append(",".join(part.strip() for part in split_top_level_commas(member)))
        return tuple(result)

    for name in sub_rule_names:
        if name not in complete_sub_rules_map:
            raise SystemExit(f"refreshed rules reference missing SUB-RULE: {name!r}")
        if canonical(complete_sub_rules_map[name]) != canonical(final_sub_rules.get(name)):
            raise SystemExit(f"complete-config SUB-RULE definition differs from generated rules: {name!r}")

    paths: set[str] = set()
    for name, provider in refreshed_providers.items():
        raw_path = provider.get("path") if isinstance(provider, dict) else None
        if isinstance(raw_path, str):
            folded = windows_path_key(raw_path)
            if folded in paths:
                raise SystemExit(f"complete-config provider paths collide case-insensitively: {name!r}")
            paths.add(folded)

    referenced = {name for rule in iter_all_rules(refreshed) for name in find_ruleset_refs(rule)}
    missing = referenced - set(refreshed_providers)
    if missing:
        raise SystemExit(f"complete config contains missing RULE-SET provider(s): {sorted(missing)}")
    refreshed["managed-baseline"] = {
        "version": 1,
        "rules": list(baseline_rules),
        "sub_rules": baseline_sub_rules,
    }
    return refreshed


def bootstrap_managed_manifest(complete_config: dict[str, Any], final_config: dict[str, Any], base_url: str) -> dict[str, Any]:
    """Adopt only an exact existing generated provider/rule block."""
    old_providers = complete_config.get("rule-providers") or {}
    new_providers = final_config.get("rule-providers") or {}
    if not isinstance(old_providers, dict) or set(old_providers) != set(new_providers):
        raise SystemExit("bootstrap requires complete-config providers to exactly match generated providers")
    for name, provider in new_providers.items():
        if provider_fingerprint(old_providers[name]) != provider_fingerprint(provider):
            raise SystemExit(f"bootstrap provider mismatch: {name}")

    old_sub_rules = complete_config.get("sub-rules")  # type: ignore[assignment]
    if isinstance(old_sub_rules, dict):
        for sub_name, sub_members in old_sub_rules.items():
            if isinstance(sub_members, list):
                for member in sub_members:
                    if set(find_ruleset_refs(member)) & set(new_providers):
                        raise SystemExit(
                            f"complete-config managed provider appears in sub-rules[{sub_name!r}]; unsupported"
                        )

    managed_names = set(new_providers)
    complete_rules = complete_config.get("rules") or []
    managed_indexes = [
        index for index, rule in enumerate(complete_rules)
        if set(find_ruleset_refs(rule)) & managed_names
    ]
    if not managed_indexes or managed_indexes != list(range(managed_indexes[0], managed_indexes[-1] + 1)):
        raise SystemExit("bootstrap requires one contiguous generated RULE-SET block")

    # Semantic exact comparison: candidate rules in complete-config must match generated rules exactly
    generated_rulesets = [rule for rule in (final_config.get("rules") or []) if find_ruleset_refs(rule)]
    candidate_rules = [complete_rules[i] for i in managed_indexes]
    if len(candidate_rules) != len(generated_rulesets):
        raise SystemExit("bootstrap candidate RULE-SET block length does not match generated rules")

    for cand, gen in zip(candidate_rules, generated_rulesets):
        # Normalize comma spacing
        if normalize(cand) == normalize(gen):
            continue
        # Compare structured parsed reference
        cand_ref = parse_ruleset_reference(cand)
        gen_ref = parse_ruleset_reference(gen)
        if cand_ref != gen_ref or cand_ref is None:
            raise SystemExit(
                f"bootstrap RULE-SET policy or modifier mismatch: candidate {cand!r} != generated {gen!r}"
            )

    return build_managed_manifest(base_url, new_providers)
