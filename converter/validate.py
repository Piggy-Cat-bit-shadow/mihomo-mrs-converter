"""Shared structural validation for final configs and published artifacts."""

from pathlib import Path
from typing import Any

from .artifacts import generated_artifact_path
from .identifiers import ensure_path_within, windows_path_key
from .rules import find_ruleset_refs, iter_all_rules


def _validate(dist: Path, config: dict[str, Any], require_no_orphans: bool) -> None:
    providers = config.get("rule-providers") or {}
    paths: dict[str, str] = {}
    used: set[str] = set()
    for name, provider in providers.items():
        path = provider.get("path")
        folded = windows_path_key(path) if isinstance(path, str) else None
        if folded is not None and folded in paths:
            raise ValueError(f"duplicate provider path {path}: {paths[folded]}, {name}")
        if folded is not None: paths[folded] = name
        artifact = generated_artifact_path(dist, provider)
        if artifact is not None:
            ensure_path_within(artifact, dist, f"provider {name} artifact")
            if not artifact.exists():
                raise ValueError(f"missing artifact for {name}: {artifact}")
    for item in dist.rglob("*"):
        if item.is_file():
            ensure_path_within(item, dist, f"generated file {item.name}")
    for rule in iter_all_rules(config):
        refs = find_ruleset_refs(rule)
        missing = set(refs) - set(providers)
        if missing: raise ValueError(f"missing referenced provider(s): {sorted(missing)}")
        used.update(refs)
    if require_no_orphans and set(providers) - used:
        raise ValueError(f"orphan provider(s): {sorted(set(providers) - used)}")


def validate_final_config(dist: Path, config: dict[str, Any]) -> None:
    _validate(dist, config, True)
