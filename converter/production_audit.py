"""Production-profile assertions for this repository's published rules.

The audit treats the published ``dist`` as a claim: rebuild the same input with
the same binaries and base URL into a temporary directory, then require the
generated route artifacts to be byte-identical.  Any provider reorder, duplicate
rule, dropped condition, moved MATCH or disabled remote changes the route file
and is caught; source-side contract violations are rejected before the rebuild.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import shutil
import tempfile
from pathlib import Path

from .data_sources import GEOLITE2_RELEASE
from .export_config import load_export_profile
from .model import BuildConfig
from .net import provider_cache_path
from .pipeline import build
from .segments import plan_config, validate_conditional_names, validate_reject_routing, validate_sub_rules
from .spec import validate_input_schema
from .state import read_managed_manifest
from .yamlio import load_yaml_unique

FILES = ("generated/mihomo-rules.yaml", "generated/egern-rules.yaml", "generated/loon-rules.conf", "generated/singbox-rules.json")


def artifact_segment(name: str) -> str:
    """Recover the segment identity of a published artifact name.

    Published artifacts are named ``<segment>-<behavior>[-part-NN]``; this is the
    only place that contract is parsed, and it is parsed for auditing output
    that no longer carries in-memory identity.
    """
    import re

    match = re.fullmatch(r"(.+?)-(domain|classical|ip)(?:-part-\d+)?", name)
    return match.group(1) if match else name


def _check_input(input_path: Path, export_config: Path | None) -> dict:
    if not input_path.exists():
        raise ValueError(f"production input is missing: {input_path}")
    source = load_yaml_unique(input_path)
    try:
        validate_input_schema(input_path, source)
    except SystemExit as exc:
        raise ValueError(f"production input schema error: {exc}") from exc
    try:
        plan = plan_config(source, source=str(input_path))
        validate_sub_rules(source.get("sub-rules") or {})
        validate_conditional_names(plan, source.get("sub-rules") or {})
        validate_reject_routing(plan.blocks, source.get("sub-rules") or {})
    except SystemExit as exc:
        raise ValueError(f"production input segment error: {exc}") from exc
    except ValueError as exc:
        raise ValueError(f"production input segment error: {exc}") from exc
    if not plan.blocks:
        raise ValueError(f"production input declares no segment blocks: {input_path}")
    return source


def _rebuild(
    input_path: Path,
    export_config: Path | None,
    base_url: str,
    mihomo_bin: str | None,
    sing_box_bin: str | None,
    provider_cache: Path | None,
    target: Path,
) -> None:
    config = BuildConfig(
        input=input_path,
        dist=target,
        base_url=base_url,
        mihomo_bin=mihomo_bin,
        sing_box_bin=sing_box_bin,
        export_config=export_config,
        provider_cache=provider_cache,
        provider_cache_only=True,
    )
    previous_offline = os.environ.get("CONVERTER_OFFLINE")
    os.environ["CONVERTER_OFFLINE"] = "1"
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            build(config)
    finally:
        if previous_offline is None:
            os.environ.pop("CONVERTER_OFFLINE", None)
        else:
            os.environ["CONVERTER_OFFLINE"] = previous_offline


def audit_production(
    root: Path,
    export_config: Path | None = None,
    input_path: Path | None = None,
    mihomo_bin: str | None = None,
    sing_box_bin: str | None = None,
    provider_cache: Path | None = None,
    base_url: str | None = None,
) -> None:
    input_path = input_path or root.parent / "config/rules.yaml"
    source = _check_input(input_path, export_config)

    manifest = read_managed_manifest(root)
    if manifest is None:
        raise ValueError(f"production state manifest is missing or invalid: {root}")
    expected_base = manifest.get("base_url")
    if base_url is not None and base_url.rstrip("/") != expected_base:
        raise ValueError(f"production base URL mismatch: {base_url!r} != {expected_base!r}")
    base_url = expected_base
    if not isinstance(base_url, str) or not base_url:
        raise ValueError("production state manifest has no base URL")

    inputs = manifest.get("inputs")
    if not isinstance(inputs, dict) or not isinstance(inputs.get("providers"), dict):
        raise ValueError("production state manifest has no locked provider inputs")
    cache_dir = provider_cache or Path(".cache/providers")
    for name, digest in inputs["providers"].items():
        provider = (source.get("rule-providers") or {}).get(name)
        if not isinstance(provider, dict) or not isinstance(provider.get("url"), str):
            raise ValueError(f"production input provider is missing for locked hash: {name}")
        headers = provider.get("header")
        cache_path = provider_cache_path(
            cache_dir, provider["url"], headers if isinstance(headers, dict) else None
        )
        if not cache_path.exists():
            raise ValueError(f"provider cache is missing for locked input {name}: {cache_path}")
        actual = hashlib.sha256(cache_path.read_text(encoding="utf-8-sig").encode("utf-8")).hexdigest()
        if actual != digest:
            raise ValueError(f"provider cache changed for locked input {name}: {actual} != {digest}")
    geolite_assets = inputs.get("geolite2_assets")
    if isinstance(geolite_assets, dict):
        geolite_root = Path(os.environ.get("GEOLITE2_CACHE_DIR", ".cache/geolite2")) / GEOLITE2_RELEASE
        for name, digest in geolite_assets.items():
            path = geolite_root / str(name)
            if not path.exists():
                raise ValueError(f"GeoLite2 asset is missing for offline replay: {path}")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != digest:
                raise ValueError(f"GeoLite2 asset checksum mismatch for offline replay: {path}")

    profile_path = export_config or root.parent / "config/export.yaml"
    profile = load_export_profile(profile_path if profile_path.exists() else None)
    mihomo_bin = mihomo_bin or shutil.which("mihomo")
    sing_box_bin = sing_box_bin or shutil.which("sing-box")
    if not mihomo_bin or not sing_box_bin:
        raise ValueError("production audit requires mihomo and sing-box binaries")

    with tempfile.TemporaryDirectory(prefix="mihomo-mrs-production-audit-") as tmp:
        rebuilt = Path(tmp) / "dist"
        _rebuild(
            input_path,
            profile_path if profile_path.exists() else None,
            base_url,
            mihomo_bin,
            sing_box_bin,
            provider_cache,
            rebuilt,
        )
        published = {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
        expected = {
            path.relative_to(rebuilt).as_posix(): path.read_bytes()
            for path in rebuilt.rglob("*")
            if path.is_file()
        }
        missing = sorted(set(expected) - set(published))
        extra = sorted(set(published) - set(expected))
        if missing:
            raise ValueError(f"production artifacts missing from the published dist: {missing}")
        if extra:
            raise ValueError(f"production dist contains artifacts not produced by the build: {extra}")
        changed = sorted(key for key in expected if published[key] != expected[key])
        if changed:
            raise ValueError(f"production artifacts do not match a rebuild from source: {changed}")
        published_state = (root.parent / ".state" / "managed-state.yaml").read_bytes()
        expected_state = (rebuilt.parent / ".state" / "managed-state.yaml").read_bytes()
        if published_state != expected_state:
            raise ValueError("production state manifest does not match a rebuild from source")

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
    parser.add_argument("--mihomo", help="Path to the mihomo binary")
    parser.add_argument("--sing-box", help="Path to the sing-box binary")
    parser.add_argument("--provider-cache", type=Path, default=Path(".cache/providers"))
    parser.add_argument("--base-url")
    args = parser.parse_args()
    audit_production(
        args.root,
        args.export_config,
        args.input,
        args.mihomo,
        args.sing_box,
        args.provider_cache,
        args.base_url,
    )


if __name__ == "__main__":
    main()
