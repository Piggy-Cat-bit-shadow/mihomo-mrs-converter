"""Unified artifact and segment identifier validation and filesystem containment."""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path


# Safe identifier: alphanumeric, dots, _, dashes.
# Explicitly rejects: empty, '.', '..', '/', '\', control characters, whitespace.
ARTIFACT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_ARTIFACT_NAME = 230
WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)


def _reserved_windows_name(name: str) -> bool:
    stem = name.split(".", 1)[0].upper()
    return stem in WINDOWS_RESERVED or name.endswith((".", " "))


def is_valid_artifact_id(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > MAX_ARTIFACT_NAME:
        return False
    if name in {".", ".."}:
        return False
    if "\x00" in name or "/" in name or "\\" in name:
        return False
    if _reserved_windows_name(name):
        return False
    return bool(ARTIFACT_ID_RE.fullmatch(name))


def validate_artifact_id(name: str, context: str = "artifact identifier") -> str:
    """Validate that name is a safe artifact / segment / group identifier.

    Raises SystemExit on violation to maintain converter CLI error convention.
    """
    if not isinstance(name, str) or not name.strip():
        raise SystemExit(f"{context}: must be a non-empty string")
    if len(name) > MAX_ARTIFACT_NAME:
        raise SystemExit(
            f"{context}: name is too long for a Windows artifact path: {len(name)} > {MAX_ARTIFACT_NAME}"
        )
    if name in {".", ".."}:
        raise SystemExit(f"{context}: dangerous path reference is not allowed: {name!r}")
    if "/" in name or "\\" in name or "\x00" in name:
        raise SystemExit(f"{context}: path separator or control character not allowed: {name!r}")
    if _reserved_windows_name(name):
        raise SystemExit(f"{context}: Windows reserved device name is not allowed: {name!r}")
    if not ARTIFACT_ID_RE.fullmatch(name):
        raise SystemExit(f"{context}: contains unsupported characters: {name!r}")
    return name


def windows_path_key(path: str) -> str:
    """Return a comparison key for the path as Windows resolves it.

    The key preserves the path root (drive, UNC server/share, rooted or
    relative), clamps ``..`` at that root, removes repeated separators and
    per-component trailing dots/spaces, and applies Windows ordinal
    case-insensitivity per character.
    """
    value = path.replace("/", "\\")
    anchor = ""
    match = re.match(r"^([A-Za-z]):(?=\\)", value)
    if match:
        root = "drive:" + match.group(1).lower()
        rest = value[2:]
    elif value.startswith("\\\\"):
        parts = re.sub(r"\\+", lambda _match: "\\", value[2:]).lstrip("\\").split("\\")
        server = parts[0] if parts else ""
        share = parts[1] if len(parts) > 1 else ""
        root = "unc"
        anchor = _ordinal_component(server) + "\\" + _ordinal_component(share)
        rest = "\\".join(parts[2:])
    elif value.startswith("\\"):
        root = "root"
        rest = value[1:]
    else:
        root = "relative"
        rest = value
    if ":" in rest or ":" in anchor:
        raise ValueError(f"NTFS alternate data streams are not allowed in provider paths: {path!r}")
    resolved: list[str] = []
    for component in rest.split("\\"):
        if component in {"", "."}:
            continue
        if component == "..":
            if resolved and resolved[-1] != "..":
                resolved.pop()
            elif root == "relative":
                resolved.append("..")
            continue
        resolved.append(_ordinal_component(component))
    tail = "\\".join(resolved)
    if root in {"drive", "unc"}:
        return root + ":" + anchor + ("\\" + tail if tail else "")
    return root + ":" + tail


def _ordinal_component(component: str) -> str:
    component = component.rstrip(" .")
    chars: list[str] = []
    for char in component:
        if char in {"\u212a", "\u0130", "\u1e9e"} or unicodedata.category(char) == "Lt":
            chars.append(char)
            continue
        lowered = char.lower()
        chars.append(lowered if len(lowered) == 1 else char)
    return "".join(chars)

def ensure_path_within(target: Path, expected_root: Path, context: str = "output path") -> Path:
    """Verify that target resolves strictly within expected_root to prevent path escape."""
    resolved_root = expected_root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise SystemExit(f"{context} escapes root directory: {target} (outside {expected_root})")
    return resolved_target
