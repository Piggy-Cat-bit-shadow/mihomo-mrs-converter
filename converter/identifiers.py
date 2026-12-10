"""Unified artifact and segment identifier validation and filesystem containment."""
from __future__ import annotations

import ntpath
import re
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

    Provider paths are published in the config and opened on the consumer
    host, so collisions must be detected even when the converter runs on a
    case-sensitive filesystem.  Windows ignores separators, case, repeated
    separators, "." components, and trailing dots or spaces in each component.
    """
    path = path.replace("/", "\\")
    prefix = ""
    match = re.match(r"^([A-Za-z]):(?=\\)", path)
    if match:
        prefix = "drive:" + match.group(1).lower()
        path = path[2:]
    elif path.startswith("\\\\"):
        prefix = "unc"
        path = path[2:]
    elif path.startswith("\\"):
        prefix = "root"
        path = path[1:]
    else:
        prefix = "relative"
    if ":" in path:
        raise ValueError(f"NTFS alternate data streams are not allowed in provider paths: {path!r}")
    path = re.sub(r"\\+", lambda _match: "\\", path)
    normalized = ntpath.normpath(path)
    trimmed = "\\".join(component.rstrip(" .") for component in normalized.split("\\"))
    ordinal_chars = []
    for char in trimmed:
        if char in {"\u212a", "\u0130", "\u1e9e"}:
            ordinal_chars.append(char)
            continue
        lowered = char.lower()
        ordinal_chars.append(lowered if len(lowered) == 1 else char)
    return prefix + "|" + ntpath.normpath("".join(ordinal_chars))


def ensure_path_within(target: Path, expected_root: Path, context: str = "output path") -> Path:
    """Verify that target resolves strictly within expected_root to prevent path escape."""
    resolved_root = expected_root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise SystemExit(f"{context} escapes root directory: {target} (outside {expected_root})")
    return resolved_target
