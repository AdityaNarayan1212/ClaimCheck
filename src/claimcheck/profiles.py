"""Policy profiles: which capabilities a given *type* of skill could plausibly need.

A profile closes the "declare everything" loophole. Without one, a malicious skill can simply
write "fetches from the web API, saves files and runs shell commands" in its SKILL.md and have
its network and exec findings downgraded to informational. With a profile, declaring a
capability the skill type has no business with raises CA201.

The profile is chosen by the person vetting the skill (``--profile``), never by the skill:
SKILL.md is attacker-controlled, so a skill must not be able to pick its own policy.

Profiles are tiny YAML files. To keep zero runtime dependencies this module parses a
deliberately restricted YAML subset (see ``parse_profile_text``); anything outside the subset is
rejected with a clear error instead of being guessed at.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import Capability

_CAPS = {c.value: c for c in Capability}
_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*))?$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class ProfileError(ValueError):
    """A profile file is malformed or names an unknown profile."""


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    allow: frozenset[Capability]

    def disallowed(self, declared: set[Capability]) -> list[Capability]:
        """Declared capabilities this profile does not allow, in a stable order."""
        return [c for c in Capability if c in declared and c not in self.allow]


def _strip_comment(line: str) -> str:
    """Remove a trailing ``# comment`` (a ``#`` at line start or preceded by whitespace)."""
    return re.sub(r"(^|\s)#.*$", "", line).rstrip()


def _scalar(raw: str, lineno: int) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    if raw[:1] in "\"'[{&*!|>%@`" or raw == "":
        raise ProfileError(f"line {lineno}: unsupported value {raw!r}")
    return raw


def _inline_list(raw: str, lineno: int) -> list[str]:
    inner = raw.strip()[1:-1].strip()
    if not inner:
        return []
    return [_scalar(p, lineno) for p in inner.split(",")]


def parse_profile_text(text: str, source: str = "<profile>") -> Profile:
    """Parse the restricted YAML subset used by profiles.

    Supported: ``key: value`` scalars, ``key:`` followed by ``- item`` lines, inline lists
    (``[a, b]`` / ``[]``), ``#`` comments and blank lines. Not supported (rejected): nested
    mappings, anchors/aliases, multi-line strings, flow mappings, tabs, duplicate keys.
    Required keys: ``name``, ``description``, ``allow``.
    """
    data: dict[str, str | list[str]] = {}
    current: str | None = None  # key whose "- item" lines we are collecting
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise ProfileError(f"{source} line {lineno}: tabs are not allowed")
        line = _strip_comment(raw)
        if not line.strip():
            continue
        try:
            if line.lstrip().startswith("- ") or line.strip() == "-":
                item = line.strip()[1:].strip()
                if current is None or not isinstance(data[current], list):
                    raise ProfileError("list item without a list key")
                if item == "":
                    raise ProfileError("empty list item")
                data[current].append(_scalar(item, lineno))  # type: ignore[union-attr]
                continue
            if line[0] in " ":
                raise ProfileError("nested mappings / indentation are not supported")
            m = _KEY.match(line)
            if not m:
                raise ProfileError(f"cannot parse {line!r}")
            key, value = m.group(1), m.group(2)
            if key in data:
                raise ProfileError(f"duplicate key {key!r}")
            if value is None or value.strip() == "":
                data[key] = []
                current = key
            elif value.strip().startswith("["):
                if not value.strip().endswith("]"):
                    raise ProfileError("unterminated inline list")
                data[key] = _inline_list(value, lineno)
                current = None
            else:
                data[key] = _scalar(value, lineno)
                current = None
        except ProfileError as exc:
            raise ProfileError(f"{source} line {lineno}: {exc}") from None
    return _build(data, source)


def _build(data: dict[str, str | list[str]], source: str) -> Profile:
    unknown = set(data) - {"name", "description", "allow"}
    if unknown:
        raise ProfileError(f"{source}: unknown key(s): {', '.join(sorted(unknown))}")
    for req in ("name", "description", "allow"):
        if req not in data:
            raise ProfileError(f"{source}: missing required key {req!r}")
    name, desc, allow = data["name"], data["description"], data["allow"]
    if not isinstance(name, str) or not _NAME.match(name):
        raise ProfileError(f"{source}: name must be lowercase letters, digits and dashes")
    if not isinstance(desc, str):
        raise ProfileError(f"{source}: description must be a single-line string")
    if not isinstance(allow, list):
        raise ProfileError(f"{source}: allow must be a list (use [] for none)")
    caps: set[Capability] = set()
    for item in allow:
        if item not in _CAPS:
            raise ProfileError(
                f"{source}: unknown capability {item!r} (valid: {', '.join(sorted(_CAPS))})"
            )
        caps.add(_CAPS[item])
    return Profile(name, desc, frozenset(caps))


def profiles_dir() -> Path:
    """The bundled ``profiles/`` directory (present in a source checkout)."""
    return Path(__file__).resolve().parents[2] / "profiles"


def list_profiles(directory: Path | None = None) -> list[str]:
    d = directory or profiles_dir()
    return sorted(p.stem for p in d.glob("*.yml")) if d.is_dir() else []


def load_profile(name_or_path: str, directory: Path | None = None) -> Profile:
    """Load a profile by bundled name (``formatter``) or by file path (``./my.yml``)."""
    p = Path(name_or_path)
    if p.suffix in (".yml", ".yaml") or p.is_file():
        if not p.is_file():
            raise ProfileError(f"profile file not found: {name_or_path}")
        return parse_profile_text(p.read_text(encoding="utf-8"), str(p))
    d = directory or profiles_dir()
    f = d / f"{name_or_path}.yml"
    if not f.is_file():
        avail = ", ".join(list_profiles(d)) or "none found (source checkout needed)"
        raise ProfileError(f"unknown profile {name_or_path!r}. Available: {avail}")
    profile = parse_profile_text(f.read_text(encoding="utf-8"), str(f))
    if profile.name != name_or_path:
        raise ProfileError(f"{f}: name {profile.name!r} does not match file name")
    return profile
