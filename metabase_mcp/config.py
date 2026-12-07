"""Where the Metabases are and what Claude may read from them.

The config file is TOML, at $METABASE_MCP_CONFIG or ~/.config/metabase-mcp/config.toml
(see config.example.toml). With no file, METABASE_URL alone defines one instance named "default".
Credentials never live here: see creds.py.
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .sqlguard import DEFAULT_ALLOWED, compile_patterns

DEFAULT_MAX_ROWS = 200
HARD_MAX_ROWS = 2000
DEFAULT_TIMEOUT = 60

# Column names whose values never come back to Claude. Matched against the column name in snake_case
# (phoneNumber -> phone_number), case-insensitively. Set redact_columns = [] to switch this off.
DEFAULT_REDACT = [
    r"(^|_)(password|passwd|pwd|passcode|pin|otp|cvv|cvc|secret|token|api_?key|private_?key)($|_)",
    r"(^|_)e_?mail(_?address)?($|_)",
    r"(^|_)(phone|mobile|msisdn|telephone|tel)(_?(no|number|num))?($|_)",
    r"(^|_)(ssn|nin|national_?id|passport(_?(no|number))?|tax_?id|id_?number|id_?card)($|_)",
    r"(^|_)(iban|bvn|pan|(account|acct|card)_?(no|number|num))($|_)",
    r"(^|_)(dob|date_?of_?birth|birth_?date|birthday)($|_)",
    r"(^|_)(first_?name|last_?name|full_?name|middle_?name|given_?name|surname)($|_)",
    r"(^|_)(address(_?line_?\d*)?|street|post_?code|zip_?code|ip_?address)($|_)",
    r"(^|_)(customer|user|person|member|owner|holder|beneficiary|sender|recipient|payee|payer|contact)_?name($|_)",
    r"(^|_)(zip|postal_?code|latitude|longitude|lat|lng|lon|geo_?location)($|_)",
]

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class ConfigError(Exception):
    pass


@dataclass
class Instance:
    name: str
    url: str
    allowed_relations: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED))
    redact_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_REDACT))
    max_rows: int = DEFAULT_MAX_ROWS
    timeout: int = DEFAULT_TIMEOUT
    description: str = ""

    def __post_init__(self):
        self.url = self.url.rstrip("/")
        self.redact = compile_patterns(self.redact_patterns)
        self.max_rows = max(1, min(int(self.max_rows), HARD_MAX_ROWS))

    def public(self) -> dict:
        """What Claude may see about this instance (no credential)."""
        return {"instance": self.name, "url": self.url, "description": self.description,
                "allowed_relations": self.allowed_relations, "max_rows": self.max_rows,
                "redaction": "on" if self.redact_patterns else "off"}


@dataclass
class Config:
    instances: dict[str, Instance]
    path: Path | None

    def get(self, name: str | None) -> Instance:
        if not self.instances:
            raise ConfigError("No Metabase is configured. Create " + str(config_path())
                              + " (see config.example.toml) or set METABASE_URL.")
        if not name:
            if len(self.instances) == 1:
                return next(iter(self.instances.values()))
            raise ConfigError(f"Say which instance: {', '.join(self.instances)}.")
        if name not in self.instances:
            raise ConfigError(f"Unknown instance {name!r}. Configured: {', '.join(self.instances)}.")
        return self.instances[name]


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "metabase-mcp"


def config_path() -> Path:
    p = os.environ.get("METABASE_MCP_CONFIG")
    return Path(p).expanduser() if p else config_dir() / "config.toml"


_KEYS = {"url", "allowed_relations", "redact_columns", "max_rows", "timeout", "description"}


def _instance(name: str, raw: dict, defaults: dict, where: str) -> Instance:
    if not NAME.match(name):
        raise ConfigError(f"{where}: instance name {name!r} may only use letters, digits, '-' and '_'.")
    unknown = set(raw) - _KEYS
    if unknown:
        raise ConfigError(f"{where}: [instances.{name}] has unknown keys: {', '.join(sorted(unknown))}.")
    merged = {**defaults, **raw}
    if not merged.get("url"):
        raise ConfigError(f"{where}: [instances.{name}] needs a url.")
    for k in ("allowed_relations", "redact_columns"):
        if k in merged and not (isinstance(merged[k], list) and all(isinstance(x, str) for x in merged[k])):
            raise ConfigError(f"{where}: {k} must be a list of strings.")
    kw = {"name": name, "url": merged["url"], "description": merged.get("description", "")}
    if "allowed_relations" in merged:
        kw["allowed_relations"] = merged["allowed_relations"]
    if "redact_columns" in merged:
        kw["redact_patterns"] = merged["redact_columns"]
    for k in ("max_rows", "timeout"):
        if k in merged:
            kw[k] = int(merged[k])
    try:
        return Instance(**kw)
    except ValueError as ex:
        raise ConfigError(f"{where}: {ex}") from ex


def load(path: Path | None = None) -> Config:
    path = path or config_path()
    instances: dict[str, Instance] = {}
    if path.exists():
        try:
            raw = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError as ex:
            raise ConfigError(f"{path}: {ex}") from ex
        defaults = raw.get("defaults", {})
        unknown = set(defaults) - (_KEYS - {"url"})
        if unknown:
            raise ConfigError(f"{path}: [defaults] has unknown keys: {', '.join(sorted(unknown))}.")
        for name, inst in (raw.get("instances") or {}).items():
            instances[name] = _instance(name, inst, defaults, str(path))
        return Config(instances, path)
    url = os.environ.get("METABASE_URL")
    if url:
        instances["default"] = Instance(name="default", url=url)
    return Config(instances, None)
