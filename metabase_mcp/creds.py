"""Credentials: a Metabase API key or a session token, per instance.

Looked up in this order:
  1. METABASE_<INSTANCE>_API_KEY in the environment (INSTANCE upper-cased, '-' as '_');
     for an instance named "default", METABASE_API_KEY too.
  2. ~/.config/metabase-mcp/credentials/<instance>.json, written by `metabase-mcp login`
     with permissions 0600. A file that others can read is refused.

`metabase-mcp login` asks for the secret with a hidden prompt in the person's own terminal. Passwords are
only sent to Metabase to start a session and are never stored. Nothing here is ever returned to Claude.
"""
from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from .config import config_dir


class CredentialError(Exception):
    pass


@dataclass
class Cred:
    kind: str        # "api_key" or "session"
    value: str
    source: str      # "env:NAME" or the file path

    def headers(self) -> dict:
        return {"X-API-KEY": self.value} if self.kind == "api_key" else {"X-Metabase-Session": self.value}

    @property
    def label(self) -> str:
        return "API key" if self.kind == "api_key" else "session"


def env_names(instance: str) -> list[str]:
    names = [f"METABASE_{instance.upper().replace('-', '_')}_API_KEY"]
    if instance == "default":
        names.append("METABASE_API_KEY")
    return names


def cred_dir() -> Path:
    return config_dir() / "credentials"


def cred_file(instance: str) -> Path:
    return cred_dir() / f"{instance}.json"


def get(instance: str) -> Cred | None:
    for n in env_names(instance):
        if os.environ.get(n):
            return Cred("api_key", os.environ[n].strip(), f"env:{n}")
    p = cred_file(instance)
    if not p.exists():
        return None
    mode = p.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CredentialError(f"{p} can be read by other users, so it is not used. "
                              f"Fix it with: chmod 600 {p}")
    try:
        d = json.loads(p.read_text())
        if d.get("kind") not in ("api_key", "session") or not d.get("value"):
            raise ValueError
    except (ValueError, json.JSONDecodeError):
        raise CredentialError(f"{p} is not a valid credential file. Run `metabase-mcp login {instance}` again.")
    return Cred(d["kind"], d["value"], str(p))


def save(instance: str, kind: str, value: str) -> Path:
    d = cred_dir()
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    p = cred_file(instance)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"kind": kind, "value": value, "saved_at": int(time.time())}, f)
    os.replace(tmp, p)
    return p


def remove(instance: str) -> bool:
    p = cred_file(instance)
    if p.exists():
        p.unlink()
        return True
    return False


def missing_message(instance: str) -> str:
    return (f"No Metabase credential for {instance!r}. The person runs `metabase-mcp login {instance}` in their "
            f"own terminal, or sets {env_names(instance)[0]} where the server starts. Never paste an API key, "
            "session or password into the chat.")
