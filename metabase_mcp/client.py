"""A small, read-only Metabase API client (standard library only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .config import Instance
from .creds import Cred


class MetabaseError(Exception):
    pass


def _reason(raw: bytes) -> str:
    """Metabase's own explanation from an error body, kept short."""
    text = raw.decode("utf-8", "replace").strip()
    try:
        j = json.loads(text)
        if isinstance(j, dict):
            text = str(j.get("message") or j.get("error") or j.get("errors") or text)
    except json.JSONDecodeError:
        pass
    text = " ".join(text.split())
    return text[:400] + ("..." if len(text) > 400 else "")


class Client:
    def __init__(self, inst: Instance, cred: Cred):
        self.inst, self.cred = inst, cred

    def _request(self, method: str, path: str, params: dict | None = None, body: dict | None = None):
        url = self.inst.url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Accept": "application/json", "User-Agent": f"metabase-mcp/{__version__}",
            **({"Content-Type": "application/json"} if data is not None else {}), **self.cred.headers()})
        try:
            with urllib.request.urlopen(req, timeout=self.inst.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as ex:
            with ex:
                raise MetabaseError(self._http_error(ex.code, ex.read())) from None
        except urllib.error.URLError as ex:
            raise MetabaseError(f"cannot reach {self.inst.name} Metabase at {self.inst.url}: {ex.reason}. "
                                "If it is on a private network, connect to that network (VPN) first.") from None
        except TimeoutError:
            raise MetabaseError(f"{self.inst.name} Metabase did not answer within {self.inst.timeout} s.") from None
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise MetabaseError(f"{self.inst.name} Metabase sent a response that is not JSON "
                                "(is the url the Metabase root, not a login proxy?)") from None

    def _http_error(self, code: int, raw: bytes) -> str:
        where = f"{self.inst.name} Metabase"
        if code == 401:
            why = "the API key (revoked or mistyped?)" if self.cred.kind == "api_key" else "the session (expired?)"
            return (f"{where} rejected {why}. The person runs `metabase-mcp login {self.inst.name}` again in "
                    "their own terminal.")
        if code == 403:
            return (f"{where} answered 403: this {self.cred.label}'s permissions do not cover that. A Metabase "
                    f"admin can grant it. ({_reason(raw)})")
        if code == 404:
            return f"{where} answered 404: not found ({_reason(raw)})."
        return f"{where} answered HTTP {code}: {_reason(raw)}"

    def get(self, path: str, params: dict | None = None):
        return self._request("GET", path, params)

    def post(self, path: str, body: dict):
        return self._request("POST", path, body=body)


def login_with_password(url: str, username: str, password: str, timeout: int = 30) -> str:
    """Start a Metabase session; returns its token. The password is not kept."""
    req = urllib.request.Request(url.rstrip("/") + "/api/session", method="POST",
                                 data=json.dumps({"username": username, "password": password}).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": f"metabase-mcp/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read())
    except urllib.error.HTTPError as ex:
        ex.close()
        if ex.code in (400, 401):
            raise MetabaseError("Metabase did not accept that username and password. If your Metabase uses "
                                "SSO (Google, SAML, LDAP), create an API key instead (Admin > Settings > "
                                "Authentication > API keys).") from None
        raise MetabaseError(f"Metabase answered HTTP {ex.code}") from None
    except urllib.error.URLError as ex:
        raise MetabaseError(f"cannot reach {url}: {ex.reason}") from None
    token = j.get("id") if isinstance(j, dict) else None
    if not token:
        raise MetabaseError("Metabase did not return a session.")
    return token
