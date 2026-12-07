"""End-to-end check against a real, throwaway Metabase in Docker (needs Docker; takes a few minutes).

    python3 tests/e2e_docker.py [--image metabase/metabase:latest] [--keep]

Starts Metabase on 127.0.0.1, creates an admin and an API key with random secrets (kept in a temporary
directory and never printed), then drives the tools against Metabase's bundled Sample Database.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
NAME = "metabase-mcp-e2e"


def http(base, method, path, body=None, headers=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="metabase/metabase:latest")
    ap.add_argument("--port", type=int, default=3399)
    ap.add_argument("--keep", action="store_true", help="leave the container running")
    a = ap.parse_args()
    base = f"http://127.0.0.1:{a.port}"
    started = False
    if subprocess.run(["docker", "inspect", NAME], capture_output=True).returncode != 0:
        subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "-p", f"127.0.0.1:{a.port}:3000", a.image],
                       check=True, capture_output=True)
        started = True
    failures = []
    try:
        for _ in range(90):
            try:
                if http(base, "GET", "/api/health").get("status") == "ok":
                    break
            except Exception:
                pass
            time.sleep(4)
        else:
            raise SystemExit("Metabase did not become healthy")
        props = http(base, "GET", "/api/session/properties")
        if not props.get("setup-token"):
            raise SystemExit(f"{NAME} is already set up; remove it (docker rm -f {NAME}) and run again")
        pw = secrets.token_urlsafe(18) + "A1!"
        s = http(base, "POST", "/api/setup", {"token": props["setup-token"], "prefs": {"site_name": "e2e"},
                                              "user": {"email": "admin@example.com", "password": pw,
                                                       "first_name": "E2E", "last_name": "Admin"}})
        h = {"X-Metabase-Session": s["id"]}
        admin = next(g["id"] for g in http(base, "GET", "/api/permissions/group", headers=h)
                     if g["name"] == "Administrators")
        key = http(base, "POST", "/api/api-key", {"name": "e2e", "group_id": admin}, h)["unmasked_key"]

        with tempfile.TemporaryDirectory() as tmp:
            os.environ["XDG_CONFIG_HOME"] = tmp
            os.environ.pop("METABASE_MCP_CONFIG", None)
            (Path(tmp) / "metabase-mcp").mkdir()
            (Path(tmp) / "metabase-mcp" / "config.toml").write_text(
                f'[instances.local]\nurl = "{base}"\nallowed_relations = ["orders", "products", "people"]\n'
                "max_rows = 5\n")
            os.environ["METABASE_LOCAL_API_KEY"] = key
            from metabase_mcp import config, tools
            cfg = config.load()

            def call(name, **args):
                return tools.call(cfg, name, {"instance": "local", **args})

            def expect(label, ok):
                print(("PASS " if ok else "FAIL ") + label)
                if not ok:
                    failures.append(label)

            dbs, err = call("list_databases")
            db = next(d["id"] for d in dbs if d["name"] == "Sample Database")
            tables, _ = call("list_tables", database_id=db)
            q = {t["name"].lower(): t["queryable"] for t in tables["tables"]}
            expect("list_tables marks allow-list", q.get("orders") and not q.get("accounts"))
            r, err = call("run_query", database_id=db, sql="SELECT p.category, count(*) AS n FROM orders o "
                                                           "JOIN products p ON p.id = o.product_id GROUP BY 1")
            expect("aggregate query runs", not err and r["row_count"] == 4)
            r, err = call("run_query", database_id=db, sql="SELECT * FROM people")
            expect("rows capped and personal data redacted",
                   not err and r["row_count"] == 5 and "EMAIL" in r.get("redacted_columns", [])
                   and "@" not in json.dumps(r["rows"]))
            r, err = call("run_query", database_id=db, sql="SELECT email FROM people")
            expect("sensitive column refused in SQL", err and "sensitive" in r["error"])
            r, err = call("run_query", database_id=db, sql="SELECT * FROM accounts")
            expect("table off the allow-list refused", err and "allow-list" in r["error"])
            r, err = call("run_query", database_id=db, sql="DELETE FROM orders")
            expect("write refused", err and "refused" in r["error"])
            r, err = call("run_query", database_id=db, sql="SELECT nope FROM orders")
            expect("Metabase's SQL error is shown", err and "nope" in r["error"])
            found, _ = call("search", query="orders", models=["card", "metric"])
            expect("search finds saved questions", found["results"])
            ran = 0
            for item in found["results"]:
                gq, _ = call("get_question", card_id=item["id"])
                if gq.get("can_run"):
                    r, err = call("run_question", card_id=item["id"])
                    ran += not err
            expect("a saved question runs after its compiled SQL is checked", ran > 0)
        return 1 if failures else 0
    finally:
        if started and not a.keep:
            subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
