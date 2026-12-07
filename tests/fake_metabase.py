"""A tiny stand-in for the Metabase API, for tests. Data is made up."""
from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_KEY = "test-key"
TABLES = {
    10: {"id": 10, "db_id": 1, "schema": "public", "name": "orders", "description": "One row per order",
         "fields": [{"name": "id", "database_type": "int4", "semantic_type": "type/PK"},
                    {"name": "customer_id", "database_type": "int4", "fk_target_field_id": 200},
                    {"name": "total", "database_type": "numeric"}]},
    11: {"id": 11, "db_id": 1, "schema": "public", "name": "customers",
         "fields": [{"name": "id", "database_type": "int4"},
                    {"name": "email", "database_type": "text", "semantic_type": "type/Email"},
                    {"name": "phoneNumber", "database_type": "text"},
                    {"name": "country", "database_type": "text"}]},
}
CARDS = {
    5: {"id": 5, "name": "Orders by country", "type": "question", "display": "bar", "database_id": 1,
        "dataset_query": {"database": 1, "type": "native", "native": {
            "query": "SELECT country, count(*) AS n FROM public.orders [[WHERE total > {{min}}]] GROUP BY 1"}},
        "parameters": [{"name": "Min", "slug": "min", "type": "number/="}]},
    6: {"id": 6, "name": "All customers", "type": "question", "display": "table", "database_id": 1,
        "dataset_query": {"database": 1, "type": "query", "x-card": 6, "query": {"source-table": 11}}},
    7: {"id": 7, "name": "Big orders", "type": "question", "display": "table", "database_id": 1,
        "dataset_query": {"lib/type": "mbql/query", "database": 1, "x-card": 7,
                          "stages": [{"lib/type": "mbql.stage/mbql", "source-table": 10}]}},
    8: {"id": 8, "name": "Nested", "type": "question", "display": "table", "database_id": 1,
        "dataset_query": {"database": 1, "type": "query", "x-card": 8, "query": {"source-table": "card__7"}}},
    9: {"id": 9, "name": "Orders by customer country", "type": "question", "display": "bar", "database_id": 1,
        "dataset_query": {"database": 1, "type": "query", "x-card": 9, "query": {
            "source-table": 10, "breakout": [["field", 204, {"source-field": 201}]]}}},
}
# What Metabase compiles each GUI question to (POST /api/dataset/native).
COMPILED = {
    6: 'SELECT "public"."customers"."id", "public"."customers"."country" FROM "public"."customers"',
    7: 'SELECT "public"."orders"."id", "public"."orders"."total" FROM "public"."orders" WHERE total > 100',
    8: 'SELECT "source"."id" FROM (SELECT "public"."orders"."id" FROM "public"."orders") AS "source"',
    9: 'SELECT "customers__via__customer_id"."country", COUNT(*) FROM "public"."orders" LEFT JOIN '
       '"public"."customers" AS "customers__via__customer_id" ON "public"."orders"."customer_id" = '
       '"customers__via__customer_id"."id" GROUP BY 1',
}


def _rows(n):
    return {"status": "completed", "row_count": n, "data": {
        "cols": [{"name": "id"}, {"name": "contact", "display_name": "Email"}, {"name": "total"},
                 {"name": "note"}],
        "rows": [[i, f"user{i}@example.com", i * 10, "x" * 900] for i in range(n)]}}


class Fake:
    def __init__(self):
        self.requests: list[tuple[str, str, dict | None]] = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _auth(self):
                return (self.headers.get("X-API-KEY") == API_KEY
                        or self.headers.get("X-Metabase-Session") == "session-from-password")

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(u.query)
                fake.requests.append(("GET", self.path, None))
                if not self._auth():
                    return self._send(401, "Unauthenticated")
                p = u.path
                if p == "/api/user/current":
                    return self._send(200, {"first_name": "Ada", "email": "ada@example.com"})
                if p == "/api/database":
                    return self._send(200, {"data": [{"id": 1, "name": "Shop", "engine": "postgres"}]})
                if p == "/api/database/1":
                    return self._send(200, {"name": "Shop", "engine": "postgres",
                                            "tables": [{k: v for k, v in t.items() if k != "fields"}
                                                       for t in TABLES.values()]})
                if p.startswith("/api/table/"):
                    tid = int(p.split("/")[3])
                    if tid not in TABLES:
                        return self._send(404, "Not found.")
                    return self._send(200, TABLES[tid])
                if p == "/api/search":
                    items = [{"model": "card", "id": 5, "name": "Orders by country",
                              "collection": {"name": "Sales"}},
                             {"model": "dashboard", "id": 3, "name": "Sales overview"},
                             {"model": "table", "id": 10, "name": "Orders", "table_schema": "public"}]
                    if q.get("models"):
                        items = [i for i in items if i["model"] in q["models"]]
                    return self._send(200, {"data": items})
                if p.startswith("/api/card/"):
                    cid = int(p.split("/")[3])
                    return self._send(200, CARDS[cid]) if cid in CARDS else self._send(404, "Not found.")
                if p == "/api/dashboard/3":
                    return self._send(200, {"id": 3, "name": "Sales overview", "collection": {"name": "Sales"},
                                            "parameters": [{"name": "Date", "slug": "date", "type": "date/all-options"}],
                                            "dashcards": [{"card_id": 5, "card": CARDS[5]},
                                                          {"card_id": None, "card": {}}]})
                return self._send(404, "Not found.")

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                fake.requests.append(("POST", self.path, body))
                if self.path == "/api/session":
                    if body.get("password") == "right":
                        return self._send(200, {"id": "session-from-password"})
                    return self._send(401, {"errors": {"password": "did not match"}})
                if not self._auth():
                    return self._send(401, "Unauthenticated")
                if self.path == "/api/dataset/native":
                    return self._send(200, {"query": COMPILED[body["x-card"]], "params": None})
                if self.path == "/api/dataset":
                    sql = body["native"]["query"]
                    if "boom" in sql:
                        return self._send(202, {"status": "failed", "error": 'column "boom" does not exist'})
                    return self._send(202, _rows(8))
                if self.path in ("/api/card/5/query", "/api/card/7/query", "/api/card/8/query"):
                    return self._send(202, _rows(2))
                return self._send(404, "Not found.")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
