import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from metabase_mcp import config, creds, server, tools
from tests.fake_metabase import API_KEY, Fake

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = Fake()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        (self.home / "metabase-mcp").mkdir()
        self.cfg_path = self.home / "metabase-mcp" / "config.toml"
        self.cfg_path.write_text(f'''
[defaults]
max_rows = 3

[instances.shop]
url = "{self.fake.url}/"
description = "made-up shop"
allowed_relations = ["public.orders", "information_schema.*"]

[instances.other]
url = "{self.fake.url}"
''')
        self.env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home), "METABASE_SHOP_API_KEY": API_KEY},
                                   clear=False)
        self.env.start()
        os.environ.pop("METABASE_MCP_CONFIG", None)
        self.cfg = config.load()
        self.fake.requests.clear()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def call(self, name, **args):
        res, err = tools.call(self.cfg, name, {"instance": "shop", **args})
        return res, err


class Config(Base):
    def test_load(self):
        shop = self.cfg.get("shop")
        self.assertEqual(shop.url, self.fake.url)
        self.assertEqual(shop.max_rows, 3)
        self.assertEqual(self.cfg.get("other").allowed_relations, ["information_schema.*", "pg_catalog.*"])

    def test_instance_required_when_several(self):
        with self.assertRaises(config.ConfigError):
            self.cfg.get(None)

    def test_unknown_key_is_an_error(self):
        self.cfg_path.write_text('[instances.x]\nurl = "http://x"\npasword = "oops"\n')
        with self.assertRaises(config.ConfigError):
            config.load()

    def test_env_only(self):
        self.cfg_path.unlink()
        with mock.patch.dict(os.environ, {"METABASE_URL": "https://bi.example.com"}):
            self.assertEqual(config.load().get(None).name, "default")


class Credentials(Base):
    def test_env_wins(self):
        self.assertEqual(creds.get("shop").source, "env:METABASE_SHOP_API_KEY")

    def test_file_saved_private_and_used(self):
        p = creds.save("other", "api_key", API_KEY)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(creds.get("other").value, API_KEY)

    def test_readable_file_refused(self):
        p = creds.save("other", "api_key", API_KEY)
        os.chmod(p, 0o644)
        with self.assertRaises(creds.CredentialError):
            creds.get("other")

    def test_missing_credential_message(self):
        res, err = tools.call(self.cfg, "list_databases", {"instance": "other"})
        self.assertTrue(err)
        self.assertIn("metabase-mcp login other", res["error"])

    def test_bad_key(self):
        with mock.patch.dict(os.environ, {"METABASE_SHOP_API_KEY": "wrong"}):
            res, err = self.call("list_databases")
        self.assertTrue(err)
        self.assertIn("rejected the API key", res["error"])


class Tools(Base):
    def test_list_instances_never_shows_secrets(self):
        res, err = tools.call(self.cfg, "list_instances", {"check": True})
        self.assertFalse(err)
        self.assertNotIn(API_KEY, json.dumps(res))
        shop = next(r for r in res if r["instance"] == "shop")
        self.assertEqual(shop["signed_in_as"], "Ada")
        self.assertIn("missing", next(r for r in res if r["instance"] == "other")["credential"])

    def test_list_tables_marks_queryable(self):
        res, _ = self.call("list_tables", database_id=1)
        q = {t["name"]: t["queryable"] for t in res["tables"]}
        self.assertEqual(q, {"orders": True, "customers": False})

    def test_describe_table_marks_redacted(self):
        res, _ = self.call("describe_table", table_id=11)
        red = {f["name"] for f in res["fields"] if f.get("redacted")}
        self.assertEqual(red, {"email", "phoneNumber"})
        self.assertFalse(res["queryable"])

    def test_search(self):
        res, _ = self.call("search", query="sales", models=["dashboard"])
        self.assertEqual([r["name"] for r in res["results"]], ["Sales overview"])

    def test_run_query_caps_redacts_and_truncates(self):
        res, err = self.call("run_query", database_id=1, sql="SELECT * FROM public.orders")
        self.assertFalse(err, res)
        self.assertEqual(res["row_count"], 3)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["redacted_columns"], ["contact"])     # caught by its display name, Email
        self.assertTrue(all(r[1] == "[redacted]" for r in res["rows"]))
        self.assertLessEqual(len(res["rows"][0][3]), 503)
        self.assertNotIn("@example.com", json.dumps(res))
        body = self.fake.requests[-1][2]
        self.assertEqual(body["constraints"]["max-results"], 4)

    def test_refused_query_never_reaches_metabase(self):
        res, err = self.call("run_query", database_id=1, sql="SELECT * FROM public.customers")
        self.assertTrue(err)
        self.assertIn("refused", res["error"])
        self.assertEqual(self.fake.requests, [])

    def test_query_error_is_reported(self):
        res, err = self.call("run_query", database_id=1, sql="SELECT boom FROM public.orders")
        self.assertTrue(err)
        self.assertIn('column "boom" does not exist', res["error"])

    def test_check_query(self):
        res, err = self.call("check_query", sql="DELETE FROM public.orders")
        self.assertFalse(res["accepted"])
        self.assertEqual(self.fake.requests, [])

    def test_questions(self):
        native, _ = self.call("get_question", card_id=5)
        self.assertTrue(native["can_run"])
        self.assertEqual(native["tables"], ["public.orders"])
        gui_blocked, _ = self.call("get_question", card_id=6)
        self.assertFalse(gui_blocked["can_run"])
        self.assertIn("public.customers", gui_blocked["reason"])
        res, err = self.call("run_question", card_id=7)
        self.assertFalse(err, res)
        self.assertEqual(res["row_count"], 2)
        res, err = self.call("run_question", card_id=6)
        self.assertTrue(err)
        self.assertFalse(any(r[1] == "/api/card/6/query" for r in self.fake.requests))
        res, err = self.call("run_question", card_id=8)            # nested on question 7: fine
        self.assertFalse(err, res)
        q, _ = self.call("get_question", card_id=9)                  # implicit join to customers
        self.assertFalse(q["can_run"])
        self.assertIn("public.customers", q["reason"])
        res, err = self.call("run_question", card_id=9)
        self.assertTrue(err)
        self.assertFalse(any(r[1] == "/api/card/9/query" for r in self.fake.requests))

    def test_dashboard(self):
        res, _ = self.call("get_dashboard", dashboard_id=3)
        self.assertEqual([q["card_id"] for q in res["questions"]], [5])
        self.assertEqual(res["filters"][0]["slug"], "date")

    def test_bad_arguments(self):
        res, err = self.call("describe_table", table_id="abc")
        self.assertTrue(err)
        res, err = self.call("describe_table")
        self.assertIn("table_id is required", res["error"])

    def test_unreachable(self):
        self.cfg.get("shop").url = "http://127.0.0.1:9"
        res, err = self.call("list_databases")
        self.assertTrue(err)
        self.assertIn("cannot reach", res["error"])


class Server(Base):
    def rpc(self, *msgs):
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("")):
            server.serve(io.StringIO("".join(json.dumps(m) + "\n" for m in msgs)), out)
        return [json.loads(line) for line in out.getvalue().splitlines()]

    def test_handshake_and_call(self):
        replies = self.rpc(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "run_query", "arguments": {"instance": "shop", "database_id": 1,
                                                           "sql": "SELECT id FROM public.orders"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "nope"})
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4])
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "metabase-mcp")
        self.assertEqual(len(replies[1]["result"]["tools"]), len(tools.TOOLS))
        self.assertFalse(replies[2]["result"]["isError"])
        self.assertEqual(json.loads(replies[2]["result"]["content"][0]["text"])["row_count"], 3)
        self.assertEqual(replies[3]["error"]["code"], -32601)

    def test_tool_schemas_are_valid_shapes(self):
        for t in tools.TOOLS:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertIn(t["name"], tools.HANDLERS)
            for r in t["inputSchema"].get("required", []):
                self.assertIn(r, t["inputSchema"]["properties"])

    def test_broken_config_still_serves(self):
        self.cfg_path.write_text("this is not toml [")
        replies = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "list_instances", "arguments": {}}})
        self.assertTrue(replies[0]["result"]["isError"])
        self.assertIn("config error", replies[0]["result"]["content"][0]["text"])

    def test_subprocess_stdout_is_protocol_only(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "list_databases", "arguments": {"instance": "shop"}}}]
        p = subprocess.run([sys.executable, "-m", "metabase_mcp"], input="".join(json.dumps(m) + "\n" for m in msgs),
                           capture_output=True, text=True, env=env, timeout=30)
        lines = p.stdout.splitlines()
        self.assertEqual(len(lines), 2, p.stdout + p.stderr)
        res = json.loads(json.loads(lines[1])["result"]["content"][0]["text"])
        self.assertEqual(res[0]["name"], "Shop")


class Login(Base):
    def test_password_login_stores_session_not_password(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        p = subprocess.run([sys.executable, "-m", "metabase_mcp", "login", "other", "--username", "ada@example.com",
                            "--password-stdin"], input="right\n", capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        stored = creds.cred_file("other").read_text()
        self.assertIn("session-from-password", stored)
        self.assertNotIn("right", stored.replace("session-from-password", ""))

    def test_wrong_password(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        p = subprocess.run([sys.executable, "-m", "metabase_mcp", "login", "other", "--username", "ada@example.com",
                            "--password-stdin"], input="wrong\n", capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 1)
        self.assertIn("did not accept", p.stderr)
        self.assertFalse(creds.cred_file("other").exists())

    def test_login_without_terminal_refuses_to_prompt(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT)}
        p = subprocess.run([sys.executable, "-m", "metabase_mcp", "login", "other"], input="",
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, 1)
        self.assertIn("your own terminal", p.stderr)


if __name__ == "__main__":
    unittest.main()
