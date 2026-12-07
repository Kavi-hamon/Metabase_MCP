import unittest

from metabase_mcp.config import DEFAULT_REDACT
from metabase_mcp.sqlguard import (SqlRefused, check_card_sql, check_sql, compile_patterns, relation_allowed,
                                   sensitive)

ALL = ["*"]
REDACT = compile_patterns(DEFAULT_REDACT)


class Accepts(unittest.TestCase):
    def ok(self, sql, allowed=ALL, redact=None):
        return check_sql(sql, allowed, redact)

    def test_plain_select(self):
        self.assertEqual(self.ok("SELECT id, total FROM public.orders LIMIT 5;")["relations"], ["public.orders"])

    def test_cte_and_join(self):
        r = self.ok("WITH big AS (SELECT * FROM orders WHERE total > 10) "
                    "SELECT c.country, count(*) FROM big b JOIN customers c ON c.id = b.customer_id GROUP BY 1")
        self.assertEqual(r["relations"], ["big", "customers", "orders"])

    def test_extract_from_is_not_a_relation(self):
        r = self.ok("SELECT extract(year FROM created_at) AS y, count(*) FROM public.orders GROUP BY 1",
                    ["public.orders"])
        self.assertEqual(r["relations"], ["public.orders"])

    def test_strings_and_comments_do_not_count(self):
        self.ok("SELECT 'delete from x; drop table y' AS s -- update z\n FROM public.orders /* insert */",
                ["public.orders"])

    def test_catalog_by_default(self):
        check_sql("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
        check_sql("SELECT relname FROM pg_class")

    def test_quoted_identifiers(self):
        self.ok('SELECT "Total" FROM "public"."Orders"', ["public.orders"])
        self.ok("SELECT `total` FROM `shop`.`orders`", ["shop.orders"])

    def test_generate_series_in_from(self):
        self.ok("SELECT * FROM generate_series(1, 3) g")

    def test_trailing_semicolons_are_dropped(self):
        self.assertEqual(self.ok("SELECT 1;;")["sql"], "SELECT 1")

    def test_function_named_like_a_write_word_is_fine(self):
        self.ok("SELECT replace(name, 'a', 'b'), coalesce(note, '') FROM products", ["products"])


class Refuses(unittest.TestCase):
    def no(self, sql, allowed=ALL, redact=None, msg=None):
        with self.assertRaises(SqlRefused) as cm:
            check_sql(sql, allowed, redact)
        if msg:
            self.assertIn(msg, str(cm.exception))

    def test_writes(self):
        for sql in ("DELETE FROM orders", "UPDATE orders SET total = 0", "INSERT INTO orders VALUES (1)",
                    "DROP TABLE orders", "TRUNCATE orders", "CREATE TABLE x (id int)", "GRANT ALL ON x TO y",
                    "COPY orders TO '/tmp/x'", "CALL proc()", "SET search_path = x"):
            self.no(sql)

    def test_writes_hidden_in_select(self):
        self.no("WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", msg="DELETE")
        self.no("SELECT * INTO backup FROM orders", msg="INTO")
        self.no("SELECT * FROM orders FOR UPDATE", msg="UPDATE")
        self.no("SELECT * FROM orders FOR SHARE", msg="SHARE")

    def test_two_statements(self):
        self.no("SELECT 1; DROP TABLE orders", msg="one statement")
        self.no("SELECT 1; SELECT 2", msg="one statement")

    def test_dangerous_functions(self):
        for sql in ("SELECT pg_sleep(10)", "SELECT pg_read_file('/etc/passwd')", "SELECT lo_import('/x')",
                    "SELECT * FROM dblink('host=x', 'select 1') AS t(a int)", "SELECT set_config('a', 'b', false)",
                    "SELECT pg_terminate_backend(1)", "SELECT load_file('/etc/passwd')", "SELECT sleep(5)",
                    "SELECT benchmark(1000000, md5('x'))", "SELECT file_read('/etc/passwd')",
                    "SELECT * FROM csvread('/x.csv')", "SELECT nextval('orders_id_seq')"):
            self.no(sql)

    def test_unknown_function_in_from(self):
        self.no("SELECT * FROM some_func(1)", msg="in FROM")

    def test_dollar_quotes(self):
        self.no("SELECT $$x$$", msg="dollar")

    def test_not_on_allow_list(self):
        self.no("SELECT * FROM public.customers", ["public.orders"], msg="public.customers")
        self.no("SELECT * FROM public.orders o JOIN public.customers c ON true", ["public.orders"],
                msg="public.customers")
        self.no("SELECT * FROM public.orders WHERE id IN (SELECT id FROM secret.t)", ["public.orders"],
                msg="secret.t")
        self.no("SELECT * FROM orders", [], msg="nothing")

    def test_credential_catalogs_even_with_star(self):
        self.no("SELECT * FROM pg_authid")
        self.no("SELECT * FROM pg_catalog.pg_shadow")
        self.no("SELECT query FROM pg_stat_activity")
        self.no("SELECT * FROM mysql.user")

    def test_sensitive_columns(self):
        self.no("SELECT email AS x FROM customers", redact=REDACT, msg="email")
        self.no('SELECT upper("phoneNumber") FROM customers', redact=REDACT, msg="phoneNumber")
        self.no("SELECT count(*) FROM customers WHERE password_hash IS NULL", redact=REDACT)

    def test_unreadable_sql(self):
        self.no("SELECT 1 \x00", msg="cannot read")
        self.no("SELECT (1", msg="parentheses")
        self.no("SELECT 1 /* never closed", msg="comment")

    def test_must_start_with_select(self):
        self.no("EXPLAIN ANALYZE SELECT 1")
        self.no("", msg="empty")


class AllowList(unittest.TestCase):
    def test_patterns(self):
        self.assertTrue(relation_allowed(["public", "orders"], ["public.*"]))
        self.assertTrue(relation_allowed(["PUBLIC", "ORDERS"], ["public.orders"]))
        self.assertTrue(relation_allowed(["x", "schema_migrations_orders"], ["schema_migrations*"]))
        self.assertTrue(relation_allowed(["orders"], ["orders"]))
        self.assertFalse(relation_allowed(["public", "orders"], ["sales.*"]))
        self.assertFalse(relation_allowed(["public", "orders2"], ["public.orders"]))
        self.assertTrue(relation_allowed(["pg_class"], ["pg_catalog.*"]))


class Redaction(unittest.TestCase):
    def test_default_patterns(self):
        for name in ("email", "Email", "user_email", "phone", "phoneNumber", "msisdn", "password", "pin",
                     "first_name", "lastName", "date_of_birth", "national_id", "iban", "account_number",
                     "api_key", "access_token", "home_address", "ip_address", "customer_name", "ZIP", "latitude"):
            self.assertTrue(sensitive(name, REDACT), name)
        for name in ("id", "total", "created_at", "country", "status", "shipping_fee", "pinned", "telemetry",
                     "company", "japan_sales", "order_count"):
            self.assertFalse(sensitive(name, REDACT), name)


class SavedQuestionSql(unittest.TestCase):
    def test_variables_and_optional_clauses(self):
        r = check_card_sql("SELECT count(*) FROM public.orders [[WHERE total > {{min_total}}]]",
                           ["public.orders"], REDACT)
        self.assertEqual(r["relations"], ["public.orders"])

    def test_snippets_and_card_references_refused(self):
        with self.assertRaises(SqlRefused):
            check_card_sql("SELECT * FROM {{snippet: base}}", ALL, REDACT)
        with self.assertRaises(SqlRefused):
            check_card_sql("SELECT * FROM {{#12-orders}}", ALL, REDACT)


if __name__ == "__main__":
    unittest.main()
