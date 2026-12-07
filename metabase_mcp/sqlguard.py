"""Check a native SQL query before it is sent to Metabase.

`check_sql` refuses anything except a single read-only SELECT over allow-listed relations:

- one statement, starting with SELECT or WITH;
- no keyword that writes or locks (INSERT, UPDATE, DELETE, MERGE, INTO, DROP, ALTER, CREATE, TRUNCATE,
  GRANT, REVOKE, COPY, CALL, SHARE ...);
- no function that sleeps, reads or writes files, signals other sessions, changes settings or reaches
  another database (pg_sleep, pg_read_file, lo_*, dblink, set_config, load_file, sleep, benchmark,
  file_read, csvread, xp_cmdshell, openrowset ...);
- every relation after FROM or JOIN must match `allowed_relations`;
- no identifier that matches a `redact_columns` pattern (so `SELECT email AS x` cannot slip past the
  output redaction).

It is a seatbelt, not the security boundary. The boundary is the Metabase account's permissions and,
ideally, a read-only database user behind the Metabase connection. The guard is written for Postgres
syntax and is deliberately strict with anything it cannot read: SQL it does not understand is refused,
not passed through.

Allow-list patterns (matched case-insensitively):
    "*"                 every relation (the read-only and function checks still apply)
    "schema.*"          every relation in that schema
    "schema.table"      one relation
    "prefix*"           any relation whose name starts with prefix, in any schema
    "table"             a relation with that name, in any schema
"""
from __future__ import annotations

import re

# Catalog relations that hold data values, other sessions' query text or credentials. Refused even with "*".
DENY_RELATIONS = {
    "pg_statistic", "pg_stats", "pg_stats_ext", "pg_stats_ext_exprs", "pg_statistic_ext_data",
    "pg_largeobject", "pg_largeobject_metadata", "pg_authid", "pg_shadow", "pg_user_mapping",
    "pg_user_mappings", "pg_stat_activity", "pg_stat_statements", "pg_prepared_statements",
    "pg_prepared_xacts", "pg_file_settings", "pg_hba_file_rules", "pg_ident_file_mappings",
}
DENY_QUALIFIED = {"mysql.user", "information_schema.processlist", "information_schema.sessions",
                  "information_schema.users", "information_schema.user_privileges"}

# Only SELECT/WITH statements get this far, so these are the words that can still write or lock from
# inside one (data-modifying CTEs, SELECT INTO, FOR UPDATE/SHARE), plus DDL as a second line.
WRITE_WORDS = {"insert", "update", "delete", "merge", "upsert", "into", "share", "drop", "alter", "create",
               "truncate", "grant", "revoke", "copy", "call", "execute", "exec"}

DENY_FUNC = re.compile(
    r"^("
    # Postgres: files, sleeping, signalling, settings, replication, large objects, other databases
    r"pg_(read|ls|stat_file|sleep|terminate|cancel|reload|rotate|advisory|try_advisory|notify|switch|create|"
    r"drop|logical|replication|promote|backup|start|stop|import|export|wal)\w*|lo_\w+|dblink\w*|"
    r"set_config|nextval|setval|currval|(query|table|cursor|database|schema)_to_(xml|json)\w*|xpath\w*|"
    # MySQL / MariaDB
    r"load_file|sleep|benchmark|get_lock|release_lock|release_all_locks|is_free_lock|master_pos_wait|"
    r"sys_\w+|"
    # H2 (Metabase's own sample database engine)
    r"file_read|file_write|csvread|csvwrite|link_schema|memory_free|memory_used|cancel_session|abort_session|"
    r"disk_space_used|signal|"
    # SQL Server / Oracle
    r"xp_\w+|sp_\w+|openrowset|opendatasource|openquery|bulk|dbms_\w+|utl_\w+"
    r")$")

# Functions that may stand in FROM because they only generate or unpack values.
FROM_FUNCS = {"generate_series", "unnest", "json_each", "jsonb_each", "json_each_text", "jsonb_each_text",
              "json_array_elements", "jsonb_array_elements", "json_array_elements_text",
              "jsonb_array_elements_text", "regexp_split_to_table", "pg_get_keywords", "system_range"}

CLAUSE = {"where", "group", "order", "limit", "offset", "having", "join", "inner", "left", "right", "full",
          "cross", "natural", "on", "using", "union", "intersect", "except", "window", "fetch", "for",
          "lateral", "outer", "tablesample", "qualify"}

DEFAULT_ALLOWED = ["information_schema.*", "pg_catalog.*"]


class SqlRefused(Exception):
    """The query was refused before anything was sent to Metabase."""


_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<lc>--[^\n]*)
  | (?P<bc>/\*)
  | (?P<str>[eE]'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*')
  | (?P<qid>"(?:[^"]|"")+"|`(?:[^`]|``)+`|\[[^\[\]]+\])
  | (?P<dollar>\$\w*\$)
  | (?P<param>\$\d+)
  | (?P<num>\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)
  | (?P<id>[A-Za-z_][A-Za-z0-9_$]*)
  | (?P<op>::|<=|>=|<>|!=|\|\||->>|->|\#>>|\#>|[(),.;*=<>+\-/%:|&~!^@\#?])
""", re.X)


def _tokens(sql: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i < len(sql):
        m = _TOKEN.match(sql, i)
        if not m:
            raise SqlRefused(f"cannot read the SQL near {sql[i:i + 20]!r}")
        kind, val = m.lastgroup, m.group()
        if kind == "bc":                       # block comments nest in Postgres
            depth, j = 1, m.end()
            while depth and j < len(sql):
                if sql.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif sql.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            if depth:
                raise SqlRefused("unterminated comment")
            i = j
            continue
        if kind == "dollar":
            raise SqlRefused("dollar-quoted strings are not allowed")
        if kind not in ("ws", "lc"):
            if kind == "id":
                val = val.lower()
            elif kind == "qid":
                q = val[0]
                val = val[1:-1]
                if q == '"':
                    val = val.replace('""', '"')
                elif q == "`":
                    val = val.replace("``", "`")
            out.append((kind, val))
        i = m.end()
    return out


def _is(t, kind, *vals):
    return t is not None and t[0] == kind and (not vals or t[1] in vals)


def _close(toks, i) -> int:
    """Index just after the parenthesis that closes the one at i."""
    depth = 0
    for j in range(i, len(toks)):
        if _is(toks[j], "op", "("):
            depth += 1
        elif _is(toks[j], "op", ")"):
            depth -= 1
            if not depth:
                return j + 1
    raise SqlRefused("unbalanced parentheses")


def _name_at(toks, i) -> tuple[list[tuple[str, str]], int]:
    parts = []
    while i < len(toks) and toks[i][0] in ("id", "qid"):
        parts.append(toks[i])
        if (i + 2 < len(toks) and _is(toks[i + 1], "op", ".") and toks[i + 2][0] in ("id", "qid")):
            i += 2
        else:
            i += 1
            break
    return parts, i


def _relations_from(toks, i, many: bool, rels: list):
    """Read the relation list after FROM (many=True) or JOIN at toks[i]."""
    while i < len(toks):
        while i < len(toks) and _is(toks[i], "id", "only", "lateral"):
            i += 1
        if i >= len(toks):
            return
        if _is(toks[i], "op", "("):
            i = _close(toks, i)                 # a subquery: its own SELECT is checked where it stands
        else:
            parts, j = _name_at(toks, i)
            if not parts:
                return
            if j < len(toks) and _is(toks[j], "op", "("):
                if parts[-1][1].lower() not in FROM_FUNCS:
                    raise SqlRefused(f"function {parts[-1][1]}() in FROM is not allowed")
                j = _close(toks, j)
            else:
                rels.append(parts)
            i = j
        if i < len(toks) and _is(toks[i], "id", "as"):
            i += 1
        if i < len(toks) and toks[i][0] in ("id", "qid") and not _is(toks[i], "id", *CLAUSE):
            i += 1
            if i < len(toks) and _is(toks[i], "op", "("):
                i = _close(toks, i)             # column alias list
        if many and i < len(toks) and _is(toks[i], "op", ","):
            i += 1
            continue
        return


def relation_allowed(parts: list[str], allowed: list[str], ctes: set[str] = frozenset()) -> bool:
    """parts: the relation name as written, e.g. ["public", "orders"] or ["orders"]."""
    names = [p.lower() for p in parts]
    schema, name = (names[-2] if len(names) > 1 else None), names[-1]
    if schema is None and name in ctes:
        return True
    if name in DENY_RELATIONS and schema in (None, "pg_catalog"):
        return False
    if schema and f"{schema}.{name}" in DENY_QUALIFIED:
        return False
    for a in allowed:
        a = a.strip().lower()
        if a == "*":
            return True
        if a.endswith(".*"):
            s = a[:-2]
            if schema == s or (schema is None and s == "pg_catalog" and name.startswith("pg_")):
                return True
        elif "." in a:
            if schema and f"{schema}.{name}" == a:
                return True
        elif a.endswith("*"):
            if name.startswith(a[:-1]):
                return True
        elif name == a:
            return True
    return False


def compile_patterns(patterns: list[str]) -> list[re.Pattern]:
    out = []
    for p in patterns or []:
        try:
            out.append(re.compile(p, re.I))
        except re.error as ex:
            raise ValueError(f"redact_columns pattern {p!r} is not a valid regular expression: {ex}") from ex
    return out


def snake(name: str) -> str:
    """phoneNumber, Phone-Number and PHONE_NUMBER all become phone_number."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()


def sensitive(name: str, patterns: list[re.Pattern]) -> bool:
    s = snake(name)
    return any(p.search(s) for p in patterns)


def check_sql(sql: str, allowed: list[str] | None = None, redact: list[re.Pattern] | None = None) -> dict:
    """Refuse anything but one read-only SELECT over allow-listed relations. Returns {sql, relations}."""
    allowed = DEFAULT_ALLOWED if allowed is None else allowed
    toks = _tokens(sql)
    while toks and _is(toks[-1], "op", ";"):
        toks.pop()
    if not toks:
        raise SqlRefused("empty query")
    if any(_is(t, "op", ";") for t in toks):
        raise SqlRefused("one statement only")
    depth = 0
    for t in toks:
        depth += 1 if _is(t, "op", "(") else -1 if _is(t, "op", ")") else 0
        if depth < 0:
            break
    if depth:
        raise SqlRefused("unbalanced parentheses")
    if not _is(toks[0], "id", "select", "with"):
        raise SqlRefused("only SELECT (or WITH ... SELECT) is allowed")
    bad = sorted({v for k, v in toks if k == "id" and v in WRITE_WORDS})
    if bad:
        raise SqlRefused(f"read-only: {', '.join(bad).upper()} is not allowed")
    ctes = set()
    for n, t in enumerate(toks):
        if t[0] in ("id", "qid") and n and (_is(toks[n - 1], "id", "with", "recursive") or _is(toks[n - 1], "op", ",")):
            j = n + 1
            if j < len(toks) and _is(toks[j], "op", "("):
                j = _close(toks, j)
            if j < len(toks) and _is(toks[j], "id", "as"):
                ctes.add(t[1].lower())
    for n, t in enumerate(toks):
        if t[0] in ("id", "qid") and n + 1 < len(toks) and _is(toks[n + 1], "op", "(") and DENY_FUNC.match(t[1].lower()):
            raise SqlRefused(f"function {t[1]}() is not allowed")
    if redact:
        hits = sorted({v for k, v in toks if k in ("id", "qid") and sensitive(v, redact)})
        if hits:
            raise SqlRefused(f"{', '.join(hits)} looks like a sensitive column (redact_columns in the config), "
                             "so it may not appear in a query. Leave it out; counts over other columns are fine.")
    # FROM is a clause only at the depth where its SELECT started; extract(x FROM y) is not.
    sel, depth, rels = {0: False}, 0, []
    for n, t in enumerate(toks):
        if _is(t, "op", "("):
            depth += 1
            sel[depth] = False
        elif _is(t, "op", ")"):
            sel.pop(depth, None)
            depth -= 1
        elif _is(t, "id", "select"):
            sel[depth] = True
        elif _is(t, "id", "from") and sel.get(depth):
            _relations_from(toks, n + 1, True, rels)
        elif _is(t, "id", "join"):
            _relations_from(toks, n + 1, False, rels)
    refused = sorted({".".join(v for _, v in p) for p in rels if not relation_allowed([v for _, v in p], allowed, ctes)})
    if refused:
        raise SqlRefused(f"not on the allow-list: {', '.join(refused)}. Allowed: {', '.join(allowed) or 'nothing'} "
                         "(allowed_relations in the metabase-mcp config).")
    body = sql.strip()
    while body.endswith(";"):
        body = body[:-1].rstrip()
    return {"sql": body, "relations": sorted({".".join(v for _, v in p) for p in rels})}


_TAG = re.compile(r"\{\{\s*([^}]*?)\s*\}\}")


def check_card_sql(sql: str, allowed: list[str], redact: list[re.Pattern]) -> dict:
    """check_sql for a saved question's native SQL, which may hold {{variables}} and [[optional]] clauses."""
    def tag(m):
        if ":" in m.group(1):                   # {{snippet: x}} or {{#12-card}} can hide any SQL
            raise SqlRefused(f"the saved question uses {{{{{m.group(1)}}}}}, which cannot be checked")
        return "NULL"
    if re.search(r"\{\{\s*#", sql):
        raise SqlRefused("the saved question references another question ({{#id}}), which cannot be checked")
    body = _TAG.sub(tag, sql).replace("[[", " ").replace("]]", " ")
    return check_sql(body, allowed, redact)
