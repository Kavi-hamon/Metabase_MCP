"""The MCP tools: their schemas, and what each one asks Metabase.

Every tool is read-only. Results that hold data (run_query, run_question) are capped at max_rows, long
cells are cut, and columns whose names match redact_columns come back as "[redacted]".
"""
from __future__ import annotations

import json

from . import creds
from .client import Client, MetabaseError
from .config import HARD_MAX_ROWS, Config, ConfigError, Instance
from .creds import CredentialError
from .sqlguard import SqlRefused, check_card_sql, check_sql, relation_allowed, sensitive

MAX_CELL = 500
REDACTED = "[redacted]"

INSTRUCTIONS = (
    "Read-only access to the Metabase instances configured on this machine. Start with list_instances. "
    "To answer a question: search for an existing saved question or dashboard first; otherwise find the "
    "table with list_databases, list_tables and describe_table, then run_query with one read-only SELECT. "
    "Queries may only read the relations on the instance's allow-list (describe_table and list_tables show "
    "'queryable'), and columns that look like personal data or secrets are refused in SQL and redacted in "
    "results: do not try to work around either, ask the person instead. Prefer aggregates (COUNT, SUM, "
    "GROUP BY) and LIMIT over pulling raw rows. If a credential is missing or expired, ask the person to "
    "run `metabase-mcp login <instance>` in their own terminal; never ask for an API key, session or "
    "password in the chat.")

_INSTANCE = {"type": "string", "description": "Instance name from list_instances (optional when only one is configured)."}
_ROWS = {"type": "integer", "minimum": 1, "maximum": HARD_MAX_ROWS,
         "description": "Most rows to return (default: the instance's max_rows)."}
_RO = {"readOnlyHint": True, "openWorldHint": True}


def _schema(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": {"instance": _INSTANCE, **props}, "required": required or [],
            "additionalProperties": False}


TOOLS = [
    {"name": "list_instances",
     "description": "The Metabase instances configured on this machine, what each allows (allowed_relations, "
                    "max_rows, redaction) and whether a credential is stored. check=true also signs in to each.",
     "inputSchema": {"type": "object", "properties": {"check": {"type": "boolean"}}, "additionalProperties": False},
     "annotations": _RO},
    {"name": "list_databases",
     "description": "Databases connected to a Metabase instance: id, name, engine.",
     "inputSchema": _schema({}), "annotations": _RO},
    {"name": "list_tables",
     "description": "Tables in one database: id, schema, name, description, and whether run_query may read it "
                    "(queryable). Optional schema filter.",
     "inputSchema": _schema({"database_id": {"type": "integer"}, "schema": {"type": "string"}}, ["database_id"]),
     "annotations": _RO},
    {"name": "describe_table",
     "description": "Columns of one table (name, type, semantic type, description, foreign key target) and "
                    "which are redacted. Use list_tables to find the table id.",
     "inputSchema": _schema({"table_id": {"type": "integer"}}, ["table_id"]), "annotations": _RO},
    {"name": "search",
     "description": "Search saved questions, models, metrics, dashboards, tables and collections by name or "
                    "description.",
     "inputSchema": _schema({"query": {"type": "string"},
                             "models": {"type": "array", "items": {"type": "string", "enum": [
                                 "card", "dataset", "metric", "dashboard", "table", "collection", "database"]},
                                 "description": "Filter by kind; card = saved question, dataset = model."},
                             "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, ["query"]),
     "annotations": _RO},
    {"name": "get_question",
     "description": "A saved question (card): name, description, its SQL or the tables it reads, and whether "
                    "run_question may run it under this instance's rules.",
     "inputSchema": _schema({"card_id": {"type": "integer"}}, ["card_id"]), "annotations": _RO},
    {"name": "run_question",
     "description": "Run a saved question (card) and return its rows. Allowed only when every table it reads is "
                    "on the allow-list and its SQL passes the same checks as run_query. Filters keep their "
                    "saved defaults.",
     "inputSchema": _schema({"card_id": {"type": "integer"}, "max_rows": _ROWS}, ["card_id"]), "annotations": _RO},
    {"name": "get_dashboard",
     "description": "A dashboard: name, description, filters, and the saved questions on it (use run_question "
                    "on a card_id to get its data).",
     "inputSchema": _schema({"dashboard_id": {"type": "integer"}}, ["dashboard_id"]), "annotations": _RO},
    {"name": "run_query",
     "description": "Run ONE read-only SQL SELECT (or WITH ... SELECT) on a database through Metabase. Refused "
                    "before it is sent if it writes or locks, uses a dangerous function, reads a relation that "
                    "is not on the instance's allow-list, or names a sensitive column. Add LIMIT or aggregate.",
     "inputSchema": _schema({"database_id": {"type": "integer"}, "sql": {"type": "string"}, "max_rows": _ROWS},
                            ["database_id", "sql"]),
     "annotations": _RO},
    {"name": "check_query",
     "description": "Dry run: would run_query accept this SQL on this instance? Sends nothing to Metabase.",
     "inputSchema": _schema({"sql": {"type": "string"}}, ["sql"]),
     "annotations": {"readOnlyHint": True, "openWorldHint": False}},
]


# ── helpers ────────────────────────────────────────────────────────────────

def _int(a: dict, k: str) -> int:
    v = a.get(k)
    if v is None or isinstance(v, bool):
        raise ValueError(f"{k} is required (an integer)")
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ValueError(f"{k} must be an integer, not {v!r}") from None


def _short(v, n: int = 300):
    if isinstance(v, str) and len(v) > n:
        return v[:n] + "..."
    return v


def _client(cfg: Config, a: dict) -> tuple[Instance, Client]:
    inst = cfg.get(a.get("instance"))
    cred = creds.get(inst.name)
    if not cred:
        raise CredentialError(creds.missing_message(inst.name))
    return inst, Client(inst, cred)


def _cell(v):
    if isinstance(v, (dict, list)):
        v = json.dumps(v, default=str)
    if isinstance(v, str) and len(v) > MAX_CELL:
        return v[:MAX_CELL] + "..."
    return v


def _rows(inst: Instance, resp, cap: int) -> dict:
    if not isinstance(resp, dict):
        raise MetabaseError("Metabase returned no result.")
    if resp.get("status") == "failed" or (resp.get("error") and not (resp.get("data") or {}).get("rows")):
        raise MetabaseError(f"the query failed in Metabase: {_short(str(resp.get('error') or 'unknown error'), 600)}")
    data = resp.get("data") or {}
    cols = data.get("cols") or []
    rows = data.get("rows") or []
    names = [c.get("name") or c.get("display_name") or f"col{i}" for i, c in enumerate(cols)]
    hidden = {i for i, c in enumerate(cols)
              if sensitive(c.get("name") or "", inst.redact) or sensitive(c.get("display_name") or "", inst.redact)}
    out = [[REDACTED if i in hidden else _cell(v) for i, v in enumerate(r)] for r in rows[:cap]]
    res = {"columns": names, "rows": out, "row_count": len(out),
           "truncated": len(rows) > cap or bool(data.get("rows_truncated"))}
    if hidden:
        res["redacted_columns"] = [names[i] for i in sorted(hidden)]
    return res


def _cap(inst: Instance, a: dict) -> int:
    v = a.get("max_rows")
    return max(1, min(int(v) if v is not None else inst.max_rows, HARD_MAX_ROWS))


# ── saved questions ────────────────────────────────────────────────────────

def _card_sql(dq: dict) -> str | None:
    if isinstance(dq.get("native"), dict):
        return dq["native"].get("query")
    for st in dq.get("stages") or []:               # MBQL 5 / pMBQL
        if isinstance(st, dict) and isinstance(st.get("native"), str):
            return st["native"]
    return None


def _card_check(inst: Instance, cl: Client, card: dict) -> dict:
    """{'query_type', 'sql', 'tables', 'can_run', 'reason'} for a saved question under this instance's rules.

    A native question's SQL is checked as written. A GUI question (or metric, or model) is first compiled to
    SQL by Metabase itself, so implicit joins, metrics and nested questions are all seen by the guard."""
    dq = card.get("dataset_query") or {}
    sql = _card_sql(dq)
    info: dict = {"query_type": "native" if sql is not None else "gui"}
    try:
        if sql is not None:
            info["sql"] = _short(sql, 4000)
            info["tables"] = check_card_sql(sql, inst.allowed_relations, inst.redact)["relations"]
        else:
            try:
                compiled = (cl.post("/api/dataset/native", {**dq, "pretty": False}) or {}).get("query")
            except MetabaseError as ex:
                raise SqlRefused(f"Metabase would not show the SQL it runs, so it cannot be checked ({ex})")
            if not isinstance(compiled, str) or not compiled.strip():
                raise SqlRefused("Metabase did not return the SQL it runs, so it cannot be checked")
            try:
                info["tables"] = check_sql(compiled, inst.allowed_relations, inst.redact)["relations"]
            except SqlRefused as ex:
                raise SqlRefused(f"in the SQL Metabase runs for it: {ex}") from None
        info["can_run"] = True
    except SqlRefused as ex:
        info["can_run"], info["reason"] = False, str(ex)
    return info


# ── tool handlers ──────────────────────────────────────────────────────────

def list_instances(cfg: Config, a: dict):
    out = []
    for inst in cfg.instances.values():
        row = inst.public()
        try:
            c = creds.get(inst.name)
            row["credential"] = f"{c.label} ({'environment' if c.source.startswith('env:') else 'stored'})" \
                if c else f"missing: the person runs `metabase-mcp login {inst.name}`"
        except CredentialError as ex:
            c, row["credential"] = None, str(ex)
        if a.get("check") and c:
            try:
                u = Client(inst, c).get("/api/user/current") or {}
                row["signed_in_as"] = u.get("first_name") or u.get("common_name") or "?"
            except MetabaseError as ex:
                row["check"] = str(ex)
        out.append(row)
    if not out:
        raise ConfigError("No Metabase is configured on this machine. The person creates "
                          "~/.config/metabase-mcp/config.toml (see the README) or sets METABASE_URL.")
    return out


def list_databases(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    j = cl.get("/api/database")
    items = j.get("data", []) if isinstance(j, dict) else (j or [])
    return [{"id": d.get("id"), "name": d.get("name"), "engine": d.get("engine"),
             "description": _short(d.get("description"), 200)} for d in items]


def list_tables(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    db_id = _int(a, "database_id")
    j = cl.get(f"/api/database/{db_id}", {"include": "tables"}) or {}
    want = (a.get("schema") or "").lower()
    rows = []
    for t in j.get("tables") or []:
        if want and (t.get("schema") or "").lower() != want:
            continue
        rel = [x for x in (t.get("schema"), t.get("name")) if x]
        rows.append({"id": t.get("id"), "schema": t.get("schema"), "name": t.get("name"),
                     "description": _short(t.get("description"), 200),
                     "queryable": relation_allowed(rel, inst.allowed_relations)})
    rows.sort(key=lambda r: (r["schema"] or "", r["name"] or ""))
    res = {"database_id": db_id, "database": j.get("name"), "engine": j.get("engine"),
           "tables": rows[:500], "table_count": len(rows)}
    if len(rows) > 500:
        res["note"] = "showing 500; pass schema to narrow it"
    return res


def describe_table(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    t = cl.get(f"/api/table/{_int(a, 'table_id')}/query_metadata") or {}
    rel = [x for x in (t.get("schema"), t.get("name")) if x]
    fields = []
    for f in t.get("fields") or []:
        row = {"name": f.get("name"), "type": f.get("database_type") or f.get("base_type"),
               "semantic_type": f.get("semantic_type"), "description": _short(f.get("description"), 200)}
        if f.get("fk_target_field_id"):
            row["fk_target_field_id"] = f["fk_target_field_id"]
        if sensitive(f.get("name") or "", inst.redact) or sensitive(f.get("display_name") or "", inst.redact):
            row["redacted"] = True
        fields.append(row)
    return {"id": t.get("id"), "database_id": t.get("db_id"), "schema": t.get("schema"), "name": t.get("name"),
            "description": _short(t.get("description"), 500),
            "queryable": relation_allowed(rel, inst.allowed_relations), "fields": fields}


def search(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    q = (a.get("query") or "").strip()
    if not q:
        raise ValueError("query is required")
    params = {"q": q}
    if a.get("models"):
        params["models"] = list(a["models"])
    j = cl.get("/api/search", params) or {}
    items = j.get("data", []) if isinstance(j, dict) else j
    limit = max(1, min(int(a.get("limit") or 20), 100))
    out = []
    for it in items[:limit]:
        row = {"model": it.get("model"), "id": it.get("id"), "name": it.get("name"),
               "description": _short(it.get("description"), 200)}
        coll = it.get("collection") or {}
        if coll.get("name"):
            row["collection"] = coll["name"]
        for k in ("database_id", "table_id", "table_schema", "table_name", "dashboard_id"):
            if it.get(k) is not None:
                row[k] = it[k]
        out.append(row)
    return {"results": out, "total": len(items)}


def get_question(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    card = cl.get(f"/api/card/{_int(a, 'card_id')}") or {}
    dq = card.get("dataset_query") or {}
    res = {"id": card.get("id"), "name": card.get("name"), "description": _short(card.get("description"), 500),
           "type": card.get("type"), "display": card.get("display"),
           "database_id": card.get("database_id") or dq.get("database"),
           "collection": (card.get("collection") or {}).get("name"),
           "parameters": [{"name": p.get("name"), "slug": p.get("slug"), "type": p.get("type")}
                          for p in card.get("parameters") or []]}
    res.update(_card_check(inst, cl, card))
    return res


def run_question(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    card_id = _int(a, "card_id")
    card = cl.get(f"/api/card/{card_id}") or {}
    chk = _card_check(inst, cl, card)
    if not chk["can_run"]:
        raise SqlRefused(f"saved question {card_id} cannot run here: {chk['reason']}")
    res = _rows(inst, cl.post(f"/api/card/{card_id}/query", {"parameters": []}), _cap(inst, a))
    return {"card_id": card_id, "name": card.get("name"), **res}


def get_dashboard(cfg: Config, a: dict):
    inst, cl = _client(cfg, a)
    d = cl.get(f"/api/dashboard/{_int(a, 'dashboard_id')}") or {}
    cards = []
    for dc in d.get("dashcards") or d.get("ordered_cards") or []:
        c = dc.get("card") or {}
        if not dc.get("card_id") or not c.get("name"):
            continue                              # text and heading cards
        cards.append({"card_id": dc["card_id"], "name": c.get("name"), "display": c.get("display"),
                      "description": _short(c.get("description"), 200)})
    return {"id": d.get("id"), "name": d.get("name"), "description": _short(d.get("description"), 500),
            "collection": (d.get("collection") or {}).get("name"),
            "filters": [{"name": p.get("name"), "slug": p.get("slug"), "type": p.get("type")}
                        for p in d.get("parameters") or []],
            "questions": cards}


def run_query(cfg: Config, a: dict):
    inst = cfg.get(a.get("instance"))
    db_id = _int(a, "database_id")
    checked = check_sql(a.get("sql") or "", inst.allowed_relations, inst.redact)
    inst, cl = _client(cfg, a)
    cap = _cap(inst, a)
    resp = cl.post("/api/dataset", {"database": db_id, "type": "native", "native": {"query": checked["sql"]},
                                    "constraints": {"max-results": cap + 1, "max-results-bare-rows": cap + 1}})
    return {"database_id": db_id, "relations": checked["relations"], **_rows(inst, resp, cap)}


def check_query(cfg: Config, a: dict):
    inst = cfg.get(a.get("instance"))
    try:
        c = check_sql(a.get("sql") or "", inst.allowed_relations, inst.redact)
        return {"accepted": True, "relations": c["relations"]}
    except SqlRefused as ex:
        return {"accepted": False, "reason": str(ex)}


HANDLERS = {"list_instances": list_instances, "list_databases": list_databases, "list_tables": list_tables,
            "describe_table": describe_table, "search": search, "get_question": get_question,
            "run_question": run_question, "get_dashboard": get_dashboard, "run_query": run_query,
            "check_query": check_query}


def call(cfg: Config, name: str, args: dict) -> tuple[object, bool]:
    """(result, is_error). Expected failures become a readable error result, not an exception."""
    fn = HANDLERS.get(name)
    if not fn:
        return {"error": f"unknown tool {name!r}"}, True
    try:
        return fn(cfg, args or {}), False
    except SqlRefused as ex:
        return {"error": f"refused: {ex}"}, True
    except (ConfigError, CredentialError, MetabaseError, ValueError) as ex:
        return {"error": str(ex)}, True
