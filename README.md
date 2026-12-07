# metabase-mcp

A local, **read-only** [Metabase](https://www.metabase.com/) MCP server, so Claude (Claude Code, Claude
Desktop, or any MCP client) can explore your Metabase and answer questions from it, without being able to
change anything or pull personal data into the chat.

- **No dependencies.** Python 3.11+ standard library only. Nothing to `pip install`.
- **Runs on your machine.** It reaches Metabases on your VPN or private network, using your own credential.
- **Several instances.** For example production BI and staging, each with its own rules.
- **Guarded.** Every SQL query is checked before it leaves your machine (see [Safety](#safety)).

## Tools

| Tool | What it does |
| --- | --- |
| `list_instances` | Configured Metabases, their rules, and whether a credential is stored (`check` signs in) |
| `list_databases` | Databases connected to an instance |
| `list_tables` | Tables in a database, each marked `queryable` or not under the allow-list |
| `describe_table` | Columns, types, semantic types, foreign keys, and which columns are redacted |
| `search` | Saved questions, models, metrics, dashboards, tables and collections |
| `get_question` | A saved question's SQL (or tables) and whether it may run here |
| `run_question` | Run a saved question, after checking the SQL it runs |
| `get_dashboard` | A dashboard's filters and the questions on it |
| `run_query` | Run one read-only `SELECT` |
| `check_query` | Dry run: would `run_query` accept this SQL? Sends nothing |

## Install

```bash
git clone https://github.com/Kavi-hamon/Metabase_MCP.git
cd Metabase_MCP
./install.sh                       # registers "metabase" with Claude Code (user scope)
```

`install.sh` runs `claude mcp add --scope user metabase -- <repo>/bin/metabase-mcp` and copies
`config.example.toml` to `~/.config/metabase-mcp/config.toml` if you don't have one yet.

Other ways to run it:

```bash
# As an installed command (pipx or uv)
pipx install git+https://github.com/Kavi-hamon/Metabase_MCP.git
claude mcp add --scope user metabase -- metabase-mcp
```

For Claude Desktop or another MCP client, add this to its MCP server config:

```json
{
  "mcpServers": {
    "metabase": { "command": "/path/to/metabase_mcp/bin/metabase-mcp" }
  }
}
```

## Configure

Edit `~/.config/metabase-mcp/config.toml` (or point `METABASE_MCP_CONFIG` at another file). See
[`config.example.toml`](config.example.toml) for every option.

```toml
[defaults]
max_rows = 200

[instances.analytics]
url = "https://metabase.example.com"
allowed_relations = ["information_schema.*", "pg_catalog.*", "public.orders", "reporting.*"]
```

For a single Metabase you can skip the file. Set `METABASE_URL`, and the server starts with one instance
named `default`.

### Sign in

Run this **in your own terminal**, never through Claude:

```bash
metabase-mcp login analytics       # or: bin/metabase-mcp login analytics
```

You can use either of these credentials:

- **API key (recommended).** It doesn't expire, and it works when Metabase uses SSO. A Metabase admin
  creates one under *Admin → Settings → Authentication → API keys* and puts it in a group with the
  permissions you want Claude to have.
- **Username and password.** These start a Metabase session that lasts 14 days by default. The password is
  only sent to Metabase and is never stored.

The credential is saved to `~/.config/metabase-mcp/credentials/<instance>.json` with mode `600`, and the
server won't use it if other users can read the file. If you don't want a file, set
`METABASE_<INSTANCE>_API_KEY` in the environment the server starts in. The server never returns a
credential to Claude.

```bash
metabase-mcp status --check        # what's configured, and does each credential work?
metabase-mcp query analytics 1 "SELECT count(*) FROM public.orders"
metabase-mcp check-sql "DELETE FROM orders"
metabase-mcp logout analytics
```

## Safety

Claude sees what the tools return, so the server limits what that can be. These checks run on every
query:

1. **One read-only statement.** It must start with `SELECT` or `WITH`. A second statement is refused, and
   so is anything that writes or locks from inside a SELECT: data-modifying CTEs, `SELECT INTO`,
   `FOR UPDATE`/`FOR SHARE`, `COPY`, DDL, `GRANT`.
2. **No dangerous functions.** That covers sleeping, reading or writing files, signalling other sessions,
   changing settings, and reaching other databases. Examples: `pg_sleep`, `pg_read_file`, `lo_*`,
   `dblink`, `set_config`, `load_file`, `benchmark`, `file_read`, `csvread`, `xp_cmdshell`.
3. **Table allow-list.** Every table after `FROM` or `JOIN`, including in subqueries, must match
   `allowed_relations`. By default only the database catalog is allowed: table and column names, no data.
   Catalog tables that hold credentials or other sessions' queries (`pg_authid`, `pg_stat_activity`…)
   are refused even with `"*"`.
4. **Personal data and secrets.** A column whose name looks like a password, token, email, phone number,
   person's name, national ID, bank or card number, birth date, address or location comes back as
   `[redacted]`. It also can't appear in SQL, so `SELECT email AS x` doesn't slip through. You can tune
   the list with `redact_columns`.
5. **Saved questions follow the same rules.** A GUI question, metric or model is first compiled to SQL
   by Metabase (`/api/dataset/native`), and that SQL is checked. This catches implicit joins and nested
   questions. Native questions are checked as written; one that uses snippets or `{{#card}}` references
   can't be checked, so it's refused.
6. **Limits.** Results are capped at `max_rows` (hard limit 2000) and long cells are cut to 500
   characters.

**This is a seatbelt, not the security boundary.** The real boundary is the Metabase account the
credential belongs to. Give Claude an API key in a group that can only see what it should, behind a
read-only database user where you can. Also keep in mind:

- The SQL check is written for PostgreSQL syntax and works on MySQL, SQLite and H2 too. SQL it can't
  read is refused, never passed through.
- Redaction goes by column name. A column named `notes` that holds emails isn't caught. Neither is a
  value that a GUI question derives from a sensitive column and gives a new name; use the allow-list for
  tables like that.
- Joins in Metabase's compiled SQL often select every column of the joined table, so a GUI question that
  joins a table with personal data is refused, even when it only shows a harmless column.

## Development

```bash
python3 -m unittest discover -s tests -t .      # unit tests, against a fake Metabase
python3 tests/e2e_docker.py                     # against a real Metabase in Docker (a few minutes)
```

The end-to-end test starts `metabase/metabase` on `127.0.0.1`. It creates a throwaway admin and API key
with random secrets and runs the tools against Metabase's bundled Sample Database. Then it removes the
container.

## License

MIT
