"""metabase-mcp command line.

    metabase-mcp                      run the MCP server on stdio (what Claude starts)
    metabase-mcp login <instance>     store an API key, or sign in with a password, for one instance
    metabase-mcp logout <instance>    delete the stored credential
    metabase-mcp status [--check]     show instances, rules and credentials (--check signs in)
    metabase-mcp query <instance> <database_id> "<sql>"   run a query the same way Claude would
    metabase-mcp check-sql "<sql>" [--instance NAME]      would this query be accepted?
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from . import __version__, creds, server, tools
from .client import Client, MetabaseError, login_with_password
from .config import ConfigError, config_path, load
from .creds import CredentialError


def _print(obj):
    print(json.dumps(obj, indent=2, default=str))


def _login(args) -> int:
    inst = load().get(args.instance)
    if args.api_key_stdin or args.password_stdin:
        secret = sys.stdin.readline().strip()
        if not secret:
            raise CredentialError("nothing was read from stdin")
    elif not sys.stdin.isatty():
        raise CredentialError("login asks for a secret, so run it in your own terminal "
                              "(or pipe it with --api-key-stdin / --password-stdin).")
    else:
        secret = None
    if args.password_stdin or args.username:
        kind = "session"
    elif args.api_key_stdin:
        kind = "api_key"
    else:
        print(f"Signing in to {inst.name}: {inst.url}")
        choice = input("Use an API key [k] or a username and password [p]? (k/p) ").strip().lower()
        kind = "session" if choice.startswith("p") else "api_key"
    if kind == "api_key":
        value = secret or getpass.getpass("Metabase API key (hidden): ").strip()
    else:
        user = args.username or input("Metabase username (email): ").strip()
        pw = secret or getpass.getpass("Password (hidden, never stored): ")
        value = login_with_password(inst.url, user, pw, inst.timeout)
        del pw
    if not value:
        raise CredentialError("no credential given")
    cred = creds.Cred(kind, value, "login")
    who = Client(inst, cred).get("/api/user/current") or {}
    path = creds.save(inst.name, kind, value)
    print(f"Signed in to {inst.name} as {who.get('first_name') or who.get('common_name') or '?'} "
          f"with {cred.label}; saved to {path} (mode 600).")
    if kind == "session":
        print("Sessions expire (14 days by default). An API key does not; ask a Metabase admin for one.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="metabase-mcp", description="A local, read-only Metabase MCP server.")
    p.add_argument("--version", action="version", version=f"metabase-mcp {__version__}")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the MCP server on stdio (the default)")
    lp = sub.add_parser("login", help="store a credential for an instance")
    lp.add_argument("instance", nargs="?")
    lp.add_argument("--api-key-stdin", action="store_true", help="read an API key from stdin")
    lp.add_argument("--username", help="sign in with this username (asks for the password)")
    lp.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    op = sub.add_parser("logout", help="delete an instance's stored credential")
    op.add_argument("instance", nargs="?")
    sp = sub.add_parser("status", help="show instances and credentials")
    sp.add_argument("--check", action="store_true", help="also sign in to each instance")
    qp = sub.add_parser("query", help="run one query the way Claude would")
    qp.add_argument("instance")
    qp.add_argument("database_id", type=int)
    qp.add_argument("sql")
    qp.add_argument("--max-rows", type=int)
    cp = sub.add_parser("check-sql", help="would this SQL be accepted?")
    cp.add_argument("sql")
    cp.add_argument("--instance")
    args = p.parse_args(argv)

    if args.cmd in (None, "serve"):
        return server.serve()
    try:
        if args.cmd == "login":
            return _login(args)
        if args.cmd == "logout":
            name = load().get(args.instance).name
            print(f"Removed the stored credential for {name}." if creds.remove(name)
                  else f"No stored credential for {name}.")
            return 0
        if args.cmd == "status":
            print(f"config: {config_path()}" + ("" if config_path().exists() else " (not found)"))
            res, err = tools.call(load(), "list_instances", {"check": args.check})
        elif args.cmd == "query":
            res, err = tools.call(load(), "run_query", {"instance": args.instance, "database_id": args.database_id,
                                                        "sql": args.sql, "max_rows": args.max_rows})
        else:
            res, err = tools.call(load(), "check_query", {"instance": args.instance, "sql": args.sql})
            err = err or not res.get("accepted")
        _print(res)
        return 1 if err else 0
    except (ConfigError, CredentialError, MetabaseError) as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
