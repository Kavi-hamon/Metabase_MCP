#!/usr/bin/env bash
# Register metabase-mcp with Claude Code, running from this checkout.
#   ./install.sh                 user scope, server name "metabase"
#   ./install.sh --scope project --name metabase-staging
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
scope=user
name=metabase
while [ $# -gt 0 ]; do
  case "$1" in
    --scope) scope="$2"; shift 2 ;;
    --name) name="$2"; shift 2 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

python3 - <<'EOF' || { echo "metabase-mcp needs Python 3.11 or newer." >&2; exit 1; }
import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)
EOF
chmod +x "$here/bin/metabase-mcp"

if ! command -v claude >/dev/null; then
  echo "Claude Code (claude) is not on PATH. Add this server to your MCP client by hand:"
  echo "  command: $here/bin/metabase-mcp"
  exit 1
fi

if claude mcp get "$name" >/dev/null 2>&1; then
  echo "An MCP server named '$name' is already registered; leaving it as it is."
  echo "Remove it first with: claude mcp remove $name --scope $scope"
else
  claude mcp add --scope "$scope" "$name" -- "$here/bin/metabase-mcp"
  echo "Registered '$name' ($scope scope). Restart Claude Code to load it."
fi

cfg="${METABASE_MCP_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/metabase-mcp/config.toml}"
if [ ! -f "$cfg" ]; then
  mkdir -p "$(dirname "$cfg")"
  cp "$here/config.example.toml" "$cfg"
  echo "Wrote an example config to $cfg: edit the instances and allowed_relations."
fi
echo "Next: $here/bin/metabase-mcp login <instance>   (in your own terminal)"
