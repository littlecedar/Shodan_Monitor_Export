#!/usr/bin/env bash
# Run the Shodan Monitor export from this directory.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ENV_FILE="${SHODAN_ENV_FILE:-$SCRIPT_DIR/api/shodan.env}"
VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python"
OUTPUT_DIR="${SHODAN_OUTPUT_DIR:-$SCRIPT_DIR}"
IMPORTER="$SCRIPT_DIR/shodan_import.py"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Missing API key file: $ENV_FILE" >&2
  exit 1
fi

if [[ ! -f "$IMPORTER" ]]; then
  echo "Missing importer: $IMPORTER" >&2
  exit 1
fi

if [[ ! -x "$VENV_PYTHON" ]]; then
  echo "Missing venv python: $VENV_PYTHON" >&2
  echo "Create it with: python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt" >&2
  exit 1
fi

perm="$(stat -c '%a' "$ENV_FILE" 2>/dev/null || stat -f '%OLp' "$ENV_FILE")"
case "$perm" in
  600|400) ;;
  *)
    echo "Warning: $ENV_FILE is mode $perm; expected 600." >&2
    ;;
esac

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

SHODAN_API_KEY="${SHODAN_API_KEY//$'\r'/}"
SHODAN_API_KEY="${SHODAN_API_KEY#"${SHODAN_API_KEY%%[![:space:]]*}"}"
SHODAN_API_KEY="${SHODAN_API_KEY%"${SHODAN_API_KEY##*[![:space:]]}"}"
SHODAN_API_KEY="${SHODAN_API_KEY#\"}"
SHODAN_API_KEY="${SHODAN_API_KEY%\"}"
SHODAN_API_KEY="${SHODAN_API_KEY#\'}"
SHODAN_API_KEY="${SHODAN_API_KEY%\'}"
export SHODAN_API_KEY

if [[ -z "${SHODAN_API_KEY:-}" ]]; then
  echo "SHODAN_API_KEY is empty after loading $ENV_FILE" >&2
  exit 1
fi

exec "$VENV_PYTHON" "$IMPORTER" --output-dir "$OUTPUT_DIR" "$@"
