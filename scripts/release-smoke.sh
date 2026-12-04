#!/bin/sh
# Smoke test for one release binary, on the platform it was built for.
#
#   sh scripts/release-smoke.sh dist/release/secrets-linux-x64 0.1.0
#
# Needs no 1Password account: nothing here makes the server call `op`.
# Checks, in a scratch working directory:
#   1. `--version` prints "secrets v<version>".
#   2. An MCP initialize handshake and tools/list over stdio: stdout carries
#      only JSON-RPC lines, and the expected tools are listed.
#   3. The binary ignores `.env` and `bunfig.toml` in its working directory
#      (built with --no-compile-autoload-dotenv/--no-compile-autoload-bunfig):
#      a `.env` must not change the vault, a bunfig `preload` must not run.
set -eu

fail() {
  printf 'release-smoke: FAIL: %s\n' "$1" >&2
  exit 1
}

main() {
  [ "$#" -eq 2 ] || fail "usage: release-smoke.sh <binary> <version>"
  case $1 in /*) bin=$1 ;; *) bin=$(pwd)/$1 ;; esac
  version=$2
  [ -x "$bin" ] || fail "$bin is not executable"

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cd "$work"

  got=$("$bin" --version)
  [ "$got" = "secrets v$version" ] || fail "--version printed '$got'"
  echo "ok: --version -> $got"

  # The trap files: both would be honoured by a default `bun build --compile`.
  printf 'SECRETS_VAULT=FromDotEnv\n' >.env
  printf 'preload = ["./preload.ts"]\n' >bunfig.toml
  printf 'require("fs").writeFileSync("preload-ran", "")\n' >preload.ts

  # Keep stdin open long enough for the replies; the server exits when it closes.
  {
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"release-smoke","version":"0"}}}'
    printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    sleep 3
  } | "$bin" mcp >stdout.txt 2>stderr.txt || fail "secrets mcp exited with $? (stderr: $(cat stderr.txt))"

  while IFS= read -r line; do
    case $line in
      '{"jsonrpc":"2.0"'*'}' | '{'*'"jsonrpc":"2.0"'*'}') ;;
      *) fail "non-JSON-RPC line on stdout: $line" ;;
    esac
  done <stdout.txt
  grep -q '"id":1' stdout.txt && grep -q '"serverInfo"' stdout.txt || fail "no initialize result"
  for tool in secrets_list run secret_request; do
    grep -q "\"name\":\"$tool\"" stdout.txt || fail "tools/list lacks $tool"
  done
  echo "ok: MCP initialize and tools/list ($(grep -o '"name":"[a-z_]*"' stdout.txt | tr '\n' ' '))"

  [ ! -e preload-ran ] || fail "bunfig.toml preload ran inside the server"
  if grep -q FromDotEnv stderr.txt; then fail ".env changed the vault"; fi
  grep -q 'vault: "Agents"' stderr.txt || fail "startup log does not show the default vault (stderr: $(cat stderr.txt))"
  echo "ok: .env and bunfig.toml in the working directory are ignored"
}

main "$@"
