#!/bin/sh
# Smoke test for one release binary, on the platform it was built for.
#
#   sh scripts/release-smoke.sh dist/release/secrets-linux-x64 0.1.0
#
# Needs no 1Password account: the default configuration (the local store
# only) is used, so nothing here runs `op`. The per-user lock and the local
# store live in a private runtime directory inside the scratch directory,
# never the machine's own `/run/user/<uid>`.
# Checks, in a scratch working directory:
#   1. `--version` prints "secrets v<version>".
#   2. An MCP initialize handshake and tools/list over stdio: stdout carries
#      only JSON-RPC lines, and the expected tools are listed.
#   3. The binary ignores `.env` and `bunfig.toml` in its working directory
#      (built with --no-compile-autoload-dotenv/--no-compile-autoload-bunfig):
#      a `.env` must not change the stores or the vault (the start-up log
#      shows the default: the local store only, no vault), a bunfig `preload`
#      must not run.
#   4. The command line: `secrets list` lists the (empty) local store, and
#      `secrets add` refuses to read a value from a pipe (exit 64).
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
  mkdir -m 700 runtime
  XDG_RUNTIME_DIR=$work/runtime
  export XDG_RUNTIME_DIR

  got=$("$bin" --version)
  [ "$got" = "secrets v$version" ] || fail "--version printed '$got'"
  echo "ok: --version -> $got"

  # The trap files: both would be honoured by a default `bun build --compile`.
  printf 'SECRETS_PROVIDERS=onepassword\nSECRETS_VAULT=FromDotEnv\n' >.env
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
  if grep -q -e FromDotEnv -e 'vault:' -e onepassword stderr.txt; then fail ".env changed the stores or the vault"; fi
  grep -q 'providers: "local"' stderr.txt && grep -q 'defaultProvider: "local"' stderr.txt ||
    fail "startup log does not show the default stores (stderr: $(cat stderr.txt))"
  echo "ok: .env and bunfig.toml in the working directory are ignored"

  got=$("$bin" list </dev/null 2>list-stderr.txt) || fail "secrets list exited with $? (stderr: $(cat list-stderr.txt))"
  [ "$got" = "$(printf 'Stores: local store\nNo secrets.')" ] || fail "secrets list printed '$got'"
  [ -d runtime/secrets/store ] || fail "secrets list did not open the local store in XDG_RUNTIME_DIR"
  status=0
  printf 'not-a-secret\n' | "$bin" add SMOKE >add-stdout.txt 2>add-stderr.txt || status=$?
  [ "$status" -eq 64 ] || fail "secrets add on a pipe exited with $status, not 64"
  [ ! -s add-stdout.txt ] || fail "secrets add on a pipe printed to stdout"
  if grep -q not-a-secret add-stdout.txt add-stderr.txt; then fail "secrets add printed the piped value"; fi
  echo "ok: secrets list and the terminal check of secrets add"
}

main "$@"
