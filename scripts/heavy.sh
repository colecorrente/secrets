#!/bin/sh
# Runs one heavy command (a build, a test project, a render) at a time on
# this machine, whichever checkout or repository it is started from:
#
#   sh scripts/heavy.sh bun run test:e2e
#
# It waits for its turn on one lock file in the user's cache folder
# (HEAVY_LOCK names another), so sessions that work side by side queue
# instead of sharing the cores and running each other into time limits. On
# Linux, with its turn, it then waits up to 15 minutes for 1800 MB of free
# memory (HEAVY_MIN_MB), and makes the command the first thing the kernel ends
# when memory runs out all the same, before the session or the editor that
# started it. A heavy command inside another one runs at once: the turn is
# already held. The exit code is the command's. Without flock (macOS has
# none) it only runs the command.
#
# Other repositories may hold the same script and so share the lock.
set -eu

[ "${1:-}" != -- ] || shift
if [ $# -eq 0 ]; then
  echo "heavy: usage: sh scripts/heavy.sh <command> [args...]" >&2
  exit 64
fi

if [ "${HEAVY_LOCK_HELD:-}" = 1 ] || ! command -v flock >/dev/null 2>&1; then
  exec "$@"
fi

lock=${HEAVY_LOCK:-${XDG_CACHE_HOME:-$HOME/.cache}/heavy.lock}
mkdir -p "$(dirname "$lock")"
HEAVY_LOCK_HELD=1
export HEAVY_LOCK_HELD

if command -v choom >/dev/null 2>&1; then
  set -- choom -n 900 -- "$@"
fi
if ! flock -n "$lock" true; then
  echo "heavy: waiting for another heavy command to end" >&2
fi
if [ -r /proc/meminfo ]; then
  # shellcheck disable=SC2016 # expanded by the inner shell
  set -- sh -c '
    n=0
    while [ "$(awk "/^MemAvailable:/ { print int(\$2 / 1024) }" /proc/meminfo)" -lt "$1" ]; do
      if [ "$n" -eq 0 ]; then echo "heavy: waiting for $1 MB of free memory" >&2; fi
      if [ "$n" -ge 90 ]; then echo "heavy: starting without it" >&2; break; fi
      n=$((n + 1))
      sleep 10
    done
    shift
    exec "$@"' heavy "${HEAVY_MIN_MB:-1800}" "$@"
fi
# -o: the command does not inherit the lock, so a process it leaves behind
# does not hold up everyone after it.
exec flock -o "$lock" "$@"
