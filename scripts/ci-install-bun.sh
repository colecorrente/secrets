#!/bin/sh
# Installs the pinned Bun for CI, verified against scripts/bun-runtimes.sha256
# (replaces oven-sh/setup-bun, which downloads Bun without checking a hash).
#
#   sh scripts/ci-install-bun.sh <install-dir>
#
# Downloads bun-<os>-<arch>.zip of the pinned version from the oven-sh/bun
# GitHub release over https only, checks the zip's SHA-256, unzips it, checks
# the binary's SHA-256, and installs it as <install-dir>/bun (plus a `bunx`
# link). On GitHub Actions it also adds <install-dir> to GITHUB_PATH.
# Any mismatch or missing tool is fatal.
set -eu

fail() {
  printf 'ci-install-bun: %s\n' "$1" >&2
  exit 1
}

main() {
  [ "$#" -eq 1 ] || fail "usage: ci-install-bun.sh <install-dir>"
  dest=$1
  case $dest in /*) ;; *) dest=$(pwd)/$dest ;; esac
  pins=$(dirname "$0")/bun-runtimes.sha256
  [ -f "$pins" ] || fail "missing $pins"

  version=$(sed -n 's/^# version: \([0-9][0-9.]*\)$/\1/p' "$pins")
  [ -n "$version" ] || fail "no version in $pins"

  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "unsupported OS" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=x64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail "unsupported CPU" ;;
  esac
  asset="bun-$os-$arch"

  want_zip=$(awk -v f="$asset.zip" '$2 == f { print $1 }' "$pins")
  want_bin=$(awk -v f="$asset/bun" '$2 == f { print $1 }' "$pins")
  [ "${#want_zip}" -eq 64 ] && [ "${#want_bin}" -eq 64 ] || fail "no pinned hashes for $asset"

  if command -v sha256sum >/dev/null 2>&1; then
    hash() { sha256sum "$1" | cut -d' ' -f1; }
  else
    hash() { shasum -a 256 "$1" | cut -d' ' -f1; }
  fi

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --output "$work/$asset.zip" \
    "https://github.com/oven-sh/bun/releases/download/bun-v$version/$asset.zip"
  got=$(hash "$work/$asset.zip")
  [ "$got" = "$want_zip" ] || fail "$asset.zip: SHA-256 $got does not match the pinned $want_zip"
  (cd "$work" && unzip -q "$asset.zip" "$asset/bun")
  got=$(hash "$work/$asset/bun")
  [ "$got" = "$want_bin" ] || fail "$asset/bun: SHA-256 $got does not match the pinned $want_bin"

  mkdir -p "$dest"
  mv "$work/$asset/bun" "$dest/bun"
  chmod 755 "$dest/bun"
  ln -sf bun "$dest/bunx"
  [ "$("$dest/bun" --version)" = "$version" ] || fail "installed bun does not report $version"
  if [ -n "${GITHUB_PATH:-}" ]; then printf '%s\n' "$dest" >>"$GITHUB_PATH"; fi
  printf 'ci-install-bun: Bun %s (%s) verified and installed in %s\n' "$version" "$asset" "$dest"
}

{ main "$@"; }
