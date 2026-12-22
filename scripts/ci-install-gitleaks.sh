#!/bin/sh
# Installs the pinned gitleaks for CI, verified against
# scripts/gitleaks.sha256 (no third-party action, and nothing downloaded runs
# before its hash is checked).
#
#   sh scripts/ci-install-gitleaks.sh <install-dir>
#
# Downloads the Linux x64 archive of the pinned version from the
# gitleaks/gitleaks GitHub release over https only, checks its SHA-256,
# extracts the binary, checks the binary's SHA-256, and installs it as
# <install-dir>/gitleaks. On GitHub Actions it also adds <install-dir> to
# GITHUB_PATH. Any mismatch or missing tool is fatal.
set -eu

fail() {
  printf 'ci-install-gitleaks: %s\n' "$1" >&2
  exit 1
}

main() {
  [ "$#" -eq 1 ] || fail "usage: ci-install-gitleaks.sh <install-dir>"
  dest=$1
  case $dest in /*) ;; *) dest=$(pwd)/$dest ;; esac
  pins=$(dirname "$0")/gitleaks.sha256
  [ -f "$pins" ] || fail "missing $pins"
  [ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || fail "only Linux x64 is pinned"

  version=$(sed -n 's/^# version: \([0-9][0-9.]*\)$/\1/p' "$pins")
  [ -n "$version" ] || fail "no version in $pins"
  want_archive=$(awk '$2 == "gitleaks_linux_x64.tar.gz" { print $1 }' "$pins")
  want_bin=$(awk '$2 == "gitleaks_linux_x64/gitleaks" { print $1 }' "$pins")
  [ "${#want_archive}" -eq 64 ] && [ "${#want_bin}" -eq 64 ] || fail "no pinned hashes in $pins"

  hash() { sha256sum "$1" | cut -d' ' -f1; }

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --output "$work/gitleaks.tar.gz" \
    "https://github.com/gitleaks/gitleaks/releases/download/v$version/gitleaks_${version}_linux_x64.tar.gz"
  got=$(hash "$work/gitleaks.tar.gz")
  [ "$got" = "$want_archive" ] || fail "the archive's SHA-256 $got does not match the pinned $want_archive"
  tar -xzf "$work/gitleaks.tar.gz" -C "$work" gitleaks
  got=$(hash "$work/gitleaks")
  [ "$got" = "$want_bin" ] || fail "the binary's SHA-256 $got does not match the pinned $want_bin"

  mkdir -p "$dest"
  mv "$work/gitleaks" "$dest/gitleaks"
  chmod 755 "$dest/gitleaks"
  [ "$("$dest/gitleaks" version)" = "$version" ] || fail "the installed gitleaks does not report $version"
  if [ -n "${GITHUB_PATH:-}" ]; then printf '%s\n' "$dest" >>"$GITHUB_PATH"; fi
  printf 'ci-install-gitleaks: gitleaks %s verified and installed in %s\n' "$version" "$dest"
}

{ main "$@"; }
