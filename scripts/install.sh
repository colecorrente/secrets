#!/bin/sh
# Installer for `secrets`, an MCP server that lets AI agents use
# password-manager credentials without seeing them.
#
#   curl -fsSL <URL of this file> | sh
#   curl -fsSL <URL of this file> | sh -s -- v0.0.1     # a pinned version
#
# What it does, and nothing else:
#   1. Picks the release asset for this machine: secrets-<linux|darwin>-<x64|arm64>.
#   2. Downloads it and SHA256SUMS from the GitHub release (latest, or the
#      version given as the first argument or in SECRETS_VERSION) into a
#      temporary directory.
#   3. Checks the asset's SHA-256 against SHA256SUMS and refuses on any
#      mismatch, or if neither `sha256sum` nor `shasum` is available.
#   4. Runs the downloaded binary with --version (it must start and report
#      the expected version), then moves it to ~/.local/bin/secrets (or
#      SECRETS_INSTALL_DIR). No sudo. An existing file there is replaced only
#      if it is itself a `secrets` binary, unless SECRETS_OVERWRITE=1.
#   5. Removes its temporary files on every exit.
#
# SHA256SUMS comes from the same release as the binary, so the check catches
# corrupted and truncated downloads; authenticity rests on HTTPS to GitHub.
# To also check who built the binary, see "Manual download" in
# docs/src/content/docs/start/getting-started.md (`gh attestation verify`).
#
# Settings (environment):
#   SECRETS_VERSION        release tag to install, e.g. v0.0.1 (default: latest)
#   SECRETS_INSTALL_DIR    where to put the binary (default: $HOME/.local/bin)
#   SECRETS_OVERWRITE=1    replace an existing file that is not a `secrets` binary
#   SECRETS_DOWNLOAD_BASE  release URL base (default below); for mirrors and
#                          tests. Must be https, or http to 127.0.0.1/localhost.
#                          The checksum is verified the same way either way.
#   SECRETS_DOWNLOAD_URL   the folder that holds the binaries and SHA256SUMS,
#                          used as it is (no release path is added); for local
#                          builds (`bun run install:local`) and mirrors. A URL
#                          under the same rules as SECRETS_DOWNLOAD_BASE, or
#                          file:// and the absolute path of a local folder,
#                          taken literally (no %-escapes; no `.`, `..` or empty
#                          parts). Only step 2 changes: the files are copied
#                          from there, and that copy goes through steps 3 to 5.
#                          A version, if given, is what the binary must report.
#                          Setting SECRETS_DOWNLOAD_BASE as well is an error.
#   TMPDIR                 where step 2 makes its temporary directory (default:
#                          /tmp). Programs must be able to run there: not a
#                          folder mounted noexec.
#
# Tools used: curl or wget (cp for file://), uname, sha256sum or shasum,
# mktemp, mkdir, chmod, mv, rm. Everything else is POSIX sh built-ins.
#
# The whole script is one function, called on the last line inside braces:
# `{ main "$@"; }`. A download cut short anywhere, including right after
# `main` (which would run it without the pinned version), is either a
# syntax error or defines nothing it runs.

set -eu

# The GitHub repository that publishes the releases.
SECRETS_REPO="colecorrente/secrets"

main() {
  say() { printf '%s\n' "$*"; }
  err() { printf 'secrets install: error: %s\n' "$*" >&2; }
  die() {
    err "$*"
    err "nothing was installed."
    exit 1
  }

  tmp=""
  stage=""
  cleanup() {
    if [ -n "$stage" ]; then rm -f "$stage"; fi
    if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP

  # ---- arguments and settings ------------------------------------------------
  version="${SECRETS_VERSION:-}"
  if [ "$#" -gt 1 ]; then die "usage: install.sh [VERSION]"; fi
  if [ "$#" -eq 1 ]; then version=$1; fi
  if [ -n "$version" ]; then
    case $version in v*) ;; *) version="v$version" ;; esac
    case $version in
      v[0-9]*.[0-9]*.[0-9]*) ;;
      *) die "version '$version' is not of the form vX.Y.Z" ;;
    esac
    case $version in
      *[!0-9A-Za-z.-]*) die "version '$version' contains unexpected characters" ;;
    esac
  fi

  if [ -z "${HOME:-}" ] && [ -z "${SECRETS_INSTALL_DIR:-}" ]; then
    die "HOME is not set; set SECRETS_INSTALL_DIR"
  fi
  dir="${SECRETS_INSTALL_DIR:-$HOME/.local/bin}"
  case $dir in
    /*) ;;
    *) die "install directory '$dir' is not an absolute path" ;;
  esac

  # Where to download from: a release (the default, or SECRETS_DOWNLOAD_BASE)
  # or one folder (SECRETS_DOWNLOAD_URL). With both, either choice could be the
  # wrong one.
  if [ -n "${SECRETS_DOWNLOAD_URL:-}" ]; then
    if [ -n "${SECRETS_DOWNLOAD_BASE:-}" ]; then
      die "set SECRETS_DOWNLOAD_URL or SECRETS_DOWNLOAD_BASE, not both"
    fi
    setting=SECRETS_DOWNLOAD_URL
    allowed="an https URL, or http to 127.0.0.1/localhost, or file:// and an absolute path"
    base=$SECRETS_DOWNLOAD_URL
  else
    setting=SECRETS_DOWNLOAD_BASE
    allowed="an https URL, or http to 127.0.0.1/localhost"
    base="${SECRETS_DOWNLOAD_BASE:-https://github.com/$SECRETS_REPO/releases}"
  fi
  base=${base%/}
  bad_base() { die "$setting must be $allowed, without user info, query or fragment (got '$base')"; }
  # Does not repeat the value: it may hold control characters.
  bad_folder() { die "SECRETS_DOWNLOAD_URL with file:// must be followed by the absolute path of a folder (file:///home/you/dist), without '.', '..' or empty parts or control characters"; }
  case $setting:$base in
    SECRETS_DOWNLOAD_URL:file:*)
      # An absolute path right after file://, so there is no host in it; then
      # used literally, always quoted, and only to copy from.
      proto=file
      case $base in file:///?*) ;; *) bad_folder ;; esac
      case ${base#file://}/ in
        *[[:cntrl:]]* | *//* | */./* | */../*) bad_folder ;;
      esac
      ;;
    *)
      # Parsed strictly: scheme, then an authority with no userinfo ('@' is
      # refused anywhere) and a digits-only port, then a plain path. Only
      # [A-Za-z0-9._~/:%-] are allowed at all (no '?', '#', '@', spaces, quotes).
      case $base in
        *[!A-Za-z0-9._~/:%-]*) bad_base ;;
        https://*) proto="https" rest=${base#https://} ;;
        http://*) proto="http" rest=${base#http://} ;;
        *) bad_base ;;
      esac
      authority=${rest%%/*}
      host=${authority%%:*}
      port=""
      case $authority in *:*) port=${authority#*:} ;; esac
      case $authority in *:*:*) bad_base ;; esac
      if [ -z "$host" ]; then bad_base; fi
      case $host in *[!A-Za-z0-9.-]* | .* | -*) bad_base ;; esac
      case $authority in
        *:) bad_base ;;
      esac
      if [ -n "$port" ]; then
        case $port in *[!0-9]*) bad_base ;; esac
      fi
      if [ "$proto" = http ]; then
        case $host in 127.0.0.1 | localhost) ;; *) bad_base ;; esac
      fi
      ;;
  esac
  if [ -z "${SECRETS_DOWNLOAD_BASE:-}${SECRETS_DOWNLOAD_URL:-}" ] && [ "${SECRETS_REPO%%/*}" = OWNER ]; then
    die "this copy of install.sh has no repository set (SECRETS_REPO is a placeholder)"
  fi

  # ---- platform ----------------------------------------------------------------
  os=$(uname -s) || die "uname failed"
  arch=$(uname -m) || die "uname failed"
  case $os in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) die "unsupported operating system: $os (supported: Linux, macOS)" ;;
  esac
  case $arch in
    x86_64 | amd64) arch=x64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "unsupported CPU architecture: $arch (supported: x86_64, arm64)" ;;
  esac
  asset="secrets-$os-$arch"

  musl=""
  if [ "$os" = linux ]; then
    for loader in /lib/ld-musl-*; do
      if [ -e "$loader" ]; then musl=1; fi
    done
  fi

  # ---- tools ---------------------------------------------------------------------
  if [ "$proto" = file ]; then
    fetcher=cp
  elif command -v curl >/dev/null 2>&1; then
    fetcher=curl
  elif command -v wget >/dev/null 2>&1; then
    fetcher=wget
    gnu_wget=""
    if wget --version >/dev/null 2>&1; then gnu_wget=1; fi
  else
    die "neither curl nor wget is installed"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    hasher=sha256sum
  elif command -v shasum >/dev/null 2>&1; then
    hasher=shasum
  else
    die "neither sha256sum nor shasum is installed: cannot verify the download, refusing to install"
  fi

  # fetch URL FILE: fails on any HTTP error, network error or empty body, and
  # for file:// on anything but a regular file (a pipe would hang).
  fetch() {
    if [ "$fetcher" = cp ]; then
      [ -f "${1#file://}" ] || return 1
      cp "${1#file://}" "$2" || return 1
    elif [ "$fetcher" = curl ]; then
      curl --fail --silent --show-error --location \
        --proto "=$proto" --proto-redir "=$proto" \
        --connect-timeout 20 --output "$2" "$1" || return 1
    else
      # wget cannot be restricted to https across redirects; curl is preferred.
      # GNU wget retries 20 times by default; BusyBox wget has no --tries.
      if [ -n "$gnu_wget" ]; then
        wget -q --tries=2 --timeout=30 -O "$2" "$1" || return 1
      else
        wget -q -O "$2" "$1" || return 1
      fi
    fi
    [ -s "$2" ] || return 1
  }

  # sha256 FILE: prints the lowercase hex digest.
  sha256() {
    if [ "$hasher" = sha256sum ]; then
      out=$(sha256sum "$1") || return 1
    else
      out=$(shasum -a 256 "$1") || return 1
    fi
    printf '%s\n' "${out%% *}"
  }

  is_sha256() {
    [ "${#1}" -eq 64 ] || return 1
    case $1 in *[!0-9a-f]*) return 1 ;; esac
  }

  # ---- download ----------------------------------------------------------------
  if [ "$setting" = SECRETS_DOWNLOAD_URL ]; then
    url=$base
    what="${version:-the build in SECRETS_DOWNLOAD_URL}"
    no_sums="is it the folder that holds the binaries and SHA256SUMS?"
    no_asset="no build for this platform in that folder?"
  elif [ -n "$version" ]; then
    url="$base/download/$version"
    what="$version"
    no_sums="is $what published?"
    no_asset="no build for this platform in $what?"
  else
    url="$base/latest/download"
    what="the latest release"
    no_sums="is $what published?"
    no_asset="no build for this platform in $what?"
  fi

  # The folder is named: without a template, macOS's mktemp ignores TMPDIR.
  # Never through `tmp`, which is deleted at the end.
  tmp_parent=${TMPDIR:-/tmp}
  tmp=$(mktemp -d "${tmp_parent%/}/secrets-install.XXXXXX") || die "mktemp failed"
  [ -d "$tmp" ] || die "mktemp did not create a directory"

  say "Installing secrets ($asset, $what)"
  say "  from $url/"
  fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS" ||
    die "could not download SHA256SUMS from $url/ ($no_sums)"
  fetch "$url/$asset" "$tmp/$asset" ||
    die "could not download $asset from $url/ ($no_asset)"

  # ---- verify ------------------------------------------------------------------
  expected=""
  matches=0
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      *"  $asset" | *" *$asset")
        expected=${line%% *}
        matches=$((matches + 1))
        ;;
    esac
  done <"$tmp/SHA256SUMS"
  [ "$matches" -eq 1 ] ||
    die "SHA256SUMS has $matches entries for $asset (expected exactly one); it may not be a checksum file"
  is_sha256 "$expected" || die "SHA256SUMS entry for $asset is not a SHA-256 digest"

  actual=$(sha256 "$tmp/$asset") || die "$hasher failed"
  is_sha256 "$actual" || die "$hasher did not print a SHA-256 digest"
  if [ "$actual" != "$expected" ]; then
    err "checksum mismatch for $asset"
    err "  expected $expected"
    err "  got      $actual"
    die "the download is corrupt, truncated, or not the published file"
  fi
  say "  sha256 $actual  ok"

  chmod 755 "$tmp/$asset" || die "chmod failed"
  reported=$("$tmp/$asset" --version 2>/dev/null) || {
    # Not the binary's fault if nothing runs there: try a script of our own.
    printf '#!/bin/sh\n' >"$tmp/probe" && chmod 755 "$tmp/probe" || die "could not write to $tmp"
    "$tmp/probe" 2>/dev/null || {
      err "programs cannot run in the temporary folder ${tmp%/*} (mounted noexec?), so the binary could not be checked."
      die "set TMPDIR to a folder where they can, for example: curl ... | TMPDIR=\"\$HOME\" sh"
    }
    if [ -n "$musl" ]; then
      die "the binary does not run here; this looks like a musl system (Alpine?), and only glibc builds are published"
    fi
    die "the downloaded binary does not run on this machine"
  }
  case $reported in
    "secrets v"*) ;;
    *) die "the downloaded binary reported '$reported' instead of a secrets version" ;;
  esac
  if [ -n "$version" ] && [ "$reported" != "secrets $version" ]; then
    die "asked for $version but the binary reports '$reported'"
  fi

  # ---- install -----------------------------------------------------------------
  dest="$dir/secrets"
  mkdir -p "$dir" || die "could not create $dir"

  previous=""
  if [ -L "$dest" ]; then
    # Never through a link, even with SECRETS_OVERWRITE=1: `mv` onto a link
    # to a directory would put the binary inside that directory instead.
    err "$dest is a symbolic link. Remove it, or set SECRETS_INSTALL_DIR to install elsewhere."
    die "refusing to replace a link at $dest"
  fi
  if [ -e "$dest" ]; then
    if [ -f "$dest" ] && [ -x "$dest" ]; then
      previous=$("$dest" --version 2>/dev/null) || previous=""
      case $previous in "secrets v"*) ;; *) previous="" ;; esac
    fi
    if [ -z "$previous" ]; then
      if [ "${SECRETS_OVERWRITE:-}" = 1 ]; then
        err "warning: replacing $dest, which is not a secrets binary (SECRETS_OVERWRITE=1)"
      else
        err "$dest already exists and is not a secrets binary (or is a link or directory)."
        err "move it away, set SECRETS_INSTALL_DIR to install elsewhere, or set SECRETS_OVERWRITE=1 to replace it."
        die "refusing to overwrite $dest"
      fi
    fi
    if [ -d "$dest" ]; then die "$dest is a directory"; fi
  fi

  # Move into the target directory under a temporary name first, so the final
  # rename is atomic and an interrupted install never leaves a partial binary.
  stage=$(mktemp "$dir/.secrets.XXXXXX") || die "could not create a file in $dir"
  mv -f "$tmp/$asset" "$stage" || die "could not move the binary into $dir"
  chmod 755 "$stage" || die "chmod failed"
  mv -f "$stage" "$dest" || die "could not install $dest"
  # Fail closed if something put a link or directory in the way meanwhile:
  # the binary must now be a regular file at $dest and nowhere else.
  if [ -e "$stage" ] || [ -L "$dest" ] || [ ! -f "$dest" ]; then
    if [ -d "$dest" ] && [ ! -L "$dest" ]; then rm -f "$dest/${stage##*/}"; fi
    if [ -L "$dest" ] && [ -d "$dest" ]; then rm -f "$dest/${stage##*/}"; fi
    die "$dest changed while installing; the binary was not installed"
  fi
  stage=""

  if [ -n "$previous" ]; then
    say "Replaced $previous with $reported at $dest"
  else
    say "Installed $reported to $dest"
  fi

  # ---- next step ---------------------------------------------------------------
  cmd="secrets"
  case ":${PATH:-}:" in
    *":$dir:"*) ;;
    *)
      cmd="$dest"
      say ""
      say "$dir is not on your PATH. Add it in your shell's startup file:"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac

  say ""
  say "Next, add the server to Claude Code (--scope user: in all your projects):"
  say "  claude mcp add --scope user secrets -- $cmd mcp"
  say ""
  say "Read what secrets protects and what it does not before relying on it:"
  say "  https://github.com/$SECRETS_REPO/blob/main/docs/src/content/docs/what-it-protects.md"
}

{ main "$@"; }
