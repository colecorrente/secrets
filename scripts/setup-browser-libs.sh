#!/bin/sh
# Rootless setup for the intake UI browser tests on Debian/Ubuntu.
#
# The browser tests launch Playwright's headless Chromium. It needs some
# system libraries and a fontconfig setup; with root, run
# `bunx playwright-core install-deps chromium` instead of this script.
# Without root, this downloads the .deb packages (apt-get download needs no
# root) and unpacks them under ~/.cache/secrets-browser-libs, which
# test/support/ui/browser.ts picks up automatically (or set
# SECRETS_BROWSER_LIBS to another directory with the same layout).
#
# The browser itself: `bunx playwright-core install chromium-headless-shell`
# (playwright-core is pinned in package.json; its browser revision must match).
set -eu

dir="${SECRETS_BROWSER_LIBS:-$HOME/.cache/secrets-browser-libs}"
mkdir -p "$dir/debs" "$dir/root" "$dir/fontcache"
cd "$dir/debs"

apt-get download \
  libnspr4 libnss3 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 \
  libx11-6 libx11-data libxau6 libxdmcp6 libxcb1 libxcb-randr0 libxcomposite1 \
  libxdamage1 libxext6 libxfixes3 libxrandr2 libxrender1 libxi6 libxkbcommon0 \
  libgbm1 libdrm2 libwayland-server0 libasound2t64 \
  fontconfig-config fonts-dejavu-core

for deb in ./*.deb; do dpkg -x "$deb" "$dir/root"; done

cat >"$dir/fonts.conf" <<EOF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <dir>$dir/root/usr/share/fonts</dir>
  <cachedir>$dir/fontcache</cachedir>
</fontconfig>
EOF

echo "browser libraries ready in $dir"
