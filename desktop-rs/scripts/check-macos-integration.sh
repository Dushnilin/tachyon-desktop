#!/bin/bash
# Run in a logged-in macOS session. No connection to a VPS, no VPN changes.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  ""|--components) ;;
  *) echo "usage: bash scripts/check-macos-integration.sh [--components]" >&2; exit 2 ;;
esac
test "$(uname -s)" = Darwin
command -v jq >/dev/null
lab=$(mktemp -d /tmp/tachyon-macos.XXXXXXXX)
cleanup() {
  for name in menu.o menu tests ask.scpt dialog.scpt; do
    if [[ -f $lab/$name ]]; then unlink "$lab/$name"; fi
  done
  rmdir "$lab"
}
trap cleanup EXIT
osacompile -o "$lab/ask.scpt" assets/vps/askpass.applescript
osacompile -o "$lab/dialog.scpt" assets/vps/dialog.applescript
for f in assets/vps/*.sh; do bash -n "$f"; done
bash assets/vps/deploy.sh --render-test 8.8.4.4
rustc --edition 2024 --test -D warnings src/vps.rs -o "$lab/tests"
"$lab/tests"
clang -Wall -Wextra -Werror -fobjc-arc -c scripts/test-menu.m -o "$lab/menu.o"
rustc --edition 2024 -D warnings scripts/test-menu.rs -C link-arg="$lab/menu.o" -l framework=AppKit -l objc -o "$lab/menu"
"$lab/menu"
echo 'VPS components + AppKit menu: PASS'
if [[ ${1:-} == --components ]]; then
  echo 'Desktop build explicitly skipped'
  exit 0
fi
# Require the actual pinned core, not the historical public snapshot.
if [[ ! -f ../../tachyon-core/vendor/h2/Cargo.toml ]]; then
  echo "Desktop not built: need sibling tachyon-core-src $(cat ../.github/core-version.txt) checked out as tachyon-core" >&2
  exit 1
fi
cargo test --locked --bin tachyon vps::
cargo test --locked --bin tachyon vps_desktop_import
cargo test --locked --bin tachyon tray::
cargo build --locked --release --bin tachyon
echo 'Desktop release build: PASS (device and live provisioning tests still required)'
