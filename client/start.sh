#!/usr/bin/env bash
# Developer convenience only. End users click the installed native executable.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
for candidate in "$TARGET/release/remote-link-desktop" "$TARGET/debug/remote-link-desktop"; do
  if [[ -x "$candidate" ]]; then exec "$candidate" "$@"; fi
done
echo '[客户端] 请先在客户端项目执行 ./scripts/build.sh。' >&2
exit 1
