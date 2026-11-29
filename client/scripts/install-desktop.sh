#!/usr/bin/env bash
# Install only into the current user's application menu. No sudo, services or VPN changes.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${REMOTE_LINK_INSTALL_PREFIX:-$HOME/.local}"
case "$PREFIX" in
  /*) ;;
  *) echo '[客户端] 安装前缀必须为绝对路径。' >&2; exit 1 ;;
esac
if [[ "$PREFIX" == *$'\n'* || "$PREFIX" == *$'\r'* || "$PREFIX" == *$'\t'* ]]; then
  echo '[客户端] 安装路径不能包含换行符或制表符。' >&2
  exit 1
fi
BINARY=""
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
for candidate in "$TARGET/release/remote-link-desktop" "$TARGET/debug/remote-link-desktop"; do
  if [[ -x "$candidate" ]]; then BINARY="$candidate"; break; fi
done
if [[ -z "$BINARY" ]]; then
  echo '[客户端] 请先在客户端项目执行 ./scripts/build.sh。' >&2
  exit 1
fi
install -d "$PREFIX/lib/remote-link" "$PREFIX/share/applications" "$PREFIX/share/icons/hicolor/scalable/apps"
install -m 755 "$BINARY" "$PREFIX/lib/remote-link/remote-link-desktop"
if command -v strip >/dev/null 2>&1; then
  strip --strip-debug "$PREFIX/lib/remote-link/remote-link-desktop"
fi
install -m 644 "$ROOT/desktop/assets/Noto-COPYRIGHT.txt" "$PREFIX/lib/remote-link/Noto-COPYRIGHT.txt"
install -m 644 "$ROOT/desktop/assets/Noto-Mono-COPYRIGHT.txt" "$PREFIX/lib/remote-link/Noto-Mono-COPYRIGHT.txt"
install -m 644 "$ROOT/desktop/assets/Lucide-LICENSE.txt" "$PREFIX/lib/remote-link/Lucide-LICENSE.txt"
install -m 644 "$ROOT/desktop/assets/Inter-LICENSE.txt" "$PREFIX/lib/remote-link/Inter-LICENSE.txt"
install -m 644 "$ROOT/desktop/assets/JetBrainsMono-LICENSE.txt" "$PREFIX/lib/remote-link/JetBrainsMono-LICENSE.txt"
install -m 644 "$ROOT/desktop/assets/remote-link.svg" "$PREFIX/share/icons/hicolor/scalable/apps/remote-link.svg"
# Desktop Entry Exec quoting: escape shell-special characters and literal field-code percent.
EXEC="$PREFIX/lib/remote-link/remote-link-desktop"
EXEC="${EXEC//\\/\\\\}"
EXEC="${EXEC//\"/\\\"}"
EXEC="${EXEC//\$/\\\$}"
EXEC="${EXEC//\`/\\\`}"
EXEC="${EXEC//%/%%}"
# Desktop Entry string escaping is applied before the Exec argument parser.
EXEC="${EXEC//\\/\\\\}"
printf '%s\n' '[Desktop Entry]' 'Version=1.0' 'Type=Application' \
  'Name=Remote Link' 'Name[zh_CN]=Remote Link 远程协作' \
  'Comment=Native account and device client (remote transport in development)' \
  "Exec=\"$EXEC\"" 'Icon=remote-link' 'Terminal=false' \
  'Categories=Network;RemoteAccess;' 'StartupWMClass=remote-link' \
  > "$PREFIX/share/applications/remote-link.desktop"
chmod 644 "$PREFIX/share/applications/remote-link.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$PREFIX/share/applications"
fi
echo "[客户端] 已安装原生桌面软件：$PREFIX/lib/remote-link/remote-link-desktop"
echo '[客户端] 在应用菜单搜索 Remote Link。账户服务需单独启动；安装器不会创建账户或密码。'
