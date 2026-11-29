#!/usr/bin/env bash
# Client-only support tool copied into the Linux bundle. Never enables boot services.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
AGENT="$ROOT/bin/remote-link-agent/remote-link-agent"
UI="$ROOT/bin/remote-link-desktop"
UNIT="remote-link-test-client-$(printf '%s' "$ROOT" | sha256sum | cut -c1-12)"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
export REMOTE_LINK_LAB_AGENT='http://127.0.0.1:32119/'
export LD_LIBRARY_PATH="$ROOT/tools/usr/lib/x86_64-linux-gnu"
export PATH="$ROOT/tools/usr/bin:$ROOT/tools/usr/sbin:/usr/bin:/bin"
case "${1:-}" in
  --stop)
    systemctl --user stop "$UNIT"
    echo '[测试客户端] 已停止本次代理，安装包、账户和设备配置仍保留。'
    exit 0 ;;
  --status)
    systemctl --user status "$UNIT" --no-pager -l
    exit 0 ;;
  ''|--agent-only) ;;
  *) echo '用法: ./start.sh [--agent-only|--status|--stop]' >&2; exit 2 ;;
esac
if [[ ! -x "$AGENT" || ! -x "$UI" || ! -f "$ROOT/client/config.json" ]]; then
  echo '[测试客户端] 二进制测试包未安装完整；不会下载依赖或改动现有服务。' >&2
  exit 1
fi
if [[ -z "${1:-}" ]]; then
  # Compatibility for old developer shortcuts. The executable now owns its
  # startup logic; customers use the application icon or binary directly.
  exec "$UI"
fi
if ! systemctl --user is-active --quiet "$UNIT"; then
  systemd-run --user --collect --quiet --unit="$UNIT" --working-directory="$ROOT" \
    --description='Remote Link 临时测试客户端（保留安装）' \
    --property=Restart=on-failure --property=RestartSec=3 --property=RestartPreventExitStatus=78 \
    /usr/bin/env "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" "PATH=$PATH" \
    "$AGENT" client/config.json
fi
ready=false
for _ in $(seq 1 40); do
  if "$AGENT" --control "$ROOT/client" '{"op":"health"}' >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 0.5
done
if [[ "$ready" != true ]]; then
  echo '[测试客户端] 启动失败；请运行 ./start.sh --status，安装和数据未删除。' >&2
  exit 1
fi
if [[ "${1:-}" == '--agent-only' ]]; then
  echo '[测试客户端] 独立代理已就绪，无开机自启；安装和数据保留。'
else
  exec "$UI" --config-dir "$ROOT/client/desktop"
fi
