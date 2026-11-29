#!/usr/bin/env bash
# Developer build; customers receive the bundled executable, not Python/Cargo.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
case "${1:-}" in
  ''|--freeze) ;;
  *) echo '用法: ./scripts/build.sh [--freeze]' >&2; exit 2 ;;
esac
"${CARGO:-cargo}" build --workspace --release --locked
"${PYTHON:-python3}" scripts/check-desktop-features.py
if [[ "${1:-}" == '--freeze' ]]; then
  "${PYTHON:-python3}" -m PyInstaller --clean --noconfirm --onedir --name remote-link-agent \
    --distpath build/frozen --workpath build/pyinstaller --specpath build/spec \
    --paths runtime --collect-all aiortc --collect-all av --collect-all aioice --collect-all certifi \
    --hidden-import rfb --hidden-import probe_window --hidden-import control \
    --hidden-import install_helper --hidden-import lan_helper --hidden-import advertising --hidden-import tkinter \
    --hidden-import install_egress --hidden-import egress_helper --hidden-import egress_policy --hidden-import egress \
    --hidden-import first_install --hidden-import bundle_update --hidden-import device_bootstrap \
    runtime/agent.py
  "${PYTHON:-python3}" scripts/check-release-runtime.py build/frozen/remote-link-agent
fi
echo '[客户端] 本项目构建完成；未安装、启动或更改任何测试电脑。'
