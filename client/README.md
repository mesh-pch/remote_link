# Remote Link 客户端开发与打包说明

本目录为独立的客户端工程，包含独立的 Cargo Workspace、Python P2P 运行时、单元测试与离线 `.deb` 打包脚本：

- `desktop/`：Rust 原生桌面界面与远控查看器窗口。
- `capture/`：Linux X11 屏幕采集、键鼠注入、剪贴板同步、Tight JPEG 编码与光标捕获。
- `sdk/`：客户端 API 封装与开发辅助 CLI。
- `runtime/`：本地设备身份、物理网卡绑定、ICE/DTLS/SCTP P2P 连接引擎、即时聊天与窄权限内网助手。
- `protocol/`：客户端线协议定义。
- `tests/`、`scripts/`：客户端回归测试、冻结构建与 Debian 安装包打包/校验工具。

---

## 1. 标准 `.deb` 安装与升级

当前正式支持平台为 **Ubuntu 22.04+ x86_64（已登录的 X11 图形桌面会话）**。

```bash
sha256sum --check remote-link_0.1.0-20261129.3_amd64.deb.sha256
sudo dpkg -i remote-link_0.1.0-20261129.3_amd64.deb
```

- 安装完成后在应用菜单打开 **Remote Link**，或以普通用户执行 `remote-link`（请勿使用 `sudo remote-link`）。
- 首次启动会在 `~/.local/share/remote-link/installation/` 生成本机专属的 `0600` Ed25519 设备私钥。
- 升级新版本 `.deb` 时会自动保留原有设备身份与偏好设置；卸载软件包仅移除 `/usr/lib/remote-link` 公开程序目录，不会篡改用户配置、系统路由或既有 VPN。

---

## 2. 透明内网与物理网卡兼容机制

- **多网段透明访问**：在“我的设备”中选择同账户目标设备的“内网访问”后，窄权限助手会在独立 `nft` 表（`priority -150`）维护本会话授权网段的临时 TCP 透明转发规则；控制端“我要访问的网段”留空时自动同步对端共享网段，普通终端可直接通过内网 IP 使用 `ssh` 或浏览器访问。
- **物理网卡绑定与本地 TUN 兼容**：P2P 与控制信令优先绑定真实物理网卡及源地址；在存在透明输出劫持的环境中，支持通过受限 `egress` 助手仅对已验证签名归属的客户端 socket 设置豁免标记，不修改第三方代理配置或全局路由表。

---

## 3. 开发者本地构建与测试

### 编译与运行单元测试

```bash
# 构建 Rust 组件并执行客户端全量测试
./scripts/build.sh
./scripts/test.sh

# 仅运行 Rust Workspace 测试
cargo test --workspace --locked

# 仅运行 Python 运行时单元测试
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=runtime:tests \
  python3 -m unittest discover -s tests -p 'test_*.py' -q
```

### 构建与隔离校验离线 `.deb` 安装包

在已安装 `requirements.txt` 与 `PyInstaller` 的虚拟环境中执行：

```bash
./scripts/build.sh --freeze

python3 scripts/package-deb.py \
  --output dist/deb-release \
  --version 0.1.0-20261129.3 \
  --frozen build/frozen/remote-link-agent \
  --target target/release \
  --ca "$PUBLIC_CA" \
  --tools-root "$CLEAN_TOOLS_ROOT"

python3 scripts/verify-deb.py \
  dist/deb-release/remote-link_0.1.0-20261129.3_amd64.deb \
  --output build/deb-verify
```

`verify-deb.py` 会在私有临时目录中使用 `fakeroot dpkg --root=...` 验证全新安装、菜单校验、冻结模块探测、升级、回滚、卸载与重装流程，无需 `sudo`，也不会改动开发机现有安装。

---

## 4. 第三方组件与许可证

- `capture/NOTICE` 与 `capture/LICENSE` 记录了采集模块相关开源代码来源及 `AGPL-3.0` 义务。
- 界面内嵌字体（Inter、JetBrains Mono、Noto Sans CJK）与图标（Lucide）许可文件位于 `desktop/assets/`，并随安装包一同分发至 `licenses/` 目录。
