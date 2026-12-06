# Remote Link

原生端到端加密远程协作客户端：支持 **Linux X11 远程桌面与零按键劫持低延迟键鼠控制**、**P2P 加密聊天** 以及 **透明多网段内网访问（SSH / Web / IPv4 TCP）**。业务流量经物理网卡点对点直连（ICE + DTLS / SCTP），无中继转发。

---

## 客户端下载与安装（Ubuntu 22.04+ / Debian amd64 · X11）

- **最新 `.deb` 安装包下载**：[**`remote-link_0.1.0-20261206.1_amd64.deb`**](https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261206.1/remote-link_0.1.0-20261206.1_amd64.deb)（约 107 MB）
- **SHA-256 校验文件**：[`remote-link_0.1.0-20261206.1_amd64.deb.sha256`](https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261206.1/remote-link_0.1.0-20261206.1_amd64.deb.sha256)
- **全部发行版列表**：[GitHub Releases](https://github.com/mesh-pch/remote_link/releases)

### 终端一键下载、校验并安装

```bash
curl -fLO https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261206.1/remote-link_0.1.0-20261206.1_amd64.deb
echo "38e45a1a3c83398cc9622d595de3b7b2322099affd1553b26e18c3d627558f09  remote-link_0.1.0-20261206.1_amd64.deb" | sha256sum -c -
sudo dpkg -i remote-link_0.1.0-20261206.1_amd64.deb
```

安装完成后，在系统应用菜单点击 **Remote Link**（或终端执行 `/usr/bin/remote-link`）即可启动。安装包自带完整运行时与图形依赖，无需在目标电脑安装 Python 或 Rust；首次启动时会在当前用户私密目录本地生成独立 Ed25519 设备私钥与 9 位设备 ID。

---

## 升级步骤与常见问题排查

### 1. 覆盖安装新 `.deb` 后未生效（仍运行旧版本 / 提示 `client_still_running`）

**现象与原因**：  
执行 `sudo dpkg -i` 时如果旧版客户端窗口或后台服务仍在运行，`dpkg` 仅更新系统目录 `/usr/lib/remote-link`；为防止覆盖正在运行中的设备私钥与配置，启动器会拒绝热替换用户目录（提示需先退出后台服务），导致实际进程继续停留在旧版本。

**正确无损升级步骤**（完整保留设备 ID、密钥与已登录账号）：

```bash
# 1. 彻底停止运行中的桌面端与后台用户服务
# （注意：Linux 进程 comm 名称限制 15 字符，请使用 -f '[b]in/...' 匹配完整路径而非 -x）
pkill -f '[b]in/remote-link-desktop' || true
for u in $(systemctl --user list-units 'remote-link*' --plain --no-legend | awk '{print $1}'); do
  systemctl --user stop "$u" || true
  systemctl --user reset-failed "$u" || true
done
pkill -f '[b]in/remote-link-capture' || true
pkill -f '[b]in/remote-link-agent' || true

# 2. 安装新版 .deb 并重新启动（自动完成用户目录无损更新）
sudo dpkg -i remote-link_0.1.0-20261206.1_amd64.deb
/usr/bin/remote-link

# 3. 核验实际运行目录版本已更新
cat "$(python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/share/remote-link/installation.json")))["bundle"])')/release.json"
```

### 2. 跨宽带 P2P 握手一直卡在连接中或时通时不通（严格 `conntrack` 家用路由/光猫）

**现象与原因**：  
部分家用宽带光猫或运营商 NAT（端口改写型 NAT，表现为 `srflx` 公网端口与本地 `rport` 不同）对**未先出站的早期入站 UDP 包**非常敏感：当设备 ID 较大的一端位于家用 NAT 后充当 ICE Offerer、而对端 Answerer 提前哪怕 `0.2s` 发来 STUN 探测包时，家用路由器的 `conntrack` 状态表会被早期入站包污染，导致后续双向 UDP 全部丢包（常见表现为“A 电脑连 C 正常，但同局域网的 B 电脑与 C 双向都连不上”）。

**修复方法**：
1. **两端均升级至 `v0.1.0-20261206.1` 及以上版本**：该版本在 [`client/runtime/p2p.py`](client/runtime/p2p.py) 中内置了 **Answerer 智能出站门控（`IcePacingGate`）与握手期 `0.15s` 快速轮询**——自动识别对端端口改写型 NAT，暂缓提前探测并等待 Offerer 先打开出站通道（一旦收到 Offerer 首个 UDP 包即毫秒级放行），彻底消除早期入站 `conntrack` 污染。
2. **清理旧版遗留配置**：若该设备曾从早期测试版升级，检查其运行目录 `client/config.json`，如存在 `"nat_prediction_window": 0` 请删除该字段（恢复默认窗口 `8`）后重启客户端。

### 3. 远程桌面可连，但本机终端直接 `ssh <目标内网IP>` 不通

**现象与原因**：  
图形远程桌面走的是按次建立的 P2P 桌面通道；而直接在终端里执行 `ssh user@192.168.x.x` 或访问内网网页，需要开启**透明内网**且本机安装并运行窄权限内网助手服务（未安装时状态显示 `helper_required`）。

**修复方法**：
1. 在目标被控端开启「共享内网网段」（例如 `192.168.60.0/24`）；
2. 在控制端客户端进入「内网访问」页面，按提示授权安装/恢复内网权限助手（或在终端执行一次）：
   ```bash
   BUNDLE="$(python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.local/share/remote-link/installation.json")))["bundle"])')"
   sudo env SUDO_UID="$(id -u)" "$BUNDLE/bin/remote-link-agent/remote-link-agent" --install-net-helper "$BUNDLE"
   systemctl is-active "remote-link-test-net-$(id -u).service"
   ```
3. 在控制端选择目标设备建立透明内网连接（「我要访问的网段」留空即自动同步目标共享的全部网段），连接成功后即可在终端直接 `ssh <用户>@<目标内网IP>`。

---

## 核心特性

- **原生远程桌面与零按键劫持**：基于 `eframe/egui` 原生桌面查看器与独立 X11 采集进程，`Tab`、`Esc`、方向键及各类组合快捷键完整透传至远端桌面；内置高频指针合并、微包聚合发送与 X11 动态键位环，支持中文输入法/Unicode 字符直接注入远端。
- **透明多网段内网穿透**：被控端开启共享网段后，控制端本地访问网段留空即可自动同步全部授权网段；窄权限网络助手通过独立 `nft` 表（`priority -150`）按短期签名授权建立临时透明转发规则，兼容本地 TUN 类代理且不改动系统路由或既有 VPN。
- **本机密钥生成与最小权限隔离**：设备私钥仅在本机用户目录生成（`0600`），永不上传；主界面与设备运行时均以普通用户权限运行，仅透明内网转发在用户确认后按需调用受限窄权限助手。

---

## 目录结构

本仓库为独立的客户端开源项目（详细说明见 [client/README.md](client/README.md)）：

- [`client/desktop/`](client/desktop/)：Rust 原生桌面界面与远程桌面查看器（`eframe/egui`）
- [`client/capture/`](client/capture/)：Linux X11 屏幕变化采集、Tight JPEG 编码、光标同步、剪贴板与键鼠注入
- [`client/runtime/`](client/runtime/)：设备身份管理、物理网卡绑定、ICE/DTLS/SCTP P2P 通道与窄权限内网助手
- [`client/protocol/`](client/protocol/) & [`client/sdk/`](client/sdk/)：客户端线协议定义与 SDK
- [`client/scripts/`](client/scripts/) & [`client/tests/`](client/tests/)：构建、回归测试与离线 `.deb` 打包及隔离验证工具

---

## 从源码构建与测试

```bash
cd client

# 构建原生组件与运行回归测试
./scripts/build.sh
./scripts/test.sh

# 冻结运行时并打包离线 .deb 安装包
./scripts/build.sh --freeze
python3 scripts/package-deb.py \
  --output dist/deb-release \
  --version 0.1.0-custom \
  --frozen build/frozen/remote-link-agent \
  --target target/release \
  --ca /path/to/public-ca.crt
```

---

## 开源许可说明

- `client/capture/` 屏幕采集相关模块遵循 `AGPL-3.0`（详见 [`client/capture/LICENSE`](client/capture/LICENSE) 与 [`client/capture/NOTICE`](client/capture/NOTICE)）。
- 内置字体与矢量图标授权详见 [`client/desktop/assets/README.md`](client/desktop/assets/README.md) 及同目录许可证文件。
