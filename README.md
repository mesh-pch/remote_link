# Remote Link

原生端到端加密远程协作客户端：支持 **Linux X11 远程桌面与零按键劫持低延迟键鼠控制**、**P2P 加密聊天** 以及 **透明多网段内网访问（SSH / Web / IPv4 TCP）**。业务流量经物理网卡点对点直连（ICE + DTLS / SCTP），无中继转发。

---

## 客户端下载与安装（Ubuntu 22.04+ / Debian amd64 · X11）

- **最新 `.deb` 安装包下载**：[**`remote-link_0.1.0-20261130.1_amd64.deb`**](https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261130.1/remote-link_0.1.0-20261130.1_amd64.deb)（约 107 MB）
- **SHA-256 校验文件**：[`remote-link_0.1.0-20261130.1_amd64.deb.sha256`](https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261130.1/remote-link_0.1.0-20261130.1_amd64.deb.sha256)
- **全部发行版列表**：[GitHub Releases](https://github.com/mesh-pch/remote_link/releases)

### 终端一键下载、校验并安装

```bash
curl -fLO https://github.com/mesh-pch/remote_link/releases/download/v0.1.0-20261130.1/remote-link_0.1.0-20261130.1_amd64.deb
echo "045b777b157873f395f45ff4faf364ae5c10ecacc3c8e6fa07b89755551094e6  remote-link_0.1.0-20261130.1_amd64.deb" | sha256sum -c -
sudo dpkg -i remote-link_0.1.0-20261130.1_amd64.deb
```

安装完成后，在系统应用菜单点击 **Remote Link**（或终端执行 `/usr/bin/remote-link`）即可启动。安装包自带完整运行时与图形依赖，无需在目标电脑安装 Python 或 Rust；首次启动时会在当前用户私密目录本地生成独立 Ed25519 设备私钥与 9 位设备 ID。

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
