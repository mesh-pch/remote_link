# 桌面资源

- `remote-link.svg`：依据用户新图 `/home/operator/ui/1.png` 至 `4.png` 的双块连接标志重绘的矢量品牌图标，青蓝/深蓝配色，不使用 RustDesk 品牌素材。
- `Inter-Regular.ttf`、`Inter-Medium.ttf`、`Inter-SemiBold.ttf`：固定上游 `rsms/inter` v4.1 的 `docs/font-files/InterVariable.ttf`，分别用 fontTools `varLib.instancer` 生成 `wght=400/500/600, opsz=14` 的静态实例。用于英文、数字正文和品牌文字；没有依赖系统字体或软件模拟加粗。设备 ID 与临时密码的展示和输入统一使用 Medium（500），不再混用粗标题字与代码字体；展示字距只影响绘制，不改密码内容。保留 `Inter-LICENSE.txt` 的 SIL OFL 1.1。
- `JetBrainsMono-Regular.ttf`、`JetBrainsMono-Medium.ttf`：固定上游 `JetBrains/JetBrainsMono` v2.304 的 `fonts/ttf/` 文件；用于 IP、网段和代码，设备 ID 与临时密码不再使用该字体。保留 `JetBrainsMono-LICENSE.txt` 的 SIL OFL 1.1。
- `icons/` 内原有图标：Lucide，固定上游 `lucide-icons/lucide` commit `41991a82aa91b919ee75014d73dc6ebb8e679006`，保留 `Lucide-LICENSE.txt` 的 ISC / Feather MIT 署名。新增 `home/globe/crown/shield-check/lock/mail/file/card/direct/server/lan/bell.svg`、`v2-account/v2-chat.svg`、`provider-*.svg` 为按新图重绘的原生矢量；provider图标仅表示对应认证服务，相关商标属于各自所有者，不意味着认证已接入或背书。没有图标字体或联网下载。
- `NotoSansCJK-UI-Medium.otf`、`NotoSansCJK-UI-Bold.otf`：本机 `fonts-noto-cjk` 简体中文 Medium/Bold face 的 UI 字符子集，正文回退完整 Regular。分别用于真实中等/粗字重，避免中文标题掉回细字。适用 SIL OFL 1.1，保留 `Noto-COPYRIGHT.txt`。在客户端目录可将 `desktop/src/app.rs`、`app/views.rs`、`components.rs` 全部文字传给 fontTools subset（face index2），保留ASCII、标点和宽符号范围重新生成。
- `NotoSansMono-Regular.ttf`：上一版保留的未修改 Noto Sans Mono；当前 UI 已改用 JetBrains Mono，不再嵌入此文件，历史许可见 `Noto-Mono-COPYRIGHT.txt`。
- `NotoSansCJK-Regular.ttc`：从本机发行版 `fonts-noto-cjk` 包复制的未修改字体集合，程序使用其中简体中文 face（index 2）。嵌入字体使未安装中文字体的机器也能显示中文。
- `Noto-COPYRIGHT.txt`：随字体包附带的版权声明与完整许可。字体文件适用 SIL Open Font License 1.1；文件中另列的 Debian 打包脚本许可不改变字体本身的许可。

分发桌面可执行文件时应同时保留字体版权声明和许可；安装脚本会一并安装。没有从 RustDesk 复制字体或图标文件。

新设计图是位图，没有提供原始字体、组件或 SVG。`src/illustrations.rs` 以原生矢量实现云设备、消息、头像、皇冠、安全盾牌插图，不把截图当作客户端页面。字体选用以上嵌入字体，品牌/补充图标按轮廓重绘；不能称已获得原稿字体或逐像素无差异。
