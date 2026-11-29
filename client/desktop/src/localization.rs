//! UI strings only. User names, chats, ticket bodies and server capabilities
//! are never passed through this catalog.
use crate::config::Language;
use std::{borrow::Cow, cell::Cell};
thread_local! { static LANGUAGE: Cell<Language> = const { Cell::new(Language::Chinese) }; }
pub fn set_language(language: Language) {
    LANGUAGE.with(|value| value.set(language));
}
pub fn text(source: &str) -> Cow<'_, str> {
    if LANGUAGE.with(Cell::get) == Language::Chinese {
        return Cow::Borrowed(source);
    }
    let value = match source {
        "主工作台" => "Workspace", "我的设备" => "My devices", "网络" => "Network", "聊天" => "Messages",
        "账户" => "Account", "设置" => "Settings", "帮助与工单" => "Help & support", "退出登录" => "Sign out",
        "软件推广" => "Product spotlight", "加密聊天" => "Encrypted chat", "播放宣传动画" => "Play promotion", "暂停宣传动画" => "Pause promotion",
        "随时访问另一台电脑" => "Your desktop, anywhere", "让沟通跟上协作" => "Stay in touch, securely", "SSH 与网站，一处连接" => "SSH and internal websites",
        "未登录" => "Signed out", "已登录" => "Signed in", "查看账户与服务" => "Account & services", "体验基础功能" => "Explore Remote Link",
        "欢迎回来，开始你的远程连接" => "Connect to your devices", "开启你的远程协作之旅" => "Connect to another device",
        "本机设备" => "This device", "连接伙伴" => "Connect to a device", "连接设备" => "Connect to a device", "远程连接" => "Remote connection",
        "设备 ID" => "Device ID", "临时密码" => "Temporary password", "最近连接" => "Recent connections", "清空" => "Clear", "暂无连接记录" => "No recent connections",
        "远程桌面" => "Remote desktop", "内网访问" => "LAN access", "内网（单选）" => "LAN (choose one)",
        "断开内网" => "Disconnect LAN", "连接已选内网" => "Connect selected LAN",
        "正在断开…" => "Disconnecting…", "正在连接…" => "Connecting…",
        "设备名称" => "Device name", "修改" => "Edit", "修改设备名称" => "Edit device name",
        "用于在设备列表中识别这台电脑，不会改变设备 ID。" => "Identify this computer in your device list. Its ID stays the same.",
        "例如：办公室电脑" => "e.g. Office computer", "1–64 个字符" => "1–64 characters", "保存中…" => "Saving…",
        "复制设备 ID" => "Copy device ID", "复制" => "Copy", "已复制" => "Copied", "显示密码" => "Show password", "隐藏密码" => "Hide password", "刷新密码" => "Refresh password",
        "启用临时密码" => "Enable temporary password", "临时密码未开启" => "Temporary password is off", "已准备好连接" => "Ready for connection",
        "本机未被远程控制" => "No incoming control", "随时可以结束被控" => "You can end access at any time", "结束被控" => "End incoming access", "结束控制" => "End control",
        "连接" => "Connection", "立即连接" => "Connect", "连接模式" => "Connection mode", "远程控制" => "Remote control", "仅查看" => "View only", "只查看" => "View only",
        "完整控制与剪贴板同步" => "Keyboard, mouse and clipboard", "输入设备 ID" => "Enter device ID", "输入验证码" => "Enter verification code", "验证码" => "Verification code",
        "取消" => "Cancel", "确定" => "Confirm", "保存" => "Save", "关闭" => "Close", "返回" => "Back", "重试" => "Retry", "刷新" => "Refresh",
        "登录" => "Sign in", "注册" => "Create account", "创建账户" => "Create account", "立即登录" => "Sign in", "免费注册" => "Create account",
        "用户名" => "Username", "邮箱" => "Email", "密码" => "Password", "确认密码" => "Confirm password", "邀请码（可选）" => "Invite code (optional)", "忘记密码？" => "Forgot password?",
        "其他登录方式" => "Other sign-in options", "登录解锁更多功能" => "Sign in for more features", "游客用户" => "Guest", "登录后开启你的高效协作之旅" => "Sign in to sync your devices",
        "登录后你可以：" => "With an account:", "安全会话自动续期" => "Your session renews automatically", "找回密码" => "Reset password", "发送验证码" => "Send verification code",
        "请在浏览器完成安全验证，完成后会自动发送验证邮件。" => "Complete the browser check to receive your verification email.",
        "首次使用此第三方账号。创建账户可免费试用 14 天。" => "Create your account to start a 14-day free trial.",
        "验证邮箱后，可重新设置账户密码" => "Verify your email to reset your password",
        "通用" => "General", "通知" => "Notifications", "安全" => "Security", "个性化应用设置" => "Personalize Remote Link", "自定义应用偏好" => "Customize this application",
        "账户与同步" => "Account & sync", "账户信息与设备列表" => "Account and devices", "后台自动刷新，不中断现有连接" => "Updates in the background without disconnecting",
        "立即同步" => "Sync now", "通用设置" => "General settings", "开机启动" => "Launch at sign-in", "系统启动时运行 Remote Link" => "Open Remote Link when you sign in",
        "桌面通知" => "Desktop notifications", "接收远程请求、消息等通知" => "Receive connection and message alerts",
        "后台运行" => "Run in background", "关闭主窗口后保留设备服务" => "Keep device services after closing the window", "外观" => "Appearance", "语言" => "Language", "主题" => "Theme",
        "浅色" => "Light", "深色" => "Dark", "中文（简体）" => "简体中文", "通知设置" => "Notification settings", "系统通知" => "System notifications", "远程连接与聊天提醒" => "Connection and message alerts",
        "应用内状态" => "In-app status", "连接与被控状态始终显示" => "Connection status is always visible", "账户相关（需登录）" => "Account settings", "同步设置" => "Sync settings", "隐私与安全" => "Privacy & security", "需登录" => "Sign in required",
        "安全连接" => "Secure connection", "设备身份" => "Device identity", "签名权鉴与短期授权" => "Signed identity and short-lived authorization", "传输方式" => "Transport", "加密连接" => "Encrypted connection",
        "网络策略" => "Network policy", "仅物理网卡 · 不修改 VPN" => "Physical interface · VPN unchanged", "一次性 · 10 分钟有效" => "One use · valid for 10 minutes", "管理登录会话" => "Manage sign-in sessions",
        "网络诊断" => "Network diagnostics", "本机网络" => "Local network", "物理网卡" => "Physical interface", "本机 IP" => "Local IP", "网关" => "Gateway", "连接状态" => "Connection status",
        "登录后可进行网络诊断与内网访问" => "Sign in to diagnose connections and access shared networks", "— 表示尚未测量，不代表网络故障。 " => "— means not measured, not a connection error.",
        "我要访问的网段" => "Networks to access", "允许伙伴访问的网段" => "Shared network ranges", "选择目标后，直接在终端使用 SSH，或用浏览器访问网站。" => "Select a device, then use your terminal or browser normally.",
        "可每行填写一个网段限制范围；不影响其他上网流量。" => "One range per line. Other network traffic is unchanged.", "每行一个 IPv4 网段，只共享你有权提供访问的网络。" => "One IPv4 range per line. Share only networks you are authorized to share.",
        "允许远程控制" => "Allow remote control", "允许免验证码设备" => "Trusted devices without a code", "允许 SSH / 网站访问" => "Allow SSH / website access", "允许内网访问" => "Allow LAN access",
        "上一步" => "Back", "开始连接" => "Start connection", "设置会话参数" => "Session settings", "画质预设" => "Picture quality", "显示器选择" => "Display", "自动选择当前桌面" => "Current desktop",
        "流畅" => "Smooth", "平衡" => "Balanced", "清晰" => "Sharp", "流畅画质" => "Smooth quality", "平衡画质" => "Balanced quality", "清晰画质" => "Sharp quality",
        "权限由被控设备验证；只查看连接不能升级为控制。" => "The remote device verifies permissions. View-only sessions cannot become control sessions.",
        "正在建立加密通道" => "Establishing an encrypted connection", "正在验证设备身份" => "Verifying device identity", "连接建立后即可安全访问对方" => "Access is available after the secure connection is ready",
        "正在载入远程画面…" => "Loading remote desktop…", "远程会话已结束" => "Remote session ended", "连接与键鼠资源已释放。数据统计为本次应用数据。" => "Connection and input have been released. Counters show application data.",
        "会话时长" => "Duration", "接收数据" => "Received", "发送数据" => "Sent", "重新连接" => "Reconnect", "返回工作台" => "Back to workspace", "正在返回…" => "Returning…",
        "剪贴板" => "Clipboard", "截图" => "Screenshot", "全屏" => "Fullscreen", "更多" => "More", "只观看，不发送键鼠" => "View only; do not send input", "固定工具栏" => "Pin toolbar",
        "个人资料" => "Profile", "联系邮箱不作为登录凭证或验证状态。" => "Contact email is not a sign-in credential or verification status.", "问题分类" => "Category", "标题" => "Subject", "详细说明" => "Details",
        "正在读取工单…" => "Loading tickets…", "没有工单。有问题可以联系支持团队。" => "No tickets. Contact support if you need help.", "新建工单" => "New ticket", "提交工单" => "Submit ticket", "发送" => "Send", "广告合作" => "Advertising", "广告位，招租" => "Advertising space available",
        "升级专业版" => "Upgrade plan", "当前服务" => "Current service", "‹ 返回账户" => "‹ Back to account", "正在读取套餐与订单…" => "Loading plans and orders…", "暂无可选套餐，请联系管理员。" => "No plans available. Contact the administrator.", "设备服务套餐" => "Device service plans",
        "价格与权益以服务器订单为准。在线付款方式由运营者开放，不自动续费。" => "The server determines price and entitlement. Payments do not renew automatically.", "暂无订单" => "No orders", "套餐付款" => "Plan payment", "付款已确认" => "Payment confirmed", "服务权益已更新。以服务器订单记录为准。" => "Your entitlement has been updated in the server order record.",
        "此订单不能继续付款，请刷新订单。" => "This order cannot be paid. Refresh your orders.", "一次性付款 · 不自动续费" => "One-time payment · no automatic renewal", "付款链接已过期，请先刷新订单，勿重复付款。" => "Payment link expired. Refresh orders; do not pay twice.", "使用微信扫一扫" => "Scan with WeChat", "在浏览器中完成支付宝付款，然后返回此窗口。" => "Complete Alipay payment in the browser, then return here.", "正在等待服务器确认付款。不要向其他二维码转账。" => "Waiting for server confirmation. Do not pay any other QR code.",
        "暂无会话" => "No conversations", "开始设备协作聊天" => "Start a device conversation", "阅读后 30 秒焚毁" => "Delete 30 seconds after reading", "已读" => "Read", "阅后即焚 · 30 秒" => "Disappearing · 30 seconds", "新建设备对话" => "New device conversation",
        "离线列表尚未同步" => "Offline devices have not synced", "登录后同步设备；也可使用上方 ID 和验证码连接。" => "Sign in to sync devices, or connect using an ID and code.", "暂无其他在线设备。在另一台电脑登录此账户后，即可在这里连接。" => "No other online devices. Sign in to this account on another computer.", "没有匹配的在线设备" => "No matching online devices", "设备服务未就绪，启动后可以设置访问权限。" => "Start device services to manage access permissions.", "登录后可更改本机访问权限。" => "Sign in to change access permissions.", "设备信息尚未读取，请点击刷新。" => "Refresh to load device information.", "登录会话不代表设备在线；本机退出登录请使用侧栏。" => "Sign-in sessions do not indicate device availability. Sign out locally from the sidebar.",
        "账户已登录" => "Signed in", "快速连接，安全高效" => "Connect securely to another device",
        "本机设备信息" => "This device", "快速连接到远程设备" => "Connect to a device",
        "可被连接" => "Ready for connection", "在线" => "Online", "离线" => "Offline", "历史" => "Recent",
        "记住设备 ID" => "Remember device ID", "进入账户中心" => "Account & services", "升级套餐" => "Upgrade plan",
        "临时密码仅可使用一次 · 10 分钟有效" => "One use · valid for 10 minutes",
        "永久使用" => "Lifetime access", "服务已到期" => "Service expired", "服务有效至" => "Valid until",
        "多设备同步与管理" => "Sync and manage devices", "最近连接与设备记录" => "Recent connections and devices",
        "同账户免验证码连接" => "Trusted account devices", "安全授权与访问控制" => "Secure access permissions",
        "账户服务与设备额度" => "Services and device limits", "专属服务与设备额度" => "Services and device limits",
        "设备协作聊天与加密通信" => "Encrypted device conversations", "远程桌面与内网访问" => "Desktop and network access",
        "登录后享受更强大的 Remote Link" => "Sign in to sync devices and manage your account",
        "欢迎回来" => "Welcome back", "登录 Remote Link，连接更大的世界" => "Sign in to Remote Link",
        "邮箱登录" => "Email sign-in", "第三方登录" => "Other sign-in options",
        "请输入邮箱地址或用户名" => "Email address or username", "请输入密码" => "Password",
        "显示 / 隐藏密码" => "Show / hide password", "还没有账号？立即注册" => "Create an account",
        "第三方认证尚未开放" => "Other sign-in options are not configured",
        "远程控制模式" => "Remote control", "只查看模式" => "View only", "画质优先" => "Best quality", "极速模式" => "Smooth video",
        "连接密码" => "Connection password", "临时验证码；同账户可信设备可留空" => "Code; optional for trusted account devices",
        "搜索设备…" => "Search devices…", "搜索会话" => "Search conversations",
        "输入消息…  Enter 发送，Shift+Enter 换行" => "Message…  Enter to send, Shift+Enter for a new line",
        _ => return Cow::Borrowed(source),
    };
    Cow::Borrowed(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locale_changes_labels_and_preserves_unknown_user_text() {
        set_language(Language::English);
        assert_eq!(text("开机启动"), "Launch at sign-in");
        assert_eq!(text("主工作台"), "Workspace");
        assert_eq!(
            text("a customer's private text"),
            "a customer's private text"
        );
        set_language(Language::Chinese);
        assert_eq!(text("设置"), "设置");
    }
}
