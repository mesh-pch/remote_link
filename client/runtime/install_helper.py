"""Install or recover this device's independent, non-boot LAN helper."""
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from config import private_json
from identity import Identity, public_key


def firewall_capabilities():
    """Match the selected iptables backend without changing system alternatives.

    Legacy iptables opens an IPv4 raw socket for its kernel control API;
    CAP_NET_ADMIN alone cannot open it. nft uses netlink and needs no RAW.
    These capabilities belong only to the signed-request LAN helper, never
    the desktop application or the network socket/egress helper.
    """
    result = subprocess.run(['/usr/sbin/iptables', '--version'], check=True,
        capture_output=True, text=True, timeout=3,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    match = re.fullmatch(r'iptables v[0-9]+(?:\.[0-9]+){1,3} \((legacy|nf_tables)\)\s*', result.stdout)
    if match is None:
        raise ValueError('无法识别系统 iptables 后端；拒绝扩大内网助手权限')
    return 'CAP_NET_ADMIN CAP_CHOWN' + (' CAP_NET_RAW' if match[1] == 'legacy' else '')


def private_record(path, uid):
    info = path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError('测试包公开身份记录的来源或权限不安全')
    return json.loads(path.read_text())


def root_owned(path, directory=False, private=False):
    """Only administrator-owned immutable-to-desktop files may run as root."""
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022) or \
            info.st_mode & 0o7000:
        raise ValueError('已有内网助手的所有者、权限或文件类型不安全')
    return info


def validate_existing(destination, configuration, expected):
    """Never replace a previous privileged installation or its identity.

    The frozen runtime can predate the desktop upgrade. Its trust comes from
    the complete root-owned, non-writable tree, not a user-supplied new binary.
    All identity/authority fields still have to match the present installation.
    """
    root_owned(destination, directory=True)
    for item in destination.rglob('*'):
        info = item.lstat()
        root_owned(item, directory=stat.S_ISDIR(info.st_mode))
    binary = destination / 'remote-link-agent'
    if not root_owned(binary).st_mode & 0o111:
        raise ValueError('已有内网助手程序不可执行')
    if root_owned(configuration, private=True).st_size > 8192:
        raise ValueError('已有内网助手身份配置过大')
    actual = json.loads(configuration.read_text())
    if actual != expected:
        raise ValueError('已有内网助手属于其他设备或授权服务器，拒绝覆盖身份')


def helper_state(unit):
    properties = ('LoadState', 'ActiveState', 'Transient', 'Type', 'User',
                  'NoNewPrivileges', 'ExecStart', 'ExecStopPost', 'FragmentPath')
    result = subprocess.run(['systemctl', 'show', unit + '.service',
        *['--property=' + name for name in properties]], capture_output=True, text=True,
        timeout=8, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    values = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition('=')
        if not separator or key not in properties or key in values:
            raise ValueError('无法安全识别已有内网助手服务')
        values[key] = value
    if values.get('LoadState') == 'not-found' and result.returncode in (0, 1):
        return values
    if result.returncode != 0 or values.get('LoadState') != 'loaded':
        raise ValueError('无法读取内网助手服务状态；未修改现有安装')
    return values


def existing_unit_matches(values, unit, binary, configuration):
    # systemctl represents ExecStart/ExecStopPost as a single command record.
    # Exact argv prefix and a single record prevent accepting another service
    # that merely mentions this executable in a later argument.
    def command_matches(value, operation):
        prefix = '{ path=' + str(binary) + ' ; argv[]=' + str(binary) + ' ' + operation + ' ' + str(configuration)
        return re.fullmatch(re.escape(prefix) + r' ; ignore_errors=no ; [^{}\n]* }', value or '') is not None
    return values.get('Transient') == 'yes' and values.get('Type') == 'exec' and \
        values.get('User') in ('', 'root') and values.get('NoNewPrivileges') == 'yes' and \
        values.get('FragmentPath') == '/run/systemd/transient/' + unit + '.service' and \
        command_matches(values.get('ExecStart'), '--net-helper') and \
        command_matches(values.get('ExecStopPost'), '--net-helper-cleanup')


def start_helper(unit, binary, configuration, capabilities):
    subprocess.run(['systemd-run', '--collect', '--quiet', '--unit=' + unit,
        '--description=Remote Link 临时内网权限助手（不设置开机自启）',
        '--property=Type=exec', '--property=Restart=on-failure', '--property=RestartSec=3',
        '--property=NoNewPrivileges=yes', '--property=CapabilityBoundingSet=' + capabilities,
        '--property=ProtectSystem=strict', '--property=ProtectHome=read-only',
        '--property=PrivateTmp=yes', '--property=RuntimeDirectory=remote-link-test',
        '--property=RuntimeDirectoryMode=0755', '--property=RuntimeDirectoryPreserve=yes',
        '--property=ReadWritePaths=/run/remote-link-test -/run/xtables.lock',
        '--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET',
        '--property=ExecStopPost=' + str(binary) + ' --net-helper-cleanup ' + str(configuration),
        str(binary), '--net-helper', str(configuration)], check=True, timeout=15,
        env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})


def recover_existing(destination, configuration, expected, unit, capabilities):
    validate_existing(destination, configuration, expected)
    binary = destination / 'remote-link-agent'
    values = helper_state(unit)
    if values['LoadState'] == 'not-found':
        start_helper(unit, binary, configuration, capabilities)
    else:
        if not existing_unit_matches(values, unit, binary, configuration):
            raise ValueError('同名服务不是当前设备的临时内网助手，拒绝操作')
        if values.get('ActiveState') in ('inactive', 'failed'):
            subprocess.run(['systemctl', 'start', unit + '.service'], check=True, timeout=15,
                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        elif values.get('ActiveState') not in ('active', 'activating'):
            raise ValueError('内网助手正在停止，请稍后重试；未覆盖安装')


def copy_regular_tree_safe(source, destination, uid):
    """Copy via verified directory FDs without TOCTOU or leaving symlinks."""
    source_root = source.resolve()
    def walk_fd(dir_fd, dest_dir):
        for name in os.listdir(dir_fd):
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if info.st_uid != uid:
                raise ValueError('安装包文件所有者无效')
            target = dest_dir / name
            if stat.S_ISLNK(info.st_mode):
                link_val = os.readlink(name, dir_fd=dir_fd)
                if not link_val or link_val.startswith('/') or any(p in ('', '.', '..') for p in link_val.split('/')):
                    raise ValueError('安装包含目录外符号链接，拒绝以 root 复制')
                fd = os.open(link_val, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
            else:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
            try:
                finfo = os.fstat(fd)
                if finfo.st_uid != uid or finfo.st_mode & 0o022:
                    raise ValueError('安装包文件所有者或权限不安全')
                if stat.S_ISDIR(finfo.st_mode):
                    if stat.S_ISLNK(info.st_mode):
                        raise ValueError('拒绝复制目录符号链接')
                    target.mkdir(mode=0o755)
                    os.chown(target, 0, 0)
                    walk_fd(fd, target)
                elif stat.S_ISREG(finfo.st_mode) and finfo.st_size <= 128 * 1024 * 1024:
                    mode = 0o755 if finfo.st_mode & 0o111 else 0o644
                    with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
                        os.fchown(out.fileno(), 0, 0)
                        with os.fdopen(os.dup(fd), 'rb') as incoming:
                            shutil.copyfileobj(incoming, out)
                        os.fchmod(out.fileno(), mode)
                else:
                    raise ValueError('安装包中有非普通文件')
            finally:
                os.close(fd)

    root_fd = os.open(source_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        rinfo = os.fstat(root_fd)
        if rinfo.st_uid != uid or rinfo.st_mode & 0o022:
            raise ValueError('安装包根目录权限不安全')
        destination.mkdir(mode=0o755)
        os.chown(destination, 0, 0)
        walk_fd(root_fd, destination)
    finally:
        os.close(root_fd)


def install(bundle):
    if os.getuid() != 0 or Path('/.dockerenv').exists():
        raise ValueError('请在真实客户端电脑上通过 sudo 安装独立权限助手')
    uid = int(os.environ.get('SUDO_UID', '-1'))
    if uid < 1000:
        raise ValueError('必须由桌面用户使用 sudo，不能给 root 账户建立透明代理')
    bundle = Path(bundle).absolute()
    for check_dir in (bundle, bundle / 'client', bundle / 'client/state', bundle / 'bin', bundle / 'bin/remote-link-agent'):
        dinfo = check_dir.lstat()
        if check_dir.is_symlink() or not stat.S_ISDIR(dinfo.st_mode) or dinfo.st_uid != uid or dinfo.st_mode & 0o022:
            raise ValueError('测试安装包不属于当前桌面用户或路径权限不安全')
    identity = private_record(bundle / 'client/state/public-identity.json', uid)
    authority = private_record(bundle / 'client/state/server-authorization-key.json', uid)
    if set(identity) != {'device_id', 'device_key'} or not re.fullmatch(r'[0-9]{9}', identity['device_id']) or \
            not public_key(identity['device_key']) or not public_key(authority):
        raise ValueError('请先启动新版客户端完成 TLS 设备登记')
    key_path = bundle / 'client/state/device.ed25519'
    private_record.__name__  # keep private check explicit
    kinfo = key_path.lstat()
    if key_path.is_symlink() or not stat.S_ISREG(kinfo.st_mode) or kinfo.st_uid != uid or kinfo.st_mode & 0o077:
        raise ValueError('本机设备私钥权限无效')
    if Identity(key_path).public != identity['device_key']:
        raise ValueError('本机设备身份不匹配')
    source = bundle / 'bin/remote-link-agent'
    if not (source / 'remote-link-agent').is_file():
        raise ValueError('缺少冻结二进制运行时；安装不下载依赖')
    unit = f'remote-link-test-net-{uid}'
    destination = Path(f'/opt/remote-link-test/net-helper-{uid}')
    configuration = Path(f'/etc/remote-link-test/net-helper-{uid}.json')
    capabilities = firewall_capabilities()
    for root in (destination.parent, configuration.parent):
        root.mkdir(mode=0o755, exist_ok=True)
        for parent in (root, *root.parents):
            root_owned(parent, directory=True)
    expected = {'uid': uid, **identity, 'authority': authority}
    if destination.exists() or configuration.exists() or destination.is_symlink() or configuration.is_symlink():
        recover_existing(destination, configuration, expected, unit, capabilities)
        print('[内网助手] 已核验并恢复本设备的现有助手；未覆盖配置、未设置开机自启，原有 VPN／frp 不变。')
        return
    if helper_state(unit)['LoadState'] != 'not-found':
        raise ValueError('存在同名服务但安装不完整，拒绝覆盖')
    copy_regular_tree_safe(source, destination, uid)
    private_json(configuration, expected)
    binary = destination / 'remote-link-agent'
    start_helper(unit, binary, configuration, capabilities)
    print('[内网助手] 独立权限助手已安装并启动；未设置开机自启，原有 VPN／frp 不变。')
