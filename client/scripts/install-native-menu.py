"""Client-only installation of the bundled executable's desktop entries.

Users launch the executable, not this tool or a shell launcher. Old entries
are backed up; no client identity/config, VPN, service or boot setting changes.
This is an acceptance-bundle shortcut installer, not a signed release installer.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path


def owned_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('拒绝修改符号链接目录')
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
        raise ValueError('安装目录权限不安全')
    return path


def entry(bundle, icon=None):
    executable = str(bundle / 'bin/remote-link-desktop')
    if any(char in executable for char in '\n\r\t'):
        raise ValueError('安装路径含控制字符')
    # Freedesktop Exec quoting, followed by Desktop Entry string unescaping.
    for char in ('\\', '"', '$', '`'):
        executable = executable.replace(char, '\\' + char)
    executable = executable.replace('%', '%%').replace('\\', '\\\\')
    icon = str(icon if icon is not None else bundle / 'assets/remote-link.svg')
    if any(char in icon for char in '\n\r\t'):
        raise ValueError('图标路径含控制字符')
    icon = icon.replace('\\', '\\\\')
    return '\n'.join([
        '[Desktop Entry]', 'Version=1.0', 'Type=Application', 'Name=Remote Link',
        'Name[zh_CN]=Remote Link 远程协作', 'Comment=远程桌面、聊天和内网访问',
        f'Exec="{executable}"', f'Icon={icon}', 'Terminal=false',
        'Categories=Network;RemoteAccess;', 'StartupWMClass=remote-link', '',
    ])


def write_entry(path, text, backup, executable=False):
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid():
            raise ValueError('拒绝覆盖其他用户或符号链接入口')
        shutil.copy2(path, backup / (path.name + '.previous'))
    temporary = path.with_name('.' + path.name + '-' + str(time.time_ns()))
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
        stream.write(text)
    temporary.chmod(0o755 if executable else 0o644)
    temporary.replace(path)


def install_icon(bundle, prefix, backup):
    source = bundle / 'assets/remote-link.svg'
    if source.is_symlink() or not source.is_file() or source.stat().st_uid != os.getuid() or \
            source.stat().st_mode & 0o022 or source.stat().st_size > 262144:
        raise ValueError('安装包缺少安全的应用图标')
    data = source.read_text()
    if not data.strip().startswith('<svg') or '</svg>' not in data:
        raise ValueError('安装包应用图标无效')
    directory = owned_directory(prefix / 'share/icons/hicolor/scalable/apps')
    # Absolute, content-addressed Icon paths avoid a stale per-host icon name
    # cache or a different third-party theme. Keep the canonical theme entry
    # as well for window classes and older pinned shortcuts.
    fingerprint = hashlib.sha256(data.encode()).hexdigest()[:16]
    icon = directory / ('remote-link-' + fingerprint + '.svg')
    for path in (icon, directory / 'remote-link.svg'):
        write_entry(path, data, backup)
    return icon


def install(bundle, prefix=None, desktop=None):
    bundle = Path(bundle).absolute()
    executable = bundle / 'bin/remote-link-desktop'
    if bundle.is_symlink() or executable.is_symlink() or not executable.is_file() or \
            executable.stat().st_uid != os.getuid() or not os.access(executable, os.X_OK):
        raise ValueError('客户端二进制安装无效')
    prefix = owned_directory(Path(prefix) if prefix else Path.home() / '.local')
    applications = owned_directory(prefix / 'share/applications')
    backup = bundle / 'updates/native-entry-v1' / ('menu-backup-' + str(time.time_ns()))
    backup.mkdir(parents=True, mode=0o700)
    icon = install_icon(bundle, prefix, backup)
    value = entry(bundle, icon)
    write_entry(applications / 'remote-link.desktop', value, backup)
    if desktop:
        directory = owned_directory(Path(desktop))
        shortcut = directory / 'Remote Link.desktop'
        write_entry(shortcut, value, backup, executable=True)
        if shutil.which('gio'):
            subprocess.run(['gio', 'set', str(shortcut), 'metadata::trusted', 'true'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            subprocess.run(['gio', 'set', str(shortcut), 'metadata::custom-icon', icon.as_uri()],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    if shutil.which('update-desktop-database'):
        subprocess.run(['update-desktop-database', str(applications)], check=True, timeout=5)
    print('[客户端] 应用菜单和桌面图标已统一，原入口、图标和配置留有备份。')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('bundle')
    parser.add_argument('--desktop')
    options = parser.parse_args()
    install(options.bundle, desktop=options.desktop)
