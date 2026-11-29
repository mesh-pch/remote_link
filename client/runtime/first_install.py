"""User-owned first installation from a credential-free, offline .deb payload.

No sudo, downloads, shell, VPN edits, copied device keys or account sessions.
The OS package only owns public binaries/assets. Each desktop user creates
their own private bundle and Ed25519 key on first launch.
"""
import configparser
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile

from bundle_update import (ROOTS, apply, digest, idle, inspect_payload, installed,
                           owned, probe, public_file, unpack_directory, update_lock,
                           write_record)
from device_bootstrap import node_name
from identity import Identity

# Fallback documentation address (RFC 5737) for synthetic non-PEM test fixtures;
# real release bundles read the server IPv4 SAN directly from assets/server-ca.crt.
DEFAULT_SERVER_IP = '203.0.113.10'
PACKAGE_ROOT = Path('/usr/lib/remote-link')


def certificate_server_ip(ca_path):
    data = Path(ca_path).read_bytes()
    if b'-----BEGIN CERTIFICATE-----' not in data:
        return DEFAULT_SERVER_IP
    from cryptography import x509
    certificate = x509.load_pem_x509_certificate(data)
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        addresses = [str(ip) for ip in san.get_values_for_type(x509.IPAddress) if ip.version == 4]
        if len(addresses) == 1:
            return addresses[0]
    except x509.ExtensionNotFound:
        pass
    raise ValueError('服务端证书缺少唯一 IPv4 SAN 地址')


def check_release(source):
    manifest = inspect_payload(source)
    if manifest['kind'] != 'linux-client-release' or \
            manifest.get('new_computer_supported') is not True or \
            manifest.get('contains_device_or_account_credentials') is not False or \
            'assets/server-ca.crt' not in manifest['files']:
        raise ValueError('此安装包不支持新电脑，未生成或复制设备身份')
    public_file(source, 'assets/server-ca.crt')
    return manifest


def x11_environment(environment):
    display = environment.get('DISPLAY', '')
    authority = environment.get('XAUTHORITY', '')
    # Linux release scope is an unlocked X11 desktop. Do not weaken the
    # desktop/permission check or silently use another user's display.
    if environment.get('XDG_SESSION_TYPE') == 'wayland':
        raise ValueError('此 Linux 安装包目前支持 X11 桌面，不支持 Wayland 远控')
    import re
    if not re.fullmatch(r':[0-9]{1,5}(?:\.[0-9]{1,3})?', display):
        raise ValueError('请在本机图形桌面中打开 Remote Link')
    candidate = Path(authority) if authority else Path.home() / '.Xauthority'
    if not candidate.is_absolute():
        raise ValueError('桌面授权路径无效')
    info = candidate.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or \
            info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError('无法验证当前桌面的显示授权')
    return display, str(candidate)


def create(source, target, environment, *, check_probe=probe):
    """Atomic clean install. If validation fails, keep evidence, no live path."""
    target = Path(target).absolute()
    parent = owned(target.parent, private=True)
    if target.exists() or target.is_symlink():
        raise ValueError('已有安装，拒绝重新生成设备身份')
    manifest = check_release(source)
    display, authority = x11_environment(environment)
    stage = Path(tempfile.mkdtemp(prefix='.remote-link-install-', dir=parent))
    try:
        unpack_directory(source, stage)
        private = stage / 'client'
        private.mkdir(mode=0o700)
        (private / 'state').mkdir(mode=0o700)
        (private / 'desktop').mkdir(mode=0o700)
        identity = Identity(private / 'state/device.ed25519')
        server_ip = certificate_server_ip(stage / 'assets/server-ca.crt')
        configuration = {
            'node': node_name(identity.public), 'name': socket.gethostname()[:64] or 'My computer',
            'server_ip': server_ip, 'tools': '../tools',
            'first_installation_id': secrets.token_hex(16),
            'display': display, 'xauthority': authority,
        }
        write_record(private / 'config.json', configuration)
        shutil.copyfile(stage / 'assets/server-ca.crt', private / 'ca.crt')
        (private / 'ca.crt').chmod(0o600)
        write_record(stage / 'release.json', {
            'version': manifest['version'], 'new_identity_generated_locally': True,
            'manifest_sha256': digest(Path(source) / 'manifest.json')})
        check_probe(stage)
        # No network or account operation occurs before this atomic commit.
        os.rename(stage, target)
        return target
    except BaseException:
        # Retain the private staged files for diagnosis; never copy them into
        # another installation or a release package on retry.
        raise


def legacy_bundle(home):
    """Only recognize the exact per-user native menu format from our product."""
    menu = Path(home) / '.local/share/applications/remote-link.desktop'
    if not menu.exists():
        return None
    owned(menu, directory=False)
    if menu.stat().st_size > 8192:
        raise ValueError('已有菜单配置异常，拒绝替换')
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(menu.read_text())
    args = shlex.split(parser['Desktop Entry'].get('Exec', ''))
    if not args:
        return None
    binary = Path(args[0])
    if binary == Path('/usr/bin/remote-link') or binary.is_relative_to(PACKAGE_ROOT):
        return None
    if not binary.is_absolute() or binary.name != 'remote-link-desktop' or binary.parent.name != 'bin' or \
            len(args) not in (1, 3) or len(args) == 3 and args[1] != '--config-dir':
        raise ValueError('已有 Remote Link 菜单不是可识别的原生安装，未覆盖')
    if len(args) == 3 and Path(args[2]) != binary.parent.parent / 'client/desktop':
        raise ValueError('已有菜单使用独立配置目录，未修改安装')
    return installed(binary.parent.parent)


def registered_bundle(parent):
    target = parent / 'installation.json'
    if not target.exists() and not target.is_symlink():
        return None
    owned(target, directory=False, private=True)
    if target.stat().st_size > 8192:
        raise ValueError('安装位置记录无效')
    value = json.loads(target.read_text())
    if not isinstance(value, dict) or set(value) != {'format', 'bundle'} or \
            value['format'] != 1 or not isinstance(value['bundle'], str) or \
            not Path(value['bundle']).is_absolute():
        raise ValueError('安装位置记录无效')
    return installed(Path(value['bundle']))


def register_bundle(parent, bundle):
    """Remember a legacy root before changing its menu; never copy its state."""
    target = parent / 'installation.json'
    value = {'format': 1, 'bundle': str(bundle)}
    if target.exists():
        owned(target, directory=False, private=True)
        if json.loads(target.read_text()) == value:
            return
        raise ValueError('已有另一安装位置，未创建第二台设备')
    temporary = parent / ('installation-' + secrets.token_hex(8) + '.json')
    write_record(temporary, value)
    os.replace(temporary, target)


def migrate_menu(home, parent, bundle):
    """Replace only our recognized per-user shortcut, retaining a backup.

    A same-name user entry masks the deb's system entry. Leaving its direct
    binary Exec in place would silently skip every later package upgrade.
    """
    menu = home / '.local/share/applications/remote-link.desktop'
    if not menu.exists():
        return
    owned(menu, directory=False)
    if menu.stat().st_size > 8192:
        raise ValueError('已有菜单配置异常，未修改入口')
    text = menu.read_text()
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(text)
    args = shlex.split(parser['Desktop Entry'].get('Exec', ''))
    if args == ['/usr/bin/remote-link']:
        return
    if not args or Path(args[0]) != bundle / 'bin/remote-link-desktop':
        return  # An unrelated/user-customized shortcut is not ours to replace.
    lines = text.splitlines(keepends=True)
    section, replaced = False, False
    for index, line in enumerate(lines):
        if line.strip().startswith('['):
            section = line.strip() == '[Desktop Entry]'
        elif section and line.split('=', 1)[0].strip() == 'Exec':
            lines[index] = 'Exec=/usr/bin/remote-link\n'
            replaced = True
    if not replaced:
        raise ValueError('已有菜单缺少启动入口')
    backup = parent / ('menu-before-package-' + secrets.token_hex(8) + '.desktop')
    with backup.open('x') as output:
        os.chmod(backup, 0o600)
        output.write(text)
    temporary = menu.with_name('.remote-link-' + secrets.token_hex(8) + '.desktop')
    with temporary.open('x') as output:
        os.chmod(temporary, 0o644)
        output.write(''.join(lines))
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, menu)


def quoted_desktop_path(path):
    """Match local_desktop.rs's Desktop Entry and Exec escaping exactly."""
    text = str(path)
    if any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in text):
        raise ValueError('启动路径无效')
    text = text.replace('\\', '\\\\').replace('"', '\\"').replace('`', '\\`') \
        .replace('$', '\\$').replace('%', '%%')
    return '"' + text.replace('\\', '\\\\') + '"'


def migrate_autostart(home, parent, bundle, environment):
    """Retarget one exact existing entry; never create/enable autostart.

    The installation ID comes from this bundle's owner-only desktop settings,
    not a directory scan. A missing, custom, foreign or unsafe entry is left
    untouched. Keep disabled flags and all private preferences unchanged.
    """
    preferences = bundle / 'client/desktop/desktop.json'
    if not preferences.exists() and not preferences.is_symlink():
        return
    owned(preferences, directory=False, private=True)
    if preferences.stat().st_size > 65536:
        return
    try:
        installation = json.loads(preferences.read_text()).get('installation_id')
    except (ValueError, AttributeError):
        return
    if not isinstance(installation, str) or not re.fullmatch(r'desktop-[0-9a-fA-F]{32}', installation):
        return
    configured = environment.get('XDG_CONFIG_HOME', '')
    root = Path(configured) if configured else home / '.config'
    if not root.is_absolute():
        return
    directory = root / 'autostart'
    entry = directory / ('remote-link-' + installation[8:] + '.desktop')
    try:
        owned(root, public_group=True)
        owned(directory, public_group=True)
        owned(entry, directory=False)
    except (OSError, ValueError):
        return
    info = entry.stat()
    if info.st_size > 8192:
        return
    try:
        text = entry.read_text()
    except UnicodeError:
        return
    old_exec = 'Exec=' + quoted_desktop_path(bundle / 'bin/remote-link-desktop') + \
        ' --config-dir ' + quoted_desktop_path(bundle / 'client/desktop') + '\n'
    # The product's original canonical entry, with only conventional disabled
    # flags allowed. Any extra args, sections or customization remain user's.
    lines = text.splitlines(keepends=True)
    hidden = [line for line in lines if line.startswith('Hidden=')]
    if len(hidden) > 1 or hidden and hidden[0] not in ('Hidden=true\n', 'Hidden=false\n'):
        return
    visible_text = ''.join(line for line in lines if not line.startswith('Hidden='))
    expected = [('[Desktop Entry]\nType=Application\nName=Remote Link\n' + old_exec +
                 'Terminal=false\nStartupWMClass=remote-link\n'
                 'X-GNOME-Autostart-enabled=' + enabled + '\n'
                 'X-Remote-Link-Installation=' + installation + '\n')
                for enabled in ('true', 'false')]
    if visible_text not in expected:
        return
    updated = text.replace(old_exec, 'Exec=/usr/bin/remote-link\n', 1)
    backup = parent / ('autostart-before-package-' + secrets.token_hex(8) + '.desktop')
    with backup.open('x') as output:
        os.chmod(backup, 0o600)
        output.write(text)
        output.flush()
        os.fsync(output.fileno())
    temporary = directory / ('.remote-link-' + secrets.token_hex(8) + '.desktop')
    try:
        with temporary.open('x') as output:
            os.chmod(temporary, stat.S_IMODE(info.st_mode))
            output.write(updated)
            output.flush()
            os.fsync(output.fileno())
        owned(entry, directory=False)
        if entry.read_text() != text:
            raise ValueError('启动位置发生变化，未覆盖')
        os.replace(temporary, entry)
    finally:
        if temporary.exists():
            temporary.unlink()


def prepare(source, home, environment, *, check_idle=idle, check_probe=probe):
    """Upgrade only public program files; preserve existing device/account state."""
    source, home = Path(source).absolute(), Path(home).absolute()
    info = check_release(source)
    parent = home
    for name in ('.local', 'share', 'remote-link'):
        parent = parent / name
        parent.mkdir(mode=0o700, exist_ok=True)
        owned(parent, public_group=name != 'remote-link')
    owned(parent, private=True)
    with update_lock(parent):
        bundle = registered_bundle(parent) or legacy_bundle(home) or parent / 'installation'
        if not bundle.exists():
            bundle = create(source, bundle, environment, check_probe=check_probe)
        else:
            installed(bundle)
            marker = bundle / 'release.json'
            prior = {}
            if marker.exists():
                owned(marker, directory=False, private=True)
                prior = json.loads(marker.read_text())
            if prior.get('manifest_sha256') != digest(source / 'manifest.json'):
                # CA and release marker are part of the same transaction as
                # binaries; rollback must never leave a false current marker.
                apply(source, bundle, check_idle=check_idle, check_probe=check_probe)
        register_bundle(parent, bundle)
        migrate_menu(home, parent, bundle)
        migrate_autostart(home, parent, bundle, environment)
        return bundle


def launch(source=PACKAGE_ROOT):
    if os.getuid() == 0:
        raise ValueError('请用普通桌面用户打开 Remote Link，不要使用 root')
    os.umask(0o077)
    bundle = prepare(source, Path.home(), os.environ)
    environment = dict(os.environ)
    environment['LD_LIBRARY_PATH'] = str(bundle / 'tools/usr/lib/x86_64-linux-gnu')
    environment['PATH'] = str(bundle / 'tools/usr/bin') + ':' + str(bundle / 'tools/usr/sbin') + ':/usr/bin:/bin'
    # A GUI can start in an offline session: the bundled device worker handles
    # physical-network readiness and bounded retry, without borrowing a VPN.
    os.execve(str(bundle / 'bin/remote-link-desktop'),
              [str(bundle / 'bin/remote-link-desktop'), '--config-dir', str(bundle / 'client/desktop')],
              environment)


def main(source=PACKAGE_ROOT):
    try:
        launch(source)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError,
            configparser.Error, KeyError) as error:
        # Never put private configuration, tokens or exception details in a
        # launch dialog. Keep the known old install and update evidence.
        message = ('Remote Link 未能完成安装或更新。请先退出本软件的远控、聊天与内网连接，'
                   '再退出后台服务后重试。\n原有设备身份与账户未被覆盖。'
                   '\n本安装包适用于 Ubuntu 22.04 x86_64 的 X11 桌面。')
        categories = {
            '安装目录权限无效，未修改任何配置': 'installation_permissions',
            '安装路径的上级目录不安全': 'unsafe_parent_directory',
            '安装路径不能经过符号链接': 'symlink_parent',
            'Remote Link 后台服务尚未停止，未执行更新': 'background_service_running',
            'Remote Link 仍在运行。请结束连接并退出后台服务后再更新。': 'client_still_running',
            '存在未完成的更新记录，请先恢复上次更新': 'unfinished_update',
            '安装包来源权限无效': 'package_source_permissions',
            '新程序启动检查失败，正在恢复旧版本': 'new_binary_probe_failed',
        }
        category = categories.get(str(error), type(error).__name__)
        if isinstance(error, OSError) and error.errno is not None:
            category = 'filesystem_errno_' + str(error.errno)
        # Never print exception values, command arguments, paths or a
        # traceback: only fixed categories and public recovery guidance.
        print('[Remote Link] launch_failed: ' + category + '\n' + message,
              file=__import__('sys').stderr)
        try:
            import tkinter
            from tkinter import messagebox
            window = tkinter.Tk()
            window.withdraw()
            messagebox.showerror('Remote Link', message)
            window.destroy()
        except Exception:
            pass
        return 1
    return 0
