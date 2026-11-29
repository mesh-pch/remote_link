"""Credential-free, offline updater for an EXISTING per-user Linux bundle.

Not a first-install/enrollment solution. No network, sudo, service stop/start,
account/config reads or identity copying. The user must close this product's
processes first. The binary payload has an explicit file allowlist and hashes.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import grp
import pwd
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOTS = frozenset(('bin', 'tools', 'assets', 'licenses'))
MAX_SIZE = 800 * 1024 * 1024
MAX_FILES = 10000
MANAGED_FILES = {'ca.crt': 'client/ca.crt', 'release.json': 'release.json'}


def safe_path(name):
    if not isinstance(name, str) or '\\' in name or any(ord(c) < 32 for c in name):
        raise ValueError('更新包路径无效')
    path = PurePosixPath(name)
    if path.is_absolute() or name != path.as_posix() or '..' in path.parts or \
            len(path.parts) < 2 or path.parts[0] not in ROOTS:
        raise ValueError('更新包包含未授权路径')
    return path


def digest(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def private_primary_group_parent(path, info):
    """Recognize a local user-private primary group, never a shared group.

    Ubuntu commonly creates a user's own working directories as 0775. Their
    group write bit does not grant another user access when the primary group
    is private. Remote/dynamic NSS sources that cannot be enumerated locally
    are deliberately not accepted. No permission or ACL is changed here.
    """
    uid = os.getuid()
    if info.st_uid != uid or info.st_mode & 0o002:
        return False
    try:
        if any(name in os.listxattr(path, follow_symlinks=False)
               for name in ('system.posix_acl_access', 'system.posix_acl_default')):
            return False
        sources = {}
        for line in Path('/etc/nsswitch.conf').read_text().splitlines():
            line = line.split('#', 1)[0]
            if ':' in line:
                key, values = line.split(':', 1)
                if key.strip() in ('passwd', 'group'):
                    sources[key.strip()] = values.split()
        if any(not sources.get(kind) or
               any(value not in ('files', 'systemd') for value in sources[kind])
               for kind in ('passwd', 'group')):
            return False
        user = pwd.getpwuid(uid)
        group = grp.getgrgid(info.st_gid)
        if info.st_gid != user.pw_gid:
            return False
        # Require a real local passwd/group entry, not just a cached NSS row.
        users = [line.split(':') for line in Path('/etc/passwd').read_text().splitlines()]
        groups = [line.split(':') for line in Path('/etc/group').read_text().splitlines()]
        if not any(len(row) == 7 and row[0] == user.pw_name and
                   row[2] == str(uid) and row[3] == str(info.st_gid) for row in users):
            return False
        if not any(len(row) == 4 and row[0] == group.gr_name and
                   row[2] == str(info.st_gid) for row in groups):
            return False
        if any(account.pw_gid == info.st_gid and account.pw_uid not in (0, uid)
               for account in pwd.getpwall()):
            return False
        # Duplicate group names with the same GID can also grant membership;
        # getgrgid() alone only returns the first one.
        members = set(group.gr_mem)
        for candidate in grp.getgrall():
            if candidate.gr_gid == info.st_gid:
                members.update(candidate.gr_mem)
        for row in groups:
            if len(row) == 4 and row[2] == str(info.st_gid):
                members.update(name for name in row[3].split(',') if name)
        if any(pwd.getpwnam(member).pw_uid not in (0, uid) for member in members):
            return False
        return True
    except (OSError, KeyError, ValueError):
        return False


def owned(path, directory=True, private=False, public_group=False):
    path = Path(path).absolute()
    info = path.lstat()
    shared_write = bool(info.st_mode & 0o022)
    if shared_write and public_group and directory and not private:
        shared_write = not private_primary_group_parent(path, info)
    if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or shared_write or \
            (private and info.st_mode & 0o077) or \
            not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError('安装目录权限无效，未修改任何配置')
    # Do not follow a writable/symlink parent into another installation.
    for parent in path.parents:
        if parent == Path('/'):
            break
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError('安装路径不能经过符号链接')
        # Ancestors may have a verified private-primary-group write bit.
        # The bundle itself, files and private state retain strict modes;
        # explicitly selected legacy public directories use the same check.
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX and \
                not private_primary_group_parent(parent, info):
            raise ValueError('安装路径的上级目录不安全')
    return path


def installed(bundle):
    bundle = owned(bundle)
    # Metadata only: never open or copy any of these private files.
    owned(bundle / 'client', private=True)
    owned(bundle / 'client/config.json', directory=False, private=True)
    owned(bundle / 'client/state', private=True)
    if (bundle / 'client/agent-key').exists():
        owned(bundle / 'client/agent-key', directory=False, private=True)
    else:
        # Public releases have only a locally generated private identity.
        # This remains metadata-only; never copy/read it during an update.
        owned(bundle / 'client/state/device.ed25519', directory=False, private=True)
    for root in ROOTS:
        owned(bundle / root, public_group=True)
    owned(bundle / 'bin/remote-link-desktop', directory=False)
    owned(bundle / 'bin/remote-link-agent/remote-link-agent', directory=False)
    return bundle


def idle(bundle, proc=Path('/proc')):
    unit = 'remote-link-test-client-' + hashlib.sha256(str(bundle).encode()).hexdigest()[:12]
    state = subprocess.run(['systemctl', '--user', 'show', unit, '-p', 'ActiveState', '--value'],
        capture_output=True, text=True, timeout=5)
    if state.returncode not in (0, 1, 4) or state.stdout.strip() not in ('', 'inactive', 'failed'):
        raise RuntimeError('Remote Link 后台服务尚未停止，未执行更新')
    for item in proc.iterdir():
        if not item.name.isdigit():
            continue
        try:
            if item.stat().st_uid != os.getuid():
                continue
            executable = os.readlink(item / 'exe').removesuffix(' (deleted)')
            if Path(executable).is_relative_to(bundle / 'bin'):
                raise RuntimeError('Remote Link 仍在运行。请结束连接并退出后台服务后再更新。')
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue


def manifest(archive):
    entry = archive.next()
    if entry is None or entry.name != 'manifest.json' or not entry.isfile() or entry.size > 4 * 1024 * 1024:
        raise ValueError('更新清单无效')
    source = archive.extractfile(entry)
    value = json.loads(source.read())
    return validate_manifest(value)


def validate_manifest(value):
    if not isinstance(value, dict) or value.get('format') != 1 or \
            value.get('kind') not in ('existing-installation-update', 'linux-client-release') or \
            value.get('platform') != 'ubuntu-22.04-x86_64-x11' or \
            not isinstance(value.get('version'), str) or not re.fullmatch(r'[a-zA-Z0-9._-]{1,80}', value['version']):
        raise ValueError('此更新包不适用于当前安装')
    files = value.get('files')
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError('更新文件清单无效')
    size = 0
    for name, row in files.items():
        safe_path(name)
        if not isinstance(row, dict) or set(row) != {'sha256', 'size', 'executable'} or \
                not isinstance(row['sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', row['sha256']) or \
                type(row['size']) is not int or row['size'] < 0 or type(row['executable']) is not bool:
            raise ValueError('更新文件摘要无效')
        size += row['size']
    required = {'bin/remote-link-desktop', 'bin/remote-link-capture',
                'bin/remote-link-agent/remote-link-agent', 'assets/remote-link.svg'}
    if size > MAX_SIZE or not required.issubset(files) or \
            {PurePosixPath(name).parts[0] for name in files} != ROOTS:
        raise ValueError('更新包不完整或过大')
    return value


def inspect_payload(payload):
    if Path(payload).is_dir():
        source = public_file(Path(payload), 'manifest.json')
        if source.stat().st_size > 4 * 1024 * 1024:
            raise ValueError('安装清单过大')
        return validate_manifest(json.loads(source.read_bytes()))
    with tarfile.open(payload, 'r|gz') as archive:
        return manifest(archive)


def public_file(root, relative):
    """A package source can be root-owned or belong to this desktop user.

    It is never executed as root by this installer. Reject symlinks and
    writable parents before consuming it, then verify every copied hash.
    """
    root = Path(root).absolute()
    path = root / relative
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, os.getuid()) or \
                (info.st_mode & 0o022 and not (item != path and info.st_mode & stat.S_ISVTX)):
            raise ValueError('安装包来源权限无效')
        if item == path and not stat.S_ISREG(info.st_mode):
            raise ValueError('安装包文件类型无效')
        if item != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError('安装包目录类型无效')
    return path


def unpack_directory(source, destination):
    destination = owned(destination, private=True)
    info = inspect_payload(source)
    for name, row in info['files'].items():
        safe_path(name)
        origin = public_file(source, name)
        if origin.stat().st_size != row['size']:
            raise ValueError('安装包文件大小不符')
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # mkdir(parents=True) may use the current umask for intermediates.
        for parent in target.parents:
            if parent == destination:
                break
            parent.chmod(0o700)
            owned(parent, private=True)
        result = hashlib.sha256()
        with origin.open('rb') as incoming, target.open('xb') as output:
            remaining = row['size']
            while remaining:
                block = incoming.read(min(remaining, 1024 * 1024))
                if not block:
                    raise ValueError('安装包文件被截断')
                output.write(block)
                result.update(block)
                remaining -= len(block)
            if incoming.read(1):
                raise ValueError('安装包文件在复制中发生变化')
            output.flush()
            os.fsync(output.fileno())
        if result.hexdigest() != row['sha256']:
            raise ValueError('安装包完整性校验失败')
        target.chmod(0o700 if row['executable'] else 0o600)
    return info


def unpack(payload, destination):
    if Path(payload).is_dir():
        return unpack_directory(payload, destination)
    destination = owned(destination, private=True)
    with tarfile.open(payload, 'r|gz') as archive:
        info = manifest(archive)
        found = set()
        first = True
        for entry in archive:
            # tarfile iteration also yields the member read by next().
            if entry.name == 'manifest.json' and first:
                first = False
                continue
            first = False
            path = safe_path(entry.name)
            row = info['files'].get(entry.name)
            if row is None or entry.name in found or not entry.isfile() or entry.size != row['size']:
                raise ValueError('更新包文件与清单不一致')
            found.add(entry.name)
            target = destination.joinpath(*path.parts)
            parent = destination
            for part in path.parts[:-1]:
                parent /= part
                parent.mkdir(mode=0o700, exist_ok=True)
                owned(parent, private=True)
            source = archive.extractfile(entry)
            result = hashlib.sha256()
            remaining = entry.size
            with target.open('xb') as output:
                while remaining:
                    block = source.read(min(remaining, 1024 * 1024))
                    if not block:
                        raise ValueError('更新包意外结束')
                    output.write(block)
                    result.update(block)
                    remaining -= len(block)
                output.flush()
                os.fsync(output.fileno())
            if result.hexdigest() != row['sha256']:
                raise ValueError('更新包完整性校验失败')
            target.chmod(0o700 if row['executable'] else 0o600)
        if found != set(info['files']):
            raise ValueError('更新包缺少文件')
    return info


def write_record(path, value):
    # All callers use new private transaction directories and files.
    with Path(path).open('x') as output:
        os.chmod(path, 0o600)
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.flush()
        os.fsync(output.fileno())


@contextmanager
def update_lock(updates):
    owned(updates, private=True)
    descriptor = os.open(updates / '.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('更新锁权限无效')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('已有更新程序正在运行') from None
        yield
    finally:
        os.close(descriptor)


def probe(bundle):
    environment = {**os.environ,
        'LD_LIBRARY_PATH': str(bundle / 'tools/usr/lib/x86_64-linux-gnu'),
        'PATH': str(bundle / 'tools/usr/bin') + ':' + str(bundle / 'tools/usr/sbin') + ':/usr/bin:/bin'}
    for command in ([str(bundle / 'bin/remote-link-desktop'), '--version'],
                    [str(bundle / 'bin/remote-link-agent/remote-link-agent'), '--help']):
        result = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        if result.returncode:
            raise RuntimeError('新程序启动检查失败，正在恢复旧版本')


def apply(payload, bundle, *, check_idle=idle, check_probe=probe):
    bundle = installed(bundle)
    check_idle(bundle)
    root = bundle / 'updates'
    root.mkdir(mode=0o700, exist_ok=True)
    owned(root, public_group=True)
    updates = root
    if root.stat().st_mode & 0o077:
        # Historical acceptance bundles used 0755/0775 for public update
        # evidence. Do not chmod a user's existing directory. Our new private
        # transactions live below a dedicated owner-only child instead.
        updates = root / 'package-updates'
        updates.mkdir(mode=0o700, exist_ok=True)
    owned(updates, private=True)
    with update_lock(updates):
        return apply_locked(payload, bundle, updates, check_idle, check_probe)


def apply_locked(payload, bundle, updates, check_idle, check_probe):
    # Do not overwrite an interrupted transaction after power loss or SIGKILL.
    # Its exact old/new directories remain available for explicit recovery.
    for directory in (bundle / 'updates', bundle / 'updates/package-updates'):
        for prior in directory.glob('offline-update-*'):
            if (prior / 'plan.json').exists() and not any(
                    (prior / name).exists() for name in ('complete.json', 'failed.json')):
                raise RuntimeError('存在未完成的更新记录，请先恢复上次更新')
    transaction = Path(tempfile.mkdtemp(prefix='offline-update-', dir=updates))
    stage = transaction / 'new'
    stage.mkdir(mode=0o700)
    backup = transaction / 'previous'
    backup.mkdir(mode=0o700)
    info = unpack(payload, stage)
    managed = {}
    next_metadata = transaction / 'next-metadata'
    old_metadata = backup / 'metadata'
    if info['kind'] == 'linux-client-release':
        if 'assets/server-ca.crt' not in info['files']:
            raise ValueError('发布包缺少公开证书')
        next_metadata.mkdir(mode=0o700)
        old_metadata.mkdir(mode=0o700)
        # Only the public trust anchor and our release marker are managed.
        # Device keys, account recovery references and config are never read.
        ca = next_metadata / 'ca.crt'
        with ca.open('xb') as output:
            output.write((stage / 'assets/server-ca.crt').read_bytes())
            output.flush()
            os.fsync(output.fileno())
        ca.chmod(0o600)
        manifest_hash = (digest(Path(payload) / 'manifest.json') if Path(payload).is_dir()
                         else hashlib.sha256(json.dumps(info, sort_keys=True).encode()).hexdigest())
        write_record(next_metadata / 'release.json', {
            'version': info['version'], 'manifest_sha256': manifest_hash})
        for name, relative in MANAGED_FILES.items():
            target = bundle / relative
            exists = target.exists() or target.is_symlink()
            if exists:
                owned(target, directory=False, private=True)
            managed[name] = {'path': relative, 'previous': exists,
                             'sha256': digest(next_metadata / name)}
    write_record(transaction / 'plan.json', {'bundle': str(bundle), 'manifest': info,
                 'created_at': int(time.time()), 'configuration_copied': False,
                 'managed_files': managed})
    moved, placed = [], []
    metadata_moved, metadata_placed = [], []
    try:
        check_idle(bundle)
        for root in sorted(ROOTS):
            os.replace(bundle / root, backup / root)
            moved.append(root)
            os.replace(stage / root, bundle / root)
            placed.append(root)
        for name, row in managed.items():
            if row['previous']:
                os.replace(bundle / row['path'], old_metadata / name)
                metadata_moved.append(name)
            os.replace(next_metadata / name, bundle / row['path'])
            metadata_placed.append(name)
        check_probe(bundle)
        write_record(transaction / 'complete.json', {'version': info['version'], 'restored': False})
    except BaseException:
        for name in reversed(metadata_placed):
            os.replace(bundle / managed[name]['path'], next_metadata / name)
        for name in reversed(metadata_moved):
            os.replace(old_metadata / name, bundle / managed[name]['path'])
        for root in reversed(placed):
            os.replace(bundle / root, stage / root)
        for root in reversed(moved):
            os.replace(backup / root, bundle / root)
        write_record(transaction / 'failed.json', {'restored': True})
        raise
    return transaction


def rollback(transaction, *, check_idle=idle, check_probe=probe):
    transaction = owned(transaction, private=True)
    owned(transaction / 'plan.json', directory=False, private=True)
    plan = json.loads((transaction / 'plan.json').read_text())
    bundle = installed(Path(plan['bundle']))
    if transaction.parent not in (bundle / 'updates', bundle / 'updates/package-updates') or \
            not transaction.name.startswith('offline-update-'):
        raise ValueError('回退记录与安装目录不匹配')
    with update_lock(transaction.parent):
        rollback_locked(transaction, bundle, plan, check_idle, check_probe)


def rollback_locked(transaction, bundle, plan, check_idle, check_probe):
    if not (transaction / 'complete.json').is_file() or (transaction / 'rollback.json').exists():
        raise ValueError('此更新不可重复回退')
    for name, row in plan['manifest']['files'].items():
        safe_path(name)
        path = bundle / name
        owned(path, directory=False)
        if digest(path) != row['sha256']:
            raise ValueError('安装文件已再次修改，拒绝覆盖后续更新')
    managed = plan.get('managed_files', {})
    if not isinstance(managed, dict):
        raise ValueError('回退记录无效')
    for name, row in managed.items():
        if name not in MANAGED_FILES or not isinstance(row, dict) or \
                row.get('path') != MANAGED_FILES[name] or type(row.get('previous')) is not bool:
            raise ValueError('回退记录包含未授权路径')
        target = owned(bundle / row['path'], directory=False, private=True)
        if digest(target) != row.get('sha256'):
            raise ValueError('安装元数据已再次修改，拒绝覆盖后续更新')
        if row['previous']:
            owned(transaction / 'previous/metadata' / name, directory=False, private=True)
    previous = owned(transaction / 'previous', private=True)
    for root in ROOTS:
        owned(previous / root, public_group=True)
    check_idle(bundle)
    replaced = Path(tempfile.mkdtemp(prefix='rollback-attempt-', dir=transaction))
    moved, placed = [], []
    metadata_moved, metadata_placed = [], []
    replaced_metadata = replaced / 'metadata'
    replaced_metadata.mkdir(mode=0o700)
    try:
        for root in sorted(ROOTS):
            os.replace(bundle / root, replaced / root)
            moved.append(root)
            os.replace(previous / root, bundle / root)
            placed.append(root)
        for name, row in managed.items():
            os.replace(bundle / row['path'], replaced_metadata / name)
            metadata_moved.append(name)
            if row['previous']:
                os.replace(previous / 'metadata' / name, bundle / row['path'])
                metadata_placed.append(name)
        check_probe(bundle)
        write_record(transaction / 'rollback.json', {'restored': True})
    except BaseException:
        for name in reversed(metadata_placed):
            os.replace(bundle / managed[name]['path'], previous / 'metadata' / name)
        for name in reversed(metadata_moved):
            os.replace(replaced_metadata / name, bundle / managed[name]['path'])
        for root in reversed(placed):
            os.replace(bundle / root, previous / root)
        for root in reversed(moved):
            os.replace(replaced / root, bundle / root)
        write_record(replaced / 'failed.json', {'updated_version_restored': True})
        raise


def main():
    parser = argparse.ArgumentParser(description='Remote Link 离线更新器（仅更新已有安装，不含账户或设备凭据）')
    parser.add_argument('--inspect', action='store_true')
    parser.add_argument('--apply', metavar='EXISTING_INSTALLATION')
    parser.add_argument('--rollback', metavar='TRANSACTION')
    args = parser.parse_args()
    payload = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent)) / 'payload.tar.gz'
    if args.inspect:
        print(json.dumps({k: v for k, v in inspect_payload(payload).items() if k != 'files'}, ensure_ascii=False))
        return
    if args.apply:
        print(str(apply(payload, Path(args.apply).absolute())))
        return
    if args.rollback:
        rollback(Path(args.rollback).absolute())
        return
    # The frozen executable bundles Python/Tk; customers never install them.
    import tkinter as tk
    from tkinter import filedialog, messagebox
    window = tk.Tk()
    window.title('Remote Link · 离线更新')
    window.geometry('520x235')
    window.resizable(False, False)
    frame = tk.Frame(window, padx=24, pady=20)
    frame.pack(fill='both', expand=True)
    tk.Label(frame, text='更新 Remote Link', font=('', 16)).pack(anchor='w')
    tk.Label(frame, text='仅用于已有安装。新电脑自动登记尚未开放。\n账户与设置保留；不会更改 VPN 或 frpc。',
             justify='left', pady=12).pack(anchor='w')
    selected = tk.StringVar()
    row = tk.Frame(frame)
    row.pack(fill='x')
    tk.Entry(row, textvariable=selected, width=48).pack(side='left', expand=True, fill='x')
    tk.Button(row, text='选择目录', command=lambda: selected.set(
        filedialog.askdirectory(title='选择已有 Remote Link 安装目录') or selected.get())).pack(side='right')
    def install():
        try:
            if not selected.get():
                raise ValueError('未选择已有安装')
            transaction = apply(payload, Path(selected.get()).absolute())
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            messagebox.showerror('未完成更新', '请确认选择了已有安装目录，并已退出 Remote Link 及后台服务。\n'
                '账户与设备配置未修改。请保留 updates 中的记录；如遇异常中断，请勿反复安装。')
            return
        messagebox.showinfo('更新完成', '请从原来的应用图标打开。\n回退记录：' + str(transaction))
        window.destroy()
    tk.Button(frame, text='安装更新', command=install, padx=14, pady=4).pack(anchor='e', pady=16)
    window.mainloop()


if __name__ == '__main__':
    main()
