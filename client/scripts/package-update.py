"""Build a clean offline binary UPDATE from build outputs, never live installs.

This payload alone is deliberately not a public first-install package. The
standard package-deb.py wrapper adds the public certificate and new-computer
metadata. Never bundle a copied agent key or a shared enrollment credential.
"""
import argparse
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'runtime'))
from bundle_update import ROOTS, MAX_SIZE, MAX_FILES, inspect_payload, safe_path


def copy_file(source, target):
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o700 if os.access(source, os.X_OK) else 0o600)


def freeze_data(source, target):
    source = source.resolve()
    for file in source.rglob('*'):
        if file.is_dir():
            continue
        resolved = file.resolve()
        if not file.is_file() or not resolved.is_relative_to(source):
            raise ValueError('frozen runtime contains an external link or non-file')
        copy_file(resolved, target / file.relative_to(source))


def build(output, frozen, version, *, target, tools_root=None, build_updater=True):
    output, frozen, target = Path(output).absolute(), Path(frozen).absolute(), Path(target).absolute()
    if output.exists():
        raise ValueError('output already exists; never overwrite an earlier artifact')
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True)
    stage = output / 'payload'
    stage.mkdir(mode=0o700)
    freeze_data(frozen, stage / 'bin/remote-link-agent')
    for name in ('remote-link-desktop', 'remote-link-capture'):
        copy_file(target / name, stage / 'bin' / name)
    copy_file(ROOT / 'desktop/assets/remote-link.svg', stage / 'assets/remote-link.svg')
    # Only named OS executables and their ELF dependencies. Never copy any
    # installed client's config, state, logs, keys, account or dot-directory.
    tools = [('ssh', '/usr/bin/ssh'), ('ssh-keygen', '/usr/bin/ssh-keygen'),
             ('sshd', '/usr/sbin/sshd'), ('gdbus', '/usr/bin/gdbus'),
             ('ip', '/usr/sbin/ip')]
    binaries = [stage / 'bin/remote-link-desktop', stage / 'bin/remote-link-capture']
    for name, source in tools:
        directory = 'sbin' if name == 'sshd' else 'bin'
        destination = stage / 'tools/usr' / directory / name
        copy_file(Path(source).resolve(), destination)
        subprocess.run(['strip', '--strip-all', str(destination)], check=True)
        binaries.append(destination)
    # Keep the existing legacy viewer dependency for installations that still
    # use its supported fallback entry point. It is a developer-extracted
    # distro package, never taken from a user's installed client.
    if tools_root is None:
        raise ValueError('a clean distro tools root is required')
    tools_root = Path(tools_root).absolute()
    viewer = tools_root / 'usr/bin/xtigervncviewer'
    destination = stage / 'tools/usr/bin/xtigervncviewer'
    copy_file(viewer.resolve(), destination)
    subprocess.run(['strip', '--strip-all', str(destination)], check=True)
    binaries.append(destination)
    spec = importlib.util.spec_from_file_location('bundle_dependencies', ROOT / 'scripts/package-linux.py')
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    library_path = stage / 'tools/usr/lib/x86_64-linux-gnu'
    library_path.mkdir(mode=0o700, parents=True)
    for name in ('libfltk.so.1.3', 'libfltk_images.so.1.3'):
        copy_file((tools_root / 'usr/lib/x86_64-linux-gnu' / name).resolve(), library_path / name)
    for binary in binaries:
        for name, source in helpers.dependencies(binary, library_path):
            destination = library_path / name
            if not destination.exists():
                copy_file(source.resolve(), destination)
    notices = stage / 'licenses'
    notices.mkdir(mode=0o700)
    for name in ('Noto-COPYRIGHT.txt', 'Noto-Mono-COPYRIGHT.txt', 'Lucide-LICENSE.txt',
                 'Inter-LICENSE.txt', 'JetBrainsMono-LICENSE.txt', 'qrcode-MIT.txt'):
        copy_file(ROOT / 'desktop/assets' / name, notices / name)
    for name in ('NOTICE', 'LICENSE'):
        copy_file(ROOT / 'capture' / name, notices / ('capture-' + name))
    copy_file(tools_root / 'usr/share/doc/tigervnc-viewer/copyright',
              notices / 'tigervnc-viewer-COPYRIGHT')
    for name in ('libfltk1.3', 'libfltk-images1.3'):
        source = tools_root / 'usr/share/doc' / name / 'copyright'
        if source.is_file():
            copy_file(source, notices / (name + '-COPYRIGHT'))
    # Preserve license texts for the Python dependencies, not their tests,
    # caches, runtime settings or credentials.
    for distribution in importlib.metadata.distributions():
        name = distribution.metadata.get('Name', '')
        if name.lower().replace('_', '-') not in {
                'aiortc', 'aioice', 'av', 'pylibsrtp', 'cryptography', 'pyopenssl',
                'certifi', 'cffi', 'pycparser', 'dnspython', 'ifaddr', 'pyee',
                'google-crc32c', 'typing-extensions'}:
            continue
        for relative in distribution.files or ():
            basename = Path(relative).name
            if basename.upper().startswith(('LICENSE', 'COPYING', 'COPYRIGHT', 'NOTICE')):
                source = Path(distribution.locate_file(relative))
                if source.is_file():
                    copy_file(source, notices / (name + '-' + basename))
    for name in ('openssh-client', 'openssh-server', 'libglib2.0-bin', 'libglib2.0-0',
                 'iproute2', 'python3.10', 'tk8.6', 'tcl8.6'):
        source = Path('/usr/share/doc') / name / 'copyright'
        if source.is_file():
            copy_file(source, notices / (name + '-COPYRIGHT'))
    files = {}
    for source in sorted(stage.rglob('*')):
        if source.is_dir():
            continue
        name = source.relative_to(stage).as_posix()
        safe_path(name)
        if source.is_symlink() or not source.is_file():
            raise ValueError('payload must consist only of normal files')
        files[name] = {'sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                       'size': source.stat().st_size, 'executable': bool(source.stat().st_mode & 0o111)}
    if len(files) > MAX_FILES or sum(row['size'] for row in files.values()) > MAX_SIZE:
        raise ValueError('payload exceeded bounded installer limits')
    manifest = {'format': 1, 'kind': 'existing-installation-update',
        'version': version, 'platform': 'ubuntu-22.04-x86_64-x11',
        'server_compatibility': 'nat-startup-20261020 candidate; production deployment approval required',
        'new_computer_supported': False, 'contains_device_or_account_credentials': False,
        'files': files}
    payload = output / 'payload.tar.gz'
    with tarfile.open(payload, 'x:gz', compresslevel=6) as archive:
        data = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
        entry = tarfile.TarInfo('manifest.json')
        entry.size, entry.mode = len(data), 0o600
        archive.addfile(entry, io.BytesIO(data))
        for name in files:
            entry = archive.gettarinfo(str(stage / name), name)
            entry.uid = entry.gid = entry.mtime = 0
            entry.uname = entry.gname = ''
            with (stage / name).open('rb') as stream:
                archive.addfile(entry, stream)
    inspect_payload(payload)
    (output / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    if not build_updater:
        return stage
    # One executable carries the updater, Python/Tk and exact offline payload.
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--clean', '--noconfirm',
        '--onefile', '--name', 'Remote-Link-' + version + '-linux-x86_64-update',
        '--distpath', str(output / 'dist'), '--workpath', str(output / 'build'),
        '--specpath', str(output / 'spec'), '--paths', str(ROOT / 'runtime'),
        '--hidden-import', 'tkinter', '--add-data', str(payload) + ':.',
        str(ROOT / 'runtime/bundle_update.py')], check=True)
    executable = output / 'dist' / ('Remote-Link-' + version + '-linux-x86_64-update')
    result = {'path': str(executable), 'bytes': executable.stat().st_size,
              'sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
              'payload_sha256': hashlib.sha256(payload.read_bytes()).hexdigest(),
              'version': version, 'platform': manifest['platform'],
              'new_computer_supported': False}
    (output / 'artifact.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    parser.add_argument('--frozen', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--target', default=str(ROOT / 'target/release'))
    parser.add_argument('--tools-root', required=True)
    args = parser.parse_args()
    build(args.output, args.frozen, args.version, target=args.target, tools_root=args.tools_root)
