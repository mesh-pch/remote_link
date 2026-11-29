"""Assemble an Ubuntu 22.04 x86_64 acceptance bundle, never a release claim.

Build dependencies are developer-only. The result contains executable UI,
frozen agent/Python runtime, VNC tools and non-glibc ELF dependencies. No
server private key, another device's key, Cargo or source tree is included.
Actual compatibility and dependency closure must still be tested on hosts.
"""
import argparse
import importlib.metadata
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', str(ROOT / 'target'))).absolute()


def dependencies(binary, library_path):
    environment = os.environ.copy()
    environment['LD_LIBRARY_PATH'] = str(library_path)
    output = subprocess.check_output(['ldd', str(binary)], env=environment, text=True)
    if 'not found' in output:
        raise RuntimeError('bundled tool has unresolved ELF dependency')
    result = []
    for line in output.splitlines():
        found = re.match(r'\s*([^ ]+) => (/[^ ]+) ', line)
        if found:
            name, path = found.groups()
            # Keep the host glibc/loader ABI and graphics drivers; do not
            # mix a private libc into arbitrary Linux hosts.
            if name not in ('libc.so.6', 'libm.so.6', 'libpthread.so.0',
                            'libdl.so.2', 'librt.so.1', 'libresolv.so.2'):
                result.append((name, Path(path)))
    return result


def main(package, frozen):
    package, frozen = Path(package), Path(frozen)
    if not (package / 'client/config.json').is_file():
        raise ValueError('expected an existing private client installation')
    os.umask(0o077)
    (package / 'bin').mkdir(mode=0o700, exist_ok=True)
    destination = package / 'bin/remote-link-agent'
    if destination.exists():
        raise ValueError('refusing to overwrite an already installed frozen runtime')
    shutil.copytree(frozen, destination)
    # Toolchain/vendor data may retain group-writable modes. Normalize only
    # the copied runtime, never the developer's dependency/source tree.
    for item in (destination, *destination.rglob('*')):
        if item.is_symlink():
            if not item.resolve().is_relative_to(destination.resolve()):
                raise ValueError('frozen runtime contains an outside dependency link')
            continue
        item.chmod(0o700 if item.is_dir() or item.stat().st_mode & 0o111 else 0o600)
    shutil.copy2(TARGET / 'release/remote-link-desktop', package / 'bin/remote-link-desktop')
    shutil.copy2(TARGET / 'release/remote-link-capture', package / 'bin/remote-link-capture')
    assets = package / 'assets'
    assets.mkdir(mode=0o700, exist_ok=True)
    shutil.copy2(ROOT / 'desktop/assets/remote-link.svg', assets / 'remote-link.svg')
    (assets / 'remote-link.svg').chmod(0o644)
    scripts = package / 'scripts'
    scripts.mkdir(mode=0o700, exist_ok=True)
    shutil.copy2(ROOT / 'scripts/install-native-menu.py', scripts / 'install-native-menu.py')
    shutil.copy2(ROOT / 'scripts/bundle-control.sh', package / 'start.sh')
    (package / 'start.sh').chmod(0o700)
    libraries = package / 'tools/usr/lib/x86_64-linux-gnu'
    libraries.mkdir(parents=True, exist_ok=True)
    programs = [('/usr/bin/ssh', 'usr/bin/ssh'), ('/usr/bin/ssh-keygen', 'usr/bin/ssh-keygen'),
                ('/usr/sbin/sshd', 'usr/sbin/sshd'), ('/usr/bin/gdbus', 'usr/bin/gdbus')]
    for source, relative in programs:
        target = package / 'tools' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        subprocess.run(['strip', '--strip-all', str(target)], check=True)
    tools = [package / 'tools' / relative for _source, relative in programs]
    tools += [package / 'tools/usr/bin/xtigervncviewer', package / 'bin/remote-link-capture',
              package / 'bin/remote-link-desktop']
    for tool in tools:
        for name, source in dependencies(tool, libraries):
            target = libraries / name
            if not target.exists():
                shutil.copy2(source.resolve(), target)
    notice = package / 'licenses'
    notice.mkdir(mode=0o700, exist_ok=True)
    shutil.copy2(ROOT / 'desktop/assets/Noto-COPYRIGHT.txt', notice / 'Noto-COPYRIGHT.txt')
    shutil.copy2(ROOT / 'desktop/assets/Noto-Mono-COPYRIGHT.txt', notice / 'Noto-Mono-COPYRIGHT.txt')
    shutil.copy2(ROOT / 'desktop/assets/Lucide-LICENSE.txt', notice / 'Lucide-LICENSE.txt')
    shutil.copy2(ROOT / 'desktop/assets/Inter-LICENSE.txt', notice / 'Inter-LICENSE.txt')
    shutil.copy2(ROOT / 'desktop/assets/JetBrainsMono-LICENSE.txt', notice / 'JetBrainsMono-LICENSE.txt')
    shutil.copy2(ROOT / 'desktop/assets/qrcode-MIT.txt', notice / 'qrcode-MIT.txt')
    for name in ('NOTICE', 'LICENSE'):
        shutil.copy2(ROOT / 'capture' / name, notice / ('capture-' + name))
    certifi = importlib.metadata.distribution('certifi')
    licenses = [path for path in certifi.files or () if str(path).endswith('/licenses/LICENSE')]
    if len(licenses) != 1:
        raise ValueError('bundled certificate dependency is missing its license notice')
    shutil.copy2(certifi.locate_file(licenses[0]), notice / 'certifi-LICENSE')
    for component in ['openssh-client', 'openssh-server', 'x11vnc', 'tigervnc-viewer',
                      'python3.10', 'tk8.6', 'tcl8.6', 'libglib2.0-bin', 'libglib2.0-0']:
        copyright_path = Path('/usr/share/doc') / component / 'copyright'
        if copyright_path.exists():
            shutil.copy2(copyright_path, notice / (component + '-COPYRIGHT'))
    # Some bundled libraries/codecs have separate copyleft/codec obligations.
    # Retaining notices is not a completed commercial licensing audit.
    print('[REAL] 已装入二进制、运行时和桌面工具；仅 Ubuntu 22.04 x86_64 实机验收包')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('package')
    parser.add_argument('frozen')
    args = parser.parse_args()
    main(args.package, args.frozen)
