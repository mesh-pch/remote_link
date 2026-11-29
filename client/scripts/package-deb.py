"""Build an offline Debian package from clean build outputs, never private data.

Run as the developer, not root. This does not install, start or modify services.
The first normal desktop launch creates this user's identity in their home.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def build(output, frozen, version, ca, tools_root, target):
    if not re.fullmatch(r'[0-9][0-9a-z.+~:-]{0,63}', version):
        raise ValueError('invalid Debian package version')
    output = Path(output).absolute()
    if output.exists():
        raise ValueError('refusing to overwrite an earlier package')
    # Do not let a stale pre-first-install frozen build produce a valid-looking
    # release whose --help works but normal startup cannot obtain a device ID.
    subprocess.run([sys.executable, str(ROOT / 'scripts/check-desktop-features.py')], check=True)
    subprocess.run([sys.executable, str(ROOT / 'scripts/check-release-runtime.py'), str(frozen)], check=True)
    output.mkdir(mode=0o700, parents=True)
    ca = Path(ca).absolute()
    # Exactly a public CA certificate, never a key, chain containing a key, or
    # another client's directory. The distributor selects it explicitly.
    text = ca.read_text()
    if text.count('-----BEGIN CERTIFICATE-----') != 1 or \
            text.count('-----END CERTIFICATE-----') != 1 or 'PRIVATE KEY' in text or \
            not re.fullmatch(r'\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+'
                             r'-----END CERTIFICATE-----\s*', text):
        raise ValueError('expected one public CA certificate only')
    subprocess.run(['openssl', 'x509', '-in', str(ca), '-noout', '-checkend', '604800'],
                   check=True, stdout=subprocess.DEVNULL)
    spec = importlib.util.spec_from_file_location('clean_payload', ROOT / 'scripts/package-update.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    payload = builder.build(output / 'build', frozen, version, target=target,
                            tools_root=tools_root, build_updater=False)
    shutil.copyfile(ca, payload / 'assets/server-ca.crt')
    (payload / 'assets/server-ca.crt').chmod(0o600)
    manifest = json.loads((output / 'build/manifest.json').read_text())
    manifest.update(kind='linux-client-release', new_computer_supported=True,
                    server_compatibility='first-device-v1; TLS and private-key proof required',
                    certificate_not_after=subprocess.check_output(
                        ['openssl', 'x509', '-in', str(ca), '-noout', '-enddate'], text=True).strip())
    public_ca = payload / 'assets/server-ca.crt'
    manifest['files']['assets/server-ca.crt'] = {
        'size': public_ca.stat().st_size, 'sha256': hashlib.sha256(public_ca.read_bytes()).hexdigest(),
        'executable': False}
    (payload / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    (payload / 'manifest.json').chmod(0o600)

    package = output / 'deb-root'
    data = package / 'usr/lib/remote-link'
    shutil.copytree(payload, data)
    applications = package / 'usr/share/applications'
    applications.mkdir(parents=True)
    (applications / 'remote-link.desktop').write_text(
        '[Desktop Entry]\nVersion=1.0\nType=Application\nName=Remote Link\n'
        'Comment=加密远程桌面与设备连接\nExec=/usr/bin/remote-link\n'
        'Icon=remote-link\nTerminal=false\nCategories=Network;RemoteAccess;\n'
        'StartupNotify=true\nStartupWMClass=remote-link\n')
    icons = package / 'usr/share/icons/hicolor/scalable/apps'
    icons.mkdir(parents=True)
    shutil.copyfile(ROOT / 'desktop/assets/remote-link.svg', icons / 'remote-link.svg')
    binary = package / 'usr/bin'
    binary.mkdir(parents=True)
    # The frozen ELF detects its installed location when invoked without args.
    (binary / 'remote-link').symlink_to('../lib/remote-link/bin/remote-link-agent/remote-link-agent')
    control = package / 'DEBIAN'
    control.mkdir(parents=True)
    size = sum(p.stat().st_size for p in data.rglob('*') if p.is_file())
    (control / 'control').write_text(
        'Package: remote-link\nVersion: ' + version + '\nArchitecture: amd64\n'
        'Maintainer: Remote Link maintainers\nSection: net\nPriority: optional\n'
        'Depends: libc6 (>= 2.35), systemd, dbus-user-session, xdg-utils\n'
        'Installed-Size: ' + str((size + 1023) // 1024) + '\n'
        'Description: Remote Link encrypted desktop client\n'
        ' Native Linux X11 client with bundled runtime and desktop libraries.\n'
        ' Private device keys are created locally on first launch.\n'
        ' No private enrollment keys or account credentials are distributed.\n')
    # No maintainer script: installing/removing this package cannot alter VPN,
    # frpc, firewall, running sessions, boot settings, or per-user identities.
    for path in (package, *package.rglob('*')):
        if path.is_symlink():
            continue
        if path.is_dir():
            path.chmod(0o755)
        else:
            path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
    artifact = output / f'remote-link_{version}_amd64.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '-z3',
                    '--build', str(package), str(artifact)], check=True)
    result = {'path': str(artifact), 'version': version, 'bytes': artifact.stat().st_size,
              'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
              'platform': 'Ubuntu 22.04 x86_64 X11',
              'contains_device_or_account_credentials': False,
              'first_registration_server_deployment_required': True,
              'certificate_not_after': manifest['certificate_not_after']}
    (output / 'artifact.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))
    (output / (artifact.name + '.sha256')).write_text(result['sha256'] + '  ' + artifact.name + '\n')
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    parser.add_argument('--frozen', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--ca', required=True)
    parser.add_argument('--tools-root', required=True)
    parser.add_argument('--target', default=str(ROOT / 'target/release'))
    args = parser.parse_args()
    build(args.output, args.frozen, args.version, args.ca, args.tools_root, args.target)
