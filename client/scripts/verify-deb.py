"""Exercise a .deb in a private dpkg root, plus real bundled-binary probes.

Not a clean operating-system or GUI acceptance claim. Does not install on the
developer's OS, start an agent, access the server, or alter any user session.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'runtime'))
from bundle_update import digest, installed, probe, rollback
from first_install import prepare


def run(package, output):
    os.umask(0o077)
    package, output = Path(package).absolute(), Path(output).absolute()
    if output.exists():
        raise ValueError('use a new evidence directory')
    output.mkdir(mode=0o700, parents=True)
    root = output / 'dpkg-root'
    root.mkdir(mode=0o700)
    home = output / 'desktop-home'
    home.mkdir(mode=0o700)
    authority = home / '.Xauthority'
    authority.write_bytes(b'not-a-real-X11-cookie-offline-probe-only')
    authority.chmod(0o600)
    environment = {'DISPLAY': ':99', 'XAUTHORITY': str(authority), 'XDG_SESSION_TYPE': 'x11'}
    report = {'package_sha256': digest(package), 'host_os_modified': False,
              'network_accessed': False, 'gui_tested': False, 'steps': []}
    (root / 'var/lib/dpkg').mkdir(mode=0o700, parents=True)
    (root / 'var/lib/dpkg/status').touch(mode=0o600)

    def record(name, command):
        result = subprocess.run(command, capture_output=True, timeout=240)
        (output / (name + '.stdout')).write_bytes(result.stdout)
        (output / (name + '.stderr')).write_bytes(result.stderr)
        report['steps'].append({'name': name, 'returncode': result.returncode})
        (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
        if result.returncode:
            raise RuntimeError(name + ' failed; see retained private report')
        print(json.dumps({'step': name, 'ok': True}), flush=True)

    def dpkg(action, value):
        return ['fakeroot', 'dpkg', '--root=' + str(root), '--force-depends', action, str(value)]

    record('clean-dpkg-install', dpkg('--install', package))
    source = root / 'usr/lib/remote-link'
    manifest = json.loads((source / 'manifest.json').read_text())
    for name, value in manifest['files'].items():
        assert digest(source / name) == value['sha256']
        assert not any(part in {'client', 'fixture', 'agent-key', 'device.ed25519',
                                'remembered-login.json', 'accounts.sqlite3'} for part in Path(name).parts)
    assert sorted(p.name for p in (root / 'var/lib/dpkg/info').glob('remote-link.*')) == [
        'remote-link.list', 'remote-link.md5sums']
    record('menu-validate', ['desktop-file-validate', str(root / 'usr/share/applications/remote-link.desktop')])
    record('frozen-agent-help', [str(source / 'bin/remote-link-agent/remote-link-agent'), '--help'])
    record('frozen-first-install-modules', [sys.executable,
           str(ROOT / 'scripts/check-release-runtime.py'), str(source / 'bin/remote-link-agent')])
    bundle = prepare(source, home, environment)
    installed(bundle)
    before = {p.relative_to(bundle / 'client').as_posix(): digest(p)
              for p in (bundle / 'client').rglob('*') if p.is_file()}
    report['fresh_bundle_real_binary_probe'] = True
    report['first_install_execution'] = 'source-module-with-packaged-binary-probes'
    report['frozen_first_install_modules_checked'] = True
    report['live_first_device_registration_tested'] = False
    report['google_authorization_tested'] = False
    report['first_identity_generated_locally'] = True
    report['contains_shared_enrollment_key'] = (bundle / 'client/agent-key').exists()
    assert not report['contains_shared_enrollment_key']
    assert prepare(source, home, environment) == bundle

    # Rebuild only public package metadata for a real dpkg upgrade path. The
    # transaction/rollback unit suite separately exercises differing binaries.
    upgrade = output / 'upgrade-root'
    record('extract-upgrade-fixture', ['dpkg-deb', '--raw-extract', str(package), str(upgrade)])
    control = upgrade / 'DEBIAN/control'
    text = control.read_text()
    old_version = next(line.split(': ', 1)[1] for line in text.splitlines() if line.startswith('Version: '))
    new_version = old_version + '.1'
    control.write_text(text.replace('Version: ' + old_version + '\n', 'Version: ' + new_version + '\n'))
    new_manifest = upgrade / 'usr/lib/remote-link/manifest.json'
    updated = json.loads(new_manifest.read_text())
    updated['version'] = new_version
    new_manifest.write_text(json.dumps(updated, indent=2))
    new_package = output / 'upgrade-fixture.deb'
    record('build-upgrade-fixture', ['dpkg-deb', '--root-owner-group', '-Zxz', '-z1',
                                    '--build', str(upgrade), str(new_package)])
    record('dpkg-upgrade', dpkg('--install', new_package))
    assert prepare(source, home, environment) == bundle
    transaction = next((bundle / 'updates').glob('offline-update-*'))
    assert json.loads((transaction / 'complete.json').read_text())['version'] == new_version
    assert before == {p.relative_to(bundle / 'client').as_posix(): digest(p)
                      for p in (bundle / 'client').rglob('*') if p.is_file()}
    rollback(transaction)
    report['real_binary_upgrade_rollback'] = True

    record('dpkg-remove', dpkg('--remove', 'remote-link'))
    assert not (root / 'usr/bin/remote-link').exists()
    assert not (root / 'usr/bin/remote-link').is_symlink()
    assert not (root / 'usr/share/applications/remote-link.desktop').exists()
    assert before == {p.relative_to(bundle / 'client').as_posix(): digest(p)
                      for p in (bundle / 'client').rglob('*') if p.is_file()}
    record('dpkg-purge', dpkg('--purge', 'remote-link'))
    report['uninstall_preserves_user_identity'] = True
    record('dpkg-reinstall', dpkg('--install', package))
    assert prepare(source, home, environment) == bundle
    assert before == {p.relative_to(bundle / 'client').as_posix(): digest(p)
                      for p in (bundle / 'client').rglob('*') if p.is_file()}
    probe(bundle)
    report['passed'] = True
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({'passed': True, 'report': str(output / 'report.json')}, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('package')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    run(args.package, args.output)
