"""Exercise the actual offline updater against a synthetic installation.

Never reads a live client's configuration or keys, never starts a device
service, never logs in, and never contacts a product server. This is packaging
verification, not desktop/P2P or clean-machine acceptance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command):
    value = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=120)
    if value.returncode:
        raise RuntimeError('offline package check failed: ' + value.stderr[-1600:])
    return value.stdout.strip()


def verify(executable, manifest):
    executable, manifest = Path(executable).absolute(), Path(manifest).absolute()
    info = json.loads(manifest.read_text())
    reported = json.loads(run([str(executable), '--inspect']))
    assert reported['version'] == info['version']
    assert reported['new_computer_supported'] is False
    assert reported['contains_device_or_account_credentials'] is False
    root = Path(tempfile.mkdtemp(prefix='remote-link-offline-package-test-'))
    bundle = root / 'synthetic-installation'
    bundle.mkdir(mode=0o700)
    for name in ('bin', 'assets', 'licenses', 'tools', 'client'):
        (bundle / name).mkdir(mode=0o700)
    (bundle / 'bin/remote-link-agent').mkdir(mode=0o700)
    for name in ('bin/remote-link-desktop', 'bin/remote-link-capture',
                 'bin/remote-link-agent/remote-link-agent'):
        shutil.copyfile('/usr/bin/true', bundle / name)
        (bundle / name).chmod(0o700)
    for name in ('assets/remote-link.svg', 'licenses/NOTICE', 'tools/previous-tool'):
        (bundle / name).write_text('synthetic packaging test, not a real installation')
        (bundle / name).chmod(0o600)
    (bundle / 'client/state').mkdir(mode=0o700)
    private = ('client/config.json', 'client/agent-key', 'client/state/synthetic-marker')
    for name in private:
        (bundle / name).write_text('NON-SECRET synthetic marker; never valid for authentication')
        (bundle / name).chmod(0o600)
    original = {name: digest(bundle / name) for name in private}
    old_binary = digest(bundle / 'bin/remote-link-desktop')
    transaction = Path(run([str(executable), '--apply', str(bundle)]))
    assert transaction.parent == bundle / 'updates'
    assert json.loads((transaction / 'complete.json').read_text())['version'] == info['version']
    for name, row in info['files'].items():
        assert digest(bundle / name) == row['sha256'], name
        assert (bundle / name).stat().st_mode & 0o077 == 0, name
    assert original == {name: digest(bundle / name) for name in private}
    assert not (transaction / 'previous/client').exists()
    run([str(executable), '--rollback', str(transaction)])
    assert digest(bundle / 'bin/remote-link-desktop') == old_binary
    assert original == {name: digest(bundle / name) for name in private}
    result = {'passed': True, 'scope': 'offline-synthetic-installation-only',
              'actual_installer_inspected': True, 'actual_installer_apply_and_rollback': True,
              'new_binary_help_and_version_probes': True, 'private_markers_unchanged': True,
              'live_installation_modified': False, 'desktop_or_p2p_tested': False,
              'artifact': str(executable), 'artifact_sha256': digest(executable),
              'version': info['version'], 'evidence': str(root)}
    record = root / 'result.json'
    record.write_text(json.dumps(result, indent=2))
    record.chmod(0o600)
    print(json.dumps(result))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('executable')
    parser.add_argument('manifest')
    args = parser.parse_args()
    verify(args.executable, args.manifest)
