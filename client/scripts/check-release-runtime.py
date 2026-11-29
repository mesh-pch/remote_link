"""Reject incomplete frozen release inputs without starting the client.

The regular frozen-agent --help probe does not import first-install modules.
Inspect its embedded Python archive as well, before publishing a .deb.
"""
import argparse
from pathlib import Path
import sys


REQUIRED_MODULES = frozenset({
    'first_install', 'bundle_update', 'device_bootstrap', 'identity', 'wire',
    'control', 'egress', 'egress_policy', 'egress_helper', 'install_egress',
    'install_helper', 'lan_helper',
})


def check(frozen, *, reader=None):
    executable = Path(frozen) / 'remote-link-agent'
    if not executable.is_file() or executable.is_symlink():
        raise ValueError('发布运行时缺失：请先运行 build.sh --freeze。')
    if reader is None:
        from PyInstaller.archive.readers import CArchiveReader
        reader = CArchiveReader
    try:
        archive = reader(str(executable))
        modules = archive.open_embedded_archive('PYZ.pyz').toc
    except Exception as exc:
        raise ValueError('发布运行时不是完整的冻结产物，请重新构建。') from exc
    if not REQUIRED_MODULES <= set(modules):
        raise ValueError('发布运行时缺少首次安装、登记或权限组件，请重新构建。')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('frozen')
    args = parser.parse_args()
    try:
        check(args.frozen)
    except (ValueError, ImportError) as error:
        print(str(error) if isinstance(error, ValueError) else
              '开发构建环境缺少 PyInstaller，无法校验冻结运行时。', file=sys.stderr)
        raise SystemExit(1)
    print('冻结运行时包含首次安装、设备登记与权限组件。')
