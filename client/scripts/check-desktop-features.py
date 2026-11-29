"""Verify the resolved native runtime, not just egui's OpenUrl output.

With eframe defaults disabled, missing `links` silently drops OAuth/browser
actions. Keep this guard in the normal client checks; it never opens a browser
or reads account data.
"""
import json
import os
from pathlib import Path
import subprocess
import sys


def check(metadata):
    required = {'eframe': {'links'}, 'egui-winit': {'links', 'webbrowser'}}
    packages = {p['id']: p['name'] for p in metadata['packages']}
    features = {}
    for node in metadata['resolve']['nodes']:
        name = packages[node['id']]
        if name in required:
            features.setdefault(name, set()).update(node['features'])
    return all(values <= features.get(name, set()) for name, values in required.items())


def main():
    root = Path(__file__).resolve().parent.parent
    try:
        result = subprocess.run(
            [os.environ.get('CARGO', 'cargo'), 'metadata', '--locked', '--offline', '--format-version', '1'],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=60,
        )
        valid = result.returncode == 0 and check(json.loads(result.stdout))
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        valid = False
    if not valid:
        print('原生客户端必须启用 eframe links 和 egui-winit webbrowser；否则授权按钮不能打开浏览器。',
              file=sys.stderr)
        print('请检查开发环境 Cargo、离线依赖及构建配置后重试。', file=sys.stderr)
        return 1
    print('原生浏览器链接构建功能已启用。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
