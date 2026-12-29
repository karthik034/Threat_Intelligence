"""Build the extension for each browser into dist/. Needs only Python.

    python build.py                                  for the live platform
    python build.py --server http://127.0.0.1:8000   for a copy on this computer
"""
import argparse
import json
import shutil
import zipfile
from pathlib import Path

BASE = Path(__file__).resolve().parent
LIVE = 'https://threatintelligence-production.up.railway.app'
VERSION = '1.0.0'


def manifest(browser):
    data = {
        'manifest_version': 3,
        'name': 'Threat Check',
        'version': VERSION,
        'description': 'Check links, domains, IP addresses and file hashes with your Threat Intelligence platform.',
        'icons': {str(size): f'icons/{size}.png' for size in (16, 32, 48, 128)},
        'action': {'default_title': 'Threat Check', 'default_popup': 'popup.html',
                   'default_icon': {str(size): f'icons/{size}.png' for size in (16, 32)}},
        'options_ui': {'page': 'connect.html', 'open_in_tab': True},
        'permissions': ['activeTab', 'contextMenus', 'notifications', 'scripting', 'storage', 'webNavigation'],
        # All sites, because the popup is drawn on whichever page was opened.
        'host_permissions': ['http://*/*', 'https://*/*'],
        'web_accessible_resources': [{'resources': ['card.html'], 'matches': ['http://*/*', 'https://*/*']}],
    }
    if browser == 'firefox':
        data['background'] = {'scripts': ['background.js'], 'type': 'module'}
        data['browser_specific_settings'] = {'gecko': {
            'id': 'threat-check@karthik034.github.io', 'strict_min_version': '140.0',
            # Shown when the extension is installed. It sends what the user checks, with their key.
            'data_collection_permissions': {'required': ['authenticationInfo', 'browsingActivity', 'searchTerms', 'websiteContent']}}}
    else:
        data['background'] = {'service_worker': 'background.js', 'type': 'module'}
        data['minimum_chrome_version'] = '111'
    return data


def build(browser, server):
    folder = BASE / 'dist' / f'threat-check-{browser}'
    shutil.rmtree(folder, ignore_errors=True)
    shutil.copytree(BASE / 'src', folder)
    (folder / 'manifest.json').write_text(json.dumps(manifest(browser), indent=2) + '\n', encoding='utf-8')
    (folder / 'config.js').write_text(f'export const SERVER = {json.dumps(server)};\n', encoding='utf-8')
    archive = folder.with_suffix('.zip')
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as file:
        for path in sorted(folder.rglob('*')):
            if path.is_file():
                file.write(path, path.relative_to(folder).as_posix())
    print('Built', archive.relative_to(BASE))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Build the browser extension.')
    parser.add_argument('--server', default=LIVE, help='address of the platform')
    address = parser.parse_args().server.rstrip('/')
    for name in ('chromium', 'firefox'):
        build(name, address)
