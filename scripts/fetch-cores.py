#!/usr/bin/env python3
"""Fetch the latest stable Xray and sing-box cores with SHA-256 verification."""
import concurrent.futures
import hashlib
import io
import json
import os
import pathlib
import tarfile
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPOSITORIES = ('XTLS/Xray-core', 'SagerNet/sing-box')
TARGETS = {
    'darwin-arm64': ('Xray-macos-arm64-v8a.zip', 'darwin-arm64.tar.gz'),
    'darwin-x64': ('Xray-macos-64.zip', 'darwin-amd64.tar.gz'),
    'win32-x64': ('Xray-windows-64.zip', 'windows-amd64.zip'),
    'linux-arm64': ('Xray-linux-arm64-v8a.zip', 'linux-arm64.tar.gz'),
    'linux-x64': ('Xray-linux-64.zip', 'linux-amd64.tar.gz'),
}


def get(url):
    headers = {'User-Agent': 'TunnelNestBuild/1.0', 'Accept': 'application/vnd.github+json'}
    if url.startswith('https://api.github.com/') and os.environ.get('GH_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def latest_release(repo):
    url = f'https://api.github.com/repos/{repo}/releases/latest'
    release = json.loads(get(url))
    version = release.get('tag_name')
    if not version:
        raise RuntimeError(f'GitHub latest release for {repo} has no tag_name')
    print(f'Latest {repo}: {version}', flush=True)
    return version, {asset['name']: asset for asset in release.get('assets', [])}


def asset_filename(repo, version, target, names):
    xray_name, sing_box_suffix = names
    if repo == 'XTLS/Xray-core':
        return xray_name
    return f"sing-box-{version.lstrip('v')}-{sing_box_suffix}"


def fetch(task):
    target, repo, filename, version, asset = task
    expected = asset.get('digest', '')
    if not expected.startswith('sha256:'):
        raise RuntimeError('No trusted SHA256 metadata: ' + filename)
    default_cache = ROOT / 'dist/core-downloads'
    cache = pathlib.Path(os.environ.get('TUNNEL_CORE_CACHE_DIR', default_cache))
    cache.mkdir(parents=True, exist_ok=True)
    # Include the upstream digest in the filename so restored CI caches can
    # retain old versions without confusing them with the current release.
    download = cache / (expected.removeprefix('sha256:') + '-' + filename)
    data = download.read_bytes() if download.exists() else get(asset['browser_download_url'])
    actual = hashlib.sha256(data).hexdigest()
    if 'sha256:' + actual != expected:
        raise RuntimeError('Checksum mismatch: ' + filename)
    if not download.exists():
        download.write_bytes(data)
    destination = ROOT / 'dist/runtime' / target / 'cores'
    destination.mkdir(parents=True, exist_ok=True)
    allowed = {'xray', 'xray.exe', 'sing-box', 'sing-box.exe', 'geoip.dat', 'geosite.dat', 'wintun.dll', 'LICENSE', 'LICENSE.txt'}
    if filename.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [(name, archive.read(name)) for name in archive.namelist() if not name.endswith('/') and pathlib.PurePosixPath(name).name in allowed]
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            members = [(member.name, archive.extractfile(member).read()) for member in archive.getmembers() if member.isfile() and pathlib.PurePosixPath(member.name).name in allowed]
    for name, content in members:
        basename = pathlib.PurePosixPath(name).name
        if basename.startswith('LICENSE'):
            basename = 'LICENSE-' + repo.split('/')[1] + '.txt'
        path = destination / basename
        path.write_bytes(content)
        if basename in {'xray', 'sing-box'}:
            path.chmod(0o755)
    print('Verified', target, repo, version, filename, flush=True)
    return {'target': target, 'repository': repo, 'version': version, 'asset': filename, 'sha256': actual, 'url': asset['browser_download_url']}


def verify_core_files(destination, target):
    """Fail the build when required core files are missing or empty.

    The generated Xray config routes on geosite:private, so a bundle
    without geosite.dat (or geoip.dat, required by Xray's geo loader)
    would fail at runtime on the user's machine instead of at build time.
    """
    suffix = '.exe' if target.startswith('win32') else ''
    required = ('xray' + suffix, 'sing-box' + suffix, 'geosite.dat', 'geoip.dat')
    missing = [name for name in required
               if not (destination / name).is_file() or (destination / name).stat().st_size == 0]
    if missing:
        raise RuntimeError(
            f'Core bundle for {target} is incomplete; missing or empty: '
            + ', '.join(missing)
            + f' in {destination}. Refusing to package a core that cannot load its geo data.')
    print('Verified core files for', target, ':', ', '.join(required), flush=True)


def main():
    targets = TARGETS
    target = os.environ.get('TUNNEL_PACKAGE_TARGET')
    if target:
        if target not in TARGETS:
            raise SystemExit('Unsupported target: ' + target)
        targets = {target: TARGETS[target]}

    releases = {repo: latest_release(repo) for repo in REPOSITORIES}
    tasks = []
    for target_name, asset_names in targets.items():
        for repo in REPOSITORIES:
            version, assets = releases[repo]
            filename = asset_filename(repo, version, target_name, asset_names)
            asset = assets.get(filename)
            if asset is None:
                raise RuntimeError(f'Latest {repo} release {version} has no asset {filename} for {target_name}')
            tasks.append((target_name, repo, filename, version, asset))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        manifest = list(pool.map(fetch, tasks))
    for target_name in targets:
        verify_core_files(ROOT / 'dist/runtime' / target_name / 'cores', target_name)
    path = ROOT / 'dist/core-manifest.json'
    path.write_text(json.dumps(manifest, indent=2) + '\n')
    for target_name in targets:
        (ROOT / 'dist/runtime' / target_name / 'core-manifest.json').write_text(
            json.dumps([item for item in manifest if item['target'] == target_name], indent=2) + '\n')


if __name__ == '__main__':
    main()
