#!/usr/bin/env python3
"""Fetch pinned Xray and sing-box cores with SHA-256 verification.

Versions (and, once populated, per-asset digests) come from
scripts/core-pins.json (roadmap Phase 12). Set TUNNEL_CORES_LATEST=1 only
for a deliberate unpinned experiment; release builds must stay pinned.
`--update-pins` refreshes digests from the pinned releases' GitHub
metadata; `--check-pins` validates the pin file offline.
"""
import argparse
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
PINS_PATH = pathlib.Path(__file__).with_name('core-pins.json')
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


def load_pins(path=None):
    """Load and validate scripts/core-pins.json. Raises on malformed pins."""
    path = pathlib.Path(path) if path else PINS_PATH
    data = json.loads(path.read_text())
    if data.get('schema') != 1 or not isinstance(data.get('cores'), dict):
        raise RuntimeError(f'{path}: unsupported core-pins schema')
    for repo in REPOSITORIES:
        entry = data['cores'].get(repo)
        if not isinstance(entry, dict) or not entry.get('version'):
            raise RuntimeError(f'{path}: missing pinned version for {repo}')
        assets = entry.setdefault('assets', {})
        if not isinstance(assets, dict):
            raise RuntimeError(f'{path}: assets for {repo} must be an object')
        for name, digest in assets.items():
            if digest and not (isinstance(digest, str) and len(digest) == 64
                               and all(c in '0123456789abcdef' for c in digest)):
                raise RuntimeError(f'{path}: pinned digest for {repo} {name} is not a sha256 hex digest')
    return data


def pinned_digest(pins, repo, filename):
    if not pins:
        return ''
    return pins.get('cores', {}).get(repo, {}).get('assets', {}).get(filename, '') or ''


def verify_pinned_digest(pins, repo, filename, actual, require=False):
    """Fail closed on a pinned-digest mismatch.

    A missing digest only warns (GitHub release metadata was already
    verified) unless require/TUNNEL_REQUIRE_CORE_PINS=1, which fails closed
    so a release cannot silently ship unpinned cores.
    """
    expected = pinned_digest(pins, repo, filename)
    if expected:
        if actual != expected:
            raise RuntimeError(
                f'Pinned digest mismatch for {repo} {filename}: '
                f'core-pins.json has {expected}, download is {actual}. '
                'Refusing to package; investigate before updating pins.')
        print('Pinned digest verified', repo, filename, flush=True)
    elif require or os.environ.get('TUNNEL_REQUIRE_CORE_PINS') == '1':
        raise RuntimeError(
            f'No pinned digest for {repo} {filename} in scripts/core-pins.json '
            'and TUNNEL_REQUIRE_CORE_PINS=1. Run '
            '`python3 scripts/fetch-cores.py --update-pins` with network access, '
            'review and commit the digests, then retry.')
    else:
        print(f'WARNING: no pinned digest yet for {repo} {filename}; '
              'verified against GitHub release metadata only. '
              'Run --update-pins and commit scripts/core-pins.json.', flush=True)


def release_for(repo, pins=None):
    """Fetch the pinned release (or latest only if explicitly unpinned)."""
    if pins is None:
        pins = load_pins()
    if os.environ.get('TUNNEL_CORES_LATEST') == '1':
        url = f'https://api.github.com/repos/{repo}/releases/latest'
        label = 'Latest (UNPINNED, TUNNEL_CORES_LATEST=1)'
    else:
        version = pins['cores'][repo]['version']
        url = f'https://api.github.com/repos/{repo}/releases/tags/{version}'
        label = 'Pinned'
    release = json.loads(get(url))
    version = release.get('tag_name')
    if not version:
        raise RuntimeError(f'GitHub release for {repo} has no tag_name')
    if label == 'Pinned' and version != pins['cores'][repo]['version']:
        raise RuntimeError(f'Pinned {repo} version mismatch: pins say '
                           f"{pins['cores'][repo]['version']}, GitHub returned {version}")
    print(f'{label} {repo}: {version}', flush=True)
    return version, {asset['name']: asset for asset in release.get('assets', [])}


def latest_release(repo):
    # Backwards-compatible alias; now returns the pinned release.
    return release_for(repo)


def update_pins(path=None):
    """Populate per-asset digests from the pinned releases. Needs network."""
    path = pathlib.Path(path) if path else PINS_PATH
    pins = load_pins(path)
    for repo in REPOSITORIES:
        version, assets = release_for(repo, pins)
        wanted = {asset_filename(repo, version, target, names)
                  for target, names in TARGETS.items()}
        for filename in sorted(wanted):
            asset = assets.get(filename)
            if asset is None:
                raise RuntimeError(f'Pinned {repo} {version} has no asset {filename}')
            digest = asset.get('digest', '')
            if not digest.startswith('sha256:'):
                raise RuntimeError(f'No trusted SHA256 metadata for {filename}; not updating pins')
            pins['cores'][repo]['assets'][filename] = digest.removeprefix('sha256:')
    path.write_text(json.dumps(pins, indent=2) + '\n')
    print(f'Updated {path} from pinned release metadata; review and commit it.')
    return pins


def asset_filename(repo, version, target, names):
    xray_name, sing_box_suffix = names
    if repo == 'XTLS/Xray-core':
        return xray_name
    return f"sing-box-{version.lstrip('v')}-{sing_box_suffix}"


def fetch(task, pins=None):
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
    verify_pinned_digest(pins if pins is not None else load_pins(), repo, filename, actual)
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
    entry = {'target': target, 'repository': repo, 'version': version, 'asset': filename, 'sha256': actual, 'url': asset['browser_download_url']}
    # Per-binary hashes: runtime integrity verification (cores/mod.rs)
    # matches manifest entries by binary file name, so archive hashes
    # alone are not load-bearing. Emit one entry per extracted binary.
    binaries = []
    for name, content in members:
        basename = pathlib.PurePosixPath(name).name
        if basename in {'xray', 'xray.exe', 'sing-box', 'sing-box.exe'}:
            binaries.append({'target': target, 'repository': repo, 'version': version,
                             'binary': basename,
                             'sha256': hashlib.sha256(content).hexdigest()})
    entry['binaries'] = binaries
    return entry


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--update-pins', action='store_true',
                        help='Populate core-pins.json digests from the pinned releases (network), then exit')
    parser.add_argument('--check-pins', action='store_true',
                        help='Validate core-pins.json offline and report digest coverage, then exit')
    args = parser.parse_args(argv)
    pins = load_pins()
    if args.check_pins:
        for repo in REPOSITORIES:
            entry = pins['cores'][repo]
            wanted = {asset_filename(repo, entry['version'], t, n) for t, n in TARGETS.items()}
            have = {name for name, d in entry['assets'].items() if d}
            print(f"{repo} {entry['version']}: {len(have & wanted)}/{len(wanted)} asset digests pinned"
                  + ('' if wanted <= have else f"; missing: {', '.join(sorted(wanted - have))}"))
        return
    if args.update_pins:
        update_pins()
        return
    targets = TARGETS
    target = os.environ.get('TUNNEL_PACKAGE_TARGET')
    if target:
        if target not in TARGETS:
            raise SystemExit('Unsupported target: ' + target)
        targets = {target: TARGETS[target]}

    releases = {repo: release_for(repo, pins) for repo in REPOSITORIES}
    tasks = []
    for target_name, asset_names in targets.items():
        for repo in REPOSITORIES:
            version, assets = releases[repo]
            filename = asset_filename(repo, version, target_name, asset_names)
            asset = assets.get(filename)
            if asset is None:
                raise RuntimeError(f'{repo} release {version} has no asset {filename} for {target_name}')
            tasks.append((target_name, repo, filename, version, asset))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        fetched = list(pool.map(lambda task: fetch(task, pins), tasks))
    manifest = []
    for entry in fetched:
        manifest.append({k: v for k, v in entry.items() if k != 'binaries'})
        manifest.extend(entry.get('binaries', []))
    for target_name in targets:
        verify_core_files(ROOT / 'dist/runtime' / target_name / 'cores', target_name)
    path = ROOT / 'dist/core-manifest.json'
    path.write_text(json.dumps(manifest, indent=2) + '\n')
    for target_name in targets:
        (ROOT / 'dist/runtime' / target_name / 'core-manifest.json').write_text(
            json.dumps([item for item in manifest if item['target'] == target_name], indent=2) + '\n')


if __name__ == '__main__':
    main()
