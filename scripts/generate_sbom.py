#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM (roadmap Phase 12).

Sources, all in-repo / build-local, no network:
  * Cargo.lock            -> Rust crates (name, version, checksum when present)
  * desktop/package-lock.json -> npm packages (Electron shell + tests)
  * scripts/core-pins.json    -> pinned Xray / sing-box cores
  * dist/core-manifest.json   -> fetched core assets + sha256, when present

Usage: python3 scripts/generate_sbom.py [--output dist/sbom.cdx.json]
The SBOM lists what the lockfiles say will ship; it is not a vulnerability
scan (see the audit workflow) and does not claim a component was in a
specific artifact unless it came from the core manifest.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]


def parse_cargo_lock(text):
    """Minimal Cargo.lock parser: [[package]] name/version/checksum/source."""
    packages = []
    for block in re.split(r'(?m)^\[\[package\]\]\s*$', text)[1:]:
        fields = {}
        for key in ('name', 'version', 'checksum', 'source'):
            match = re.search(r'(?m)^' + key + r'\s*=\s*"([^"]*)"', block)
            if match:
                fields[key] = match.group(1)
        if fields.get('name') and fields.get('version'):
            packages.append(fields)
    return packages


def cargo_components(text):
    components = []
    for pkg in parse_cargo_lock(text):
        component = {
            'type': 'library',
            'name': pkg['name'],
            'version': pkg['version'],
            'purl': f"pkg:cargo/{pkg['name']}@{pkg['version']}",
            'properties': [{'name': 'tunnelnest:ecosystem', 'value': 'cargo'}],
        }
        if pkg.get('checksum'):
            component['hashes'] = [{'alg': 'SHA-256', 'content': pkg['checksum']}]
        if pkg.get('source'):
            component['properties'].append(
                {'name': 'tunnelnest:source', 'value': pkg['source']})
        components.append(component)
    return components


def npm_components(lock):
    components = []
    for path, pkg in sorted((lock.get('packages') or {}).items()):
        if not path or not pkg.get('version'):
            continue  # root package entry
        name = pkg.get('name') or path.rsplit('node_modules/', 1)[-1]
        component = {
            'type': 'library',
            'name': name,
            'version': pkg['version'],
            'purl': f"pkg:npm/{name}@{pkg['version']}",
            'properties': [{'name': 'tunnelnest:ecosystem', 'value': 'npm'}],
        }
        integrity = pkg.get('integrity', '')
        if integrity.startswith('sha512-'):
            component['properties'].append(
                {'name': 'tunnelnest:npm-integrity', 'value': integrity})
        components.append(component)
    return components


def core_components(pins, manifest=None):
    components = []
    fetched = {}
    for item in manifest or []:
        # Per-binary entries carry no asset name; only downloads are listed.
        if item.get('repository') and item.get('asset'):
            fetched[(item['repository'], item['asset'])] = item
    for repo, entry in sorted((pins.get('cores') or {}).items()):
        name = repo.split('/')[-1]
        component = {
            'type': 'application',
            'name': name,
            'version': entry.get('version', ''),
            'purl': f"pkg:github/{repo}@{entry.get('version', '')}",
            'properties': [
                {'name': 'tunnelnest:ecosystem', 'value': 'core-pin'},
                {'name': 'tunnelnest:repository', 'value': repo},
            ],
        }
        digests = {k: v for k, v in (entry.get('assets') or {}).items() if v}
        if digests:
            component['properties'].append({
                'name': 'tunnelnest:pinned-asset-digests',
                'value': json.dumps(digests, sort_keys=True)})
        else:
            component['properties'].append({
                'name': 'tunnelnest:pinned-asset-digests',
                'value': 'PENDING: run scripts/fetch-cores.py --update-pins'})
        components.append(component)
    for (repo, asset), item in sorted(fetched.items()):
        component = {
            'type': 'file',
            'name': asset,
            'version': item.get('version', ''),
            'properties': [
                {'name': 'tunnelnest:ecosystem', 'value': 'core-asset'},
                {'name': 'tunnelnest:repository', 'value': repo},
                {'name': 'tunnelnest:target', 'value': item.get('target', '')},
            ],
        }
        if item.get('sha256'):
            component['hashes'] = [{'alg': 'SHA-256', 'content': item['sha256']}]
        components.append(component)
    return components


def build_sbom(root=ROOT, timestamp=None, serial=None):
    root = pathlib.Path(root)
    components = []
    cargo_lock = root / 'Cargo.lock'
    if cargo_lock.is_file():
        components += cargo_components(cargo_lock.read_text())
    npm_lock = root / 'desktop' / 'package-lock.json'
    if npm_lock.is_file():
        components += npm_components(json.loads(npm_lock.read_text()))
    pins_path = root / 'scripts' / 'core-pins.json'
    pins = json.loads(pins_path.read_text()) if pins_path.is_file() else {}
    manifest_path = root / 'dist' / 'core-manifest.json'
    manifest = (json.loads(manifest_path.read_text())
                if manifest_path.is_file() else None)
    components += core_components(pins, manifest)
    # Deterministic ordering; duplicates (same purl) collapse to the first.
    seen, unique = set(), []
    for component in sorted(components, key=lambda c: (c.get('purl', ''), c['name'])):
        key = (component.get('purl'), component['name'],
               json.dumps(component.get('properties', []), sort_keys=True))
        if key not in seen:
            seen.add(key)
            unique.append(component)
    version = ''
    cargo_toml = root / 'Cargo.toml'
    if cargo_toml.is_file():
        match = re.search(r'(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"',
                          cargo_toml.read_text())
        version = match.group(1) if match else ''
    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'serialNumber': 'urn:uuid:' + (serial or str(uuid.uuid4())),
        'version': 1,
        'metadata': {
            'timestamp': timestamp or datetime.datetime.now(
                datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'tools': [{'vendor': 'TunnelNest', 'name': 'generate_sbom.py'}],
            'component': {'type': 'application', 'name': 'TunnelNest',
                          'version': version},
        },
        'components': unique,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=str(ROOT / 'dist' / 'sbom.cdx.json'))
    parser.add_argument('--root', default=str(ROOT))
    args = parser.parse_args(argv)
    sbom = build_sbom(pathlib.Path(args.root))
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(sbom, indent=2) + '\n')
    print(f"Wrote {output} with {len(sbom['components'])} components")
    return 0


if __name__ == '__main__':
    sys.exit(main())
