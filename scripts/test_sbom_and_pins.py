"""SBOM, core-pin, version-channel and CSS-budget tests (Phases 0/11/12)."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


def load(name, filename):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SbomTests(unittest.TestCase):
    def test_cyclonedx_from_lockfiles_and_pins(self):
        sbom_mod = load('generate_sbom_fixture', 'generate_sbom.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Cargo.toml').write_text(
                '[package]\nname = "tunnelnest"\nversion = "5.0.0"\n')
            (root / 'Cargo.lock').write_text(
                '[[package]]\nname = "anyhow"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "' + 'a' * 64 + '"\n')
            (root / 'desktop').mkdir()
            (root / 'desktop' / 'package-lock.json').write_text(json.dumps({
                'packages': {'': {'version': '5.0.0'},
                             'node_modules/electron': {'version': '44.9.0',
                                                       'integrity': 'sha512-x'}}}))
            (root / 'scripts').mkdir()
            (root / 'scripts' / 'core-pins.json').write_text(json.dumps({
                'schema': 1, 'cores': {
                    'XTLS/Xray-core': {'version': 'v26.11.9', 'assets': {}},
                    'SagerNet/sing-box': {'version': 'v1.14.9',
                                          'assets': {'a.zip': 'b' * 64}}}}))
            sbom = sbom_mod.build_sbom(root, timestamp='2026-01-01T00:00:00Z',
                                       serial='00000000-0000-0000-0000-000000000000')
            self.assertEqual(sbom['bomFormat'], 'CycloneDX')
            self.assertEqual(sbom['metadata']['component']['version'], '5.0.0')
            by_name = {c['name']: c for c in sbom['components']}
            self.assertEqual(by_name['anyhow']['hashes'][0]['content'], 'a' * 64)
            self.assertEqual(by_name['electron']['purl'], 'pkg:npm/electron@44.9.0')
            self.assertEqual(by_name['Xray-core']['version'], 'v26.11.9')
            pending = [p['value'] for p in by_name['Xray-core']['properties']
                       if p['name'] == 'tunnelnest:pinned-asset-digests']
            self.assertTrue(pending[0].startswith('PENDING'))

    def test_manifest_with_binary_entries(self):
        sbom_mod = load('generate_sbom_manifest', 'generate_sbom.py')
        repo = 'XTLS/Xray-core'
        components = sbom_mod.core_components({}, [
            {'repository': repo, 'asset': 'Xray-linux-64.zip', 'sha256': 'a' * 64},
            {'repository': repo, 'binary': 'xray', 'sha256': 'b' * 64}])
        self.assertEqual([c['name'] for c in components], ['Xray-linux-64.zip'])

    def test_real_repo_sbom_builds(self):
        sbom_mod = load('generate_sbom_real', 'generate_sbom.py')
        sbom = sbom_mod.build_sbom()
        names = {c['name'] for c in sbom['components']}
        self.assertIn('Xray-core', names)
        self.assertIn('sing-box', names)
        self.assertGreater(len(sbom['components']), 50)


class CorePinTests(unittest.TestCase):
    def setUp(self):
        self.fetcher = load('fetch_cores_pins', 'fetch-cores.py')
        self.pins = {'schema': 1, 'cores': {
            'XTLS/Xray-core': {'version': 'v26.11.9',
                               'assets': {'Xray-linux-64.zip': 'c' * 64}},
            'SagerNet/sing-box': {'version': 'v1.14.9', 'assets': {}}}}

    def test_pinned_digest_match_and_mismatch_fails_closed(self):
        self.fetcher.verify_pinned_digest(
            self.pins, 'XTLS/Xray-core', 'Xray-linux-64.zip', 'c' * 64)
        with self.assertRaisesRegex(RuntimeError, 'Pinned digest mismatch'):
            self.fetcher.verify_pinned_digest(
                self.pins, 'XTLS/Xray-core', 'Xray-linux-64.zip', 'd' * 64)

    def test_missing_digest_warns_unless_required(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.fetcher.verify_pinned_digest(
                self.pins, 'SagerNet/sing-box', 'x.tar.gz', 'e' * 64)
        with mock.patch.dict(os.environ, {'TUNNEL_REQUIRE_CORE_PINS': '1'}):
            with self.assertRaisesRegex(RuntimeError, 'No pinned digest'):
                self.fetcher.verify_pinned_digest(
                    self.pins, 'SagerNet/sing-box', 'x.tar.gz', 'e' * 64)

    def test_load_pins_rejects_invented_looking_digest(self):
        bad = json.loads(json.dumps(self.pins))
        bad['cores']['XTLS/Xray-core']['assets']['Xray-linux-64.zip'] = 'not-a-digest'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'core-pins.json'
            path.write_text(json.dumps(bad))
            with self.assertRaisesRegex(RuntimeError, 'not a sha256'):
                self.fetcher.load_pins(path)

    def test_repo_pins_have_v71_versions(self):
        pins = self.fetcher.load_pins()
        self.assertEqual(pins['cores']['SagerNet/sing-box']['version'], 'v1.14.11')
        self.assertEqual(pins['cores']['XTLS/Xray-core']['version'], 'v26.12.22')


class VersionChannelTests(unittest.TestCase):
    def test_stable_and_beta_versions(self):
        version = load('version_fixture', 'version.py')
        self.assertTrue(version.VERSION.fullmatch('5.0.0'))
        self.assertTrue(version.VERSION.fullmatch('5.0.0-beta.1'))
        self.assertTrue(version.VERSION.fullmatch('5.0.0-rc.2'))
        self.assertFalse(version.VERSION.fullmatch('5.0'))
        self.assertFalse(version.VERSION.fullmatch('05.0.0'))
        self.assertFalse(version.VERSION.fullmatch('5.0.0-nightly.1'))
        self.assertEqual(version.channel_for_version('5.0.0'), 'stable')
        self.assertEqual(version.channel_for_version('5.0.0-beta.1'), 'beta')
        self.assertTrue(version.is_prerelease('5.0.0-beta.1'))


class CssBudgetTests(unittest.TestCase):
    def test_counter_counts_important(self):
        budget = load('css_budget_fixture', 'css_important_budget.py')
        with tempfile.TemporaryDirectory() as directory:
            ui = Path(directory) / 'desktop' / 'ui'
            ui.mkdir(parents=True)
            (ui / 'a.css').write_text('x{color:red!important} y{top:0 !important}')
            (ui / 'b.css').write_text('z{left:0}')
            self.assertEqual(budget.count_important(directory),
                             {'a.css': 2, 'b.css': 0})


class RenderedUiStubTests(unittest.TestCase):
    def test_stub_shapes(self):
        rendered = load('rendered_fixture', 'rendered_ui_test.py')
        self.assertEqual(rendered.stub_response('profiles')[0]['id'], 1)
        self.assertFalse(rendered.stub_response('profiles/legacy')['pending'])
        self.assertIn('version', rendered.stub_response('status'))


if __name__ == '__main__':
    unittest.main()
