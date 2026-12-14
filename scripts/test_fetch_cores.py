"""fetch-cores must fail the build when geo data files are missing."""
import importlib.util
from pathlib import Path
import tempfile
import unittest


def load_fetcher():
    path = Path(__file__).with_name('fetch-cores.py')
    spec = importlib.util.spec_from_file_location('fetch_cores_fixture', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerifyCoreFilesTests(unittest.TestCase):
    def test_complete_bundle_passes_and_missing_geo_data_fails(self):
        fetcher = load_fetcher()
        with tempfile.TemporaryDirectory() as directory:
            cores = Path(directory)
            for name in ('xray', 'sing-box', 'geosite.dat', 'geoip.dat'):
                (cores / name).write_bytes(b'fixture')
            fetcher.verify_core_files(cores, 'linux-x64')
            (cores / 'geosite.dat').unlink()
            with self.assertRaisesRegex(RuntimeError, 'geosite.dat'):
                fetcher.verify_core_files(cores, 'linux-x64')
            (cores / 'geosite.dat').write_bytes(b'fixture')
            (cores / 'geoip.dat').write_bytes(b'')
            with self.assertRaisesRegex(RuntimeError, 'geoip.dat'):
                fetcher.verify_core_files(cores, 'linux-x64')

    def test_windows_bundle_requires_exe_names(self):
        fetcher = load_fetcher()
        with tempfile.TemporaryDirectory() as directory:
            cores = Path(directory)
            for name in ('xray.exe', 'sing-box.exe', 'geosite.dat', 'geoip.dat'):
                (cores / name).write_bytes(b'fixture')
            fetcher.verify_core_files(cores, 'win32-x64')
            (cores / 'xray.exe').unlink()
            (cores / 'xray').write_bytes(b'fixture')
            with self.assertRaisesRegex(RuntimeError, 'xray.exe'):
                fetcher.verify_core_files(cores, 'win32-x64')


if __name__ == '__main__':
    unittest.main()
