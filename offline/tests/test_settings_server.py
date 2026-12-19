"""Exercise a test-only loopback static server. No browser or HID calls."""
import os
from pathlib import Path
import re
import socket
import subprocess
import unittest

OFFLINE = Path(__file__).resolve().parents[1]
SITE = OFFLINE / 'settings-2.5' / 'site'


@unittest.skipUnless(os.name == 'nt', 'The bundled server runs in Windows PowerShell.')
class SettingsServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.process = subprocess.Popen(
            ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
             str(OFFLINE / 'settings-2.5' / 'serve-settings.ps1'), '-NoLaunch'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding='utf-8', errors='replace', creationflags=subprocess.CREATE_NO_WINDOW,
        )
        line = cls.process.stdout.readline()
        match = re.search(r'127\.0\.0\.1:(\d+)', line)
        if not match:
            cls.process.terminate()
            cls.process.wait(timeout=5)
            raise RuntimeError('Test server failed to announce its address: ' + line)
        cls.port = int(match.group(1))

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait(timeout=5)
        cls.process.stdout.close()

    def request(self, request):
        data = b''
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as connection:
            connection.sendall(request)
            while True:
                try:
                    block = connection.recv(65536)
                except ConnectionResetError:
                    break
                if not block:
                    break
                data += block
        header, separator, body = data.partition(b'\r\n\r\n')
        self.assertTrue(separator, data[:200])
        return int(header.split(b' ')[1]), header, body

    def get(self, route):
        return self.request(b'GET ' + route.encode('ascii') + b' HTTP/1.1\r\n\r\n')

    def test_home_serves_current_readback_control(self):
        status, headers, body = self.get('/')
        self.assertEqual(status, 200)
        self.assertEqual(body, (SITE / 'index.html').read_bytes())
        self.assertIn(b'type="button" id="sync"', body)
        self.assertIn(b'data-local-readback', body)
        self.assertIn(b'Cache-Control: no-store', headers)

    def test_settings_transport_is_served_without_changes(self):
        for name in ('app.js', 'protocol.js', 'view.js'):
            with self.subTest(name=name):
                status, _, body = self.get('/' + name + '?v=1.0.61')
                self.assertEqual(status, 200)
                self.assertEqual(body, (SITE / name).read_bytes())

    def test_updater_and_api_routes_remain_absent(self):
        for route in ('/firmware.js', '/upgrade-ui.js', '/update-client.js', '/api/firmware/latest'):
            with self.subTest(route=route):
                self.assertEqual(self.get(route)[0], 404)

    def test_malformed_requests_do_not_stop_server(self):
        for line in (b'GET', b'garbage', b'', b'POST / HTTP/1.1'):
            with self.subTest(line=line):
                self.assertEqual(self.request(line + b'\r\n\r\n')[0], 400)
                self.assertEqual(self.get('/')[0], 200)
                self.assertIsNone(self.process.poll())

    def test_outside_site_paths_are_not_served(self):
        for route in ('/../site-manifest.json', '/%2e%2e/site-manifest.json', '/missing-file.js'):
            with self.subTest(route=route):
                self.assertEqual(self.get(route)[0], 404)


if __name__ == '__main__':
    unittest.main()
