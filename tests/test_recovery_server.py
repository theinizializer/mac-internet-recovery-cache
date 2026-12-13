"""HTTP regression checks with synthetic data; no Apple assets or root needed."""
import contextlib
import http.client
import io
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import recovery_server as server


class RecoveryHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.payload = bytes(range(256)) * 4
        folder = cls.root / 'RecoveryImage'
        folder.mkdir()
        (folder / 'BaseSystem.dmg').write_bytes(cls.payload)
        (folder / 'BaseSystem.chunklist').write_bytes(b'synthetic chunklist')
        cls.root_patch = patch.object(server, 'ROOT', cls.root)
        cls.root_patch.start()
        cls.events_patch = patch.object(server, 'event')
        cls.events_patch.start()
        cls.logs_patch = patch.object(server.RecoveryHandler, 'log_message')
        cls.logs_patch.start()
        cls.http = server.RecoveryServer(('127.0.0.1', 0), speed=0)
        cls.thread = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()
        cls.thread.join(timeout=3)
        cls.logs_patch.stop()
        cls.events_patch.stop()
        cls.root_patch.stop()
        cls.temp.cleanup()

    def request(self, method='GET', ranges=None, path='/RecoveryImage/BaseSystem.dmg'):
        connection = http.client.HTTPConnection('127.0.0.1', self.http.server_port, timeout=3)
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                connection.request(method, path, headers={'Range':ranges} if ranges else {})
                response = connection.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                connection.close()

    def multipart(self, ranges):
        expected = b''
        for start, end in ranges:
            expected += (f'\r\n--{server.BOUNDARY}\r\n'
                         'Content-Type: application/octet-stream\r\n'
                         f'Content-Range: bytes {start}-{end}/{len(self.payload)}\r\n\r\n').encode()
            expected += self.payload[start:end+1]
        return expected + f'\r\n--{server.BOUNDARY}--\r\n'.encode()

    def test_complete_get_and_head(self):
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(body, self.payload)
        self.assertEqual(int(headers['Content-Length']), len(self.payload))
        status, headers, body = self.request('HEAD')
        self.assertEqual(status, 200)
        self.assertEqual(body, b'')
        self.assertEqual(int(headers['Content-Length']), len(self.payload))

    def test_single_range(self):
        status, headers, body = self.request(ranges='bytes=17-53')
        self.assertEqual(status, 206)
        self.assertEqual(headers['Content-Range'], 'bytes 17-53/1024')
        self.assertEqual(body, self.payload[17:54])

    def test_85_ranges_keep_multipart_response(self):
        ranges = [(i*12, i*12+11) for i in range(84)] + [(1008, 1023)]
        status, headers, body = self.request(ranges='bytes='+','.join(f'{a}-{b}' for a,b in ranges))
        self.assertEqual(status, 206)
        self.assertIn('multipart/byteranges', headers['Content-Type'])
        self.assertEqual(headers['Connection'], 'close')
        self.assertNotIn('Content-Length', headers)
        self.assertEqual(body, self.multipart(ranges))

    def test_non_contiguous_resume_preserves_only_requested_bytes(self):
        ranges = [(0, 7), (88, 123), (1000, 1023)]
        status, _, body = self.request(ranges='bytes='+','.join(f'{a}-{b}' for a,b in ranges))
        self.assertEqual(status, 206)
        self.assertEqual(body, self.multipart(ranges))

    def test_invalid_or_out_of_bounds_ranges(self):
        for ranges in ['bytes=0-1024', 'bytes=99-3', 'bytes=broken']:
            with self.subTest(ranges=ranges):
                status, headers, body = self.request(ranges=ranges)
                self.assertEqual(status, 416)
                self.assertEqual(headers['Content-Range'], 'bytes */1024')
                self.assertEqual(body, b'')

    def test_other_files_and_path_escape_are_not_served(self):
        for path in ['/RecoveryImage/other.txt', '/../BaseSystem.dmg']:
            with self.subTest(path=path):
                self.assertEqual(self.request(path=path)[0], 404)


if __name__ == '__main__':
    unittest.main()
