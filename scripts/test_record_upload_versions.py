"""Tests for record-upload-versions.py: where the verifier token may go."""
import hashlib
import http.server
import importlib.util
import threading
import unittest
import urllib.error
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'record', Path(__file__).resolve().parent / 'record-upload-versions.py')
record = importlib.util.module_from_spec(spec)
spec.loader.exec_module(record)

ORIGIN = 'https://verifier.example'


class Authorized(unittest.TestCase):
    def setUp(self):
        self.saved = dict(record.VERIFIERS)
        record.VERIFIERS.clear()
        record.VERIFIERS['production'] = hashlib.sha256(ORIGIN.encode()).hexdigest()

    def tearDown(self):
        record.VERIFIERS.clear()
        record.VERIFIERS.update(self.saved)

    def test_only_the_pinned_origin_of_the_deployment(self):
        self.assertTrue(record.authorized('production', ORIGIN))
        self.assertTrue(record.authorized('production', ORIGIN.upper().replace('HTTPS', 'https')))
        for url in [
            'https://other.example',
            'https://verifier.example.attacker.example',
            'http://verifier.example',
            'https://verifier.example:8443',
            'https://user@verifier.example',
            'https://verifier.example/verify',
            'https://verifier.example?x=1',
            'https://verifier.example#x',
            '',
        ]:
            self.assertFalse(record.authorized('production', url), url)
        self.assertFalse(record.authorized('staging', ORIGIN))


class Redirects(unittest.TestCase):
    def test_a_redirect_is_refused_not_followed(self):
        followed = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path == '/elsewhere':
                    followed.append(self.headers.get('Authorization'))
                self.send_response(302)
                self.send_header('Location', '/elsewhere')
                self.end_headers()

            def do_GET(self):
                followed.append(self.headers.get('Authorization'))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                # Quiet: the test server's request log is not needed.
                return

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            request = record.urllib.request.Request(
                f'http://127.0.0.1:{server.server_port}/verify', data=b'{}',
                headers={'Authorization': 'Bearer secret'}, method='POST')
            with self.assertRaises(urllib.error.HTTPError) as caught:
                record.OPENER.open(request, timeout=5)
            self.assertEqual(caught.exception.code, 302)
            self.assertEqual(followed, [])
        finally:
            server.shutdown()


if __name__ == '__main__':
    unittest.main()
