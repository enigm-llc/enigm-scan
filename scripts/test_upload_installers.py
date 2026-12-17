"""Tests for upload-installers.py: where its credentials may go.

Only synthetic responses and made-up credentials; nothing reaches Cloudflare.
"""
import http.server
import importlib.util
import io
import json
import threading
import unittest
import urllib.error
import urllib.parse
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'upload', Path(__file__).resolve().parent / 'upload-installers.py')
upload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upload)

ACCOUNT = '0123456789abcdef0123456789abcdef'


class Response(io.BytesIO):
    """A synthetic HTTP response."""

    def __init__(self, body=b'', headers=None):
        super().__init__(body)
        self.headers = headers or {}


class FakeOpener:
    """Records what would be sent, instead of sending it."""

    def __init__(self, response=None):
        self.sent = []
        self.response = response

    def open(self, request, timeout):
        self.sent.append((request.full_url, dict(request.header_items())))
        return self.response or Response()


class WithFakeOpener(unittest.TestCase):
    def setUp(self):
        self.saved = upload.OPENER

    def tearDown(self):
        upload.OPENER = self.saved

    def fake(self, response=None):
        upload.OPENER = FakeOpener(response)
        return upload.OPENER


class Endpoints(unittest.TestCase):
    def test_only_https_to_the_api_or_an_r2_account(self):
        for url in ['https://api.cloudflare.com/client/v4/user/tokens/verify',
                    f'https://{ACCOUNT}.r2.cloudflarestorage.com/enigm-scan-releases/a.dmg']:
            self.assertTrue(upload.expected_endpoint(url), url)
        # The plain-http case is built rather than written, as the one URL
        # that must be refused for its scheme alone.
        plain = urllib.parse.urlunsplit(('http', 'api.cloudflare.com', '/client/v4/user/tokens/verify', '', ''))
        for url in [plain,
                    'https://api.cloudflare.com:8443/client/v4/user/tokens/verify',
                    'https://user@api.cloudflare.com/client/v4/user/tokens/verify',
                    'https://api.cloudflare.com.example.org/',
                    'https://example.org/api.cloudflare.com/',
                    'https://API.CLOUDFLARE.COM/',
                    f'https://{ACCOUNT[:-1]}.r2.cloudflarestorage.com/x',
                    f'https://{ACCOUNT.upper()}.r2.cloudflarestorage.com/x',
                    f'https://x.{ACCOUNT}.r2.cloudflarestorage.com/x',
                    f'https://{ACCOUNT}.r2.cloudflarestorage.com.example.org/x',
                    'file:///etc/passwd',
                    'https:///client/v4']:
            self.assertFalse(upload.expected_endpoint(url), url)


class Send(WithFakeOpener):
    def test_refuses_before_anything_is_sent(self):
        opener = self.fake()
        request = upload.urllib.request.Request(
            'https://example.org/', headers={'Authorization': 'Bearer made-up'})
        with self.assertRaises(SystemExit):
            upload.send(request, 5)
        self.assertEqual(opener.sent, [])

    def test_token_is_checked_only_at_the_api(self):
        body = json.dumps({'result': {'status': 'active', 'id': 'made-up-id'}}).encode()
        opener = self.fake(Response(body))
        self.assertEqual(upload.token_id('made-up-token'), 'made-up-id')
        [(url, headers)] = opener.sent
        self.assertEqual(url, 'https://api.cloudflare.com/client/v4/user/tokens/verify')
        self.assertEqual(headers['Authorization'], 'Bearer made-up-token')

    def test_an_inactive_token_stops(self):
        self.fake(Response(json.dumps({'result': {'status': 'disabled'}}).encode()))
        with self.assertRaises(SystemExit):
            upload.token_id('made-up-token')

    def test_signed_requests_go_only_to_the_account_endpoint(self):
        opener = self.fake()
        upload.Bucket(ACCOUNT, 'made-up-key', 'made-up-secret').request('GET', 'a.dmg', upload.EMPTY)
        [(url, headers)] = opener.sent
        self.assertEqual(url, f'https://{ACCOUNT}.r2.cloudflarestorage.com/enigm-scan-releases/a.dmg')
        self.assertTrue(headers['Authorization'].startswith('AWS4-HMAC-SHA256 Credential=made-up-key/'))

    def test_an_unexpected_account_host_gets_nothing(self):
        opener = self.fake()
        for account in ['example.org/', 'evil', ACCOUNT + '.example.org']:
            bucket = upload.Bucket(account, 'made-up-key', 'made-up-secret')
            with self.assertRaises(SystemExit):
                bucket.request('GET', 'a.dmg', upload.EMPTY)
        self.assertEqual(opener.sent, [])


class Redirects(unittest.TestCase):
    def test_a_redirect_is_refused_not_followed(self):
        followed = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/elsewhere':
                    followed.append(self.headers.get('Authorization'))
                    self.send_response(200)
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header('Location', '/elsewhere')
                self.end_headers()

            def log_message(self, *args):
                # Quiet: the test server's request log is not needed.
                return

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            request = upload.urllib.request.Request(
                f'http://127.0.0.1:{server.server_port}/verify',
                headers={'Authorization': 'Bearer made-up'})
            with self.assertRaises(urllib.error.HTTPError) as caught:
                upload.OPENER.open(request, timeout=5)
            caught.exception.close()
            self.assertEqual(caught.exception.code, 302)
            self.assertEqual(followed, [])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
