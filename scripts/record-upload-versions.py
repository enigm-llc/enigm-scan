"""Record the R2 upload version of each installer of a release.

Usage: python scripts/record-upload-versions.py production|staging

For every file of releases/manifest.json (written by release-manifest.py from
the approved packages), asks the release verifier to read the uploaded object
in full and compare its size and SHA-256 with the manifest's. The verifier
returns the object's R2 upload version only when they match, and that version
is written into that deployment's section of releases/r2-versions.json, which
the download service checks on every request. Any refusal stops here.

RELEASE_VERIFIER_URL and RELEASE_VERIFY_TOKEN come from the environment (the
release-r2 environment holds them for production). The token is sent only to
the verifier authorized for that deployment, whose https origin is pinned
below by its SHA-256, and never through a redirect.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

RELEASES = Path(__file__).resolve().parent.parent / 'releases'
MANIFEST = RELEASES / 'manifest.json'
VERSIONS = RELEASES / 'r2-versions.json'
# SHA-256 of the https origin of the verifier authorized for each
# deployment: changing where the token may go is a reviewed code change.
VERIFIERS = {
    'production': '84953f45532d5d71bdb53072ae629e09cde10cf601aab0cfacf9adb77f862a4e',
    'staging': '9444a3598d748cf55208b673ef34907dcb6f2015097651d5b9867c340dda7793',
}
VERSION = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect, so the token never leaves the pinned origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'redirect refused', headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def authorized(deployment, url):
    """Whether URL is exactly the pinned https origin of DEPLOYMENT."""
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username or parts.password
            or parts.port is not None or parts.path or parts.query or parts.fragment):
        return False
    origin = 'https://' + parts.hostname
    return hashlib.sha256(origin.encode()).hexdigest() == VERIFIERS.get(deployment)


def ask(url, token, item):
    request = urllib.request.Request(
        url + '/verify',
        data=json.dumps({'key': item['key'], 'sha256': item['sha256'], 'bytes': item['bytes']}).encode(),
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                 'User-Agent': 'enigm-scan-release'},
        method='POST',
    )
    # The address is the pinned origin, checked in main() (authorized), and
    # the opener refuses redirects.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with OPENER.open(request, timeout=300) as response:
        return json.load(response)


def verify(url, token, item):
    # A read only: asked once more if the first answer never comes.
    for attempt in (1, 2):
        try:
            answer = ask(url, token, item)
            break
        except urllib.error.HTTPError as error:
            raise SystemExit(f"Verifier refused {item['filename']}: HTTP {error.code}") from None
        except (TimeoutError, urllib.error.URLError):
            if attempt == 2:
                raise SystemExit('Verifier did not answer for ' + item['filename']) from None
    if (answer.get('key'), answer.get('sha256'), answer.get('bytes')) != (item['key'], item['sha256'], item['bytes']):
        raise SystemExit('Verifier answered for another object: ' + item['filename'])
    version = answer.get('version')
    if not isinstance(version, str) or not VERSION.match(version):
        raise SystemExit('No usable upload version for ' + item['filename'])
    return version


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in VERIFIERS:
        raise SystemExit(__doc__)
    deployment = sys.argv[1]
    url = os.environ.get('RELEASE_VERIFIER_URL', '').rstrip('/')
    token = os.environ.get('RELEASE_VERIFY_TOKEN', '')
    if not authorized(deployment, url) or len(token) < 32:
        raise SystemExit("RELEASE_VERIFIER_URL must be this deployment's authorized verifier and RELEASE_VERIFY_TOKEN is required")
    manifest = json.loads(MANIFEST.read_text(encoding='utf-8'))
    versions = json.loads(VERSIONS.read_text(encoding='utf-8'))
    versions.pop('comment', None)
    comment = json.loads(VERSIONS.read_text(encoding='utf-8')).get('comment')
    # Only the installers of this release are served: earlier keys go.
    versions[deployment] = {item['key']: verify(url, token, item) for item in manifest['files']}
    VERSIONS.write_text(json.dumps({'comment': comment, **versions}, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'recorded': sorted(item['filename'] for item in manifest['files']), 'deployment': deployment}))


if __name__ == '__main__':
    main()
