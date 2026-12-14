"""Record the R2 upload version of each installer of a release.

Usage: python scripts/record-upload-versions.py DEPLOYMENT

For every file of releases/manifest.json (written by release-manifest.py from
the approved packages), asks the release verifier to read the uploaded object
in full and compare its size and SHA-256 with the manifest's. The verifier
returns the object's R2 upload version only when they match, and that version
is written into that deployment's section of releases/r2-versions.json, which
the download service checks on every request. Any refusal stops here.

RELEASE_VERIFIER_URL (an https address) and RELEASE_VERIFY_TOKEN come from
the environment: the release-r2 environment holds them for production.
"""
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

RELEASES = Path(__file__).resolve().parent.parent / 'releases'
MANIFEST = RELEASES / 'manifest.json'
VERSIONS = RELEASES / 'r2-versions.json'
# A section of the versions file: production, or another deployment's name.
DEPLOYMENT = re.compile(r'^[a-z][a-z0-9-]{0,31}$')
# An https origin with no path, query or credentials.
VERIFIER = re.compile(r'^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')
VERSION = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')


def ask(url, token, item):
    request = urllib.request.Request(
        url + '/verify',
        data=json.dumps({'key': item['key'], 'sha256': item['sha256'], 'bytes': item['bytes']}).encode(),
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                 'User-Agent': 'enigm-scan-release'},
        method='POST',
    )
    # The address is the configured https origin, checked in main() (VERIFIER).
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=300) as response:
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
    if len(sys.argv) != 2 or not DEPLOYMENT.match(sys.argv[1]):
        raise SystemExit(__doc__)
    deployment = sys.argv[1]
    url = os.environ.get('RELEASE_VERIFIER_URL', '').rstrip('/')
    token = os.environ.get('RELEASE_VERIFY_TOKEN', '')
    if not VERIFIER.match(url) or len(token) < 32:
        raise SystemExit('RELEASE_VERIFIER_URL (an https origin) and RELEASE_VERIFY_TOKEN are required')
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
