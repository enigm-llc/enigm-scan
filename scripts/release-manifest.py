"""The release manifest for the packages of one desktop build.

Usage: python scripts/release-manifest.py ARTIFACT_DIRECTORY COMMIT RUN > manifest.json
Reads the four portable packages the desktop workflow keeps, checks each
against the SHA-256 written next to it, and prints the manifest the download
server ships: name, bucket key, size, SHA-256 and the ETag R2 gives a single
upload (its MD5). The version is the one in package.json.
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGES = [
    ('macOS', 'arm64', 'macos-arm64.dmg'),
    ('macOS', 'x64', 'macos-x86_64.dmg'),
    ('Windows', 'x64', 'windows-x64.zip'),
    ('Linux', 'x64', 'linux-x64.AppImage'),
]


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    source = pathlib.Path(sys.argv[1]).resolve(strict=True)
    commit, run = sys.argv[2], sys.argv[3]
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or not run.isdigit():
        raise SystemExit(__doc__)
    version = json.loads((ROOT / 'package.json').read_text())['version']
    files = []
    for platform, arch, suffix in PACKAGES:
        built = f'enigm-scan-{version}-{suffix}'
        found = [p for p in source.rglob(built) if p.is_file() and not p.is_symlink()]
        if len(found) != 1:
            raise SystemExit('Expected one ' + built)
        path = found[0]
        sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
        with path.open('rb') as file:
            while chunk := file.read(1024 * 1024):
                sha256.update(chunk)
                md5.update(chunk)
                size += len(chunk)
        written = path.with_name(built + '.sha256').read_text().split()[0]
        if written != sha256.hexdigest():
            raise SystemExit('SHA-256 differs from the build: ' + built)
        filename = f'enigm-scan-{version}-{commit[:7]}-{suffix}'
        files.append({
            'platform': platform,
            'arch': arch,
            'filename': filename,
            'key': f'candidates/{commit}/{filename}',
            'bytes': size,
            'sha256': sha256.hexdigest(),
            # R2 gives an object uploaded in one request its MD5 as ETag.
            'etag': md5.hexdigest(),
            'published': True,
        })
    manifest = {'version': version, 'channel': 'stable', 'commit': commit, 'run': int(run), 'files': files}
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
