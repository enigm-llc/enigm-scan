"""The release manifest for the packages of one desktop build.

Usage: python scripts/release-manifest.py ARTIFACT_DIRECTORY COMMIT RUN > manifest.json
Reads the four portable packages the desktop workflow keeps, checks each
against the SHA-256 written next to it, and prints the manifest the download
server ships: name, bucket key, size, SHA-256 and the ETag R2 gives a single
upload (its MD5). The version is the one in the packages' names, the same
for all four.
"""
import hashlib
import json
import pathlib
import re
import sys

PACKAGES = [
    ('macOS', 'arm64', 'macos-arm64.dmg'),
    ('macOS', 'x64', 'macos-x86_64.dmg'),
    ('Windows', 'x64', 'windows-x64.zip'),
    ('Linux', 'x64', 'linux-x64.AppImage'),
]


def package_version(source):
    names = [p.name for p in source.rglob('enigm-scan-*') if p.is_file()]
    versions = set()
    for _, _, suffix in PACKAGES:
        for name in names:
            if name.endswith('-' + suffix):
                versions.add(name[len('enigm-scan-'):-len(suffix) - 1])
    if len(versions) != 1 or not re.fullmatch(r'\d+\.\d+\.\d+', next(iter(versions))):
        raise SystemExit('Expected one version in the packages, found ' + ', '.join(sorted(versions)))
    return versions.pop()


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    source = pathlib.Path(sys.argv[1]).resolve(strict=True)
    commit, run = sys.argv[2], sys.argv[3]
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or not run.isdigit():
        raise SystemExit(__doc__)
    version = package_version(source)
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
