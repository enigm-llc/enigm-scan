"""The pins that must stay the same across the engines' lock files."""
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def pin(lock, name):
    """The version and hashes a lock file gives a package."""
    text = (HERE / lock).read_text()
    match = re.search(rf'(?m)^{re.escape(name)}==(\S+)((?:\s*\\\n\s*--hash=sha256:[0-9a-f]{{64}})+)', text)
    if not match:
        raise AssertionError(f'{name} is not pinned in {lock}')
    return match.group(1), sorted(re.findall(r'sha256:([0-9a-f]{64})', match.group(2)))


class LockTest(unittest.TestCase):
    def test_macos_bootstrap_certifi_matches_the_engines(self):
        # The macOS build installs certifi on its own before the engines; both
        # must name the same release and files.
        self.assertEqual(pin('certifi.lock', 'certifi'), pin('engines.lock', 'certifi'))


if __name__ == '__main__':
    unittest.main()
