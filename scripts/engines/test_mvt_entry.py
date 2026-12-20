"""Contract tests against the pinned installed MVT API, using synthetic modules."""
import subprocess
import sys
import unittest
import tempfile
import os
import io
import json
from pathlib import Path
from ios_fixture import encrypted_fixture, messages_fixture, MESSAGES, PASSWORD, PAYLOAD, FILE_ID
work = tempfile.TemporaryDirectory(prefix="enigm-mvt-test-")
os.environ["MVT_CONFIG_FOLDER"] = work.name
os.environ["MVT_NETWORK_ACCESS_ALLOWED"] = "false"
from mvt_entry import observe_modules, decrypt_backup
from mvt.common.module import MVTModule, DatabaseNotFoundError
from mvt.common import module as api
from mvt.common.command import Command


class Completed(MVTModule):
    def run(self):
        self.results = [{"synthetic": True}]
    def check_indicators(self):
        pass


class Missing(Completed):
    def run(self):
        raise DatabaseNotFoundError("synthetic missing database")


class Empty(Completed):
    def run(self):
        self.results = []


class NoIndicators(Completed):
    def check_indicators(self):
        raise NotImplementedError


class Broken(Completed):
    def check_indicators(self):
        raise ValueError("synthetic parser failure")


class CoverageTest(unittest.TestCase):
    def test_real_synthetic_encrypted_backup_and_wrong_password(self):
        with tempfile.TemporaryDirectory(dir=work.name) as folder:
            root = Path(folder)
            source = root / 'source'
            encrypted_fixture(source)
            original = (source / 'Manifest.db').read_bytes()
            with self.assertRaises(ValueError):
                decrypt_backup(str(source), str(root / 'wrong'), io.BytesIO(b'wrong-password'))
            output = root / 'decrypted'
            decrypt_backup(str(source), str(output), io.BytesIO(PASSWORD.encode()))
            self.assertEqual((output / FILE_ID[:2] / FILE_ID).read_bytes(), PAYLOAD)
            self.assertEqual((source / 'Manifest.db').read_bytes(), original)
            # Corrupting an individual encrypted artifact is caught upstream;
            # our adapter must still reject this partial result.
            (source / FILE_ID[:2] / FILE_ID).write_bytes(b'broken')
            with self.assertRaises(ValueError):
                decrypt_backup(str(source), str(root / 'partial'), io.BytesIO(PASSWORD.encode()))

    def test_selective_encrypted_copy_retains_manifest_of_omitted_payloads(self):
        import sqlite3
        from contextlib import closing
        with tempfile.TemporaryDirectory(dir=work.name) as folder:
            root = Path(folder)
            source = root / "source"
            encrypted_fixture(source)
            original = (source / "Manifest.db").read_bytes()
            (source / FILE_ID[:2] / FILE_ID).unlink()
            output = root / "selected"
            decrypt_backup(str(source), str(output), io.BytesIO(PASSWORD.encode()))
            self.assertEqual((source / "Manifest.db").read_bytes(), original)
            self.assertFalse((output / FILE_ID[:2] / FILE_ID).exists())
            with closing(sqlite3.connect(output / "Manifest.db")) as db:
                self.assertEqual(db.execute("SELECT fileID FROM Files").fetchone()[0], FILE_ID)

    def test_records_caught_failures_and_missing_data(self):
        original = api.run_module
        try:
            coverage = observe_modules()
            for module in [Completed(), Missing(), Empty(), NoIndicators(), Broken()]:
                api.run_module(module)
            self.assertEqual(coverage, [
                {"module": "Completed", "extraction": "completed", "indicators": "completed"},
                {"module": "Missing", "extraction": "skipped", "indicators": "skipped"},
                {"module": "Empty", "extraction": "empty", "indicators": "completed"},
                {"module": "NoIndicators", "extraction": "completed", "indicators": "none"},
                {"module": "Broken", "extraction": "completed", "indicators": "failed"},
            ])
        finally:
            api.run_module = original
            Command._ordered_modules = ordered

    def test_writes_modules_done_for_the_remaining_time(self):
        original = api.run_module
        here = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            os.chdir(folder)
            os.environ["ENIGM_MVT_COVERAGE"] = "1"
            try:
                observe_modules()
                calls = []
                for module in [Completed(), Empty()]:
                    api.run_module(module)
                    calls.append(json.loads(Path("mvt-progress.json").read_text()))
                self.assertEqual(calls, [{"done": 1, "total": 1}, {"done": 2, "total": 2}])
                self.assertEqual(sorted(os.listdir(folder)), ["mvt-progress.json"])
            finally:
                api.run_module = original
                Command._ordered_modules = ordered
                os.environ.pop("ENIGM_MVT_COVERAGE", None)
                os.chdir(here)


    def test_counts_modules_run_by_a_real_command(self):
        # A fresh interpreter, as in the app: MVT's command module is first
        # imported after the observer is in place, and must use it.
        with tempfile.TemporaryDirectory() as folder:
            evidence = Path(folder) / "androidqf"
            evidence.mkdir()
            (evidence / "getprop.txt").write_text("[ro.product.model]: [Synthetic fixture]\n", encoding="utf-8")
            entry = Path(__file__).with_name("mvt_entry.py")
            env = {**os.environ, "ENIGM_MVT_COVERAGE": "1"}
            result = subprocess.run([sys.executable, str(entry), "android", "--disable-update-check", "--disable-indicator-update-check",
                                     "check-androidqf", "--non-interactive", "--output", str(Path(folder) / "output"), str(evidence)],
                                    cwd=folder, env=env, capture_output=True, timeout=120)
            self.assertEqual(result.returncode, 0)
            coverage = json.loads((Path(folder) / "mvt-coverage.json").read_text(encoding="utf-8"))
            self.assertIn({"module": "AQFGetProp", "extraction": "completed", "indicators": "completed"}, coverage)
            progress = json.loads((Path(folder) / "mvt-progress.json").read_text(encoding="utf-8"))
            self.assertEqual(progress["done"], progress["total"])
            self.assertGreater(progress["done"], 0)


    @unittest.skipIf(sys.platform == "win32", "the stand-in sqlite3 program is a shell script")
    def test_messages_database_read_or_reported_failed_without_sqlite_program(self):
        # One readable and one damaged synthetic Messages database. A stand-in
        # sqlite3 program first on PATH records any call: MVT must read the
        # first itself and report the second as failed, never hand it over.
        for damaged in (False, True):
            with self.subTest(damaged=damaged), tempfile.TemporaryDirectory(dir=work.name) as folder:
                root = Path(folder)
                messages_fixture(root / "dump", damaged)
                tools = root / "bin"
                tools.mkdir()
                marker = root / "sqlite3-called"
                fake = tools / "sqlite3"
                fake.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", encoding="utf-8")
                fake.chmod(0o755)
                entry = Path(__file__).with_name("mvt_entry.py")
                env = {**os.environ, "ENIGM_MVT_COVERAGE": "1", "PATH": f"{tools}{os.pathsep}{os.environ.get('PATH', '')}"}
                result = subprocess.run([sys.executable, str(entry), "ios", "--disable-update-check", "--disable-indicator-update-check",
                                         "check-fs", "--module", "SMS", "--output", str(root / "output"), str(root / "dump")],
                                        cwd=folder, env=env, capture_output=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                self.assertFalse(marker.exists())
                coverage = json.loads((root / "mvt-coverage.json").read_text(encoding="utf-8"))
                status = "failed" if damaged else "completed"
                indicators = "skipped" if damaged else "completed"
                self.assertEqual([item for item in coverage if item["module"] == "SMS"],
                                 [{"module": "SMS", "extraction": status, "indicators": indicators}])
                if not damaged:
                    messages = json.loads((root / "output" / "sms.json").read_text(encoding="utf-8"))
                    self.assertEqual(len(messages), MESSAGES)


ordered = Command._ordered_modules


if __name__ == "__main__":
    unittest.main()
