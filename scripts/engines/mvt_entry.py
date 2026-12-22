"""Enigm's offline entry point for the separately licensed MVT package.
No MVT source is copied here. The build collects the installed pinned distribution.
"""
import os
import sys
import json
from pathlib import Path


PROGRESS = "mvt-progress.json"


def write_progress(done, total):
    """Modules finished out of those to run, for the app's remaining time.
    Only counts: never module names, paths or results."""
    if os.environ.get("ENIGM_MVT_COVERAGE") != "1":
        return
    partial = Path(PROGRESS + ".partial")
    try:
        partial.write_text(json.dumps({"done": done, "total": total}), encoding="utf-8")
        os.replace(partial, PROGRESS)
    except PermissionError:
        # Windows refuses to replace a file while the app has it open; the
        # next module writes it again.
        pass


def observe_modules():
    """Instrument the pinned public API; never infer coverage from exit code alone."""
    from mvt.common import module as api
    original = api.run_module
    coverage = []
    # Modules a command is about to run count as failed until they do: MVT
    # leaves the rest unrun, without an error, when it cannot open the list of
    # files of a copy.
    planned = {}
    # A command may run sub-commands, each with its own modules: the total
    # grows with each list, and every module run counts once.
    counts = {"done": 0, "total": 0}

    def observed(module):
        entry = planned.pop(type(module), None)
        if entry is None:
            entry = {"module": type(module).__name__}
            if len(coverage) < 250:
                coverage.append(entry)
        entry.update(extraction="skipped", indicators="skipped")
        saved = {}
        for method, key in [("run", "extraction"), ("check_indicators", "indicators")]:
            call = getattr(module, method)
            saved[method] = call

            def tracked(call=call, key=key):
                try:
                    result = call()
                except NotImplementedError:
                    # A module without indicator matching has nothing to compare;
                    # a module that cannot extract from this source did not run.
                    entry[key] = "none" if key == "indicators" else "skipped"
                    raise
                except (api.DatabaseNotFoundError, api.InsufficientPrivileges):
                    entry[key] = "skipped"
                    raise
                except Exception:
                    entry[key] = "failed"
                    raise
                else:
                    if key == "extraction":
                        # Ran without error but the phone had no data of this kind.
                        entry[key] = "completed" if module.results else "empty"
                    else:
                        # Without indicators MVT returns at once: it compared nothing.
                        entry[key] = "completed" if module.indicators else "failed"
                    return result
            setattr(module, method, tracked)
        try:
            return original(module)
        finally:
            for method, call in saved.items():
                setattr(module, method, call)
            counts["done"] += 1
            write_progress(counts["done"], max(counts["done"], counts["total"]))

    api.run_module = observed
    # Only now: the command module takes its own reference to run_module when
    # it is first imported, so it must find the observed one already there.
    from mvt.common.command import Command
    ordered = Command._ordered_modules

    def counted(self, *args, **kwargs):
        modules = ordered(self, *args, **kwargs)
        if modules:
            for module in modules:
                if len(coverage) < 250:
                    planned[module] = {"module": module.__name__, "extraction": "failed", "indicators": "skipped"}
                    coverage.append(planned[module])
            counts["total"] += len(modules)
            write_progress(counts["done"], counts["total"])
        return modules

    Command._ordered_modules = counted
    return coverage


def deny_network(event, _args):
    if event in {"socket.connect", "socket.connect_ex", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", "socket.sendmsg"}:
        raise PermissionError("Network access is disabled in Enigm Scan's forensic engine")


def decrypt_backup(source, destination, secret_input):
    """Pinned MVT adapter; failures caught upstream must not look successful."""
    from mvt.ios.decrypt import DecryptBackup
    password = secret_input.read(4097)
    if not password or len(password) > 4096:
        raise ValueError("invalid password input")
    password = password.decode("utf-8")
    backup = DecryptBackup(source, destination, max_workers=1)
    backup.decrypt_with_password(password)
    del password
    if not backup.can_process():
        raise ValueError("backup could not be unlocked")
    # Single-worker processing catches individual extraction exceptions in MVT.
    # Track those before the catch so a partial decryption cannot be accepted.
    original = backup._process_file
    failures = []
    def process_file(**kwargs):
        try:
            return original(**kwargs)
        except Exception as error:
            failures.append(type(error).__name__)
            raise
    backup._process_file = process_file
    backup.process_backup()
    if failures or not (Path(destination) / "Manifest.db").is_file():
        raise ValueError("backup decryption incomplete")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in {"ios", "android", "ios-decrypt"}:
        raise SystemExit("An explicit ios or android adapter is required")
    platform = sys.argv.pop(1)
    os.environ["MVT_NETWORK_ACCESS_ALLOWED"] = "false"
    os.environ.pop("MVT_VT_API_KEY", None)
    sys.addaudithook(deny_network)
    if platform == "ios-decrypt":
        if len(sys.argv) != 3:
            raise SystemExit("Explicit source and destination are required")
        try:
            decrypt_backup(sys.argv[1], sys.argv[2], sys.stdin.buffer)
        except Exception:
            # Never print the password, parser exception or backup contents.
            raise SystemExit("Backup decryption failed") from None
        return
    coverage = observe_modules()
    if platform == "ios":
        from mvt.ios.cli import main as run
    else:
        from mvt.android.cli import main as run
    try:
        run()
    finally:
        # The native adapter controls cwd; only module names/statuses are retained.
        if os.environ.get("ENIGM_MVT_COVERAGE") == "1":
            Path("mvt-coverage.json").write_text(json.dumps(coverage), encoding="utf-8")


if __name__ == "__main__":
    main()
