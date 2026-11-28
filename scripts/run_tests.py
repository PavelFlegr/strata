#!/usr/bin/env python3
"""Run the given test binaries, then every scripts/*_test.py, and print a summary.

Usage: run_tests.py [--skip REASON]... [BINARY]...

Tests run one at a time because they listen on fixed ports. A test reports a part
it could not run by printing a line that starts with "[SKIP]"; those lines are
repeated in the summary. --skip adds a line for something skipped before the tests
(for example during the build). Exits 1 if any test fails.

STRATA_TEST_TIMEOUT sets the per-test limit in seconds (default 600).
"""
import argparse
import glob
import os
import signal
import subprocess
import sys
import tempfile
import time

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(SCRIPTS_DIR)
TIMEOUT = float(os.environ.get("STRATA_TEST_TIMEOUT", "600"))


def kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_one(cmd):
    """Run one test, echo its output, and return (failure reason or None, skip lines)."""
    # Output goes to a file, not a pipe, so a server left running by a failed
    # test can't keep the runner waiting for EOF.
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(cmd, cwd=REPO, stdout=log, stderr=subprocess.STDOUT,
                                env={**os.environ, "PYTHONUNBUFFERED": "1"},
                                start_new_session=True)
        try:
            code = proc.wait(timeout=TIMEOUT)
            failure = None if code == 0 else f"exit code {code}"
        except subprocess.TimeoutExpired:
            failure = f"timed out after {TIMEOUT:.0f}s"
        finally:
            # Also reaps leftover servers, which would hold ports later tests need
            kill_group(proc)
            proc.wait()
        log.seek(0)
        output = log.read().decode(errors="replace")
    print(output, end="" if output.endswith("\n") else "\n", flush=True)
    skips = [line.strip() for line in output.splitlines() if line.strip().startswith("[SKIP]")]
    return failure, skips


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binaries", nargs="*")
    parser.add_argument("--skip", action="append", default=[], metavar="REASON")
    args = parser.parse_args()

    scripts = sorted(glob.glob(os.path.join(SCRIPTS_DIR, "*_test.py")))
    if not scripts:
        sys.exit(f"no *_test.py scripts found in {SCRIPTS_DIR}")
    binaries = [os.path.abspath(b) for b in args.binaries]
    tests = [(os.path.relpath(b, REPO), [b]) for b in binaries]
    tests += [(os.path.relpath(s, REPO), [sys.executable, s]) for s in scripts]

    results = []
    skips = [f"[SKIP] {reason}" for reason in args.skip]
    for name, cmd in tests:
        print(f"\n=== {name}", flush=True)
        start = time.monotonic()
        failure, test_skips = run_one(cmd)
        results.append((name, failure, time.monotonic() - start))
        skips += [f"{line}  ({name})" for line in test_skips]

    print("\n=== Summary")
    for name, failure, seconds in results:
        status = "FAIL" if failure else "PASS"
        reason = f"  {failure}" if failure else ""
        print(f"  {status}  {name}  ({seconds:.1f}s){reason}")
    for line in skips:
        print(f"  {line}")
        if os.environ.get("GITHUB_ACTIONS"):
            print(f"::warning title=Skipped::{line}")
    failed = sum(1 for _, failure, _ in results if failure)
    print(f"{len(results) - failed}/{len(results)} passed, {failed} failed, {len(skips)} skipped part(s)")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
