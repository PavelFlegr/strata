#!/usr/bin/env python3
"""run_tests.py must repeat in its summary what a passing test skipped or tolerated."""
import os
import shutil
import subprocess
import sys
import tempfile

RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_tests.py")
REPORTS = ["[SKIP] something not run", "[KNOWN FAILURE] stale reads", "[KNOWN-FAIL] 3 cases"]


def main():
    with tempfile.TemporaryDirectory(prefix="strata_runner_") as repo:
        # The runner runs the *_test.py files next to itself, so a copy sees only ours
        scripts = os.path.join(repo, "scripts")
        os.mkdir(scripts)
        shutil.copy(RUNNER, scripts)
        with open(os.path.join(scripts, "fake_test.py"), "w") as fake:
            fake.writelines(f"print('  {report}')\n" for report in REPORTS)
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        run = subprocess.run([sys.executable, os.path.join(scripts, "run_tests.py")],
                             capture_output=True, text=True, timeout=60, env=env)
    assert run.returncode == 0, run.stdout
    summary = run.stdout.split("=== Summary")[1]
    for report in REPORTS:
        assert f"{report}  (scripts/fake_test.py)" in summary, f"{report!r} missing from:\n{summary}"
    assert "1 skipped part(s), 2 known failure report(s)" in summary, summary
    print("[PASS] the summary repeats skips and both kinds of known failure")


if __name__ == "__main__":
    main()
