#!/usr/bin/env python3
"""Boots the Ring-0 self-test kernel in QEMU. Skipped unless the ELF was linked
(see STRATA_KERNEL_DIR in the Makefile) and qemu-system-x86_64 is installed."""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "build", "strata-lats-kernel.elf")
QEMU = "qemu-system-x86_64"
# The kernel writes 0x10 (pass) or 0x11 (fail) to isa-debug-exit; QEMU then exits
# with (value << 1) | 1. Any other status, e.g. 0 after a triple fault, is a failure.
EXIT_PASS = 33


def main():
    if not os.path.exists(KERNEL):
        if os.environ.get("STRATA_KERNEL_DIR"):
            print("[SKIP] Ring-0 kernel ELF not built: not booted")
        else:
            print("[INFO] Ring-0 kernel ELF not linked (set STRATA_KERNEL_DIR to link and boot in QEMU)")
        return
    if not shutil.which(QEMU):
        print(f"[SKIP] {QEMU} not installed: Ring-0 kernel not booted")
        return
    run = subprocess.run([QEMU, "-kernel", KERNEL, "-m", "128", "-display", "none", "-serial", "stdio",
                          "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=1"],
                         stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=60)
    output = run.stdout + run.stderr
    if run.returncode != EXIT_PASS or "PASS!" not in run.stdout:
        sys.exit(f"[FAIL] kernel self-test (QEMU exit status {run.returncode}):\n{output}")
    print("[PASS] Ring-0 kernel booted in QEMU and passed its self-test")


if __name__ == "__main__":
    main()
