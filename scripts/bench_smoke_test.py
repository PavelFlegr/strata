#!/usr/bin/env python3
"""Short runs of the benchmark programs, so that the asserts in them execute. The
throughput they print here means nothing."""
import os
import subprocess
import tempfile

from model_test import ROOT, Server

PORT = 18620
MICROBENCH = os.path.join(ROOT, "build", "lats_strata_bench")
FAST_CLIENT = os.path.join(ROOT, "build", "fast_client")


def main():
    subprocess.run([MICROBENCH], check=True, timeout=120)
    print("  [PASS] storage microbenchmark asserts")
    with tempfile.TemporaryDirectory() as workdir:
        server = Server("tcp", PORT, workdir, extra=("--no-fsync",))
        subprocess.run([FAST_CLIENT, str(PORT), server.sock, "20"], check=True, timeout=120)
        server.kill()
    print("  [PASS] fast_client verified every pipelined reply over TCP and AF_UNIX")


if __name__ == "__main__":
    main()
