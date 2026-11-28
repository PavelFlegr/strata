#!/usr/bin/env python3
"""End-to-end wire protocol and SIGKILL crash recovery suite for strata-lattice-server,
with a benchmark when STRATA_BENCH=1."""
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x5354
VER = 1
OP_PING = 0x01
OP_SHUTDOWN = 0x04
OP_STATS = 0x05
OP_CHECKPOINT = 0x07
OP_MUTATE = 0x11
OP_GET = 0x12
OP_RESERVE_IDS = 0x13
OP_VERIFY = 0x25
OP_PUT_BATCH = 0x29

OP_OK = 0x80
OP_ERR = 0x81
OP_RESERVED = 0x82
OP_ROW_DATA = 0x83
OP_STATS_DATA = 0x87
OP_VERIFY_DATA = 0x8F


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def rpc(sock, op, req_id, payload=b""):
    hdr = struct.pack(">HBBII", MAGIC, VER, op, req_id, len(payload))
    sock.sendall(hdr + payload)
    rhdr = recv_exact(sock, 12)
    rmagic, rver, rop, rrid, rlen = struct.unpack(">HBBII", rhdr)
    assert rmagic == MAGIC and rver == VER and rrid == req_id
    rpay = recv_exact(sock, rlen) if rlen > 0 else b""
    return rop, rpay


def encode_mutate_upsert(tid, row_id, k1, k2, blob=b""):
    p = struct.pack(">BIqH", 1, tid, row_id, 2)
    p += struct.pack(">HBq", 1, 0, k1)
    p += struct.pack(">HBq", 2, 0, k2)
    p += struct.pack(">H", len(blob)) + blob
    return p


def connect_wait(port, timeout=3.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return s
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"failed to connect to :{port}")


def run_functional_and_crash_tests(srv_bin):
    with tempfile.TemporaryDirectory(prefix="strata_lat_test_") as td:
        db = os.path.join(td, "test.img")
        port = 17433
        proc = subprocess.Popen(
            [srv_bin, "--port", str(port), "--data", db, "--no-fsync"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            s = connect_wait(port)
            # 1. PING
            op, pay = rpc(s, OP_PING, 1)
            assert op == OP_OK, f"expected OK, got {op:#x}"

            # 2. RESERVE_IDS
            op, pay = rpc(s, OP_RESERVE_IDS, 2, struct.pack(">II", 1, 10))
            assert op == OP_RESERVED
            start_id, cnt = struct.unpack(">qI", pay)
            assert start_id == 1 and cnt == 10

            # 3. MUTATE upsert with 6,000B TOAST blob + GET verify
            toast_blob = bytes([(i * 37 + 11) & 0xFF for i in range(6000)])
            op, _ = rpc(s, OP_MUTATE, 3, encode_mutate_upsert(0, 101, 55, 999, toast_blob))
            assert op == OP_OK
            op, pay = rpc(s, OP_GET, 4, struct.pack(">Iq", 0, 101))
            assert op == OP_ROW_DATA
            k0, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
            assert (k0, k1, k2, blen) == (101, 55, 999, 6000)
            assert pay[26:] == toast_blob

            # 4. PUT_BATCH 1,000 rows
            batch = bytearray(struct.pack(">II", 0, 1000))
            for i in range(1, 1001):
                batch.extend(struct.pack(">qqq", 1000 + i, i * 2, i * 3))
            op, _ = rpc(s, OP_PUT_BATCH, 5, bytes(batch))
            assert op == OP_OK

            # 5. VERIFY page scrubber
            op, pay = rpc(s, OP_VERIFY, 6)
            assert op == OP_VERIFY_DATA
            checked, corrupted, first_bad = struct.unpack(">III", pay)
            # 1 MUTATE row + 1,000 PUT_BATCH rows exist; VERIFY must cover all of them
            assert checked >= 1001 and corrupted == 0, (checked, corrupted)

            # 6. SIGKILL mid-flight without checkpoint!
            s.close()
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=3)

            # 7. Restart & verify 100% WAL + TOAST recovery
            proc = subprocess.Popen(
                [srv_bin, "--port", str(port), "--data", db, "--no-fsync"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            s = connect_wait(port)
            op, pay = rpc(s, OP_STATS, 7)
            assert op == OP_STATS_DATA
            epoch, posts = struct.unpack(">qq", pay[:16])
            assert posts == 1001, f"expected 1001 rows after SIGKILL, got {posts}"

            op, pay = rpc(s, OP_GET, 8, struct.pack(">Iq", 0, 101))
            assert op == OP_ROW_DATA and pay[26:] == toast_blob

            op, pay = rpc(s, OP_GET, 9, struct.pack(">Iq", 0, 2000))
            assert op == OP_ROW_DATA
            k0, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
            assert (k0, k1, k2) == (2000, 2000, 3000)

            # 8. Checkpoint + clean shutdown
            op, _ = rpc(s, OP_CHECKPOINT, 10)
            assert op == OP_OK
            op, _ = rpc(s, OP_SHUTDOWN, 11)
            assert op == OP_OK
            s.close()
            proc.wait(timeout=3)
            print(f"[E2E + SIGKILL Recovery] PASS! rows={posts} epoch={epoch} verify_checked={checked} toast=6000B")
        finally:
            if proc.poll() is None:
                proc.kill()


def bench_server(label, cmd, port, n_rows=20000, n_gets=10000):
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        s = connect_wait(port)
        # 1. Bulk PUT_BATCH (20,000 rows in batches of 500)
        t0 = time.perf_counter()
        rid = 1
        for base in range(0, n_rows, 500):
            batch = bytearray(struct.pack(">II", 0, 500))
            for j in range(500):
                k = base + j + 1
                batch.extend(struct.pack(">qqq", k, k * 2, k * 3))
            op, rpay = rpc(s, OP_PUT_BATCH, rid, bytes(batch))
            assert op == OP_OK, f"{label} PUT_BATCH failed: op={op:#x} code={struct.unpack('>I', rpay)[0] if len(rpay)>=4 else rpay}"
            rid += 1
        t_batch = time.perf_counter() - t0

        # 2. Point GETs (10,000 lookups)
        t0 = time.perf_counter()
        for i in range(1, n_gets + 1):
            k = (i * 1009) % n_rows + 1
            op, _ = rpc(s, OP_GET, rid, struct.pack(">Iq", 0, k))
            assert op == OP_ROW_DATA
            rid += 1
        t_get = time.perf_counter() - t0

        # Checkpoint WAL before single-row MUTATE benchmark (fair to both engines)
        op, _ = rpc(s, OP_CHECKPOINT, rid)
        assert op == OP_OK
        rid += 1

        # 3. Single-row MUTATE upserts (1,000 ops — fits within Odin's 64 KiB WAL zone)
        n_mut = 1000
        t0 = time.perf_counter()
        for i in range(1, n_mut + 1):
            op, mpay = rpc(s, OP_MUTATE, rid, encode_mutate_upsert(0, n_rows + i, i, i * 10))
            assert op == OP_OK, f"{label} MUTATE i={i} failed: op={op:#x} code={struct.unpack('>I', mpay)[0] if len(mpay)>=4 else mpay}"
            rid += 1
        t_mut = time.perf_counter() - t0

        rpc(s, OP_SHUTDOWN, rid)
        s.close()
        print(
            f"  {label:18s} | PUT_BATCH: {n_rows/t_batch:9,.0f} rows/s | "
            f"GET: {n_gets/t_get:8,.0f} ops/s | MUTATE: {n_mut/t_mut:8,.0f} ops/s"
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


if __name__ == "__main__":
    repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    lat_bin = os.path.join(repo, "build", "strata-lats-server")
    run_functional_and_crash_tests(lat_bin)
    if not os.environ.get("STRATA_BENCH"):
        print("[SKIP] benchmarks (set STRATA_BENCH=1)")
        sys.exit(0)
    # Optional Odin implementation to compare against (sibling ../strata checkout)
    odin_bin = os.environ.get("STRATA_ODIN_BIN", os.path.join(repo, "..", "strata", "build", "strata-server"))

    print("\n[Head-to-Head Benchmark: --no-fsync, single TCP client, 20k PUT_BATCH + 10k GET + 1k MUTATE]")
    with tempfile.TemporaryDirectory(prefix="strata_bench_") as td:
        bench_server(
            "strata-lattice",
            [lat_bin, "--port", "17434", "--data", os.path.join(td, "lat.img"), "--no-fsync"],
            17434,
        )
        if os.path.exists(odin_bin):
            bench_server(
                "strata-odin",
                [odin_bin, "--port", "17435", "--data", os.path.join(td, "odin.img"), "--no-sync"],
                17435,
            )
        else:
            print(f"[SKIP] strata-odin benchmark ({odin_bin} not found; set STRATA_ODIN_BIN)")
