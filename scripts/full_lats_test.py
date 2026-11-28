#!/usr/bin/env python3
"""Full production parity E2E test for strata-lats-server, with Odin strata-cli interop when
its binary exists and a benchmark when STRATA_BENCH=1."""
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
import e2e_test as t

OP_AUTH = 0x06
OP_REGISTER_RELATION = 0x14
OP_DESCRIBE_RELATION = 0x15
OP_EVAL_PLAN = 0x16
OP_TX_BATCH = 0x18
OP_LIST_VIEWS = 0x1A
OP_TX_BEGIN = 0x20
OP_TX_READ = 0x21
OP_TX_WRITE = 0x22
OP_TX_COMMIT = 0x23
OP_SET_TTL = 0x28

OP_RELATION_DESC = 0x84
OP_QUERY_RESULT = 0x85
OP_AUTH_CHALLENGE = 0x88
OP_VIEW_LIST = 0x89
OP_TX_ID = 0x8C


def pack_str(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def test_full_parity(lats_bin, cli_bin):
    with tempfile.TemporaryDirectory(prefix="strata_lats_full_") as td:
        db = os.path.join(td, "prod.img")
        port, mport = 17450, 19450
        proc = subprocess.Popen(
            [lats_bin, "--port", str(port), "--metrics-port", str(mport), "--data", db, "--no-fsync"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            s = t.connect_wait(port)

            # 1. REGISTER_RELATION + DESCRIBE_RELATION
            reg_pay = pack_str("sessions") + struct.pack(">H", 2) + pack_str("user_id") + pack_str("exp")
            op, pay = t.rpc(s, OP_REGISTER_RELATION, 1, reg_pay)
            assert op == OP_RELATION_DESC
            rid, sid, acnt = struct.unpack(">IIH", pay[:10])
            assert rid >= 3 and acnt == 2

            op, pay = t.rpc(s, OP_DESCRIBE_RELATION, 2, pack_str("sessions"))
            assert op == OP_RELATION_DESC
            rid2, sid2, acnt2 = struct.unpack(">IIH", pay[:10])
            assert (rid2, sid2, acnt2) == (rid, sid, 2)

            # 2. TX_BATCH (3 atomic mutations)
            m1 = t.encode_mutate_upsert(0, 10, 1, 100, b'{"a":1}')
            m2 = t.encode_mutate_upsert(0, 20, 1, 200, b'{"b":2}')
            m3 = t.encode_mutate_upsert(0, 30, 1, 300, b'{"c":3}')
            txb = struct.pack(">H", 3) + struct.pack(">H", len(m1)) + m1 + struct.pack(">H", len(m2)) + m2 + struct.pack(">H", len(m3)) + m3
            op, _ = t.rpc(s, OP_TX_BATCH, 3, txb)
            assert op == t.OP_OK

            # 3. SET_TTL (50 ms) -> expires to 404!
            op, _ = t.rpc(s, OP_SET_TTL, 4, struct.pack(">Iqq", 0, 30, 50))
            assert op == t.OP_OK
            time.sleep(0.08)
            op, pay = t.rpc(s, t.OP_GET, 5, struct.pack(">Iq", 0, 30))
            assert op == t.OP_ERR and struct.unpack(">I", pay)[0] == 404

            # 4. Interactive SSI MVCC Write-Skew prevention over TCP!
            op, pay = t.rpc(s, OP_TX_BEGIN, 10)
            assert op == OP_TX_ID
            t0 = struct.unpack(">q", pay)[0]
            assert t.rpc(s, OP_TX_WRITE, 11, struct.pack(">qqqq", t0, 1, 1, 1))[0] == t.OP_OK
            assert t.rpc(s, OP_TX_WRITE, 12, struct.pack(">qqqq", t0, 2, 1, 1))[0] == t.OP_OK
            assert t.rpc(s, OP_TX_COMMIT, 13, struct.pack(">q", t0))[0] == t.OP_OK

            ta = struct.unpack(">q", t.rpc(s, OP_TX_BEGIN, 14)[1])[0]
            tb = struct.unpack(">q", t.rpc(s, OP_TX_BEGIN, 15)[1])[0]
            assert t.rpc(s, OP_TX_READ, 16, struct.pack(">qq", ta, 1))[0] == t.OP_ROW_DATA
            assert t.rpc(s, OP_TX_READ, 17, struct.pack(">qq", ta, 2))[0] == t.OP_ROW_DATA
            assert t.rpc(s, OP_TX_READ, 18, struct.pack(">qq", tb, 1))[0] == t.OP_ROW_DATA
            assert t.rpc(s, OP_TX_READ, 19, struct.pack(">qq", tb, 2))[0] == t.OP_ROW_DATA
            assert t.rpc(s, OP_TX_WRITE, 20, struct.pack(">qqqq", ta, 1, 0, 0))[0] == t.OP_OK
            assert t.rpc(s, OP_TX_COMMIT, 21, struct.pack(">q", ta))[0] == t.OP_OK
            assert t.rpc(s, OP_TX_WRITE, 22, struct.pack(">qqqq", tb, 2, 0, 0))[0] == t.OP_OK
            op, pay = t.rpc(s, OP_TX_COMMIT, 23, struct.pack(">q", tb))
            assert op == t.OP_ERR and struct.unpack(">I", pay)[0] == 409

            # 5. LIST_VIEWS + EVAL_PLAN
            op, pay = t.rpc(s, OP_LIST_VIEWS, 24)
            assert op == OP_VIEW_LIST and b"HotPostsSum" in pay

            op, pay = t.rpc(s, OP_EVAL_PLAN, 25, b"\x00" * 8)
            assert op == OP_QUERY_RESULT
            ep, rcnt = struct.unpack(">qH", pay[:10])
            assert rcnt == 4  # rows 10, 20 + committed MVCC rows 1, 2 (row 30 expired!)

            # 6. HTTP /healthz check
            time.sleep(0.05)
            with urllib.request.urlopen(f"http://127.0.0.1:{mport}/healthz", timeout=2) as resp:
                body = json.loads(resp.read().decode())
                assert body["status"] == "ok" and body["posts"] == 4

            # 7. Real Odin `strata-cli` TCP interop: lossless CRC32 `export`!
            if os.path.exists(cli_bin):
                stbk = os.path.join(td, "backup.stbk")
                r3 = subprocess.run([cli_bin, "--port", str(port), "export", stbk], capture_output=True, text=True, check=True)
                assert os.path.exists(stbk) and os.path.getsize(stbk) > 40
                print(f"  strata-cli export -> {r3.stdout.strip()}")
            else:
                print(f"[SKIP] Odin strata-cli export interop ({cli_bin} not found; set STRATA_ODIN_CLI)")

            t.rpc(s, t.OP_SHUTDOWN, 99)
            s.close()
            proc.wait(timeout=3)
            print("[Full Parity + /healthz] ALL PASS!")
        finally:
            if proc.poll() is None:
                proc.kill()

        # 8. HMAC-SHA256 Auth challenge-response test
        secret = b"super-secret-strata-key"
        proc = subprocess.Popen(
            [lats_bin, "--port", str(port + 1), "--data", os.path.join(td, "auth.img"),
             "--auth-secret", secret.decode(), "--no-fsync"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            s = t.connect_wait(port + 1)
            # Unauthenticated STATS must fail with 401
            op, pay = t.rpc(s, t.OP_STATS, 1)
            assert op == t.OP_ERR and struct.unpack(">I", pay)[0] == 401
            # Challenge-response HMAC-SHA256
            op, nonce = t.rpc(s, OP_AUTH, 2, b"")
            assert op == OP_AUTH_CHALLENGE and len(nonce) == 16
            mac = hmac.new(secret, nonce, hashlib.sha256).digest()
            op, _ = t.rpc(s, OP_AUTH, 3, mac)
            assert op == t.OP_OK
            # Authenticated STATS succeeds!
            op, _ = t.rpc(s, t.OP_STATS, 4)
            assert op == t.OP_STATS_DATA
            t.rpc(s, t.OP_SHUTDOWN, 5)
            s.close()
            proc.wait(timeout=3)
            print("[HMAC-SHA256 Challenge-Response Auth] PASS!")
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    lats_bin = os.environ.get("STRATA_LATS_BIN", os.path.join(repo, "build", "strata-lats-server"))
    # Optional Odin implementation (sibling ../strata checkout) for interop and comparison
    odin_build = os.path.join(repo, "..", "strata", "build")
    odin_bin = os.environ.get("STRATA_ODIN_BIN", os.path.join(odin_build, "strata-server"))
    cli_bin = os.environ.get("STRATA_ODIN_CLI", os.path.join(odin_build, "strata-cli"))

    t.run_functional_and_crash_tests(lats_bin)
    test_full_parity(lats_bin, cli_bin)
    if not os.environ.get("STRATA_BENCH"):
        print("[SKIP] benchmarks (set STRATA_BENCH=1)")
        sys.exit(0)

    print("\n[Head-to-Head: Full-Parity strata-lats (single-recv) vs strata-odin]")
    with tempfile.TemporaryDirectory() as td:
        t.bench_server("strata-lats", [lats_bin, "--port", "17455", "--data", os.path.join(td, "lats.img"), "--no-fsync"], 17455)
        if os.path.exists(odin_bin):
            t.bench_server("strata-odin", [odin_bin, "--port", "17456", "--data", os.path.join(td, "odin.img"), "--no-sync"], 17456)
        else:
            print(f"[SKIP] strata-odin benchmark ({odin_bin} not found; set STRATA_ODIN_BIN)")
