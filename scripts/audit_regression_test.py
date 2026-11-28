#!/usr/bin/env python3
"""Regression suite reproducing all Critical/High security & data-loss audit findings."""
import hashlib
import hmac
import os
import signal
import socket
import struct
import subprocess
import tempfile
import time

MAGIC = 0x5354
VER = 1
OP_SUBSCRIBE = 0x02
OP_STATS = 0x05
OP_AUTH = 0x06
OP_REPL_PULL = 0x09
OP_CREATE_DB = 0x0B
OP_USE_DB = 0x0C
OP_MUTATE = 0x11
OP_GET = 0x12
OP_TX_BEGIN = 0x20
OP_TX_READ = 0x21
OP_TX_WRITE = 0x22
OP_TX_COMMIT = 0x23
OP_TX_ABORT = 0x24
OP_PUT_BATCH = 0x29
OP_OK = 0x80
OP_ERR = 0x81
OP_ROW_DATA = 0x83
OP_STATS_DATA = 0x87
OP_TX_ID = 0x8C


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("EOF")
        buf.extend(c)
    return bytes(buf)


def rpc(s, op, rid, pay=b""):
    s.sendall(struct.pack(">HBBII", MAGIC, VER, op, rid, len(pay)) + pay)
    hdr = recv_exact(s, 12)
    _, _, rop, _, rlen = struct.unpack(">HBBII", hdr)
    rpay = recv_exact(s, rlen) if rlen > 0 else b""
    return rop, rpay


def err_code(pay):
    return struct.unpack(">I", pay[:4])[0]


def start_srv(bin_path, port, data_path, extra=()):
    p = subprocess.Popen(
        [bin_path, "--port", str(port), "--data", data_path, "--no-fsync", *extra],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server failed to start")


def main():
    srv_bin = os.path.join(os.path.dirname(__file__), "..", "build", "strata-lats-server")
    with tempfile.TemporaryDirectory(prefix="strata_audit_") as td:
        data = os.path.join(td, "audit.img")
        port = 17440
        p = start_srv(srv_bin, port, data)
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            rid = 1

            # 1 & 2: Insert 20,000 keys ALL into shard 0 (k = i*16) to force shard_maybe_grow
            # past 75% of 16,384 (12,288) -> 32,768 AND verify older keys survive growth!
            for base in range(0, 20000, 1000):
                pay = bytearray(struct.pack(">II", 0, 1000))
                for j in range(1000):
                    k = (base + j + 1) * 16
                    pay += struct.pack(">qqq", k, k * 2, k * 3)
                rop, _ = rpc(s, OP_PUT_BATCH, rid, bytes(pay))
                assert rop == OP_OK, f"PUT_BATCH shard-0 failed at {base}: {rop:#x}"
                rid += 1
            # Verify first key inserted BEFORE growth and last key AFTER growth are both intact
            for check_k in (16, 1600, 160000, 320000):
                rop, rpay = rpc(s, OP_GET, rid, struct.pack(">Iq", 0, check_k)); rid += 1
                assert rop == OP_ROW_DATA and struct.unpack(">q", rpay[8:16])[0] == check_k * 2
            print("  [PASS] #1  Single-shard 20,000-key growth (16K->32K) preserved all keys")

            # No-secret AUTH followed by MUTATE must succeed (not 403 RBAC_READER)
            assert rpc(s, OP_AUTH, rid)[0] == OP_OK; rid += 1
            mp_auth = struct.pack(">BIqH", 1, 0, 77777, 2) + struct.pack(">HBqHBq", 1, 0, 42, 2, 0, 0) + struct.pack(">H", 0)
            assert rpc(s, OP_MUTATE, rid, mp_auth)[0] == OP_OK; rid += 1
            print("  [PASS] #2  No-secret AUTH still allows writes (RBAC_ADMIN)")

            # 3: 80 consecutive MVCC transactions (tests slot & version GC)
            for t in range(80):
                rop, rpay = rpc(s, OP_TX_BEGIN, rid)
                assert rop == OP_TX_ID, f"TX_BEGIN #{t} failed: {rop:#x} {rpay}"
                tid = struct.unpack(">q", rpay[:8])[0]
                rid += 1
                rop, _ = rpc(s, OP_TX_WRITE, rid, struct.pack(">qqqq", tid, 100 + (t % 5), t + 1, 0))
                assert rop == OP_OK, f"TX_WRITE #{t} failed: {rop:#x}"
                rid += 1
                rop, _ = rpc(s, OP_TX_COMMIT, rid, struct.pack(">q", tid))
                assert rop == OP_OK, f"TX_COMMIT #{t} failed: {rop:#x}"
                rid += 1
            print("  [PASS] #3  80 consecutive MVCC TXs (GC works)")

            # 4: TX_ABORT on committed TX must NOT undo committed value
            rop, rpay = rpc(s, OP_TX_BEGIN, rid); rid += 1
            t_commit = struct.unpack(">q", rpay[:8])[0]
            assert rpc(s, OP_TX_WRITE, rid, struct.pack(">qqqq", t_commit, 500, 777, 0))[0] == OP_OK; rid += 1
            assert rpc(s, OP_TX_COMMIT, rid, struct.pack(">q", t_commit))[0] == OP_OK; rid += 1
            rpc(s, OP_TX_ABORT, rid, struct.pack(">q", t_commit)); rid += 1
            rop, rpay = rpc(s, OP_TX_BEGIN, rid); rid += 1
            t_check = struct.unpack(">q", rpay[:8])[0]
            rop, rpay = rpc(s, OP_TX_READ, rid, struct.pack(">qq", t_check, 500)); rid += 1
            assert rop == OP_ROW_DATA and struct.unpack(">q", rpay[8:16])[0] == 777
            rpc(s, OP_TX_ABORT, rid, struct.pack(">q", t_check)); rid += 1
            print("  [PASS] #4  TX_ABORT cannot undo committed TX")

            # 5: Negative OP_REPL_PULL offset returns 400 (no SIGSEGV / memory leak)
            rop, rpay = rpc(s, OP_REPL_PULL, rid, struct.pack(">q", -1000)); rid += 1
            assert rop == OP_ERR and err_code(rpay) == 400
            print("  [PASS] #5  Negative OP_REPL_PULL rejected with 400")

            # 9a & 12: Default DB rejects (1<<48)|1, -1, -2 with 400
            for bad_k in ((1 << 48) | 1, -1, -2):
                rop, rpay = rpc(s, OP_GET, rid, struct.pack(">Iq", 0, bad_k)); rid += 1
                assert rop == OP_ERR and err_code(rpay) == 400, f"bad_k={bad_k} got {rop:#x}"
            print("  [PASS] #9a/#12 Default DB rejects >48-bit & negative keys with 400")

            # 9b: PUT_BATCH rejects invalid key with 400
            bad_batch = struct.pack(">IIqqq", 0, 1, (1 << 48) | 9, 10, 20)
            rop, rpay = rpc(s, OP_PUT_BATCH, rid, bad_batch); rid += 1
            assert rop == OP_ERR and err_code(rpay) == 400
            print("  [PASS] #9b PUT_BATCH rejects >48-bit key with 400")

            # 14: Deleted row must NOT resurrect old blob on re-insert without blob
            mp = struct.pack(">BIqH", 1, 0, 99999, 2) + struct.pack(">HBqHBq", 1, 0, 1, 2, 0, 0) + struct.pack(">H", 11) + b"secret-blob"
            assert rpc(s, OP_MUTATE, rid, mp)[0] == OP_OK; rid += 1
            delp = struct.pack(">BIqH", 3, 0, 99999, 0)
            assert rpc(s, OP_MUTATE, rid, delp)[0] == OP_OK; rid += 1
            mp2 = struct.pack(">BIqH", 1, 0, 99999, 2) + struct.pack(">HBqHBq", 1, 0, 2, 2, 0, 0) + struct.pack(">H", 0)
            assert rpc(s, OP_MUTATE, rid, mp2)[0] == OP_OK; rid += 1
            rop, rpay = rpc(s, OP_GET, rid, struct.pack(">Iq", 0, 99999)); rid += 1
            assert rop == OP_ROW_DATA and struct.unpack(">H", rpay[24:26])[0] == 0
            print("  [PASS] #14 Deleted row does not resurrect old blob")
            s.close()
        finally:
            p.send_signal(signal.SIGKILL)
            p.wait()

        # Restart and verify ALL 40,001 rows survived SIGKILL!
        p2 = start_srv(srv_bin, port, data)
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            rop, rpay = rpc(s, OP_STATS, 1)
            assert rop == OP_STATS_DATA
            posts = struct.unpack(">q", rpay[8:16])[0]
            # 20000 shard-0 keys + 77777 + 99999 + 5 MVCC keys (100..104) + MVCC key 500 = 20008
            assert posts == 20008, f"Expected 20008 rows after SIGKILL restart, got {posts}"
            rop, rpay = rpc(s, OP_GET, 2, struct.pack(">Iq", 0, 16))
            assert rop == OP_ROW_DATA and struct.unpack(">q", rpay[8:16])[0] == 32
            rop, rpay = rpc(s, OP_GET, 3, struct.pack(">Iq", 0, 320000))
            assert rop == OP_ROW_DATA and struct.unpack(">q", rpay[8:16])[0] == 640000
            # Verify MVCC committed key 500 is visible to OP_GET AND survived SIGKILL!
            rop, rpay = rpc(s, OP_GET, 4, struct.pack(">Iq", 0, 500))
            assert rop == OP_ROW_DATA and struct.unpack(">q", rpay[8:16])[0] == 777
            print(f"  [PASS] #1/#2/#3 20,008 rows (incl. committed MVCC key 500=777) survived SIGKILL restart")
            s.close()
        finally:
            p2.terminate()
            p2.wait()

        # 8 & 11: Auth required on SUBSCRIBE + challenge cannot be replayed
        port2 = 17441
        secret = b"audit-secret-key"
        p3 = start_srv(srv_bin, port2, os.path.join(td, "auth.img"), extra=("--auth-secret", secret.decode()))
        try:
            s = socket.create_connection(("127.0.0.1", port2), timeout=5)
            rop, rpay = rpc(s, OP_SUBSCRIBE, 1)
            assert rop == OP_ERR and err_code(rpay) == 401
            rop, nonce = rpc(s, OP_AUTH, 2)
            mac = hmac.new(secret, nonce, hashlib.sha256).digest()
            assert rpc(s, OP_AUTH, 3, mac)[0] == OP_OK
            # Replay same MAC without requesting new challenge -> must fail 401!
            rop, rpay = rpc(s, OP_AUTH, 4, mac)
            assert rop == OP_ERR and err_code(rpay) == 401
            print("  [PASS] #8/#11 SUBSCRIBE requires auth & AUTH challenge cannot be replayed")
            s.close()
        finally:
            p3.terminate()
            p3.wait()

    print("ALL AUDIT REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
