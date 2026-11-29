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
import strata_proc
from uring_support import uring_available

MAGIC = 0x5354
VER = 1
OP_SUBSCRIBE = 0x02
OP_STATS = 0x05
OP_CHECKPOINT = 0x07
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
OP_RAFT_VOTE = 0x30
OP_RAFT_APPEND = 0x31
OP_OK = 0x80
OP_ERR = 0x81
OP_ROW_DATA = 0x83
OP_STATS_DATA = 0x87
OP_TX_ID = 0x8C
OP_RAFT_VOTE_RESP = 0x8D
OP_RAFT_APPEND_RESP = 0x8E
OP_PING = 0x01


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
    """Start a server, its output in data_path + ".server.log"."""
    args = [bin_path, "--port", str(port), "--data", data_path, "--no-fsync", *extra]
    return strata_proc.start_server(args, port, data_path + ".server.log")


# A shard index checkpoint (.sN.idx) holds 4 i64 columns per slot
INDEX_BYTES_PER_SLOT = 32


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
            # The index lives in memory; a checkpoint writes it out at its current size,
            # which shows the growth really happened (20,000 rows need 32,768 slots)
            assert rpc(s, OP_CHECKPOINT, rid)[0] == OP_OK; rid += 1
            idx_bytes = os.path.getsize(data + ".s0.idx")
            assert idx_bytes == 32768 * INDEX_BYTES_PER_SLOT, \
                f"shard 0 index has {idx_bytes // INDEX_BYTES_PER_SLOT} slots, expected 32,768"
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

            # 5: Negative OP_REPL_PULL offset returns 400 (no SIGSEGV / memory leak).
            # Full 12-byte [from i64][shard u32] payload, so this hits the from < 0 check
            # rather than the short-payload check.
            rop, rpay = rpc(s, OP_REPL_PULL, rid, struct.pack(">qI", -1000, 0)); rid += 1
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

        # Restart and verify all 20,008 rows survived SIGKILL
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

        test_raft_hard_state_persists(srv_bin, os.path.join(td, "raft.img"))
        test_user_requires_auth_secret(srv_bin, os.path.join(td, "users.img"))
        test_cli_auth(os.path.join(td, "cli.img"))
        test_cli_rejects_bad_command_line(os.path.join(td, "cli_args.img"))
        if uring_available():
            test_uring_bad_frame_after_send_closes(srv_bin, os.path.join(td, "uring.img"))

    print("ALL AUDIT REGRESSION TESTS PASSED!")


def raft_vote(s, rid, term, candidate):
    # [term i64][candidate u32][last_log_index i64][last_log_term i64]
    rop, rpay = rpc(s, OP_RAFT_VOTE, rid, struct.pack(">qIqq", term, candidate, 0, 0))
    assert rop == OP_RAFT_VOTE_RESP
    resp_term, _, granted = struct.unpack(">qIB", rpay[:13])
    return resp_term, granted


def raft_append(s, rid, term, prev_idx, prev_term):
    # [term i64][leader u32][prev_idx i64][prev_term i64][leader_commit i64][count u32]
    rop, rpay = rpc(s, OP_RAFT_APPEND, rid, struct.pack(">qIqqqI", term, 1, prev_idx, prev_term, 0, 0))
    assert rop == OP_RAFT_APPEND_RESP
    resp_term, _, match_idx, ok = struct.unpack(">qIqB", rpay[:21])
    return resp_term, match_idx, ok


def test_raft_hard_state_persists(srv_bin, data):
    # Node 0 of a 3-node cluster whose other members never start: it keeps running
    # elections, so terms are chosen far above the ones it reaches by itself.
    port = 17442
    raft = ("--raft-id", "0", "--raft-peers", f"127.0.0.1:{port},127.0.0.1:17446,127.0.0.1:17447")
    p = start_srv(srv_bin, port, data, extra=raft)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        assert raft_vote(s, 1, 1000, 1) == (1000, 1)
        assert raft_vote(s, 2, 1000, 2) == (1000, 0), "voted twice in one term"
        s.close()
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait()
    p = start_srv(srv_bin, port, data, extra=raft)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        # Term and vote survived the crash: no second vote in term 1000 (a forgotten
        # term would be 0 and grant it), and a stale term is rejected
        resp_term, granted = raft_vote(s, 1, 1000, 2)
        assert resp_term >= 1000 and granted == 0, "vote forgotten after restart"
        resp_term, _, ok = raft_append(s, 2, 3, 0, 0)
        assert resp_term >= 1000 and ok == 0
        # A heartbeat at prev_idx 0 from a newer leader verifies index 0 only
        assert raft_append(s, 3, resp_term + 10, 0, 0) == (resp_term + 10, 0, 1)
        s.close()
    finally:
        p.terminate()
        p.wait()
    print("  [PASS] Raft term/vote persisted across SIGKILL; append reports verified index")


def test_user_requires_auth_secret(srv_bin, data):
    r = subprocess.run([srv_bin, "--port", "17443", "--data", data, "--no-fsync", "--user", "bob:pw:reader"],
                       capture_output=True, text=True, timeout=5)
    assert r.returncode == 2 and "--auth-secret" in r.stdout, (r.returncode, r.stdout)
    print("  [PASS] --user without --auth-secret refuses to start")


def test_cli_auth(data):
    build = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build")
    srv_bin = os.path.join(build, "strata-lats-server")
    cli_bin = os.path.join(build, "strata-lats-cli")
    port = 17444
    p = start_srv(srv_bin, port, data, extra=("--auth-secret", "cli-secret"))
    try:
        ok = subprocess.run([cli_bin, "--port", str(port), "--auth-secret", "cli-secret", "stats"],
                            capture_output=True, text=True, timeout=5)
        assert ok.returncode == 0 and ok.stdout.startswith("STATS"), ok.stdout
        bad = subprocess.run([cli_bin, "--port", str(port), "--auth-secret", "wrong", "stats"],
                             capture_output=True, text=True, timeout=5)
        assert bad.returncode == 1 and "authentication failed" in bad.stdout, bad.stdout
        none = subprocess.run([cli_bin, "--port", str(port), "stats"], capture_output=True, text=True, timeout=5)
        assert none.returncode == 1 and "code=401" in none.stdout, none.stdout
    finally:
        p.terminate()
        p.wait()
    print("  [PASS] CLI --auth-secret completes the HMAC challenge (wrong/missing secret rejected)")


def test_cli_rejects_bad_command_line(data):
    """A skipped argument once sent the command (even shutdown) to whatever server
    the rest of the line named, by default port 7430."""
    build = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build")
    srv_bin = os.path.join(build, "strata-lats-server")
    cli_bin = os.path.join(build, "strata-lats-cli")
    port = 17448
    good = ["--port", str(port)]
    p = start_srv(srv_bin, port, data)
    try:
        for extra in (["--prot", "1", "shutdown"], ["--port=1", "shutdown"], ["shutdown", "--dry-run"],
                      ["shutdown", "ping"], ["ping", "shutdown"], ["shutdwn"], [],
                      ["shutdown", "--port"], ["shutdown", "--auth-secret"],
                      ["--auth-secret", "", "shutdown"],
                      *(["shutdown", "--port", bad] for bad in ("", "0", "65536", "17448x", "-1", "999999"))):
            r = subprocess.run([cli_bin, *good, *extra], capture_output=True, text=True, timeout=5)
            assert r.returncode == 2 and "usage:" in r.stdout, (extra, r.returncode, r.stdout)
        # A secret may start with "--", so this one is "--port"; this server has no
        # secret, so the CLI stops at the missing challenge without sending shutdown
        r = subprocess.run([cli_bin, *good, "--auth-secret", "--port", "shutdown"],
                           capture_output=True, text=True, timeout=5)
        assert r.returncode == 1 and "no AUTH challenge" in r.stdout, (r.returncode, r.stdout)
        ok = subprocess.run([cli_bin, "ping", *good], capture_output=True, text=True, timeout=5)
        assert ok.returncode == 0, "a rejected command line reached the server, or flags after the command broke"
    finally:
        p.terminate()
        p.wait()
    print("  [PASS] CLI exits 2 on unknown or valueless flags, extra commands and invalid ports")


def test_uring_bad_frame_after_send_closes(srv_bin, data):
    # Enough pipelined PINGs that the reply buffer fills and the rest (ending in a
    # bad-magic frame) is parsed only after the first send completes.
    port = 17445
    p = start_srv(srv_bin, port, data, extra=("--uring",))
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        n_pings = 4000
        pings = b"".join(struct.pack(">HBBII", MAGIC, VER, OP_PING, i + 1, 0) for i in range(n_pings))
        # The server must answer every PING before the bad frame, then close the
        # connection instead of waiting for more input (which would hit the 5 s socket
        # timeout). It has read all input by then, so the close is a FIN, not a reset.
        got = 0
        s.sendall(pings + struct.pack(">HBBII", 0xDEAD, VER, OP_PING, 0, 0))
        while True:
            hdr = s.recv(12, socket.MSG_WAITALL)
            if not hdr:
                break
            _, _, rop, _, rlen = struct.unpack(">HBBII", hdr)
            assert rop == OP_OK
            recv_exact(s, rlen)
            got += 1
        assert got == n_pings, f"{got} of {n_pings} PINGs before the bad frame answered"
        s.close()
    finally:
        p.terminate()
        p.wait()
    print("  [PASS] io_uring answers the frames before a bad one, then closes the connection")


if __name__ == "__main__":
    main()
