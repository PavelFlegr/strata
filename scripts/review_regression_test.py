#!/usr/bin/env python3
"""Regression tests for the 2026-11-28 review findings (MVCC vs plain writes, per-shard
replication, TTL/blob ordering, per-DB constraints/views/FTS, atomic batches, UDP/healthz
hardening, WAL corruption detection, TX intent-log recovery, RBAC users, shutdown)."""
import os
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib

import strata_proc
from uring_support import uring_available

MAGIC = 0x5354
VER = 1
OP_PING = 0x01
OP_SUBSCRIBE = 0x02
OP_SHUTDOWN = 0x04
OP_CHECKPOINT = 0x07
OP_REPL_PULL = 0x09
OP_USER_AUTH = 0x0A
OP_CREATE_DB = 0x0B
OP_USE_DB = 0x0C
OP_DEFINE_VIEW = 0x10
OP_MUTATE = 0x11
OP_GET = 0x12
OP_EVAL_PLAN = 0x16
OP_READ_VIEW = 0x17
OP_TX_BATCH = 0x18
OP_DROP_VIEW = 0x19
OP_TX_BEGIN = 0x20
OP_TX_READ = 0x21
OP_TX_WRITE = 0x22
OP_TX_COMMIT = 0x23
OP_ADD_CONSTRAINT = 0x26
OP_FTS_SEARCH = 0x27
OP_SET_TTL = 0x28
OP_PUT_BATCH = 0x29
OP_OK = 0x80
OP_ERR = 0x81
OP_ROW_DATA = 0x83
OP_QUERY_RESULT = 0x85
OP_VIEW_ROWS = 0x86
OP_REPL_BATCH = 0x8A
OP_TX_ID = 0x8C
OP_DELTA = 0x90
OP_FTS_HITS = 0x91

SRV_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "strata-lats-server")


def server_modes():
    """Server flags to repeat a test with: plain TCP, plus io_uring where available."""
    return ((), ("--uring",)) if uring_available() else ((),)


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("EOF")
        buf.extend(c)
    return bytes(buf)


def frame(op, rid, pay=b""):
    return struct.pack(">HBBII", MAGIC, VER, op, rid, len(pay)) + pay


def read_frame(s):
    magic, _, op, rid, plen = struct.unpack(">HBBII", recv_exact(s, 12))
    assert magic == MAGIC, f"stream desynced: bad magic {magic:#x}"
    return op, rid, (recv_exact(s, plen) if plen else b"")


class Conn:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.rid = 1

    def rpc(self, op, pay=b""):
        self.rid += 1
        self.s.sendall(frame(op, self.rid, pay))
        op_r, _, rpay = read_frame(self.s)
        return op_r, rpay

    def close(self):
        self.s.close()


def err_code(pay):
    return struct.unpack(">I", pay[:4])[0]


def mutate_pay(key, k1, k2=0, blob=b"", kind=1):
    if kind == 3:
        return struct.pack(">BIqH", 3, 0, key, 0)
    return (struct.pack(">BIqH", kind, 0, key, 2) + struct.pack(">HBqHBq", 1, 0, k1, 2, 0, k2)
            + struct.pack(">H", len(blob)) + blob)


def name_pay(name):
    return struct.pack(">H", len(name)) + name


def get_row(c, key):
    op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, key))
    if op != OP_ROW_DATA:
        return None
    _, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
    return k1, k2, pay[26:26 + blen]


def tx_begin(c):
    op, pay = c.rpc(OP_TX_BEGIN)
    assert op == OP_TX_ID, op
    return struct.unpack(">q", pay[:8])[0]


def start_srv(port, data, extra=(), wait=True, fsync=False):
    """Start a server on port with data, its output in data + ".server.log".

    With wait=False the process is returned right away, for tests that expect it to
    refuse to start; the port must still be free, so the test sees this server's exit."""
    args = [SRV_BIN, "--port", str(port), "--data", data, *extra]
    if not fsync:
        args.append("--no-fsync")
    log_path = data + ".server.log"
    if wait:
        return strata_proc.start_server(args, port, log_path)
    strata_proc.wait_port_free(port)
    with open(log_path, "ab") as out:
        return subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT)


class CheckedThread(threading.Thread):
    """A thread whose exception join() re-raises. Python only prints an exception that
    ends a thread, so a failed assertion inside one would not fail the test."""

    def __init__(self, target, args=()):
        super().__init__(target=target, args=args)
        self.error = None

    def run(self):
        try:
            super().run()
        except BaseException as e:  # whatever ended the thread, join() reports it
            self.error = e

    def join(self, timeout=None):
        super().join(timeout)
        if self.error is not None:
            raise self.error


def kill(p):
    p.send_signal(signal.SIGKILL)
    p.wait()


def test_mvcc_vs_plain_writes(c):
    assert c.rpc(OP_MUTATE, mutate_pay(700, 10))[0] == OP_OK
    t1 = tx_begin(c)
    op, pay = c.rpc(OP_TX_READ, struct.pack(">qq", t1, 700))
    assert op == OP_ROW_DATA and struct.unpack(">q", pay[8:16])[0] == 10
    assert c.rpc(OP_MUTATE, mutate_pay(700, 50))[0] == OP_OK
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t1, 700, 11, 0))[0] == OP_OK
    op, pay = c.rpc(OP_TX_COMMIT, struct.pack(">q", t1))
    assert op == OP_ERR and err_code(pay) == 409, "lost update: TX overwrote a newer plain write"
    assert get_row(c, 700)[0] == 50

    t2 = tx_begin(c)
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t2, 701, 10, 0))[0] == OP_OK
    assert c.rpc(OP_TX_COMMIT, struct.pack(">q", t2))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(701, 20))[0] == OP_OK
    t3 = tx_begin(c)
    op, pay = c.rpc(OP_TX_READ, struct.pack(">qq", t3, 701))
    assert op == OP_ROW_DATA and struct.unpack(">q", pay[8:16])[0] == 20, "TX_READ returned stale MVCC version"
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t3, 701, 21, 0))[0] == OP_OK
    assert c.rpc(OP_TX_COMMIT, struct.pack(">q", t3))[0] == OP_OK
    assert get_row(c, 701)[0] == 21
    print("  [PASS] TX commit rejects lost updates vs plain writes; TX_READ never stale")


def test_ttl_kept_on_rejected_write(c):
    assert c.rpc(OP_MUTATE, mutate_pay(800, 1))[0] == OP_OK
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 800, 400))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(800, -5))[0] == OP_ERR
    time.sleep(0.6)
    assert get_row(c, 800) is None, "rejected write stripped the TTL"
    print("  [PASS] Rejected MUTATE keeps the key's TTL")


def test_tenant_isolation(c, port):
    assert c.rpc(OP_CREATE_DB, name_pay(b"tenant_a"))[0] == OP_OK
    a = Conn(port)
    assert a.rpc(OP_USE_DB, name_pay(b"tenant_a"))[0] == OP_OK
    check_lt_100 = struct.pack(">BIBIq", 3, 0, 1, 5, 100)
    assert a.rpc(OP_ADD_CONSTRAINT, check_lt_100)[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(900, 500))[0] == OP_OK, "constraint leaked into another DB"
    assert a.rpc(OP_MUTATE, mutate_pay(5, 50))[0] == OP_OK
    assert a.rpc(OP_MUTATE, mutate_pay(5, 500))[0] == OP_ERR
    assert a.rpc(OP_PUT_BATCH, struct.pack(">IIqqq", 0, 1, 6, 500, 0))[0] == OP_ERR, "PUT_BATCH bypassed constraint"
    t = tx_begin(a)
    assert a.rpc(OP_TX_WRITE, struct.pack(">qqqq", t, 7, 500, 0))[0] == OP_ERR, "TX bypassed constraint"
    op, pay = a.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 99, 0, 1, 5, 0))
    assert op == OP_ERR and err_code(pay) == 400, "unsupported constraint rule was accepted"

    assert a.rpc(OP_DEFINE_VIEW, name_pay(b"MyView") + struct.pack(">BBq", 1, 3, 0))[0] == OP_OK
    op, pay = c.rpc(OP_DROP_VIEW, name_pay(b"MyView"))
    assert op == OP_ERR and err_code(pay) == 404, "another DB dropped tenant's view"
    assert a.rpc(OP_READ_VIEW, name_pay(b"MyView"))[0] == OP_VIEW_ROWS
    assert c.rpc(OP_READ_VIEW, name_pay(b"HotPostsSum"))[0] == OP_VIEW_ROWS
    a.close()
    print("  [PASS] Constraints and views are per-DB; unsupported rules rejected")


def fts(c, term):
    op, pay = c.rpc(OP_FTS_SEARCH, name_pay(term))
    assert op == OP_FTS_HITS
    n = struct.unpack(">H", pay[:2])[0]
    return [struct.unpack(">q", pay[2 + 8 * i:10 + 8 * i])[0] for i in range(n)]


def test_fts_and_batches(c):
    assert c.rpc(OP_MUTATE, mutate_pay(1000, 1, blob=b"alpha secret"))[0] == OP_OK
    assert fts(c, b"secret") == [1000]
    assert c.rpc(OP_MUTATE, mutate_pay(1000, 1, blob=b"beta public"))[0] == OP_OK
    assert fts(c, b"secret") == [], "overwritten doc still matches old term"
    assert fts(c, b"public") == [1000]

    good = mutate_pay(1100, 1)
    bad = mutate_pay(-1, 1)
    batch = struct.pack(">H", 2) + struct.pack(">H", len(good)) + good + struct.pack(">H", len(bad)) + bad
    assert c.rpc(OP_TX_BATCH, batch)[0] == OP_ERR
    assert get_row(c, 1100) is None, "TX_BATCH applied frames before a rejected one"
    print("  [PASS] FTS drops overwritten postings; TX_BATCH validates before applying")


def test_subscriber_stream(c, port):
    sub = Conn(port)
    assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK

    def writer():
        w = Conn(port)
        for i in range(400):
            assert w.rpc(OP_MUTATE, mutate_pay(2000 + i, i))[0] == OP_OK, f"MUTATE {i} failed"
        w.close()

    th = CheckedThread(target=writer)
    th.start()
    pings = 0
    for _ in range(40):
        sub.s.sendall(b"".join(frame(OP_PING, 9000 + i) for i in range(10)))
        got = 0
        while got < 10:
            op, _, _ = read_frame(sub.s)
            assert op in (OP_OK, OP_DELTA), f"unexpected op {op:#x}"
            if op == OP_OK:
                got += 1
        pings += got
    th.join()
    sub.close()
    assert pings == 400
    print("  [PASS] Subscriber stream stays framed while deltas interleave with responses")


def test_slow_subscriber_does_not_stall_writers(port):
    lazy = Conn(port)
    assert lazy.rpc(OP_SUBSCRIBE)[0] == OP_OK
    lazy.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    w = Conn(port)
    blob = b"x" * 900
    t0 = time.time()
    for i in range(3000):
        assert w.rpc(OP_MUTATE, mutate_pay(5000 + i, i, blob=blob))[0] == OP_OK
    elapsed = time.time() - t0
    w.close()
    lazy.close()
    assert elapsed < 20, f"writers stalled behind a non-reading subscriber ({elapsed:.1f}s)"
    print(f"  [PASS] Non-reading subscriber never stalls writers (3000 MUTATEs in {elapsed:.2f}s)")


def test_delete_churn_rehash(td):
    port = 17467
    data = os.path.join(td, "churn.img")
    p = start_srv(port, data)
    c = Conn(port)
    for i in range(1, 30001):
        k = i * 16  # all in shard 0 (16,384-slot index)
        assert c.rpc(OP_MUTATE, mutate_pay(k, i))[0] == OP_OK
        if i % 10 != 0:
            assert c.rpc(OP_MUTATE, mutate_pay(k, 0, kind=3))[0] == OP_OK
    c.close()
    kill(p)
    size = os.path.getsize(data + ".s0.idx")
    assert size <= 524288 * 2, f"delete churn grew the index to {size} bytes"
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 160)[0] == 10 and get_row(c, 16 * 29990)[0] == 29990
    assert get_row(c, 16 * 29991) is None
    c.close()
    kill(p)
    print(f"  [PASS] 27k deletes in one shard rehash tombstones away (idx {size // 1024} KiB), rows intact")


def repl_pull(c, from_ep, shard):
    return c.rpc(OP_REPL_PULL, struct.pack(">qI", from_ep, shard))


def repl_keys(pay):
    return [struct.unpack("<q", pay[i + 8:i + 16])[0] for i in range(0, len(pay), 32)]


def test_replication(td):
    port = 17462
    data = os.path.join(td, "repl.img")
    p = start_srv(port, data)
    c = Conn(port)
    for k in (3, 19, 4):
        assert c.rpc(OP_MUTATE, mutate_pay(k, 1))[0] == OP_OK
    op, pay = repl_pull(c, 0, 3)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [3, 19], repl_keys(pay)
    op, pay = repl_pull(c, 0, 4)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [4]
    assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    op, pay = repl_pull(c, 0, 3)
    assert op == OP_ERR and err_code(pay) == 410
    c.close()
    kill(p)
    p = start_srv(port, data)
    c = Conn(port)
    op, pay = repl_pull(c, 0, 3)
    assert op == OP_ERR and err_code(pay) == 410, "rotation base lost across restart"
    assert c.rpc(OP_MUTATE, mutate_pay(35, 1))[0] == OP_OK
    op, pay = repl_pull(c, 2, 3)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [35], repl_keys(pay)
    op, pay = repl_pull(c, 9, 3)
    assert op == OP_ERR and err_code(pay) == 416
    c.close()
    kill(p)
    print("  [PASS] REPL_PULL covers every shard; positions survive rotation + restart")


BLOB_MAGIC = 0x3430424F4C425453
TTL_MAGIC = 0x343030544C545453
COUPLED_UPSERT, COUPLED_DELETE = 1, 2


def meta_record(key, value, lsn1=0, k1=0, k2=0, kind=0, data=b""):
    """One blob/TTL log record (value: blob length or expiry) with its CRC."""
    head = struct.pack("<qqqqqI", key, value, lsn1, k1, k2, kind)
    crc = zlib.crc32(head + struct.pack("<I", zlib.crc32(data)))
    return head + struct.pack("<I", crc) + data


def test_torn_blob_writes_undone(td):
    port = 17468
    data = os.path.join(td, "torn.img")
    p = start_srv(port, data)
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(6000, 1, 2, blob=b"original"))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(6001, 1, 2, blob=b"keep-me"))[0] == OP_OK
    c.close()
    kill(p)
    far = 10 ** 12  # a WAL position that never became durable
    torn_up = meta_record(6000, 6, far, 9, 9, COUPLED_UPSERT, b"tornnn")
    torn_del = meta_record(6001, 0, far, 0, 0, COUPLED_DELETE)
    with open(data + ".blobs", "ab") as f:
        f.write(torn_up + torn_del)
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 6000) == (1, 2, b"original"), "blob of a row write that never happened survived"
    assert get_row(c, 6001)[2] == b"keep-me", "tombstone of a delete that never happened survived"
    c.close()
    kill(p)
    raw = open(data + ".blobs", "rb").read()
    assert raw.count(struct.pack("<q", -1)) >= 2, "undone records were not cancelled in place"
    print("  [PASS] Blob records of crashed (never-durable) row writes are undone at startup")


def test_tx_batch_intent_replay(td):
    port = 17469
    data = os.path.join(td, "txb.img")
    f1 = mutate_pay(7000, 3, 4, blob=b"batch-blob")
    f2 = mutate_pay(7001, 5, 6)
    payload = struct.pack(">H", 2) + struct.pack(">H", len(f1)) + f1 + struct.pack(">H", len(f2)) + f2
    body = struct.pack("<qq", 0, len(payload)) + payload
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", 0x4843544258415453) + body + struct.pack("<Q", zlib.crc32(body)))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 7000) == (3, 4, b"batch-blob") and get_row(c, 7001)[:2] == (5, 6), "TX_BATCH intent not replayed"
    c.close()
    kill(p)
    print("  [PASS] Durable TX_BATCH intent record is replayed at startup")


def test_legacy_meta_logs_migrate(td):
    port = 17470
    data = os.path.join(td, "legacy.img")
    p = start_srv(port, data)
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(8000, 1))[0] == OP_OK
    c.close()
    kill(p)
    with open(data + ".blobs", "wb") as f:
        f.write(struct.pack("<qq", 8000, 6) + b"legacy")
    with open(data + ".ttls", "wb") as f:
        f.write(struct.pack("<qq", 8000, 2 ** 62))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 8000)[2] == b"legacy", "legacy blob log not migrated"
    c.close()
    kill(p)
    assert struct.unpack("<Q", open(data + ".blobs", "rb").read(8))[0] == BLOB_MAGIC
    assert struct.unpack("<Q", open(data + ".ttls", "rb").read(8))[0] == TTL_MAGIC
    print("  [PASS] Legacy blob/TTL logs are migrated to the coupled format")


def test_wal_corruption_refuses_start(td):
    port = 17463
    data = os.path.join(td, "corrupt.img")
    p = start_srv(port, data)
    c = Conn(port)
    for i in range(1, 11):
        assert c.rpc(OP_MUTATE, mutate_pay(i * 16, i))[0] == OP_OK
    c.close()
    kill(p)
    with open(data + ".s0.wal", "r+b") as f:
        f.seek(3 * 32 + 16)
        b = f.read(1)
        f.seek(3 * 32 + 16)
        f.write(bytes([b[0] ^ 0xFF]))
    p = start_srv(port, data, wait=False)
    try:
        rc = p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        kill(p)
        raise AssertionError("server started on a WAL with mid-log corruption")
    assert rc != 0
    print("  [PASS] Mid-log WAL corruption stops startup instead of truncating")


def test_txlog_recovery(td):
    port = 17464
    data = os.path.join(td, "txlog.img")
    rows = [(4242, 7, 8), (4243, 9, 10)]
    body = struct.pack("<q", len(rows)) + b"".join(struct.pack("<qqq", *r) for r in rows)
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", 0x474F4C5841525453) + body + struct.pack("<Q", zlib.crc32(body)))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 4242)[:2] == (7, 8) and get_row(c, 4243)[:2] == (9, 10), "intent record not replayed"
    c.close()
    kill(p)
    assert open(data + ".txlog", "rb").read(8) == b"\0" * 8, "intent record not retired"
    print("  [PASS] Durable TX intent record is replayed at startup")


def test_udp_healthz_rbac_shutdown(td):
    port, mport = 17465, 17466
    p = start_srv(port, os.path.join(td, "edge.img"),
                  extra=("--udp", "--metrics-port", str(mport), "--auth-secret", "edge-secret",
                         "--user", "bob:pw:reader"))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.5)
    rep = b""
    for _ in range(10):  # the UDP thread binds asynchronously after startup
        u.sendto(frame(OP_MUTATE, 1, mutate_pay(1, 1)), ("127.0.0.1", port))
        u.sendto(frame(OP_PING, 2), ("127.0.0.1", port))
        try:
            rep = u.recv(2048)
            break
        except TimeoutError:
            continue
    assert rep[3] == OP_OK and rep[4:8] == struct.pack(">I", 2), "UDP answered a write"
    u.close()
    for _ in range(50):
        try:
            assert urllib.request.urlopen(f"http://127.0.0.1:{mport}/healthz", timeout=2).status == 200
            break
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.05)
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{mport}/nope", timeout=2)
        raise AssertionError("unknown path served 200")
    except urllib.error.HTTPError as e:
        assert e.code == 404
    c = Conn(port)
    assert c.rpc(OP_USER_AUTH, name_pay(b"bob") + name_pay(b"pw"))[0] == OP_OK
    op, pay = c.rpc(OP_MUTATE, mutate_pay(1, 1))
    assert op == OP_ERR and err_code(pay) == 403
    op, pay = c.rpc(OP_USER_AUTH, name_pay(b"bob") + name_pay(b"bad"))
    assert op == OP_ERR and err_code(pay) == 401
    c.close()
    p.terminate()
    p.wait()

    modes = server_modes()
    for mode in modes:
        data = os.path.join(td, f"shut{len(mode)}.img")
        p = start_srv(port, data, extra=mode)
        c = Conn(port)
        assert c.rpc(OP_MUTATE, mutate_pay(31, 5))[0] == OP_OK
        assert c.rpc(OP_SHUTDOWN)[0] == OP_OK
        c.close()
        assert p.wait(timeout=5) == 0, f"SHUTDOWN did not exit cleanly ({mode})"
        p = start_srv(port, data, extra=mode)
        c = Conn(port)
        assert get_row(c, 31)[0] == 5
        c.close()
        kill(p)
    print(f"  [PASS] UDP read-only, /healthz routing, --user RBAC, SHUTDOWN exits ({'TCP + io_uring' if len(modes) > 1 else 'TCP only'})")


def scan_rows(pay):
    # EVAL_PLAN / READ_VIEW payload: [epoch i64][count u16] then (k0, k1, k2) i64 rows
    cnt = struct.unpack(">H", pay[8:10])[0]
    return [struct.unpack(">qqq", pay[10 + 24 * i:34 + 24 * i]) for i in range(cnt)]


def test_k2_minus_one_round_trips(td):
    port = 17471
    for mode in server_modes():
        p = start_srv(port, os.path.join(td, f"k2neg{len(mode)}.img"), extra=mode)
        c = Conn(port)
        # No blobs or TTLs exist yet, so this GET takes the connection's fast path
        assert c.rpc(OP_MUTATE, mutate_pay(50, 1, -1))[0] == OP_OK
        assert get_row(c, 50)[:2] == (1, -1), f"fast GET rewrote a stored k2=-1 ({mode})"
        t = tx_begin(c)
        op, pay = c.rpc(OP_TX_READ, struct.pack(">qq", t, 50))
        assert op == OP_ROW_DATA and struct.unpack(">qq", pay[8:24]) == (1, -1), "TX_READ rewrote k2=-1"
        assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t, 51, 2, 0))[0] == OP_OK
        assert c.rpc(OP_TX_COMMIT, struct.pack(">q", t))[0] == OP_OK
        # With a blob present GET takes the general path
        assert c.rpc(OP_MUTATE, mutate_pay(52, 1, blob=b"b"))[0] == OP_OK
        assert get_row(c, 50)[:2] == (1, -1), "GET rewrote a stored k2=-1"
        c.close()
        kill(p)
    print("  [PASS] A stored k2 of -1 is returned as -1 by every GET path and TX_READ")


def test_expired_keys_absent_everywhere(td):
    port = 17472
    p = start_srv(port, os.path.join(td, "ttl.img"))
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(60, 1))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(61, 1))[0] == OP_OK
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 60, 200))[0] == OP_OK
    assert c.rpc(OP_DEFINE_VIEW, name_pay(b"All") + struct.pack(">BBq", 0, 0, 0))[0] == OP_OK
    time.sleep(0.4)
    # Scans first: they hide expired keys without deleting them
    op, pay = c.rpc(OP_EVAL_PLAN, b"\0" * 8)
    assert op == OP_QUERY_RESULT and [r[0] for r in scan_rows(pay)] == [61], "EVAL_PLAN returned an expired key"
    op, pay = c.rpc(OP_READ_VIEW, name_pay(b"All"))
    assert op == OP_VIEW_ROWS and [r[0] for r in scan_rows(pay)] == [61], "READ_VIEW returned an expired key"
    t = tx_begin(c)
    op, pay = c.rpc(OP_TX_READ, struct.pack(">qq", t, 60))
    assert op == OP_ERR and err_code(pay) == 404, "TX_READ returned an expired key"
    # The TX saw the key absent and it is: commit must not report a conflict
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t, 60, 5, 0))[0] == OP_OK
    assert c.rpc(OP_TX_COMMIT, struct.pack(">q", t))[0] == OP_OK
    assert get_row(c, 60)[0] == 5

    op, pay = c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 62, 1000))
    assert op == OP_ERR and err_code(pay) == 404, "SET_TTL created a TTL for a missing key"
    op, pay = c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 62, 0))
    assert op == OP_ERR and err_code(pay) == 404
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 61, 0))[0] == OP_OK
    c.close()
    kill(p)
    print("  [PASS] Expired keys are absent for TX_READ/EVAL_PLAN/READ_VIEW; SET_TTL on a missing key is 404")


def test_distinct_write_error_codes(td):
    port = 17473
    p = start_srv(port, os.path.join(td, "codes.img"))
    c = Conn(port)
    # Blob arena is 32 MiB: ~512 distinct 64 KiB blobs fill it
    blob = b"z" * 65000
    code = None
    for i in range(600):
        op, pay = c.rpc(OP_MUTATE, mutate_pay(10000 + i, 1, blob=blob))
        if op == OP_ERR:
            code = err_code(pay)
            break
    assert code == 507, f"full blob arena reported {code}, want 507"
    op, pay = c.rpc(OP_MUTATE, mutate_pay(-1, 1))
    assert op == OP_ERR and err_code(pay) == 400

    # Two open TXs with 256 writes each use all 512 MVCC version slots (one
    # connection may hold only half of them, so each TX has its own)
    conns = [c, Conn(port), Conn(port)]
    tids = [tx_begin(conn) for conn in conns]
    for n, (conn, t) in enumerate(zip(conns[:2], tids)):
        for k in range(256):
            assert conn.rpc(OP_TX_WRITE, struct.pack(">qqqq", t, 20000 + n * 256 + k, 1, 0))[0] == OP_OK
    op, pay = conns[2].rpc(OP_TX_WRITE, struct.pack(">qqqq", tids[2], 30000, 1, 0))
    assert op == OP_ERR and err_code(pay) == 503, f"out of MVCC version slots reported {err_code(pay)}, want 503"
    for conn in conns:
        conn.close()
    kill(p)
    print("  [PASS] MUTATE reports a full blob arena as 507; TX_WRITE out of version slots as 503")


def test_get_row_blob_consistent(td):
    # Needs real fsyncs: they widen the gap between a MUTATE's blob and row phases
    port = 17474
    p = start_srv(port, os.path.join(td, "pair.img"), fsync=True)
    w = Conn(port)
    assert w.rpc(OP_MUTATE, mutate_pay(90, 0, blob=b"v0"))[0] == OP_OK
    done = threading.Event()
    mixed = []

    def reader():
        r = Conn(port)
        while not done.is_set():
            k1, _, b = get_row(r, 90)
            if b != b"v%d" % k1:
                mixed.append((k1, b))
        r.close()

    th = CheckedThread(target=reader)
    th.start()
    try:
        for i in range(1, 150):
            assert w.rpc(OP_MUTATE, mutate_pay(90, i, blob=b"v%d" % i))[0] == OP_OK
    finally:
        done.set()
        th.join()
    w.close()
    kill(p)
    assert not mixed, f"GET returned a row with another write's blob: {mixed[:3]}"
    print("  [PASS] GET never pairs a row with another write's blob")


def test_repl_pull_huge_position(td):
    port = 17475
    p = start_srv(port, os.path.join(td, "replhuge.img"))
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(16, 1))[0] == OP_OK
    # (from_ep * 32) wraps to 32, 0 and -32 bytes for these positions
    for from_ep in (2 ** 59 + 1, 2 ** 62, 2 ** 63 - 1):
        op, pay = repl_pull(c, from_ep, 0)
        assert op == OP_ERR and err_code(pay) == 416, f"REPL_PULL from {from_ep} answered {op:#x}"
    assert c.rpc(OP_PING)[0] == OP_OK
    c.close()
    kill(p)
    print("  [PASS] REPL_PULL rejects positions whose byte offset would overflow")


def main():
    with tempfile.TemporaryDirectory(prefix="strata_review_") as td:
        port = 17461
        data = os.path.join(td, "main.img")
        p = start_srv(port, data)
        try:
            c = Conn(port)
            test_mvcc_vs_plain_writes(c)
            test_ttl_kept_on_rejected_write(c)
            test_tenant_isolation(c, port)
            test_fts_and_batches(c)
            test_subscriber_stream(c, port)
            test_slow_subscriber_does_not_stall_writers(port)
            c.close()
        finally:
            kill(p)
        p = start_srv(port, data)
        try:
            c = Conn(port)
            assert fts(c, b"public") == [1000], "FTS index not rebuilt after restart"
            assert get_row(c, 701)[0] == 21
            c.close()
            print("  [PASS] FTS rebuilt and TX writes intact after SIGKILL restart")
        finally:
            kill(p)
        test_replication(td)
        test_delete_churn_rehash(td)
        test_wal_corruption_refuses_start(td)
        test_torn_blob_writes_undone(td)
        test_tx_batch_intent_replay(td)
        test_legacy_meta_logs_migrate(td)
        test_txlog_recovery(td)
        test_udp_healthz_rbac_shutdown(td)
        test_k2_minus_one_round_trips(td)
        test_expired_keys_absent_everywhere(td)
        test_distinct_write_error_codes(td)
        test_get_row_blob_consistent(td)
        test_repl_pull_huge_position(td)
    print("ALL REVIEW REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
