#!/usr/bin/env python3
"""Regression tests for query and transaction semantics: MUTATE PATCH (including
its Raft re-apply), snapshot scans, TX validation and limits, view/FTS replies,
VERIFY."""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import zlib

from model_test import (OP_ADD_CONSTRAINT, OP_DEFINE_VIEW, OP_ERR, OP_EVAL_PLAN, OP_FTS_HITS,
                        OP_FTS_SEARCH, OP_MUTATE, OP_OK, OP_PUT_BATCH, OP_QUERY_RESULT, OP_READ_VIEW,
                        OP_SET_TTL, OP_STATS, OP_TX_BATCH, OP_TX_BEGIN, OP_TX_COMMIT, OP_TX_ID,
                        OP_TX_READ, OP_TX_WRITE, OP_VERIFY, OP_VIEW_ROWS, PATCH_ADD, PATCH_SET, ROOT,
                        Server, Subscriber, batch_pay, code, fts, get, mutate_pay, name_pay, patch_pay,
                        put_batch_pay, rows_reply)
from review_regression_test import CheckedThread

PORT, RAFT_PORT, FAKE_PORT = 18610, 18611, 18612
CLI_BIN = os.path.join(ROOT, "build", "strata-lats-cli")
I64_MAX = (1 << 63) - 1


def mutate(c, pay):
    return code(c.rpc(OP_MUTATE, pay))


def upsert(c, key, k1, k2=0, blob=b""):
    assert mutate(c, mutate_pay(key, k1, k2, blob)) is None


def patch(c, key, *cols, blob=b""):
    return mutate(c, patch_pay(key, cols, blob))


def set_ttl(c, key, ms):
    assert code(c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, ms))) is None


def tx_begin(c):
    op, pay = c.rpc(OP_TX_BEGIN)
    assert op == OP_TX_ID, code((op, pay))
    return struct.unpack(">q", pay)[0]


def tx_read(c, tid, key):
    reply = c.rpc(OP_TX_READ, struct.pack(">qq", tid, key))
    return code(reply)


def tx_write(c, tid, key, k1, k2=0):
    return code(c.rpc(OP_TX_WRITE, struct.pack(">qqqq", tid, key, k1, k2)))


def tx_commit(c, tid):
    return code(c.rpc(OP_TX_COMMIT, struct.pack(">q", tid)))


def add_check(c, col, op, val):
    assert code(c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 3, 0, col, op, val))) is None


def test_patch(server):
    c = server.conn()
    upsert(c, 1, 10, 20, b"original words")
    sub = Subscriber(server.port, snapshot={1: (10, 20)})
    assert patch(c, 1, (1, PATCH_SET, 11)) is None
    assert get(c, 1) == (11, 20, b"original words")
    assert patch(c, 1, (2, PATCH_ADD, -25), (1, PATCH_ADD, 1), (1, PATCH_ADD, 1)) is None
    assert get(c, 1) == (13, -5, b"original words")
    sub.expect({1: (13, -5)})
    sub.close()
    assert patch(c, 1, blob=b"replacement") is None
    assert get(c, 1) == (13, -5, b"replacement")
    assert fts(c, b"replacement") == [1] and fts(c, b"original") == []

    assert patch(c, 2, (1, PATCH_SET, 1)) == 404, "PATCH must not create a row"
    assert get(c, 2) is None
    assert patch(c, 1, (1, PATCH_ADD, -100)) == 409, "negative k1"
    assert patch(c, 1, (1, PATCH_ADD, I64_MAX)) == 409, "overflow"
    assert patch(c, 1, (2, PATCH_SET, I64_MAX)) is None
    assert patch(c, 1, (2, PATCH_ADD, 1)) == 409, "overflow"
    assert patch(c, 1, (1, 2, 0)) == 400, "unknown op"
    assert patch(c, 1, (3, PATCH_SET, 0)) == 400, "unknown column"
    assert patch(c, 1, (0, PATCH_SET, 0)) == 400, "the key cannot be patched"
    assert mutate(c, mutate_pay(1, 1, kind=0)) == 400
    assert mutate(c, mutate_pay(1, 1, kind=4)) == 400
    add_on_upsert = struct.pack(">BIqHHBqH", 1, 0, 1, 1, 1, PATCH_ADD, 1, 0)
    assert mutate(c, add_on_upsert) == 400
    assert mutate(c, mutate_pay(-1, 1)) == 400, "out-of-domain key"
    assert get(c, 1) == (13, I64_MAX, b"replacement"), "a refused PATCH changed the row"

    # Like every write, a PATCH clears the TTL; an expired row can't be patched
    set_ttl(c, 1, 60_000)
    assert patch(c, 1, (2, PATCH_SET, 0)) is None
    upsert(c, 3, 1)
    set_ttl(c, 3, 20)
    time.sleep(0.05)
    assert patch(c, 3, (1, PATCH_ADD, 1)) == 404
    assert get(c, 3) is None

    # A TX that read the row before a PATCH can't commit
    t = tx_begin(c)
    assert tx_read(c, t, 1) is None
    assert tx_write(c, t, 4, 1) is None
    assert patch(c, 1, (2, PATCH_ADD, 1)) is None
    assert tx_commit(c, t) == 409

    # Batches: later PATCHes see earlier frames, and one failure applies nothing
    frames = [mutate_pay(20, 5, 5), patch_pay(20, [(1, PATCH_ADD, 1)]), patch_pay(1, [(1, PATCH_ADD, 1)]),
              patch_pay(20, [(1, PATCH_ADD, 1)])]
    assert code(c.rpc(OP_TX_BATCH, batch_pay(frames))) is None
    assert get(c, 20) == (7, 5, b"") and get(c, 1)[0] == 14
    for bad, want in ((patch_pay(999, [(1, PATCH_SET, 1)]), 404), (patch_pay(20, [(1, PATCH_ADD, -100)]), 409)):
        assert code(c.rpc(OP_TX_BATCH, batch_pay([patch_pay(1, [(1, PATCH_ADD, 1)]), bad]))) == want
    gone = [mutate_pay(20, 0, kind=3), patch_pay(20, [(1, PATCH_SET, 1)])]
    assert code(c.rpc(OP_TX_BATCH, batch_pay(gone))) == 404
    assert get(c, 20) == (7, 5, b"") and get(c, 1)[0] == 14

    # CHECK constraints apply to the merged row
    add_check(c, 2, 2, 777)  # k2 != 777
    assert patch(c, 20, (2, PATCH_ADD, 772)) == 409
    assert patch(c, 20, (2, PATCH_ADD, 771)) is None

    server.kill()
    server.start()
    c = server.conn()
    assert get(c, 1) == (14, 1, b"replacement") and get(c, 20) == (7, 776, b"")
    print("  [PASS] PATCH merges columns, validates, keeps blobs, survives restart")


def test_concurrent_add(server):
    c = server.conn()
    upsert(c, 50, 0, 0)

    def adder():
        own = server.conn()
        for _ in range(200):
            assert patch(own, 50, (1, PATCH_ADD, 1), (2, PATCH_ADD, 2)) is None
        own.close()

    threads = [CheckedThread(target=adder) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert get(c, 50) == (1600, 3200, b"")
    print("  [PASS] concurrent PATCH ADDs are not lost")


def wait_for_leader(server):
    for _ in range(500):
        try:
            c = server.conn()
            op, pay = c.rpc(OP_STATS)
            if struct.unpack(">q", pay[24:32])[0] == 3:
                return c
            c.close()
        except OSError:
            pass
        time.sleep(0.02)
    raise AssertionError("no leader")


def rewind_applied_index(server):
    """Makes the node believe it crashed after applying the last entry, but before
    recording that: the one case in which Raft applies an entry twice."""
    with open(server.data + ".raftapply", "r+b") as f:
        # Two slots, 512 bytes apart; the newer record has the larger applied index
        data = f.read()
        applied = max(struct.unpack_from("<q", data, off)[0] for off in (0, 512) if off < len(data))
        record = struct.pack("<qqqq", applied - 1, 0, 0, 0)
        # Rewritten in the single-record format of older versions, which must still load
        f.seek(0)
        f.truncate()
        f.write(record + struct.pack("<q", zlib.crc32(record)))


def test_raft_reapply(workdir):
    server = Server("tcp", RAFT_PORT, workdir, extra=("--raft-id", "0", "--raft-peers", f"127.0.0.1:{RAFT_PORT}"))
    c = wait_for_leader(server)
    upsert(c, 1, 10, 0)
    upsert(c, 2, 10, 0)
    requests = [
        (OP_MUTATE, patch_pay(1, [(1, PATCH_ADD, 5)]), {1: 15, 2: 10}),
        (OP_TX_BATCH, batch_pay([patch_pay(1, [(1, PATCH_ADD, 1)]), patch_pay(2, [(1, PATCH_ADD, 1)])]),
         {1: 16, 2: 11}),
    ]
    for op, pay, want in requests:
        assert code(c.rpc(op, pay)) is None
        server.kill()
        rewind_applied_index(server)
        server.start()
        c = wait_for_leader(server)
        # A linearizable read: the leader has applied its whole log by now
        got = {key: get(c, key)[0] for key in want}
        assert got == want, f"re-applied entry: {got}, want {want}"
    server.shutdown()
    print("  [PASS] Raft re-apply of a PATCH entry does not ADD twice")


def test_snapshot_scans(server):
    """A writer updates key 0 (first shard) and then key 15 (last shard), so no
    point in time has key 15 ahead of key 0."""
    c = server.conn()
    for base in range(0, 40_000, 2000):
        assert code(c.rpc(OP_PUT_BATCH, put_batch_pay([(k, 1, 0) for k in range(100 + base, 2100 + base)]))) is None
    upsert(c, 0, 0)
    upsert(c, 15, 0)
    assert code(c.rpc(OP_DEFINE_VIEW, name_pay(b"ends") + struct.pack(">BBq", 0, 5, 16))) is None
    stop = threading.Event()

    def writer():
        own = server.conn()
        n = 0
        while not stop.is_set():
            n += 1
            upsert(own, 0, n)
            upsert(own, 15, n)
        own.close()

    thread = CheckedThread(target=writer)
    thread.start()
    try:
        for _ in range(100):
            for op, pay, want in ((OP_EVAL_PLAN, b"", OP_QUERY_RESULT), (OP_READ_VIEW, name_pay(b"ends"), OP_VIEW_ROWS)):
                reply = c.rpc(op, pay)
                assert reply[0] == want
                rows = {r[0]: r[1] for r in (struct.unpack(">qqq", reply[1][10 + 24 * i:34 + 24 * i])
                                             for i in range(2))}
                assert rows[0] - rows[15] in (0, 1), f"not a snapshot: key0={rows[0]} key15={rows[15]}"
    finally:
        stop.set()
        thread.join()
    print("  [PASS] EVAL_PLAN and READ_VIEW are snapshots under concurrent writes")


def capped_view(c, name, after=None):
    """(keys, truncated)"""
    pay = name_pay(name) + (b"" if after is None else struct.pack(">q", after))
    op, reply = c.rpc(OP_READ_VIEW, pay)
    assert op == OP_VIEW_ROWS
    n = struct.unpack(">H", reply[8:10])[0]
    assert reply[10 + 24 * n:] in (b"", b"\x01")
    return [struct.unpack(">q", reply[10 + 24 * i:18 + 24 * i])[0] for i in range(n)], len(reply) > 10 + 24 * n


def capped_fts(c, query, after=None):
    pay = name_pay(query) + (b"" if after is None else struct.pack(">q", after))
    op, reply = c.rpc(OP_FTS_SEARCH, pay)
    assert op == OP_FTS_HITS
    n = struct.unpack(">H", reply[:2])[0]
    assert reply[2 + 8 * n:] in (b"", b"\x01")
    return list(struct.unpack(f">{n}q", reply[2:2 + 8 * n])), len(reply) > 2 + 8 * n


def test_views_and_fts(server):
    c = server.conn()
    assert code(c.rpc(OP_PUT_BATCH, put_batch_pay([(k, 500, 0) for k in range(1, 2501)]))) is None
    define = lambda name, tail: code(c.rpc(OP_DEFINE_VIEW, name_pay(name) + tail))
    assert define(b"all", struct.pack(">BBq", 0, 0, 0)) is None
    assert define(b"bare", b"") is None, "the filter is optional"
    assert define(b"bad", struct.pack(">BBq", 3, 1, 0)) == 400, "column"
    assert define(b"bad", struct.pack(">BBq", 1, 7, 0)) == 400, "op"
    assert define(b"bad", b"\x01\x01\x00") == 400, "partial filter"
    assert code(c.rpc(OP_READ_VIEW, name_pay(b"bad"))) == 404

    seen, after = [], None
    while True:
        keys, truncated = capped_view(c, b"all", after)
        seen += keys
        if not truncated:
            break
        assert len(keys) == 1000
        after = keys[-1]
    assert seen == list(range(1, 2501))

    for key in range(1, 101):
        upsert(c, key, 1, blob=b"common needle" if key > 1 else b"common")
    # The 70 lowest keys expire: they must not use up the 64-hit cap
    for key in range(1, 71):
        set_ttl(c, key, 20)
    time.sleep(0.05)
    assert capped_fts(c, b"needle") == (list(range(71, 101)), False)
    for key in range(101, 171):
        upsert(c, key, 1, blob=b"common needle")
    keys, truncated = capped_fts(c, b"needle common")
    assert keys == list(range(71, 135)) and truncated
    assert capped_fts(c, b"needle common", keys[-1]) == (list(range(135, 171)), False)
    assert code(c.rpc(OP_FTS_SEARCH, name_pay(b"a" * 1025))) == 400
    print("  [PASS] view definitions are validated; capped view/FTS replies say so and paginate")


def test_tx_validation(server):
    c, other = server.conn(), server.conn()
    upsert(c, 1, 1)

    def tx_after_reading(key):
        t = tx_begin(c)
        assert tx_read(c, t, key) in (None, 404)
        assert tx_write(c, t, 1000 + key, 1) is None
        return t

    t = tx_after_reading(1)  # ABA
    upsert(other, 1, 2)
    upsert(other, 1, 1)
    assert tx_commit(c, t) == 409, "a reverted write went unnoticed"

    t = tx_after_reading(2)  # absent, inserted, deleted again
    upsert(other, 2, 1)
    assert mutate(other, mutate_pay(2, 0, kind=3)) is None
    assert tx_commit(c, t) == 409

    t = tx_after_reading(1)  # rewriting the same values changes nothing
    upsert(other, 1, 1)
    assert tx_commit(c, t) is None

    t = tx_after_reading(1)  # repeatable read
    upsert(other, 1, 5)
    assert tx_read(c, t, 1) == 409
    assert tx_commit(c, t) == 409

    upsert(c, 3, 1)  # expires between read and commit, nothing deletes it
    set_ttl(c, 3, 100)
    t = tx_after_reading(3)
    time.sleep(0.15)
    assert tx_commit(c, t) == 409

    t = tx_begin(c)  # constraint added after TX_WRITE
    assert tx_write(c, t, 4, 1) is None
    add_check(other, 1, 4, 100)  # k1 >= 100
    assert tx_commit(c, t) == 409
    assert get(c, 4) is None
    print("  [PASS] commit rejects ABA, changed re-reads, expired reads and new CHECK violations")


def test_tx_limits(server):
    hog, other = server.conn(), server.conn()
    t = tx_begin(hog)
    for n in range(600):
        assert tx_write(hog, t, 5, n + 1000) is None, f"rewrite {n} of one key"
    tids = [t] + [tx_begin(hog) for _ in range(7)]
    assert code(hog.rpc(OP_TX_BEGIN)) == 503, "per-connection TX cap"
    writes = [tx_write(hog, tids[n // 200], 10_000 + n, 100) for n in range(600)]
    assert writes.count(None) == 255 and writes.count(503) == 345, "per-connection version cap"
    t2 = tx_begin(other)
    assert tx_write(other, t2, 999, 100) is None, "one client starved another"
    assert tx_commit(other, t2) is None

    # Empty commits keep no slot even while an old snapshot is open
    for _ in range(200):
        assert tx_commit(other, tx_begin(other)) is None
    print("  [PASS] one connection can't exhaust TX slots or the version table")


def test_tx_retention_limits(server):
    hog, other = server.conn(), server.conn()
    tx_begin(hog)  # holds every later commit's slot and versions
    for n in range(31):
        t = tx_begin(hog)
        assert tx_write(hog, t, n, 1) is None and tx_commit(hog, t) is None
    assert code(hog.rpc(OP_TX_BEGIN)) == 503, "retained TXs don't count against their connection"
    t = tx_begin(other)
    assert tx_write(other, t, 100, 1) is None and tx_commit(other, t) is None, "one client starved another"

    writer = server.conn()
    tx_begin(writer)
    t = tx_begin(writer)
    for key in range(256):
        assert tx_write(writer, t, 1000 + key, 1) is None
    assert tx_commit(writer, t) is None
    assert tx_write(writer, tx_begin(writer), 2000, 1) == 503, "retained versions don't count"
    t = tx_begin(other)
    assert tx_write(other, t, 3000, 1) is None, "one client filled the version table"
    print("  [PASS] committed TXs retained for an older one count against their connection")


def test_verify(server):
    c = server.conn()

    def verify():
        return struct.unpack(">II", c.rpc(OP_VERIFY)[1][:8])

    assert code(c.rpc(7)) is None  # CHECKPOINT: no WAL records left
    assert verify() == (0, 0)
    for key in range(5):
        upsert(c, key, 1)
    upsert(c, 0, 2)
    assert verify() == (6, 0)

    # The CLI must fail on corruption. A fake server reports some.
    listener = socket.create_server(("127.0.0.1", FAKE_PORT))

    def answer():
        conn, _ = listener.accept()
        with conn:
            conn.recv(12)
            conn.sendall(struct.pack(">HBBII", 0x5354, 1, 0x8F, 3, 12) + struct.pack(">III", 9, 2, 0))

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    run = subprocess.run([CLI_BIN, "--port", str(FAKE_PORT), "verify"], capture_output=True, text=True, timeout=10)
    listener.close()
    assert run.returncode == 1 and "corrupted=2" in run.stdout, run
    assert subprocess.run([CLI_BIN, "--port", str(server.port), "verify"], timeout=10).returncode == 0
    print("  [PASS] VERIFY counts checked records; the CLI fails on corruption")


def main():
    tests = [test_patch, test_concurrent_add, test_snapshot_scans, test_views_and_fts, test_tx_validation,
             test_tx_limits, test_tx_retention_limits, test_verify]
    for test in tests:
        # A fresh server each time: constraints and views would leak between tests
        with tempfile.TemporaryDirectory() as workdir:
            server = Server("tcp", PORT, workdir, extra=("--no-fsync",))
            test(server)
            server.kill()
    with tempfile.TemporaryDirectory() as workdir:
        test_raft_reapply(workdir)
    print("ALL SEMANTICS TESTS PASSED!")


if __name__ == "__main__":
    main()
