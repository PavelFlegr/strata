#!/usr/bin/env python3
"""Regression tests for catalog persistence/isolation, subscriber delta streams and
full-text-search index bookkeeping."""
import os
import struct
import sys
import tempfile
import threading
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    OP_CREATE_DB, OP_DELTA, OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PING, OP_PUT_BATCH, OP_SET_TTL,
    OP_SUBSCRIBE, OP_TX_COMMIT, OP_TX_WRITE, OP_USE_DB, Conn, err_code, frame, fts, kill, mutate_pay,
    name_pay, read_frame, start_srv, tx_begin,
)

OP_RESERVE_IDS = 0x13
OP_REGISTER_RELATION = 0x14
OP_DESCRIBE_RELATION = 0x15
OP_RESERVED = 0x82
OP_RELATION_DESC = 0x84

PORT = 17591


def register(c, rel, attrs):
    pay = name_pay(rel) + struct.pack(">H", len(attrs)) + b"".join(name_pay(a) for a in attrs)
    op, rpay = c.rpc(OP_REGISTER_RELATION, pay)
    if op != OP_RELATION_DESC:
        assert op == OP_ERR, op
        return err_code(rpay)
    rel_id, seq_id, n = struct.unpack(">IIH", rpay[:10])
    return rel_id, seq_id, list(struct.unpack(f">{n}H", rpay[10:10 + 2 * n]))


def describe(c, rel):
    op, pay = c.rpc(OP_DESCRIBE_RELATION, name_pay(rel))
    if op != OP_RELATION_DESC:
        return err_code(pay)
    rel_id, seq_id, n = struct.unpack(">IIH", pay[:10])
    pos, attrs = 10, []
    for _ in range(n):
        _, alen = struct.unpack(">HH", pay[pos:pos + 4])
        attrs.append(pay[pos + 4:pos + 4 + alen])
        pos += 4 + alen
    return rel_id, seq_id, attrs


def reserve(c, seq_id, cnt):
    op, pay = c.rpc(OP_RESERVE_IDS, struct.pack(">II", seq_id, cnt))
    if op != OP_RESERVED:
        return ("err", err_code(pay))
    return struct.unpack(">q", pay[:8])[0]


def test_catalog(td):
    data = os.path.join(td, "catalog.img")
    p = start_srv(PORT, data)
    try:
        c = Conn(PORT)
        users = register(c, b"users", [b"name", b"email"])
        orders = register(c, b"orders", [b"total"])
        assert users[1] != orders[1], "two relations share one id sequence"
        users_first = reserve(c, users[1], 10)
        orders_first = reserve(c, orders[1], 5)
        assert isinstance(orders_first, int), f"second relation cannot reserve ids: {orders_first}"
        assert reserve(c, users[1], 1) == users_first + 10

        # Validation happens before anything is registered
        assert register(c, b"bad", [b"ok", b""]) == 400, "empty attribute name accepted"
        assert register(c, b"bad", [b"x" * 33]) == 400, "over-long attribute name accepted"
        assert register(c, b"bad", [b"a%d" % i for i in range(9)]) == 400, "9th attribute accepted"
        assert describe(c, b"bad") == 404, "rejected REGISTER_RELATION left a partial relation"
        assert register(c, b"users", [b"name", b"a1", b"a2", b"a3", b"a4", b"a5", b"a6", b"a7"]) == 400
        assert describe(c, b"users")[2] == [b"name", b"email"], "rejected request extended a relation"
        truncated = name_pay(b"half") + struct.pack(">H", 2) + name_pay(b"one")
        assert c.rpc(OP_REGISTER_RELATION, truncated)[0] == OP_ERR
        assert describe(c, b"half") == 404, "truncated request registered a relation"
        for i in range(14):
            assert isinstance(register(c, b"fill%d" % i, [b"v"]), tuple), "rejected requests burned slots"
        assert register(c, b"one_too_many", [b"v"]) == 4

        # Relations are per DB: same name, separate attributes, invisible elsewhere
        assert c.rpc(OP_CREATE_DB, name_pay(b"tenant_cat"))[0] == OP_OK
        t = Conn(PORT)
        assert t.rpc(OP_USE_DB, name_pay(b"tenant_cat"))[0] == OP_OK
        assert describe(t, b"users") == 404, "relation leaked into another DB"
        c.close()
        t.close()
    finally:
        kill(p)

    # Registering in a different order after a restart must not hand a relation
    # another relation's id sequence (and so already-issued ids)
    p = start_srv(PORT, data)
    try:
        c = Conn(PORT)
        assert register(c, b"orders", [b"total"]) == orders, "relation changed ids across restart"
        assert describe(c, b"users") == (users[0], users[1], [b"name", b"email"])
        assert reserve(c, users[1], 1) == users_first + 11, "reserved ids reissued after restart"
        assert reserve(c, orders[1], 1) == orders_first + 5
        c.close()
    finally:
        kill(p)
    print("  [PASS] Catalog: per-relation id sequences, validate-then-register, per-DB, persisted")


def test_legacy_seqs_migrate(td):
    data = os.path.join(td, "legacy_seqs.img")
    legacy = [0] * (64 * 4)
    legacy[1] = 500  # DB 0, sequence 1
    legacy[3] = 900  # DB 0, sequence 3 (the old single relation sequence)
    legacy[4 + 2] = 70  # DB 1, sequence 2
    with open(data + ".seqs", "wb") as f:
        f.write(struct.pack("<256q", *legacy))
    p = start_srv(PORT, data)
    try:
        c = Conn(PORT)
        assert reserve(c, 1, 4) == 500, "legacy RESERVE_IDS counter lost"
        assert reserve(c, 3, 1) == 900
        assert reserve(c, 2, 1) == 1, "another DB's legacy counter leaked into DB 0"
        c.close()
    finally:
        kill(p)
    assert os.path.getsize(data + ".seqs") == 64 * 19 * 8
    p = start_srv(PORT, data)
    try:
        c = Conn(PORT)
        assert reserve(c, 1, 1) == 504, "migrated counter not persisted"
        c.close()
    finally:
        kill(p)
    print("  [PASS] Legacy 4-per-DB .seqs file migrates without losing counters")


class Subscriber:
    def __init__(self, port):
        self.c = Conn(port)
        assert self.c.rpc(OP_SUBSCRIBE)[0] == OP_OK

    def drain(self):
        """Returns the deltas published so far as (key, k1, k2, weight) tuples. Queued
        deltas are flushed before any response, so a PING reply ends the batch."""
        self.c.rid += 1
        self.c.s.sendall(frame(OP_PING, self.c.rid))
        out = []
        while True:
            op, rid, pay = read_frame(self.c.s)
            if op == OP_DELTA:
                _, _, key, k1, k2, weight = struct.unpack(">Iqqqqq", pay[:44])
                out.append((key, k1, k2, weight))
            elif op == OP_OK and rid == self.c.rid:
                return out


def ok_epoch(c, op, pay):
    rop, rpay = c.rpc(op, pay)
    assert rop == OP_OK, (rop, rpay)
    return struct.unpack(">q", rpay[:8])[0]


def put_batch_pay(rows):
    return struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)


def test_delta_stream(port):
    sub = Subscriber(port)
    c = Conn(port)
    ok_epoch(c, OP_MUTATE, mutate_pay(3000, 1, 7))
    assert sub.drain() == [(3000, 1, 7, 1)]
    ok_epoch(c, OP_MUTATE, mutate_pay(3000, 2, 7))
    assert sub.drain() == [(3000, 1, 7, -1), (3000, 2, 7, 1)], "update did not retract the old row"
    ok_epoch(c, OP_MUTATE, mutate_pay(3000, 2, 7))
    assert sub.drain() == [], "identical rewrite published deltas"
    epoch = ok_epoch(c, OP_MUTATE, mutate_pay(3000, 0, kind=3))
    assert sub.drain() == [(3000, 2, 7, -1)]
    assert ok_epoch(c, OP_MUTATE, mutate_pay(3000, 0, kind=3)) == epoch, "no-op delete bumped the epoch"
    assert sub.drain() == [], "delete of a missing key published a retraction"

    ok_epoch(c, OP_PUT_BATCH, put_batch_pay([(3100, 1, 0), (3101, 1, 0)]))
    assert sorted(sub.drain()) == [(3100, 1, 0, 1), (3101, 1, 0, 1)], "PUT_BATCH published nothing"
    ok_epoch(c, OP_PUT_BATCH, put_batch_pay([(3100, 5, 0)]))
    assert sub.drain() == [(3100, 1, 0, -1), (3100, 5, 0, 1)]

    t = tx_begin(c)
    ok_epoch(c, OP_TX_WRITE, struct.pack(">qqqq", t, 3101, 9, 0))
    ok_epoch(c, OP_TX_COMMIT, struct.pack(">q", t))
    assert sub.drain() == [(3101, 1, 0, -1), (3101, 9, 0, 1)], "TX_COMMIT published nothing"

    ok_epoch(c, OP_SET_TTL, struct.pack(">Iqq", 0, 3101, 100))
    time.sleep(0.3)
    assert c.rpc(OP_GET, struct.pack(">Iq", 0, 3101))[0] != 0x83
    assert sub.drain() == [(3101, 9, 0, -1)], "TTL expiry published nothing"
    c.close()
    sub.c.close()
    print("  [PASS] Deltas: retract-on-update, none for no-ops, PUT_BATCH/TX_COMMIT/TTL expiry published")


def test_delta_order_under_concurrency(port):
    """Concurrent writes to one key: the subscriber's materialised view must never go
    negative and must end equal to the stored row."""
    sub = Subscriber(port)
    key = 3200

    def writer(base):
        w = Conn(port)
        for i in range(200):
            assert w.rpc(OP_MUTATE, mutate_pay(key, base + i))[0] == OP_OK
        w.close()

    threads = [threading.Thread(target=writer, args=(b,)) for b in (10000, 20000)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    view = Counter()
    for k, k1, k2, weight in sub.drain():
        view[(k, k1, k2)] += weight
        assert view[(k, k1, k2)] >= 0, "retraction arrived before its insert (out-of-order deltas)"
    c = Conn(port)
    op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, key))
    final_k1 = struct.unpack(">q", pay[8:16])[0]
    c.close()
    sub.c.close()
    assert +view == Counter({(key, final_k1, 0): 1}), f"delta stream diverged from the row ({len(+view)} rows live)"
    print("  [PASS] Concurrent writes to one key reach subscribers in apply order")


def doc(prefix, n):
    return b" ".join(b"%s%05d" % (prefix, i) for i in range(n))


def test_fts_never_fills(td):
    """The index once held 16384 postings for the whole server, so one database could
    leave every other database's new blobs unsearchable. Every blob must stay
    searchable however much the others hold, through rewrites, deletes and restarts."""
    data = os.path.join(td, "fts.img")
    p = start_srv(PORT, data)

    def connect(db):
        c = Conn(PORT)
        c.rpc(OP_CREATE_DB, name_pay(db))  # already there after the restart
        assert c.rpc(OP_USE_DB, name_pay(db))[0] == OP_OK
        return c

    def check(noisy, victim):
        hits = [fts(noisy, t) for t in (b"a00000", b"b05999", b"c05999", b"d02999")]
        assert hits == [[], [41], [42], [43]], f"noisy database: {hits}"
        assert fts(victim, b"alpha gamma") == [1], "another database's blob is not searchable"
        assert fts(victim, b"a00000") == [], "search crossed databases"

    try:
        noisy, victim = connect(b"fts_noisy"), connect(b"fts_victim")
        for key, prefix in ((40, b"a"), (41, b"b"), (42, b"c")):
            assert noisy.rpc(OP_MUTATE, mutate_pay(key, 1, blob=doc(prefix, 6000)))[0] == OP_OK
        assert victim.rpc(OP_MUTATE, mutate_pay(1, 1, blob=b"alpha beta gamma"))[0] == OP_OK
        assert fts(noisy, b"c00000") == [42]
        assert noisy.rpc(OP_MUTATE, mutate_pay(40, 0, kind=3))[0] == OP_OK
        assert noisy.rpc(OP_MUTATE, mutate_pay(43, 1, blob=doc(b"d", 3000)))[0] == OP_OK
        check(noisy, victim)
        noisy.close()
        victim.close()
    finally:
        kill(p)
    p = start_srv(PORT, data)
    try:
        noisy, victim = connect(b"fts_noisy"), connect(b"fts_victim")
        check(noisy, victim)
        noisy.close()
        victim.close()
    finally:
        kill(p)
    print("  [PASS] FTS index never fills: other databases stay searchable, also after a restart")


def main():
    with tempfile.TemporaryDirectory(prefix="strata_cdf_") as td:
        test_catalog(td)
        test_legacy_seqs_migrate(td)
        p = start_srv(PORT, os.path.join(td, "delta.img"))
        try:
            test_delta_stream(PORT)
            test_delta_order_under_concurrency(PORT)
        finally:
            kill(p)
        test_fts_never_fills(td)
    print("ALL CATALOG/DELTA/FTS TESTS PASSED!")


if __name__ == "__main__":
    main()
