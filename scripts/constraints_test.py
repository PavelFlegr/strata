#!/usr/bin/env python3
"""UNIQUE and FOREIGN KEY rules hold on every write path, under concurrency, through
cascades, TTLs and restarts."""
import os
import struct
import tempfile
import threading
import time

import zlib

from model_test import (
    OP_ADD_CONSTRAINT, OP_CREATE_DB, OP_DEFINE_VIEW, OP_DESCRIBE_RELATION, OP_MUTATE, OP_OK,
    OP_PUT_BATCH, OP_REGISTER_RELATION, OP_SET_TTL, OP_TX_BATCH, OP_TX_BEGIN, OP_TX_COMMIT,
    OP_TX_ID, OP_TX_WRITE, OP_USE_DB, PATCH_SET, SRV_BIN, Server, batch_pay, code, get,
    mutate_pay, name_pay, patch_pay, put_batch_pay,
)
from review_regression_test import CheckedThread

PORT = 18300
CHECK, UNIQUE, FK = 3, 1, 2
RESTRICT, CASCADE = 0, 1


def add_rule(c, kind, col, val=0, op=0):
    return code(c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", kind, 0, col, op, val)))


def upsert(c, key, k1=0, k2=0):
    return code(c.rpc(OP_MUTATE, mutate_pay(key, k1, k2)))


def delete(c, key):
    return code(c.rpc(OP_MUTATE, mutate_pay(key, kind=3)))


def patch(c, key, col, value):
    return code(c.rpc(OP_MUTATE, patch_pay(key, [(col, PATCH_SET, value)])))


def put_batch(c, *rows):
    return code(c.rpc(OP_PUT_BATCH, put_batch_pay(list(rows))))


def tx_batch(c, *frames):
    return code(c.rpc(OP_TX_BATCH, batch_pay(list(frames))))


def tx_commit(c, *rows):
    op, tid = c.rpc(OP_TX_BEGIN)
    assert op == OP_TX_ID
    for row in rows:
        assert c.rpc(OP_TX_WRITE, tid + struct.pack(">qqq", *row))[0] == OP_OK
    return code(c.rpc(OP_TX_COMMIT, tid))


def set_ttl(c, key, ms):
    return code(c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, ms)))


def exists(c, key):
    return get(c, key) is not None


def with_server(test):
    with tempfile.TemporaryDirectory() as workdir:
        srv = Server("tcp", PORT, workdir)
        try:
            test(srv)
        finally:
            srv.kill()
    print(f"[PASS] {test.__name__}")


def unique_on_every_write_path(srv):
    c = srv.conn()
    assert upsert(c, 1, 10) is None and upsert(c, 2, 20) is None
    assert add_rule(c, UNIQUE, 1) is None

    assert upsert(c, 3, 10) == 409
    assert patch(c, 2, 1, 10) == 409
    assert put_batch(c, (3, 30, 0), (4, 10, 0)) == 409
    assert put_batch(c, (3, 30, 0), (4, 30, 0)) == 409
    assert tx_batch(c, mutate_pay(3, 10)) == 409
    assert tx_commit(c, (3, 10, 0)) == 409
    assert not exists(c, 3) and not exists(c, 4) and get(c, 2)[0] == 20

    # Batches are judged on their final state: two rows may swap values
    assert put_batch(c, (1, 20, 0), (2, 10, 0)) is None
    assert tx_batch(c, mutate_pay(1, kind=3), mutate_pay(3, 20)) is None
    # Rewriting a row with its own value is no conflict
    assert upsert(c, 3, 20) is None


def concurrent_writers_cannot_both_win(srv):
    setup = srv.conn()
    assert add_rule(setup, UNIQUE, 1) is None
    conns = [srv.conn() for _ in range(8)]
    for attempt in range(60):
        start = threading.Barrier(len(conns))
        results = []

        def write(i):
            start.wait()
            results.append(upsert(conns[i], 1000 + attempt * 10 + i, attempt))

        threads = [CheckedThread(target=write, args=(i,)) for i in range(len(conns))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results.count(None) == 1 and results.count(409) == 7, (attempt, results)


def existing_data_must_satisfy_new_rules(srv):
    c = srv.conn()
    assert put_batch(c, (1, 5, 99), (2, 5, 0)) is None
    assert add_rule(c, UNIQUE, 1) == 409
    assert add_rule(c, FK, 2) == 409
    assert upsert(c, 3, 5, 99) is None  # neither refused rule stuck
    # A CHECK rule governs later writes only
    assert add_rule(c, CHECK, 1, val=3, op=6) is None  # k1 <= 3
    assert upsert(c, 4, 5) == 409


def foreign_keys_on_every_write_path(srv):
    c = srv.conn()
    assert upsert(c, 1) is None
    assert add_rule(c, FK, 2, RESTRICT) is None

    assert upsert(c, 2, 0, 50) == 409
    assert put_batch(c, (2, 0, 1), (3, 0, 50)) == 409
    assert tx_batch(c, mutate_pay(2, 0, 50)) == 409
    assert tx_commit(c, (2, 0, 50)) == 409
    assert put_batch(c, (2, 0, 1), (3, 0, 2)) is None
    assert patch(c, 3, 2, 50) == 409

    assert delete(c, 1) == 409
    assert tx_batch(c, mutate_pay(1, kind=3)) == 409
    assert exists(c, 1)
    # Deleting parent and children together leaves nothing dangling
    assert tx_batch(c, *[mutate_pay(k, kind=3) for k in (1, 2, 3)]) is None


def zero_is_no_reference(srv):
    c = srv.conn()
    assert add_rule(c, FK, 2, CASCADE) is None
    assert put_batch(c, (5, 1, 0), (6, 2, 0)) is None
    assert delete(c, 0) is None
    assert exists(c, 5) and exists(c, 6)
    assert upsert(c, 0) is None and delete(c, 0) is None
    assert exists(c, 5) and exists(c, 6)


def cascade_is_complete_and_honours_restrict(srv):
    c = srv.conn()
    assert add_rule(c, FK, 2, CASCADE) is None
    assert upsert(c, 1) is None
    # 600 children, each with a grandchild
    assert put_batch(c, *[(k, 0, 1) for k in range(100, 700)]) is None
    assert put_batch(c, *[(k + 1000, 0, k) for k in range(100, 700)]) is None
    assert delete(c, 1) is None
    left = [k for k in range(100, 700) if exists(c, k) or exists(c, k + 1000)]
    assert not exists(c, 1) and not left, left[:5]

    # A RESTRICT reference to any row the cascade reaches refuses the whole delete
    assert add_rule(c, FK, 1, RESTRICT) is None
    assert put_batch(c, (1, 0, 0), (2, 0, 1), (3, 0, 2)) is None
    assert upsert(c, 4, 3) is None
    assert delete(c, 1) == 409
    assert all(exists(c, k) for k in (1, 2, 3, 4))


def oversized_cascade_is_refused_whole(srv):
    c = srv.conn()
    assert add_rule(c, FK, 2, CASCADE) is None
    assert upsert(c, 1) is None
    for low in range(10, 4210, 2000):
        assert put_batch(c, *[(k, 0, 1) for k in range(low, min(low + 2000, 4210))]) is None
    assert delete(c, 1) == 413
    assert exists(c, 1) and exists(c, 10) and exists(c, 4209)


def cascade_survives_a_crash(srv):
    c = srv.conn()
    assert add_rule(c, FK, 2, CASCADE) is None
    assert put_batch(c, (1, 0, 0), (2, 0, 1), (3, 0, 2)) is None
    assert delete(c, 1) is None
    srv.kill()
    srv.start()
    c = srv.conn()
    assert not any(exists(c, k) for k in (1, 2, 3))


def referenced_rows_never_expire(srv):
    c = srv.conn()
    assert add_rule(c, FK, 2) is None and add_rule(c, UNIQUE, 1) is None
    assert put_batch(c, (1, 1, 0), (2, 2, 1), (3, 3, 0)) is None
    assert set_ttl(c, 1, 60_000) == 409
    assert set_ttl(c, 3, 60_000) is None
    assert upsert(c, 4, 4, 3) == 409  # parent could expire
    assert set_ttl(c, 2, 60_000) is None  # a child may expire

    # An expired row no longer holds its UNIQUE value, whether or not a secondary
    # index (built by repeated queries over many rows) covers the column
    for low in range(100, 1300, 600):
        assert put_batch(c, *[(k, k, 0) for k in range(low, low + 600)]) is None
    assert upsert(c, 10, 5000) is None and set_ttl(c, 10, 30) is None
    time.sleep(0.1)
    assert upsert(c, 11, 5000) is None
    view = struct.pack(">H", 1) + b"v" + struct.pack(">BBq", 1, 1, 7)
    assert c.rpc(0x10, view)[0] == OP_OK
    for _ in range(5):
        c.rpc(0x17, struct.pack(">H", 1) + b"v")
    assert set_ttl(c, 11, 30) is None
    time.sleep(0.1)
    assert upsert(c, 12, 5000) is None
    assert upsert(c, 13, 5000) == 409


def rules_survive_restart(srv):
    c = srv.conn()
    assert add_rule(c, UNIQUE, 1) is None
    assert upsert(c, 1, 10) is None
    srv.shutdown()
    srv.start()
    assert upsert(srv.conn(), 2, 10) == 409

    srv.kill()
    with open(srv.data + ".cons", "r+b") as f:
        f.seek(20)
        byte = f.read(1)
        f.seek(20)
        f.write(bytes([byte[0] ^ 1]))
    assert srv.refuses_to_start(), "server started with a damaged .cons"


def empty_cons_stops_startup(srv):
    # A fresh data dir gets a valid .cons, so an empty one can only be damage
    assert os.path.getsize(srv.data + ".cons") > 0
    srv.shutdown()
    srv.start()
    srv.kill()
    os.truncate(srv.data + ".cons", 0)
    assert srv.refuses_to_start(), "server started with an empty .cons"


def use_new_db(c, name):
    assert c.rpc(OP_CREATE_DB, name_pay(name))[0] == OP_OK
    assert c.rpc(OP_USE_DB, name_pay(name))[0] == OP_OK


def define_view(c, name):
    return code(c.rpc(OP_DEFINE_VIEW, name_pay(name)))


def register_relation(c, name):
    return code(c.rpc(OP_REGISTER_RELATION, name_pay(name) + struct.pack(">H", 1) + name_pay(b"attr")))


def relation_seq(c, name):
    op, pay = c.rpc(OP_DESCRIBE_RELATION, name_pay(name))
    assert op != 0x81, (name, pay)
    return struct.unpack(">II", pay[:8])[1]


def limits_are_per_database(srv):
    """Rules (32), views (15) and relations (16) are limited per database: one that
    has used up its share leaves the others theirs."""
    a, b = srv.conn(), srv.conn()
    use_new_db(a, b"tenant_a")
    use_new_db(b, b"tenant_b")
    for i in range(32):
        assert add_rule(a, CHECK, 1, -1 - i, 4) is None, i  # k1 >= -1-i
    assert add_rule(a, CHECK, 1, -100, 4) == 4
    for i in range(15):
        assert define_view(a, b"v%d" % i) is None, i
    assert define_view(a, b"v15") == 4
    for i in range(16):
        assert register_relation(a, b"r%d" % i) is None, i
    assert register_relation(a, b"r16") == 4
    assert add_rule(b, CHECK, 1, -1, 4) is None, "another database's rules filled this one's"
    assert define_view(b, b"v0") is None, "another database's views filled this one's"
    assert register_relation(b, b"r0") is None, "another database's relations filled this one's"
    srv.shutdown()
    srv.start()
    a = srv.conn()
    assert a.rpc(OP_USE_DB, name_pay(b"tenant_a"))[0] == OP_OK
    assert add_rule(a, CHECK, 1, -100, 4) == 4, "per-database rule limit lost on restart"


def legacy_rule_and_catalog_files_load(srv):
    """.cons and .catalog files of the earlier fixed sizes (32 rules, 16 relation slots
    shared by all databases) are read and rewritten at the current size."""
    srv.kill()
    rule = struct.pack("<qqqqqqq", 1, UNIQUE, 0, 0, 1, 0, 0)  # used kind db tid col op val
    body = struct.pack("<q", 1) + rule + bytes(56 * 31)
    with open(srv.data + ".cons", "wb") as f:
        f.write(struct.pack("<Q", 0x31304E4F43525453) + body + struct.pack("<Q", zlib.crc32(body)))
    # CatalogRel: used db_id id seq_id name_len, name[32], attr_count, 8 x (id len name[32])
    attr = struct.pack("<qq", 1, 5) + b"title".ljust(32, b"\0")
    rel = (struct.pack("<qqqqq", 1, 0, 3, 3, 5) + b"posts".ljust(32, b"\0") + struct.pack("<q", 1)
           + attr + bytes(48 * 7))
    body = struct.pack("<q", 4) + rel + bytes(len(rel) * 15)
    with open(srv.data + ".catalog", "wb") as f:
        f.write(struct.pack("<Q", 0x3130475441435453) + body + struct.pack("<Q", zlib.crc32(body)))
    srv.start()
    c = srv.conn()
    assert upsert(c, 1, 10) is None and upsert(c, 2, 10) == 409, "legacy UNIQUE rule not loaded"
    assert relation_seq(c, b"posts") == 3
    assert register_relation(c, b"comments") is None
    assert relation_seq(c, b"comments") == 4, "a new relation reused a migrated one's sequence"
    srv.shutdown()
    assert os.path.getsize(srv.data + ".cons") > len(body), "legacy .cons not rewritten"
    srv.start()
    c = srv.conn()
    assert upsert(c, 3, 10) == 409 and relation_seq(c, b"posts") == 3


def other_databases_rules_cost_nothing(srv):
    """A write checks its own database's rules only: 60 other databases with 32 rules
    each must not slow it (each used to scan the whole set, once per stored row)."""
    c = srv.conn()
    use_new_db(c, b"busy")
    assert add_rule(c, UNIQUE, 1) is None
    for start in range(0, 5000, 2500):
        assert put_batch(c, *[(1_000_000 + start + i, 1_000_000 + start + i, 0) for i in range(2500)]) is None

    def write_ms():
        t0 = time.perf_counter()
        for i in range(50):
            assert upsert(c, 10 + i, 10 + i + int(t0 * 1000) % 100000) is None
        return (time.perf_counter() - t0) / 50 * 1000

    before = write_ms()
    for d in range(60):
        other = srv.conn()
        use_new_db(other, b"other%d" % d)
        for k in range(32):
            assert add_rule(other, CHECK, 2, -1000 - k, 3) is None
    after = write_ms()
    assert after < 5 * before + 2, f"ruled write {before:.2f} ms -> {after:.2f} ms with other databases' rules"


def main():
    assert os.path.exists(SRV_BIN), "build the server first (make lats-server)"
    for test in (unique_on_every_write_path, concurrent_writers_cannot_both_win,
                 existing_data_must_satisfy_new_rules, foreign_keys_on_every_write_path,
                 zero_is_no_reference, cascade_is_complete_and_honours_restrict,
                 oversized_cascade_is_refused_whole, cascade_survives_a_crash,
                 referenced_rows_never_expire, rules_survive_restart, empty_cons_stops_startup,
                 limits_are_per_database, legacy_rule_and_catalog_files_load,
                 other_databases_rules_cost_nothing):
        with_server(test)


if __name__ == "__main__":
    main()
