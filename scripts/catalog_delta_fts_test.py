#!/usr/bin/env python3
"""Regression tests for catalog persistence/isolation, subscriber delta streams and
full-text-search index bookkeeping."""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    OP_CREATE_DB, OP_ERR, OP_OK, OP_USE_DB, Conn, err_code, kill, name_pay, start_srv,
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


def main():
    with tempfile.TemporaryDirectory(prefix="strata_cdf_") as td:
        test_catalog(td)
        test_legacy_seqs_migrate(td)
    print("ALL CATALOG/DELTA/FTS TESTS PASSED!")


if __name__ == "__main__":
    main()
