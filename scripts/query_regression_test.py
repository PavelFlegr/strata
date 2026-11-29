#!/usr/bin/env python3
"""Regression tests for EVAL_PLAN decoding, DISTINCT and the automatic secondary index."""
import os
import shutil
import struct
import tempfile
import time

from odin_parity_test import (
    CMP_EQ, CMP_GE, OP_CREATE_DB, OP_ERR, OP_EVAL_PLAN, OP_EXPLAIN, OP_MUTATE, OP_OK,
    OP_PUT_BATCH, OP_USE_DB, STAGE_DISTINCT, STAGE_FILTER, STAGE_LIMIT, Client, build_plan,
    err_code, expr_cmp, mutate_delete, mutate_upsert, parse_query_rows, start_server,
)

PORT = 17820
OP_SET_TTL = 0x28
BIG_ROWS = 200_000


def filter_plan(col, cmp_op, val, *more):
    return build_plan([bytes([STAGE_FILTER]) + expr_cmp(col, cmp_op, val), *more])


def query(c, plan):
    return parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan))


def active_indexes(c):
    _, pay = c.rpc(OP_EXPLAIN, b"")
    return struct.unpack(">BBqI", pay)[3]


def use_new_db(c, name):
    pay = struct.pack(">H", len(name)) + name
    assert c.rpc(OP_CREATE_DB, pay)[0] == OP_OK
    assert c.rpc(OP_USE_DB, pay)[0] == OP_OK


def put_rows(c, rows):
    for start in range(0, len(rows), 500):
        chunk = rows[start:start + 500]
        pay = struct.pack(">II", 0, len(chunk)) + b"".join(struct.pack(">qqq", *r) for r in chunk)
        assert c.rpc(OP_PUT_BATCH, pay)[0] == OP_OK


def test_legacy_paging_frames(c):
    """The frames `strata-cli export` sends must walk through every page."""
    use_new_db(c, b"paging")
    put_rows(c, [(k, k, 0) for k in range(1, 5001)])
    first_page = struct.pack(">BBI", 1, 1, 0)
    assert [r[0] for r in query(c, first_page)] == list(range(1, 4097))
    next_page = struct.pack(">BBIBBHBq", 2, 1, 0, 2, 1, 0, 2, 4096)
    assert len(next_page) == 19
    assert [r[0] for r in query(c, next_page)] == list(range(4097, 5001))
    print("  [PASS] legacy paged EVAL_PLAN frames honour the cursor")


def test_unsupported_plans_are_rejected(c):
    traverse = build_plan([struct.pack(">BHH", 3, 1, 0)])
    trailing = filter_plan(1, CMP_EQ, 1) + b"\x00"
    for plan in (traverse, trailing):
        op, pay = c.rpc(OP_EVAL_PLAN, plan)
        assert op == OP_ERR and err_code(pay) == 3, (plan, op, pay[:8])
    print("  [PASS] TRAVERSE and trailing bytes are rejected")


def test_large_table_is_not_quadratic(c):
    """The quadratic DISTINCT and index build each took over 8 s at this size."""
    use_new_db(c, b"big")
    # k1 descends as the key ascends, the worst case for one sorted insert per row
    put_rows(c, [(k, BIG_ROWS - k, k % 7) for k in range(1, BIG_ROWS + 1)])
    distinct = build_plan([bytes([STAGE_DISTINCT]), struct.pack(">BI", STAGE_LIMIT, 1)])
    started = time.monotonic()
    assert query(c, distinct) == [(1, BIG_ROWS - 1, 1)]
    assert time.monotonic() - started < 4, "DISTINCT is too slow"

    newest = filter_plan(1, CMP_GE, BIG_ROWS - 3)
    started = time.monotonic()
    scanned = query(c, newest)  # scans, then builds the index on k1
    assert time.monotonic() - started < 4, "index build is too slow"
    assert active_indexes(c) == 1
    assert query(c, newest) == scanned
    assert [r[0] for r in scanned] == [1, 2, 3]
    print("  [PASS] DISTINCT and index build scale to a large table")


def test_index_matches_writes_and_ttl(c):
    use_new_db(c, b"ttl")
    model = {k: (k % 5, k) for k in range(1, 801)}
    put_rows(c, [(k, *v) for k, v in model.items()])
    plan = filter_plan(1, CMP_EQ, 3)

    def expected():
        return sorted((k, k1, k2) for k, (k1, k2) in model.items() if k1 == 3)

    assert query(c, plan) == expected()
    assert active_indexes(c) >= 1
    for k in range(1, 40):
        assert c.rpc(OP_MUTATE, mutate_upsert(k, 3, k * 2))[0] == OP_OK
        model[k] = (3, k * 2)
    for k in (43, 48, 53):
        assert c.rpc(OP_MUTATE, mutate_delete(k))[0] == OP_OK
        del model[k]
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 58, 20))[0] == OP_OK
    del model[58]
    time.sleep(0.1)
    assert query(c, plan) == expected()
    print("  [PASS] indexed results follow writes, deletes and TTL expiry")


def test_evicted_index_waits_for_new_scans(c):
    use_new_db(c, b"evict")
    put_rows(c, [(k, k % 3, 0) for k in range(1, 21)])
    plan = filter_plan(1, CMP_EQ, 1)
    expected = [(k, 1, 0) for k in range(1, 21) if k % 3 == 1]
    before = active_indexes(c)
    for _ in range(3):
        assert query(c, plan) == expected
    assert active_indexes(c) == before + 1
    # 2000 writes and no query that used the index evict it
    put_rows(c, [(100 + k % 4, 0, 0) for k in range(2000)])
    assert active_indexes(c) == before
    assert query(c, plan) == expected
    assert active_indexes(c) == before, "rebuilt from statistics gathered before the eviction"
    print("  [PASS] an evicted index is rebuilt only after new scans")


def main():
    td = tempfile.mkdtemp(prefix="strata-query-")
    try:
        p = start_server(td, PORT)
        try:
            c = Client(PORT)
            c.s.settimeout(60)
            test_legacy_paging_frames(c)
            test_unsupported_plans_are_rejected(c)
            test_index_matches_writes_and_ttl(c)
            test_evicted_index_waits_for_new_scans(c)
            test_large_table_is_not_quadratic(c)
            c.close()
        finally:
            p.terminate()
            p.wait(timeout=30)
        print("ALL QUERY REGRESSION TESTS PASSED!")
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
