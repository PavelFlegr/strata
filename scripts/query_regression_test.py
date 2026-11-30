#!/usr/bin/env python3
"""Regression tests for EVAL_PLAN decoding, paging, GROUP_BY, DISTINCT and the automatic
secondary index."""
import os
import shutil
import struct
import tempfile
import time

from odin_parity_test import (
    CMP_EQ, CMP_GE, OP_CREATE_DB, OP_ERR, OP_EVAL_PLAN, OP_EXPLAIN, OP_MUTATE, OP_OK,
    OP_PUT_BATCH, OP_USE_DB, STAGE_DISTINCT, STAGE_FILTER, STAGE_GROUP_BY,
    STAGE_LIMIT, STAGE_ORDER_BY, STAGE_SCAN, Client, build_plan, err_code, expr_cmp,
    mutate_delete, mutate_upsert, parse_query_rows, start_server,
)

PORT = 18310
OP_SET_TTL = 0x28
BIG_ROWS = 200_000


def filter_plan(col, cmp_op, val, *more):
    return build_plan([bytes([STAGE_FILTER]) + expr_cmp(col, cmp_op, val), *more])


def query(c, plan):
    return parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan))


def query_page(c, plan):
    """The reply's rows and whether the 4096-row cap left rows out (trailing byte 1)."""
    op, pay = c.rpc(OP_EVAL_PLAN, plan)
    rows = parse_query_rows(op, pay)
    tail = pay[10 + 24 * len(rows):]
    assert tail in (b"", b"\x01"), tail[:8]
    return rows, tail == b"\x01"


def query_error(c, plan):
    op, pay = c.rpc(OP_EVAL_PLAN, plan)
    assert op == OP_ERR, (plan, op, pay[:16])
    return err_code(pay)


def order_by(col, desc):
    return struct.pack(">BHB", STAGE_ORDER_BY, col, desc)


def limit(n):
    return struct.pack(">BI", STAGE_LIMIT, n)


def group_by(group_col, sum_col):
    return struct.pack(">BHH", STAGE_GROUP_BY, group_col, sum_col)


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
    # The zero-filled form (scripts/model_test.py) is the same request
    zero_form = struct.pack(">BBIBBHBq", 2, 0, 0, 2, 0, 0, 2, 4096)
    assert [r[0] for r in query(c, zero_form)] == list(range(4097, 5001))
    # Malformed plans that only resemble that frame are refused, not run unfiltered
    for bad in (struct.pack(">BBIBBHBq", 2, 1, 2, 2, 1, 0, 2, 4096),   # table id 2
                struct.pack(">BBIBBHBq", 2, 1, 0, 2, 7, 0, 2, 4096),   # not a FILTER cmp
                next_page + b"\x00"):                                  # trailing byte
        assert query_error(c, bad) == 3, bad
    print("  [PASS] legacy paged EVAL_PLAN frames honour the cursor")


def test_stage_order(c):
    """Stages run filter, group, order, limit; a plan that says otherwise is refused."""
    use_new_db(c, b"order")
    put_rows(c, [(k, k % 10, k) for k in range(1, 101)])
    top = build_plan([order_by(2, 1), limit(10)])
    assert [r[0] for r in query(c, top)] == list(range(100, 90, -1))
    filt = bytes([STAGE_FILTER]) + expr_cmp(1, CMP_EQ, 3)
    for stages in ([limit(10), order_by(2, 1)], [group_by(1, 2), filt], [order_by(2, 0), group_by(1, 2)],
                   [limit(1), limit(2)], [order_by(1, 0), order_by(2, 0)], [group_by(1, 2), group_by(2, 1)],
                   [filt, struct.pack(">BI", STAGE_SCAN, 0)], [struct.pack(">BI", STAGE_SCAN, 5)]):
        assert query_error(c, build_plan(stages)) == 3, stages
    # Every FILTER is applied to the stored rows, before grouping
    two_filters = build_plan([filt, bytes([STAGE_FILTER]) + expr_cmp(2, CMP_GE, 50), group_by(1, 2)])
    assert query(c, two_filters) == [(3, 5, 53 + 63 + 73 + 83 + 93)]
    # LIMIT 0 means no limit
    assert len(query(c, build_plan([limit(0)]))) == 100
    print("  [PASS] plans out of stage order are rejected; canonical ones mean what they say")


def test_group_by_overflow(c):
    use_new_db(c, b"overflow")
    put_rows(c, [(1, 7, 0x7000000000000000), (2, 7, 0x7000000000000000), (3, 8, 1)])
    assert query_error(c, build_plan([group_by(1, 2)])) == 409
    assert query(c, build_plan([bytes([STAGE_FILTER]) + expr_cmp(1, CMP_EQ, 8), group_by(1, 2)])) == [(8, 1, 1)]
    # Only the total counts: a running sum that overflows on the way (MAX + 5,
    # in key order) but ends in range is no overflow
    i64_max = 0x7FFFFFFFFFFFFFFF
    put_rows(c, [(11, 9, i64_max), (12, 9, 5), (13, 9, -10)])
    assert query(c, build_plan([bytes([STAGE_FILTER]) + expr_cmp(1, CMP_EQ, 9), group_by(1, 2)])) == [(9, 3, i64_max - 5)]
    print("  [PASS] a GROUP_BY sum that overflows i64 gets 409, a partial overflow doesn't")


def test_paging(c):
    """Key-ordered results page with a cursor; ORDER_BY/GROUP_BY ones say they were cut."""
    use_new_db(c, b"pages")
    n = 9000
    put_rows(c, [(k, k % 3, k) for k in range(1, n + 1)])
    want = [(k, k % 3, k) for k in range(1, n + 1)]
    plain = build_plan([struct.pack(">BI", STAGE_SCAN, 0)])
    # The filter builds an index on its first scan, so later pages come from it
    filtered = build_plan([bytes([STAGE_FILTER]) + expr_cmp(1, CMP_GE, 0)])
    for plan in (plain, filtered, b"\x00"):
        got, after = [], None
        while True:
            req = plan if after is None else plan + struct.pack(">q", after)
            page, truncated = query_page(c, req)
            got += page
            assert len(page) <= 4096 and truncated == (len(got) < n), (plan, len(page), truncated)
            if not truncated:
                break
            after = page[-1][0]
        assert got == want, plan
    # LIMIT applies to the rows after the cursor
    assert query_page(c, build_plan([limit(3)]) + struct.pack(">q", 4096)) == (want[4096:4099], False)
    assert query_page(c, build_plan([limit(4096)])) == (want[:4096], False)
    assert query_page(c, build_plan([limit(4097)])) == (want[:4096], True)
    # ORDER_BY / GROUP_BY results are capped: flagged, and they take no cursor
    rows, truncated = query_page(c, build_plan([order_by(2, 1)]))
    assert truncated and rows == sorted(want, key=lambda r: -r[2])[:4096]
    assert query_page(c, build_plan([group_by(1, 2)])) == (
        [(g, n // 3, sum(k for k in range(1, n + 1) if k % 3 == g)) for g in range(3)], False)
    for stages in ([order_by(2, 1)], [group_by(1, 2)]):
        assert query_error(c, build_plan(stages) + struct.pack(">q", 10)) == 3
    print("  [PASS] EVAL_PLAN pages carry the truncation flag and resume after a key")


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
    # 2000 writes to 4 keys, so the table stays small: one batch per round, since a
    # PUT_BATCH applies only the last row it holds for a key
    for _ in range(0, 2000, 4):
        put_rows(c, [(100 + k, 0, 0) for k in range(4)])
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
            test_stage_order(c)
            test_group_by_overflow(c)
            test_paging(c)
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
