#!/usr/bin/env python3
"""Regression tests for the crash-safety/durability fixes: .idx checkpoints that are
never written in place, WAL flush before rotation, atomic PUT_BATCH via the .txlog
intent record, PUT_BATCH TTL clears with duplicate keys, TX_BATCH 400/409 codes,
and blob-log corruption handling. Reuses the helpers of review_regression_test."""
import glob
import os
import struct
import subprocess
import sys
import tempfile
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    OP_CHECKPOINT, OP_ERR, OP_MUTATE, OP_OK, OP_PUT_BATCH, OP_REPL_BATCH, OP_SET_TTL,
    OP_FTS_HITS, OP_FTS_SEARCH, OP_TX_BATCH, Conn, err_code, get_row, kill, mutate_pay, repl_keys, repl_pull,
    start_srv)

TXLOG_MAGIC = 0x474F4C5841525453
TXLOG_BATCH_MAGIC = 0x4843544258415453
# A shard index checkpoint (.sN.idx) holds 4 i64 columns per slot; a new shard has 16,384
INDEX_BYTES_PER_SLOT = 32
INITIAL_SHARD_SLOTS = 16384


def put_batch(c, rows):
    pay = struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)
    return c.rpc(OP_PUT_BATCH, pay)


def tx_batch(frames):
    return struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)


def test_checkpoint_never_written_in_place(td):
    port = 17481
    data = os.path.join(td, "ckpt.img")
    p = start_srv(port, data)
    c = Conn(port)
    for i in range(1, 201):
        assert c.rpc(OP_MUTATE, mutate_pay(i * 16, i, i + 1))[0] == OP_OK
    assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    ckpt = open(data + ".s0.idx", "rb").read()
    assert len(ckpt) > 0, "CHECKPOINT wrote no .idx checkpoint"
    # Writes after the checkpoint (incl. a delete + a tombstone-reusing insert) must
    # reach only the WAL until the next rotation.
    assert c.rpc(OP_MUTATE, mutate_pay(16, 0, kind=3))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(16 * 500, 77, 88))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(32, 99, 98))[0] == OP_OK
    time.sleep(0.2)
    assert open(data + ".s0.idx", "rb").read() == ckpt, ".idx modified in place after checkpoint"
    c.close()
    kill(p)
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 16) is None, "delete after checkpoint lost"
    assert get_row(c, 32)[:2] == (99, 98) and get_row(c, 16 * 500)[:2] == (77, 88)
    assert get_row(c, 16 * 200)[:2] == (200, 201)
    c.close()
    kill(p)
    print("  [PASS] .idx is a checkpoint only replaced at rotation; checkpoint + WAL recover")


def test_grow_and_rotation_recover(td):
    port = 17482
    data = os.path.join(td, "grow.img")
    p = start_srv(port, data)
    c = Conn(port)
    # 40k rows in shard 0: grows the in-memory index past its checkpoint size and
    # rotates the WAL (32k records) at least once.
    for base in range(0, 40000, 2000):
        assert put_batch(c, [((base + j + 1) * 16, base + j, 7) for j in range(2000)])[0] == OP_OK
    c.close()
    kill(p)
    # A rotation archives the old WAL as a PITR segment and writes the index, at its
    # in-memory size, as the new checkpoint
    assert glob.glob(data + ".pitr.*.seg"), "the WAL never rotated"
    idx_slots = os.path.getsize(data + ".s0.idx") // INDEX_BYTES_PER_SLOT
    assert idx_slots > INITIAL_SHARD_SLOTS, f"the checkpointed index did not grow ({idx_slots} slots)"
    p = start_srv(port, data)
    c = Conn(port)
    for k in (1, 17000, 33000, 40000):
        assert get_row(c, k * 16)[:2] == (k - 1, 7), f"row {k} lost across grow/rotation"
    c.close()
    kill(p)
    print("  [PASS] Grown index + rotated WAL recover from checkpoint + WAL")


def test_checkpoint_flushes_pending_records(td):
    port = 17483
    data = os.path.join(td, "replck.img")
    p = start_srv(port, data)
    c = Conn(port)
    for k in (3, 19, 35):
        assert c.rpc(OP_MUTATE, mutate_pay(k, 1))[0] == OP_OK
    assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(51, 1))[0] == OP_OK
    op, pay = repl_pull(c, 3, 3)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [51], (op, pay)
    c.close()
    kill(p)
    p = start_srv(port, data)
    c = Conn(port)
    assert all(get_row(c, k) is not None for k in (3, 19, 35, 51))
    op, pay = repl_pull(c, 3, 3)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [51], (op, pay)
    c.close()
    kill(p)
    print("  [PASS] CHECKPOINT advances the replication base by exactly the flushed records")


def test_put_batch_intent(td):
    port = 17484
    data = os.path.join(td, "putb.img")
    p = start_srv(port, data)
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(900, 1))[0] == OP_OK
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 900, 1500))[0] == OP_OK
    # Duplicate key: the last occurrence wins and the TTL is cleared for it
    assert put_batch(c, [(900, 5, 6), (901, 1, 1), (900, 7, 8)])[0] == OP_OK
    assert get_row(c, 900)[:2] == (7, 8)
    c.close()
    kill(p)
    assert open(data + ".txlog", "rb").read(8) == b"\0" * 8, "PUT_BATCH intent record not retired"
    p = start_srv(port, data)
    c = Conn(port)
    time.sleep(1.7)
    assert get_row(c, 900) is not None and get_row(c, 900)[:2] == (7, 8), "PUT_BATCH did not durably clear TTL"
    c.close()
    kill(p)
    # A live intent record bigger than a TX (PUT_BATCH allows 2500 rows) is replayed
    rows = [(20000 + i, i, i * 2) for i in range(300)]
    body = struct.pack("<q", len(rows)) + b"".join(struct.pack("<qqq", *r) for r in rows)
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", TXLOG_MAGIC) + body + struct.pack("<Q", zlib.crc32(body)))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 20000)[:2] == (0, 0) and get_row(c, 20299)[:2] == (299, 598), "PUT_BATCH intent not replayed"
    c.close()
    kill(p)
    # A batch is judged on the rows it stores, so its intent record may hold a row a
    # later one rewrites that couldn't be stored (k1 -1): replay skips it like the apply
    rows = [(30005, -1, 0), (30005, 7, 0)]
    body = struct.pack("<q", len(rows)) + b"".join(struct.pack("<qqq", *r) for r in rows)
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", TXLOG_MAGIC) + body + struct.pack("<Q", zlib.crc32(body)))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 30005)[:2] == (7, 0), "intent with a superseded row not replayed"
    c.close()
    kill(p)
    print("  [PASS] PUT_BATCH is atomic via .txlog; duplicate keys clear TTL; 300-row intent replays")


def test_tx_batch_error_codes(td):
    port = 17485
    p = start_srv(port, os.path.join(td, "codes.img"))
    c = Conn(port)
    good = mutate_pay(1200, 1)
    op, pay = c.rpc(OP_TX_BATCH, tx_batch([good, mutate_pay(-1, 1)]))
    assert op == OP_ERR and err_code(pay) == 400, err_code(pay)
    op, pay = c.rpc(OP_TX_BATCH, tx_batch([good, b"\x01\x00"]))
    assert op == OP_ERR and err_code(pay) == 400, err_code(pay)
    op, pay = c.rpc(OP_TX_BATCH, struct.pack(">HH", 1, 50) + good)
    assert op == OP_ERR and err_code(pay) == 400, err_code(pay)
    op, pay = c.rpc(OP_TX_BATCH, tx_batch([good, mutate_pay(1201, -5)]))
    assert op == OP_ERR and err_code(pay) == 409, err_code(pay)
    assert get_row(c, 1200) is None
    assert c.rpc(OP_TX_BATCH, tx_batch([good, mutate_pay(1201, 2, blob=b"blob")]))[0] == OP_OK
    assert get_row(c, 1201) == (2, 0, b"blob")
    c.close()
    kill(p)
    print("  [PASS] TX_BATCH: malformed frames / bad keys -> 400, refused values -> 409")


def test_blob_log_corruption(td):
    port = 17486
    data = os.path.join(td, "blobc.img")
    p = start_srv(port, data, fsync=True)
    c = Conn(port)
    assert c.rpc(OP_MUTATE, mutate_pay(6000, 1, blob=b"first"))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_pay(6001, 1, blob=b"second"))[0] == OP_OK
    c.close()
    kill(p)
    # A partial record at EOF is the torn tail: truncated, start succeeds
    size = os.path.getsize(data + ".blobs")
    with open(data + ".blobs", "ab") as f:
        f.write(b"\x07" * 30)
    p = start_srv(port, data, fsync=True)
    c = Conn(port)
    assert get_row(c, 6001)[2] == b"second"
    c.close()
    kill(p)
    assert os.path.getsize(data + ".blobs") == size, "torn blob-log tail not truncated"
    # A bad length in front of a later record whose durable mark shows the first was
    # synced (syncing is on) is corruption: refuse to start
    with open(data + ".blobs", "r+b") as f:
        f.seek(16 + 8)  # blen of the first record
        f.write(struct.pack("<q", 999999))
    p = start_srv(port, data, wait=False, fsync=True)
    try:
        rc = p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        kill(p)
        raise AssertionError("server started on a blob log with mid-log corruption")
    assert rc != 0
    assert len(open(data + ".blobs", "rb").read()) > 16 + 48, "corrupt blob log was truncated"
    print("  [PASS] Blob log: torn tail truncated, mid-log corruption refuses to start")


def test_batch_edge_cases(td):
    """PUT_BATCH stores only the last row of a key (its WAL, which replicas pull, holds
    no superseded row) and refuses bytes after its rows; a TX_BATCH patch carrying a
    blob near the u16 limit fits its resolved form when that names one column, and
    replays to the same row."""
    from model_test import PATCH_ADD, patch_pay  # noqa: E402
    port = 17487
    data = os.path.join(td, "edges.img")
    p = start_srv(port, data)
    c = Conn(port)
    assert put_batch(c, [(7, 5, 0), (7, 20, 0)])[0] == OP_OK
    op, pay = repl_pull(c, 0, 7)
    assert op == OP_REPL_BATCH and repl_keys(pay) == [7], (op, repl_keys(pay))
    assert struct.unpack_from("<q", pay, 16)[0] == 20
    good = struct.pack(">II", 0, 1) + struct.pack(">qqq", 8, 1, 0)
    op, pay = c.rpc(OP_PUT_BATCH, good + b"\x00")
    assert op == OP_ERR and err_code(pay) == 400, (op, pay)
    assert get_row(c, 8) is None
    # The patch is logged resolved, as the whole row; with k2 = 0 that row names one
    # column, so it fits as well as the patch did
    assert c.rpc(OP_MUTATE, mutate_pay(9, 10, 0))[0] == OP_OK
    big = b"b" * 65500
    op, pay = c.rpc(OP_TX_BATCH, tx_batch([patch_pay(9, [(1, PATCH_ADD, 5)], big)]))
    assert op == OP_OK, (op, err_code(pay))
    assert get_row(c, 9) == (15, 0, big)
    # Both columns set: the whole row is 11 bytes longer than the patch frame; logs
    # use 32-bit frame lengths, so it fits too
    assert c.rpc(OP_MUTATE, mutate_pay(10, 10, 3))[0] == OP_OK
    op, pay = c.rpc(OP_TX_BATCH, tx_batch([patch_pay(10, [(1, PATCH_ADD, 5)], big)]))
    assert op == OP_OK, (op, pay)
    assert get_row(c, 10) == (15, 3, big)
    c.close()
    kill(p)
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 7)[:2] == (20, 0) and get_row(c, 9) == (15, 0, big) and get_row(c, 10) == (15, 3, big)
    c.close()
    kill(p)
    # A live intent record in the wide form logs use (count 0, then u32 count and u32
    # frame lengths) is replayed at startup, a frame over 65535 bytes included
    frame = mutate_pay(11, 4, 6, blob=b"w" * 65530)
    batch = struct.pack(">HI", 0, 1) + struct.pack(">I", len(frame)) + frame
    assert len(frame) > 0xFFFF
    rec = struct.pack("<qq", 0, len(batch)) + batch
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", TXLOG_BATCH_MAGIC) + rec + struct.pack("<Q", zlib.crc32(rec)))
    p = start_srv(port, data)
    c = Conn(port)
    assert get_row(c, 11) == (4, 6, b"w" * 65530), "wide intent record not replayed"
    # FTS hits are confirmed against the text once per distinct query word: a query
    # repeating one word 341 times costs no more than the word alone
    for k in range(20):
        assert c.rpc(OP_MUTATE, mutate_pay(40000 + k, 1, 0, blob=b"aa " * 21000 + b"zz"))[0] == OP_OK
    def fts_time(q):
        start = time.monotonic()
        op, _ = c.rpc(OP_FTS_SEARCH, struct.pack(">H", len(q)) + q)
        assert op == OP_FTS_HITS, op
        return time.monotonic() - start
    once, repeated = fts_time(b"zz"), fts_time(b"zz " * 340 + b"zz")
    assert repeated < 0.5 and repeated < 20 * once + 0.05, (once, repeated)
    c.close()
    kill(p)
    print("  [PASS] PUT_BATCH logs only stored rows and refuses trailing bytes; big-blob TX_BATCH patches fit where they can")


def main():
    with tempfile.TemporaryDirectory(prefix="strata_durability_") as td:
        test_checkpoint_never_written_in_place(td)
        test_grow_and_rotation_recover(td)
        test_checkpoint_flushes_pending_records(td)
        test_put_batch_intent(td)
        test_tx_batch_error_codes(td)
        test_blob_log_corruption(td)
        test_batch_edge_cases(td)
    print("ALL DURABILITY REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
