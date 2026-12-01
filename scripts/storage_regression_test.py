#!/usr/bin/env python3
"""Regression tests for the storage/durability fixes: exclusive data directory lock,
TX_BATCH intent replay on a full blob store, room freed by a not-yet-durable delete,
zero-filled and damaged blob/TTL log tails, upgrade of logs without CRCs, startup
fsync, PUT_BATCH and MUTATE over a key expiring while they wait, blob/TTL log compaction,
and lookups in a full TTL table.
Cases that need disk faults use scripts/faultinject/faultfs.c (needs gcc)."""
import glob
import os
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    BLOB_MAGIC, COUPLED_DELETE, COUPLED_UPSERT, OP_CHECKPOINT, OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PUT_BATCH,
    OP_REPL_PULL, OP_ROW_DATA, OP_SET_TTL, OP_TX_BATCH, OP_TX_COMMIT, OP_TX_WRITE, SRV_BIN, TTL_MAGIC, Conn, err_code,
    frame, fts, get_row, kill, meta_record, mutate_pay, read_frame, server_modes, tx_begin)
import strata_proc  # noqa: E402

SHIM_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "faultinject", "faultfs.c")
OLD_BLOB_MAGIC = 0x3330424F4C425453
OLD_TTL_MAGIC = 0x333030544C545453
ARENA_BYTES = 32 * 1024 * 1024
BIG = 65535
FULL_KEYS = ARENA_BYTES // BIG  # 512 big blobs leave 512 bytes of the arena free
SHIM = None


class Server:
    """A server with fsync on, optionally under the fault shim."""

    def __init__(self, port, data, extra=(), rules=None, arm=False, check_port=True):
        """check_port=False lets a test start a server that must fail on a busy port."""
        self.port, self.data = port, data
        directory = os.path.dirname(data)
        self.log = data + ".log"
        self.trace = data + ".trace"
        self.arm_file = data + ".arm"
        for path in (self.trace, self.arm_file):
            if os.path.exists(path):
                os.unlink(path)
        env = dict(os.environ)
        if rules is not None or arm:
            env.update(LD_PRELOAD=SHIM, FAULTFS_DIR=directory, FAULTFS_TRACE=self.trace)
            if rules is not None:
                env["FAULTFS_RULES"] = rules
            if arm:
                env["FAULTFS_ARM"] = self.arm_file
        if check_port:
            strata_proc.wait_port_free(port)
        with open(self.log, "wb") as out:
            self.proc = subprocess.Popen([SRV_BIN, "--port", str(port), "--data", data, *extra],
                                         stdout=out, stderr=out, env=env)

    def start(self):
        try:
            strata_proc.wait_listening(self.proc, self.log, port=self.port, timeout=15)
        except RuntimeError:
            kill(self.proc)
            raise
        return self

    def refuses_to_start(self, why):
        try:
            rc = self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            kill(self.proc)
            raise AssertionError(f"server started although it should refuse ({why})")
        assert rc != 0 and why in self.output(), (rc, self.output())

    def arm(self, rules):
        with open(self.arm_file + ".tmp", "w") as f:
            f.write(rules)
        os.rename(self.arm_file + ".tmp", self.arm_file)

    def output(self):
        with open(self.log, "rb") as f:
            return f.read().decode(errors="replace")

    def stop(self):
        kill(self.proc)


def fresh(td, name):
    os.mkdir(os.path.join(td, name))
    return os.path.join(td, name, "d.img")


def ok(c, op, pay):
    reply_op, reply = c.rpc(op, pay)
    assert reply_op != OP_ERR, (op, err_code(reply))
    return reply


def put(c, key, k1, blob=b""):
    ok(c, OP_MUTATE, mutate_pay(key, k1, 0, blob))


def delete(c, key):
    ok(c, OP_MUTATE, mutate_pay(key, 0, kind=3))


def set_ttl(c, key, ms):
    ok(c, OP_SET_TTL, struct.pack(">Iqq", 0, key, ms))


def tx_batch(frames):
    return struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)


def fill_arena(c):
    for k in range(1, FULL_KEYS + 1):
        put(c, k, 1, b"x" * BIG)


def write_batch_intent(data, payload):
    body = struct.pack("<qq", 0, len(payload)) + payload
    with open(data + ".txlog", "wb") as f:
        f.write(struct.pack("<Q", 0x4843544258415453) + body + struct.pack("<Q", zlib.crc32(body)))


def test_data_dir_lock(td):
    for i, mode in enumerate(server_modes()):
        data = fresh(td, f"lock{i}")
        a = Server(17520, data, mode).start()
        c = Conn(17520)
        put(c, 1, 1, b"mine")
        # Same port (SO_REUSEPORT would accept it with --uring) and another one
        for port in (17520, 17521):
            Server(port, data, mode, check_port=False).refuses_to_start("data directory is locked")
        put(c, 2, 2)
        c.close()
        a.stop()
        b = Server(17521, data, mode).start()
        c = Conn(17521)
        assert get_row(c, 1)[2] == b"mine" and get_row(c, 2) is not None
        c.close()
        b.stop()
    print("  [PASS] A second server on the same data directory refuses to start")


def test_tx_batch_replay_on_full_store(td):
    data = fresh(td, "txbatch")
    # Die between the batch's WAL flush and the retiring of its intent record
    s = Server(17522, data, rules="pwrite:d.img.txlog:2:kill").start()
    c = Conn(17522)
    for k in range(1, FULL_KEYS):
        put(c, k, 1, b"x" * BIG)
    try:
        ok(c, OP_TX_BATCH, tx_batch([mutate_pay(5000, 7, 0, b"y" * 60000)]))
        raise AssertionError("the batch was not interrupted")
    except (ConnectionError, OSError):
        pass
    s.proc.wait(timeout=10)
    s = Server(17522, data).start()
    c = Conn(17522)
    assert get_row(c, 5000)[2] == b"y" * 60000 and get_row(c, 1)[2] == b"x" * BIG
    # The same key twice, and a delete followed by a re-insert of the same blob,
    # replayed although the store already holds the outcome
    delete(c, 1)
    delete(c, 2)
    delete(c, 5000)
    final = [mutate_pay(6000, 1, 0, b"a" * 60000), mutate_pay(6000, 2, 0, b"b" * 60000),
             mutate_pay(6001, 1, 0, b"c" * 50000), mutate_pay(6001, 0, kind=3),
             mutate_pay(6001, 2, 0, b"d" * 50000)]
    for frames in (final[:2], final[2:]):
        ok(c, OP_TX_BATCH, tx_batch(frames))
    room = ARENA_BYTES - (FULL_KEYS - 3) * BIG - 110000
    for k in range(7000, 7000 + room // BIG):
        put(c, k, 1, b"f" * BIG)
    put(c, 7999, 1, b"f" * (room % BIG))
    c.close()
    s.stop()
    for frames, check in ((final[:2], (6000, 2, b"b" * 60000)), (final[2:], (6001, 2, b"d" * 50000))):
        write_batch_intent(data, tx_batch(frames))
        for _ in range(2):
            s = Server(17522, data).start()
            c = Conn(17522)
            key, k1, blob = check
            assert get_row(c, key) == (k1, 0, blob), key
            c.close()
            s.stop()
    print("  [PASS] TX_BATCH intent replay on a full blob store counts only what is still missing")


def readable(c, seconds):
    return bool(select.select([c.s], [], [], seconds)[0])


def test_freed_room_waits_for_durable_delete(td):
    data = fresh(td, "pending")
    s = Server(17523, data, arm=True).start()
    c = Conn(17523)
    fill_arena(c)
    op, pay = c.rpc(OP_MUTATE, mutate_pay(1000, 1, 0, b"z" * 60000))
    assert op == OP_ERR and err_code(pay) == 507
    shutil.copytree(os.path.dirname(data), os.path.join(td, "pending_full"))
    # The delete of key 1 (shard 1) stalls in its WAL write; a write on shard 8 that
    # needs its room must not be acknowledged before the delete is durable
    s.arm("pwrite:d.img.s1.wal:1:stall")
    deleter, writer = Conn(17523), Conn(17523)
    deleter.s.sendall(frame(OP_MUTATE, 1, mutate_pay(1, 0, kind=3)))
    time.sleep(0.3)
    writer.s.sendall(frame(OP_MUTATE, 2, mutate_pay(1000, 1, 0, b"z" * 60000)))
    assert not readable(writer, 0.6), "write used room freed by a delete that is not durable"
    s.stop()
    s = Server(17523, data).start()
    c = Conn(17523)
    assert get_row(c, 1)[2] == b"x" * BIG and get_row(c, 1000) is None
    # Once the delete is durable the room is usable, and the result recovers
    delete(c, 1)
    put(c, 1000, 1, b"z" * 60000)
    c.close()
    s.stop()
    s = Server(17523, data).start()
    c = Conn(17523)
    assert get_row(c, 1) is None and get_row(c, 1000)[2] == b"z" * 60000
    c.close()
    s.stop()
    # A state that replay cannot hold (as older servers could leave behind: the
    # delete lost, the later write kept) refuses to start rather than drop a blob
    wal = data + ".s1.wal"
    with open(wal, "r+b") as f:
        raw = f.read()
        last = max(i for i in range(0, len(raw), 32) if raw[i:i + 32] != bytes(32))
        f.seek(last)
        f.write(bytes(32))
    Server(17523, data).refuses_to_start("blob store full while replaying")
    print("  [PASS] Room freed by a delete is reused only once the delete is durable")


def log_bytes(data, name):
    with open(data + name, "rb") as f:
        return f.read()


def restart_and(data, port, check):
    s = Server(port, data).start()
    c = Conn(port)
    try:
        check(c)
    finally:
        c.close()
        s.stop()


def test_zero_tails_and_damage(td):
    data = fresh(td, "zero")
    s = Server(17524, data).start()
    c = Conn(17524)
    put(c, 0, 1, b"precious-blob-of-key-0")
    put(c, 16, 1, b"second")
    set_ttl(c, 0, 3000)
    deadline = time.time() + 3.0
    c.close()
    s.stop()
    sizes = {name: os.path.getsize(data + name) for name in (".blobs", ".ttls")}

    def both_there(c):
        assert get_row(c, 0)[2] == b"precious-blob-of-key-0", "zero tail deleted key 0's blob"
        assert get_row(c, 16)[2] == b"second"

    for length in (48, 480, 70000):
        for name in sizes:
            with open(data + name, "ab") as f:
                f.write(bytes(length))
        restart_and(data, 17524, both_there)
        assert {n: os.path.getsize(data + n) for n in sizes} == sizes, "zero tail not truncated"
    # A torn append: header persisted, data still zeros
    with open(data + ".blobs", "ab") as f:
        f.write(meta_record(16, 100, data=b"q" * 100)[:48] + bytes(100))
    restart_and(data, 17524, both_there)
    assert os.path.getsize(data + ".blobs") == sizes[".blobs"], "torn record not truncated"
    time.sleep(max(0, deadline - time.time()) + 0.1)
    restart_and(data, 17524, lambda c: None if get_row(c, 0) is None else sys.exit("zero tail dropped a TTL"))
    # So is a zeroed header in front of an intact record (a lost or zeroed sector):
    # truncating there would drop key 16's acknowledged blob
    intact = log_bytes(data, ".blobs")
    with open(data + ".blobs", "r+b") as f:
        f.seek(16)
        f.write(bytes(48))
    zeroed = log_bytes(data, ".blobs")
    Server(17524, data).refuses_to_start("corrupt at byte 16")
    assert log_bytes(data, ".blobs") == zeroed, "zeroed header: log changed before refusing"
    with open(data + ".blobs", "wb") as f:
        f.write(intact)
    # A damaged record in front of an intact one is corruption, not a torn tail
    with open(data + ".blobs", "r+b") as f:
        f.seek(16 + 48)
        f.write(b"!")
    before = log_bytes(data, ".blobs")
    Server(17524, data).refuses_to_start("corrupt at byte 16")
    assert log_bytes(data, ".blobs") == before
    print("  [PASS] Zero-filled/torn log tails are truncated; damage before intact records is fatal")


def test_damaged_header_and_length(td):
    data = fresh(td, "header")
    s = Server(17532, data).start()
    c = Conn(17532)
    for k in range(1, 5):
        put(c, k, 1, b"blob-%d" % k)
        set_ttl(c, k, 3600_000)
    c.close()
    s.stop()

    def refuses_and_keeps(name, offset, patch, why):
        good = log_bytes(data, name)
        damaged = good[:offset] + patch + good[offset + len(patch):]
        with open(data + name, "wb") as f:
            f.write(damaged)
        Server(17532, data).refuses_to_start(why)
        assert log_bytes(data, name) == damaged, f"{name} was rewritten"
        with open(data + name, "wb") as f:
            f.write(good)

    for name in (".blobs", ".ttls"):
        first = log_bytes(data, name)[0]
        refuses_and_keeps(name, 0, bytes([first ^ 1]), "damaged header but intact records")
    # Record 2's blob length now reaches past EOF, in front of intact records
    second = 16 + 48 + len(b"blob-1")
    refuses_and_keeps(".blobs", second + 8, struct.pack("<q", 60000), f"corrupt at byte {second}")

    def all_there(c):
        assert [get_row(c, k)[2] for k in range(1, 5)] == [b"blob-%d" % k for k in range(1, 5)]

    restart_and(data, 17532, all_there)
    # The same length damage in the last record is a torn append
    last = len(log_bytes(data, ".blobs")) - 48 - len(b"blob-4")
    with open(data + ".blobs", "r+b") as f:
        f.seek(last + 8)
        f.write(struct.pack("<q", 60000))

    def last_dropped(c):
        assert [get_row(c, k)[2] for k in range(1, 5)] == [b"blob-1", b"blob-2", b"blob-3", b""]

    restart_and(data, 17532, last_dropped)
    print("  [PASS] A damaged log header or length refuses to start instead of losing records")


def test_upgrade_legacy_logs(td):
    data = fresh(td, "legacy")
    s = Server(17533, data).start()
    c = Conn(17533)
    for k in (1, 2, 3):
        put(c, k, 1)
    c.close()
    s.stop()
    # The first format: no header, [key][length][data] and [key][expiry]
    with open(data + ".blobs", "wb") as f:
        for key, blob in ((1, b"one"), (2, b"two" * 100), (3, b"three"), (3, b"")):
            f.write(struct.pack("<qq", key, len(blob)) + blob)
    with open(data + ".ttls", "wb") as f:
        f.write(struct.pack("<qqqq", 1, 2 ** 62, 2, 2 ** 62))

    def check(c):
        assert [get_row(c, k)[2] for k in (1, 2, 3)] == [b"one", b"two" * 100, b""]

    for _ in range(2):
        restart_and(data, 17533, check)
        assert struct.unpack("<q", log_bytes(data, ".blobs")[:8])[0] == BLOB_MAGIC
        assert struct.unpack("<q", log_bytes(data, ".ttls")[:8])[0] == TTL_MAGIC
    print("  [PASS] Headerless legacy logs still load and are upgraded")


def test_upgrade_logs_without_crc(td):
    data = fresh(td, "upgrade")
    s = Server(17525, data).start()
    c = Conn(17525)
    for k in (0, 16, 32):
        put(c, k, 1)
    c.close()
    s.stop()

    def old(key, value, lsn1=0, kind=0, blob=b""):
        return struct.pack("<qqqqqq", key, value, lsn1, 0, 0, kind) + blob

    far = 10 ** 12
    with open(data + ".blobs", "wb") as f:
        f.write(struct.pack("<qq", OLD_BLOB_MAGIC, 0) + old(0, 4, blob=b"gone") + old(16, 4, blob=b"kept")
                + old(0, 0)  # an old standalone delete of key 0 is all zeros
                + old(32, 3, blob=b"two") + old(32, 0, far, COUPLED_DELETE)
                + old(16, 3, far, COUPLED_UPSERT, b"new") + bytes(96))
    with open(data + ".ttls", "wb") as f:
        f.write(struct.pack("<qq", OLD_TTL_MAGIC, 0) + old(16, 2 ** 62) + bytes(48))

    def check(c):
        assert get_row(c, 0) == (1, 0, b""), "old delete record ignored"
        assert get_row(c, 16)[2] == b"kept" and get_row(c, 32)[2] == b"two"

    for _ in range(2):
        restart_and(data, 17525, check)
        assert struct.unpack("<q", log_bytes(data, ".blobs")[:8])[0] == BLOB_MAGIC
        assert struct.unpack("<q", log_bytes(data, ".ttls")[:8])[0] == TTL_MAGIC
        assert len(log_bytes(data, ".ttls")) == 16 + 48
    print("  [PASS] Logs without record CRCs load and are upgraded")


def test_startup_fsync(td):
    data = fresh(td, "fsync")
    s = Server(17526, data).start()
    c = Conn(17526)
    put(c, 1, 1, b"blob")
    c.close()
    s.stop()
    s = Server(17526, data, rules="").start()
    with open(s.trace) as f:
        synced = {line.split()[1] for line in f if line.startswith("fsync ")}
    s.stop()
    want = {"d.img.dbs", "d.img.catalog", "d.img.seqs", "d.img.blobs", "d.img.ttls", "d.img.replbase",
            "d.img.s0.wal", "d.img.s0.idx", "d.img.txlog", "@dir"}
    assert want <= synced, f"not fsynced at startup: {sorted(want - synced)}"
    print("  [PASS] State files and the data directory are fsynced at startup")


def test_put_batch_key_expiring_while_waiting(td):
    data = fresh(td, "putbatch")
    s = Server(17527, data, arm=True).start()
    c = Conn(17527)
    put(c, 32, 1, b"old-blob")
    tx_conn = Conn(17527)
    tid = tx_begin(tx_conn)
    ok(tx_conn, OP_TX_WRITE, struct.pack(">qqqq", tid, 16, 5, 0))
    set_ttl(c, 32, 700)
    # The commit holds the batch lock and shard 0 while its WAL write stalls (2 s)
    s.arm("pwrite:d.img.s0.wal:1:stall")
    tx_conn.s.sendall(frame(OP_TX_COMMIT, 1, struct.pack(">q", tid)))
    time.sleep(0.2)
    ok(c, OP_PUT_BATCH, struct.pack(">IIqqq", 0, 1, 32, 2, 0))
    assert read_frame(tx_conn.s)[0] == OP_OK
    assert get_row(c, 32) == (2, 0, b""), get_row(c, 32)
    c.close()
    tx_conn.close()
    s.stop()
    print("  [PASS] PUT_BATCH does not hand an expired row's blob to the new row")


def test_mutate_key_expiring_while_waiting(td):
    data = fresh(td, "mutexp")
    s = Server(17530, data, arm=True).start()
    c = Conn(17530)
    put(c, 32, 1, b"old-blob")
    tx_conn = Conn(17530)
    tid = tx_begin(tx_conn)
    ok(tx_conn, OP_TX_WRITE, struct.pack(">qqqq", tid, 16, 5, 0))
    set_ttl(c, 32, 700)
    # The commit holds shard 0 while its WAL write stalls (2 s); the upsert waits for it
    s.arm("pwrite:d.img.s0.wal:1:stall")
    tx_conn.s.sendall(frame(OP_TX_COMMIT, 1, struct.pack(">q", tid)))
    time.sleep(0.2)
    put(c, 32, 2)
    assert read_frame(tx_conn.s)[0] == OP_OK
    assert get_row(c, 32) == (2, 0, b""), get_row(c, 32)
    c.close()
    tx_conn.close()
    s.stop()
    print("  [PASS] MUTATE does not hand an expired row's blob to the new row")


def test_log_compaction(td):
    data = fresh(td, "compact")
    s = Server(17528, data, ("--no-fsync",)).start()
    c = Conn(17528)
    put(c, 7, 1, b"searchable needle")
    put(c, 8, 1, b"deleted")
    delete(c, 8)
    set_ttl(c, 7, 3_600_000)
    for i in range(400):
        put(c, 100 + i % 4, i, bytes([65 + i % 26]) * 60000)
    assert os.path.getsize(data + ".blobs") < 10 * 1024 * 1024, "blob log not compacted while running"
    ttl_pay = struct.pack(">Iqq", 0, 100, 3_600_000)
    for _ in range(25):
        c.s.sendall(b"".join(frame(OP_SET_TTL, i, ttl_pay) for i in range(1000)))
        for _ in range(1000):
            assert read_frame(c.s)[0] == OP_OK
    assert os.path.getsize(data + ".ttls") < 1100 * 1024, "TTL log not compacted while running"
    c.close()
    s.stop()
    assert "compacted" in s.output()

    def check(c):
        for k in range(4):
            i = 396 + k
            assert get_row(c, 100 + k) == (i, 0, bytes([65 + i % 26]) * 60000), k
        assert get_row(c, 7)[2] == b"searchable needle" and fts(c, b"needle") == [7]
        assert get_row(c, 8) is None and fts(c, b"deleted") == []

    restart_and(data, 17528, check)
    print("  [PASS] Blob and TTL logs are compacted while running and recover intact")


def test_compaction_is_crash_atomic(td):
    for i, rule in enumerate(("rename:d.img.blobs:1:kill", "rename:d.img.blobs:1:killafter",
                              "pwrite:d.img.blobs.new:2:torn", "rename:d.img.blobs:1:err")):
        data = fresh(td, f"atomic{i}")
        s = Server(17529, data, ("--no-fsync",), rules=rule).start()
        c = Conn(17529)
        acked = {}
        try:
            for n in range(200):
                put(c, n % 3 + 1, n, bytes([65 + n % 26]) * 60000)
                acked[n % 3 + 1] = n
            assert rule.endswith("err") and s.proc.poll() is None, "the compaction fault never fired"
        except (ConnectionError, OSError):
            assert not rule.endswith("err"), "a failed compaction took the server down"
        c.close()
        with open(s.trace) as f:
            assert "FIRED" in f.read()
        s.stop()

        def check(c):
            for key, n in acked.items():
                row = get_row(c, key)
                # the write in flight at the crash may or may not have landed
                assert row[0] in (n, n + 3) and row[2] == bytes([65 + row[0] % 26]) * 60000, (rule, key)

        restart_and(data, 17529, check)
    print("  [PASS] A crash or error during compaction leaves a complete log")


def stamped_reads_go_backwards(port, write_op, batch, first, last, seconds=3):
    """Repeats batch(version), which writes keys first..last in that order, while a
    reader pipelines GET first, GET last. Returns the reads where the later GET saw an
    older version than the earlier one, i.e. a half-applied batch."""
    stop = threading.Event()
    failed = []

    def writer():
        w = Conn(port)
        version = 0
        while not stop.is_set():
            version += 1
            try:
                ok(w, write_op, batch(version))
            except Exception as e:
                failed.append(e)
                return

    thread = threading.Thread(target=writer)
    thread.start()
    reader = Conn(port)
    pair = frame(OP_GET, 1, struct.pack(">Iq", 0, first)) + frame(OP_GET, 2, struct.pack(">Iq", 0, last))
    torn, deadline = [], time.time() + seconds
    while time.time() < deadline and not torn:
        reader.s.sendall(pair)
        seen = [struct.unpack(">q", read_frame(reader.s)[2][8:16])[0] for _ in range(2)]
        if seen[0] > seen[1]:
            torn.append(seen)
    stop.set()
    thread.join()
    assert not failed, failed
    return torn


def test_batches_are_not_seen_half_applied(td):
    data = fresh(td, "atomic_reads")
    s = Server(17531, data, ("--no-fsync",)).start()
    c = Conn(17531)
    # No blob or TTL anywhere, so GET reads lock-free under the shard seqlocks
    for name, op, keys, batch in (
            ("PUT_BATCH", OP_PUT_BATCH, 2496,
             lambda v: struct.pack(">II", 0, 2496) + b"".join(struct.pack(">qqq", k, v, 0) for k in range(2496))),
            ("TX_BATCH", OP_TX_BATCH, 256,
             lambda v: tx_batch([mutate_pay(k, v) for k in range(256)]))):
        ok(c, op, batch(0))
        torn = stamped_reads_go_backwards(17531, op, batch, 0, keys - 1)
        assert not torn, f"{name} seen half applied: GET 0 then GET {keys - 1} read versions {torn[0]}"
    c.close()
    s.stop()
    print("  [PASS] Lock-free GETs never see a PUT_BATCH or TX_BATCH half applied")


def test_failed_rotation_archives_once(td):
    data = fresh(td, "pitr")
    s = Server(17534, data).start()
    c = Conn(17534)

    def archived_keys():
        segments = sorted(glob.glob(data + ".pitr.*.seg"), key=lambda p: int(p.split(".")[-2]))
        keys = []
        for path in segments:
            with open(path, "rb") as f:
                raw = f.read()
            keys.append([struct.unpack_from("<q", raw, i + 8)[0] for i in range(64, len(raw), 32)])  # after the header
        return keys

    put(c, 0, 1)
    # Nothing can be written as shard 0's new checkpoint, so its rotation fails
    os.mkdir(data + ".s0.idx.new")
    for _ in range(3):
        assert c.rpc(OP_CHECKPOINT)[0] == OP_ERR
    put(c, 16, 1)
    assert c.rpc(OP_CHECKPOINT)[0] == OP_ERR
    os.rmdir(data + ".s0.idx.new")
    ok(c, OP_CHECKPOINT, b"")
    assert archived_keys() == [[0], [16]], archived_keys()
    c.close()
    s.stop()
    print("  [PASS] A failed rotation does not archive the same WAL records again")


def test_set_ttl_waits_for_durable_row(td):
    data = fresh(td, "ttl_row")
    s = Server(17535, data, arm=True).start()
    writer, setter = Conn(17535), Conn(17535)
    # The row is visible, but its WAL write stalls
    s.arm("pwrite:d.img.s0.wal:1:stall")
    writer.s.sendall(frame(OP_MUTATE, 1, mutate_pay(0, 7)))
    time.sleep(0.3)
    setter.s.sendall(frame(OP_SET_TTL, 2, struct.pack(">Iqq", 0, 0, 3600_000)))
    assert not readable(setter, 0.6), "SET_TTL acked on a row that is not durable"
    assert read_frame(setter.s)[0] == OP_OK
    s.stop()
    restart_and(data, 17535, lambda c: None if get_row(c, 0) == (7, 0, b"") else sys.exit("acked row lost"))
    print("  [PASS] SET_TTL is acked only once the row it was set on is durable")


def replbase_slots(raw, shard):
    """Shard's records in .replbase as (generation, offset, base, valid)."""
    slots = []
    for offset in (shard * 96, shard * 96 + 48):
        fields = struct.unpack_from("<qqqqqq", raw, offset)
        slots.append((fields[4], offset, fields[0], zlib.crc32(raw[offset:offset + 40]) == fields[5]))
    return slots


def test_replbase_records(td):
    data = fresh(td, "replbase")
    s = Server(17536, data).start()
    c = Conn(17536)
    put(c, 0, 1, b"one")
    put(c, 0, 2)
    ok(c, OP_CHECKPOINT, b"")  # shard 0's base moves to 2
    put(c, 0, 3, b"after")
    c.close()
    s.stop()
    good = log_bytes(data, ".replbase")
    newest = max(slot for slot in replbase_slots(good, 0) if slot[3])
    assert len(good) == 1536 and newest[2] == 2, (len(good), newest)

    def check(c):
        assert get_row(c, 0) == (3, 0, b"after"), get_row(c, 0)
        op, pay = c.rpc(OP_REPL_PULL, struct.pack(">qI", 2, 0))
        assert op != OP_ERR and len(pay) == 32, "replication position moved"

    def restart_with(raw):
        with open(data + ".replbase", "wb") as f:
            f.write(raw)
        restart_and(data, 17536, check)

    # The newest record half written: the one before it still gives the right base
    torn = bytearray(good)
    torn[newest[1] + 24:newest[1] + 48] = bytes(24)
    restart_with(bytes(torn))
    # The old format, one unchecksummed record per shard, is converted
    restart_with(struct.pack("<qqqq", 2, 0, 0, 0))
    assert len(log_bytes(data, ".replbase")) == 1536
    restart_and(data, 17536, check)
    damaged = bytearray(log_bytes(data, ".replbase"))
    for offset in (0, 48):
        damaged[offset + 1] ^= 1
    with open(data + ".replbase", "wb") as f:
        f.write(damaged)
    Server(17536, data).refuses_to_start("corrupt .replbase")
    print("  [PASS] .replbase survives a torn record, converts the old format and refuses damage")


TTL_CAP = 65536  # most keys with a TTL (engine.lats)


def pipelined(c, frames, expect_op):
    """Sends frames in chunks of 1000 and checks every reply is expect_op."""
    for start in range(0, len(frames), 1000):
        chunk = frames[start:start + 1000]
        c.s.sendall(b"".join(chunk))
        for _ in chunk:
            op, _, pay = read_frame(c.s)
            assert op == expect_op, (op, err_code(pay) if op == OP_ERR else pay)


def timed_gets(c, key, count):
    started = time.monotonic()
    pipelined(c, [frame(OP_GET, i, struct.pack(">Iq", 0, key)) for i in range(count)], OP_ROW_DATA)
    return time.monotonic() - started


def test_full_ttl_table_misses_stay_cheap(td):
    """Every GET looks its key up in the TTL table. With TTL_CAP keys holding a TTL,
    a key without one must still be a short probe, not a walk over the whole table."""
    s = Server(17537, fresh(td, "ttlfull"), ("--no-fsync",)).start()
    try:
        c = Conn(17537)
        plain_key = TTL_CAP + 2
        keys = list(range(1, TTL_CAP + 2)) + [plain_key]
        pipelined(c, [frame(OP_PUT_BATCH, i, struct.pack(">II", 0, len(keys[i:i + 500])) +
                            b"".join(struct.pack(">qqq", k, 1, 0) for k in keys[i:i + 500]))
                      for i in range(0, len(keys), 500)], OP_OK)
        set_ttl(c, 1, 3_600_000)
        gets = 20000
        baseline = timed_gets(c, plain_key, gets)

        pipelined(c, [frame(OP_SET_TTL, k, struct.pack(">Iqq", 0, k, 3_600_000))
                      for k in range(2, TTL_CAP + 1)], OP_OK)
        op, pay = c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, TTL_CAP + 1, 3_600_000))
        assert op == OP_ERR and err_code(pay) == 503, f"TTL {TTL_CAP + 1} was accepted (or failed otherwise)"
        full = timed_gets(c, plain_key, gets)
        c.close()
    finally:
        s.stop()
    # A whole-table walk costs tens of microseconds per GET, many times a plain GET
    assert full < 3 * baseline + 0.3, f"{gets} GETs took {full:.2f} s with a full TTL table, {baseline:.2f} s before"
    print(f"  [PASS] {TTL_CAP} TTLs fit, one more gets 503, and GETs of a key without one stay cheap "
          f"({full:.2f} s vs {baseline:.2f} s for {gets})")


OP_VERIFY = 0x25
OP_VERIFY_DATA = 0x8F


def test_verify_reads_the_wal_on_disk(td):
    """VERIFY checks the WAL records as they are on disk, not only the server's copy
    in memory, which a damaged .wal file never touches."""
    data = fresh(td, "verify")
    s = Server(17538, data).start()
    try:
        c = Conn(17538)
        for k in range(0, 64, 16):  # all on shard 0
            put(c, k, 1)

        def verify():
            op, pay = c.rpc(OP_VERIFY)
            assert op == OP_VERIFY_DATA, op
            return struct.unpack(">II", pay[:8])

        assert verify() == (4, 0)
        with open(data + ".s0.wal", "r+b") as f:
            f.seek(32 + 9)
            f.write(b"\xff")
        assert verify() == (4, 1), "VERIFY missed a damaged record in the .wal file"
        c.close()
    finally:
        s.stop()
    print("  [PASS] VERIFY reports damage in the WAL files on disk")


def test_zero_holes_below_durable_mark(td):
    """A zeroed record in front of later records is the torn end of an unfinished sync
    (truncated) unless a later record's durable mark says it was synced: then it is
    damage to acknowledged data, here a SET_TTL (a standalone record), and startup
    refuses."""
    data = fresh(td, "zerohole")
    s = Server(17539, data).start()
    c = Conn(17539)
    set_ttl_keys = (1, 2)
    for k in set_ttl_keys:
        put(c, k, 1)
        set_ttl(c, k, 3_600_000)
    # A later TTL record carries how far the log was durable when it was written
    put(c, 3, 1)
    set_ttl(c, 3, 3_600_000)
    c.close()
    s.stop()
    intact = log_bytes(data, ".ttls")
    # Power-loss shape past the durable mark: a hole, then a record that made it
    with open(data + ".ttls", "ab") as f:
        f.write(bytes(48) + meta_record(5, 123))
    restart_and(data, 17539, lambda c: None)
    assert log_bytes(data, ".ttls") == intact, "a hole past the durable mark was not truncated"
    # Same for a torn (damaged, not zeroed) record: records straddle sectors, so a sync
    # cut short can tear one while a later one reaches the disk
    torn = bytearray(meta_record(4, 456))
    torn[20] ^= 0xFF
    with open(data + ".ttls", "ab") as f:
        f.write(bytes(torn) + meta_record(5, 123))
    restart_and(data, 17539, lambda c: None)
    assert log_bytes(data, ".ttls") == intact, "a torn record past the durable mark was not truncated"
    # Damage below the mark is fatal, as for a hole
    with open(data + ".ttls", "r+b") as f:
        f.seek(16 + 20)
        f.write(b"!")
    damaged = log_bytes(data, ".ttls")
    Server(17539, data).refuses_to_start("corrupt at byte 16")
    assert log_bytes(data, ".ttls") == damaged
    with open(data + ".ttls", "wb") as f:
        f.write(intact)
    # Zeroing key 1's acknowledged TTL record (below the mark) must not drop it silently
    with open(data + ".ttls", "r+b") as f:
        f.seek(16)
        f.write(bytes(48))
    zeroed = log_bytes(data, ".ttls")
    Server(17539, data).refuses_to_start("corrupt at byte 16")
    assert log_bytes(data, ".ttls") == zeroed
    # Without syncing nothing is known to be durable: a hole is always a torn tail
    data = fresh(td, "zerohole_nosync")
    s = Server(17539, data, ("--no-fsync",)).start()
    c = Conn(17539)
    for k in (1, 2, 3):
        put(c, k, 1, b"blob-%d" % k)
    c.close()
    s.stop()
    with open(data + ".blobs", "r+b") as f:
        f.seek(16)
        f.write(bytes(48))
    restart_and(data, 17539, lambda c: None)
    assert os.path.getsize(data + ".blobs") == 16, "unsynced log: the hole was not truncated"
    print("  [PASS] A zeroed or torn blob/TTL record below the durable mark refuses startup; past it, it is a torn tail")


def test_wal_zero_hole_below_durable_mark(td):
    """The shard WALs carry durable marks too (in each record's op field): a zeroed
    record that a later record shows had been synced is damage, not a torn tail."""
    data = fresh(td, "walhole")
    s = Server(17540, data).start()
    c = Conn(17540)
    # One write at a time, so each is synced before the next record is appended
    for k in range(64):
        put(c, k, k + 1)
    c.close()
    s.stop()
    def records(path):
        with open(path, "rb") as f:
            raw = f.read()
        return sum(1 for i in range(0, len(raw), 32) if raw[i:i + 32] != bytes(32))

    wal = max(glob.glob(data + ".s*.wal"), key=records)
    nrecs = records(wal)
    with open(wal, "rb") as f:
        intact = f.read()
    assert nrecs >= 3, nrecs
    # The newest record is past every mark: zeroing it is a torn tail
    with open(wal, "r+b") as f:
        f.seek((nrecs - 1) * 32)
        f.write(bytes(32))
    restart_and(data, 17540, lambda c: None)
    with open(wal, "r+b") as f:
        f.write(intact)
    # The first record was synced before the second was appended
    with open(wal, "r+b") as f:
        f.write(bytes(32))
    Server(17540, data).refuses_to_start("WAL corrupt at byte 0")
    print("  [PASS] A zeroed shard WAL record below the durable mark refuses startup; past it, it is a torn tail")


def test_pitr_keep(td):
    """--pitr-keep N keeps the newest N PITR segments, also pruning a backlog at startup."""
    data = fresh(td, "pitrkeep")

    def segments():
        return sorted(int(p.split(".")[-2]) for p in glob.glob(data + ".pitr.*.seg"))

    s = Server(17540, data).start()
    c = Conn(17540)
    for round_ in range(5):
        put(c, round_ * 16, 1)
        assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    c.close()
    s.stop()
    backlog = segments()
    assert len(backlog) == 5, backlog
    # A gap in the numbers (a failed segment write) must not stop the startup sweep
    os.remove(data + ".pitr.%d.seg" % backlog[2])
    s = Server(17540, data, ("--pitr-keep", "2")).start()
    assert segments() == backlog[-2:], ("backlog not pruned at startup", segments())
    c = Conn(17540)
    for round_ in range(3):
        put(c, 100 + round_ * 16, 1)
        assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    c.close()
    s.stop()
    kept = segments()
    assert len(kept) == 2 and kept[-1] == backlog[-1] + 3, kept
    # A segment write that fails leaves its number unused; pruning goes past the gap
    data = fresh(td, "pitrgap")
    s = Server(17540, data, ("--pitr-keep", "1"), arm=True).start()
    c = Conn(17540)
    for round_ in range(3):
        put(c, round_ * 16, 1)
        assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    s.arm("pwrite:*.pitr.*.seg:1:enospc")
    put(c, 48, 1)
    assert c.rpc(OP_CHECKPOINT)[0] == OP_ERR
    for round_ in range(4):
        put(c, 64 + round_ * 16, 1)
        assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
    c.close()
    s.stop()
    assert len(segments()) == 1, ("segments left below a failed one", segments())
    # Startup lists the directory instead of trying every number below the counter
    data = fresh(td, "pitrbig")
    with open(data + ".pitr.seq", "wb") as f:
        f.write(struct.pack("<q", 50_000_000))
    started = time.monotonic()
    s = Server(17540, data, ("--pitr-keep", "1")).start()
    took = time.monotonic() - started
    s.stop()
    assert took < 5, f"startup took {took:.1f} s with a large PITR counter"
    print("  [PASS] --pitr-keep keeps the newest PITR segments and prunes a backlog")


def test_pitr_restore(td):
    """--pitr-restore rebuilds a data directory's rows from PITR segments, as of the
    last segment wanted, and refuses when an earlier segment of a shard is gone."""
    data = fresh(td, "pitrsrc")
    s = Server(17541, data).start()
    c = Conn(17541)

    def segments():
        return sorted(int(p.split(".")[-2]) for p in glob.glob(data + ".pitr.*.seg"))

    for version in (1, 2, 3):
        for k in range(48):
            put(c, k, version * 100 + k)
        delete(c, 10 * version)
        assert c.rpc(OP_CHECKPOINT)[0] == OP_OK
        if version == 2:
            second = segments()[-1]
    put(c, 47, 999)  # still only in the live WAL, never archived
    c.close()
    s.stop()

    def restore(name, *extra):
        out = os.path.join(td, name, "d.img")
        os.mkdir(os.path.dirname(out))
        r = subprocess.run([SRV_BIN, "--data", out, "--pitr-restore", data, *extra],
                           capture_output=True, text=True, timeout=60)
        return out, r

    def rows_are(out, version):
        s = Server(17541, out).start()
        c = Conn(17541)
        try:
            for k in range(48):
                # Each round rewrote every key, then deleted key 10 * round
                want = None if k == 10 * version else version * 100 + k
                row = get_row(c, k)
                assert (row[0] if row else None) == want, (k, row, want)
        finally:
            c.close()
            s.stop()

    out, r = restore("pitr_all")
    assert r.returncode == 0 and "PITR restore:" in r.stdout, r.stdout
    rows_are(out, 3)
    out, r = restore("pitr_upto", "--pitr-upto", str(second))
    assert r.returncode == 0, r.stdout
    rows_are(out, 2)
    # A restored directory is an ordinary one; restoring onto it again is refused
    r = subprocess.run([SRV_BIN, "--data", out, "--pitr-restore", data], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "holds no data" in r.stdout, r.stdout
    # The first segment pruned: shard records are missing, so no restore
    os.remove(data + ".pitr.1.seg")
    out, r = restore("pitr_gap")
    assert r.returncode == 1 and "missing records" in r.stdout, r.stdout
    print("  [PASS] --pitr-restore rebuilds the rows as of a segment; a pruned segment refuses")


def main():
    global SHIM
    with tempfile.TemporaryDirectory(prefix="strata_storage_") as td:
        SHIM = os.path.join(td, "faultfs.so")
        subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-o", SHIM, SHIM_SRC, "-ldl", "-lpthread"], check=True)
        test_data_dir_lock(td)
        test_tx_batch_replay_on_full_store(td)
        test_freed_room_waits_for_durable_delete(td)
        test_zero_tails_and_damage(td)
        test_upgrade_logs_without_crc(td)
        test_damaged_header_and_length(td)
        test_upgrade_legacy_logs(td)
        test_startup_fsync(td)
        test_put_batch_key_expiring_while_waiting(td)
        test_mutate_key_expiring_while_waiting(td)
        test_log_compaction(td)
        test_compaction_is_crash_atomic(td)
        test_batches_are_not_seen_half_applied(td)
        test_failed_rotation_archives_once(td)
        test_set_ttl_waits_for_durable_row(td)
        test_replbase_records(td)
        test_full_ttl_table_misses_stay_cheap(td)
        test_verify_reads_the_wal_on_disk(td)
        test_zero_holes_below_durable_mark(td)
        test_wal_zero_hole_below_durable_mark(td)
        test_pitr_restore(td)
        test_pitr_keep(td)
    print("ALL STORAGE REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
