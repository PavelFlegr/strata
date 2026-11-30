#!/usr/bin/env python3
"""Randomised model test of a live standalone server (default, --uring and unix socket).

  seq      several clients, operations interleaved by one RNG: every reply is
           predicted by an in-memory model (replayable from the seed), including
           transactions, TTL expiry, DBs, FTS, views, constraints, subscribers,
           CHECKPOINT, graceful restart and SIGKILL restart
  linear   concurrent clients on a few shared keys; per-key histories must be
           linearizable and the subscriber stream must rebuild the final state
  crash    SIGKILL under load; each writer's own keys must show exactly the acked
           writes, plus possibly all (never part) of the one in flight
  bulk     shard growth, automatic WAL rotation, EVAL_PLAN pagination

Usage: model_test.py [--seed N]... [--mode tcp|uring|unix] [--phase seq|linear|crash|bulk]
                     [--ops N] [--port BASE]
The seed fixes every random choice. seq replays exactly; the concurrent phases
replay the same operations but not the same thread schedule.
"""
import argparse
import atexit
import os
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter

import strata_proc
from uring_support import uring_available

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRV_BIN = os.path.join(ROOT, "build", "strata-lats-server")

MAGIC, VER = 0x5354, 1
OP_PING, OP_SUBSCRIBE, OP_UNSUBSCRIBE, OP_SHUTDOWN, OP_STATS = 1, 2, 3, 4, 5
OP_AUTH, OP_CHECKPOINT, OP_REPL_PULL, OP_USER_AUTH = 6, 7, 9, 10
OP_CREATE_DB, OP_USE_DB, OP_LIST_DBS = 0x0B, 0x0C, 0x0D
OP_DEFINE_VIEW, OP_MUTATE, OP_GET, OP_RESERVE_IDS = 0x10, 0x11, 0x12, 0x13
OP_REGISTER_RELATION, OP_DESCRIBE_RELATION, OP_EVAL_PLAN, OP_READ_VIEW = 0x14, 0x15, 0x16, 0x17
OP_TX_BATCH, OP_DROP_VIEW, OP_LIST_VIEWS, OP_EXPLAIN = 0x18, 0x19, 0x1A, 0x1B
OP_TX_BEGIN, OP_TX_READ, OP_TX_WRITE, OP_TX_COMMIT, OP_TX_ABORT = 0x20, 0x21, 0x22, 0x23, 0x24
OP_VERIFY, OP_ADD_CONSTRAINT, OP_FTS_SEARCH, OP_SET_TTL, OP_PUT_BATCH = 0x25, 0x26, 0x27, 0x28, 0x29
OP_OK, OP_ERR, OP_RESERVED, OP_ROW_DATA, OP_RELATION_DESC = 0x80, 0x81, 0x82, 0x83, 0x84
OP_QUERY_RESULT, OP_VIEW_ROWS, OP_VIEW_LIST, OP_TX_ID, OP_DELTA, OP_FTS_HITS = 0x85, 0x86, 0x89, 0x8C, 0x90, 0x91

KEY_MAX = (1 << 48) - 1
I64_MAX, I64_MIN = (1 << 63) - 1, -(1 << 63)
BAD_KEYS = [-1, -2, 1 << 48, (1 << 48) + 1, I64_MIN, I64_MAX]
WORDS = [b"alpha", b"Bravo", b"charlie", b"DELTA", b"echo42", b"fox", b"go", b"hotel"]
NOWORDS = b"\x00\xff .-_x "  # nothing here is a token (alnum runs of length >= 2)
LONG_TTL = [10 ** 9, I64_MAX]
SHORT_TTL_MS = 25


# ---------------------------------------------------------------- wire helpers

def frame(op, rid, pay=b""):
    return struct.pack(">HBBII", MAGIC, VER, op, rid, len(pay)) + pay


class Conn:
    """addr is a TCP port (int) or a unix socket path (str)."""

    def __init__(self, addr, timeout=20):
        if isinstance(addr, int):
            self.s = socket.create_connection(("127.0.0.1", addr), timeout=timeout)
            self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        else:
            self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.s.settimeout(timeout)
            self.s.connect(addr)
        self.rid = 0

    def recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            c = self.s.recv(n - len(buf))
            if not c:
                raise ConnectionError("EOF")
            buf += c
        return bytes(buf)

    def read_frame(self):
        magic, ver, op, rid, plen = struct.unpack(">HBBII", self.recv_exact(12))
        assert magic == MAGIC and ver == VER, f"stream desynced: magic={magic:#x} ver={ver}"
        return op, rid, self.recv_exact(plen) if plen else b""

    def rpc(self, op, pay=b""):
        self.rid += 1
        self.s.sendall(frame(op, self.rid, pay))
        rop, rid, rpay = self.read_frame()
        assert rid == self.rid, f"reply id {rid} for request {self.rid}"
        return rop, rpay

    def close(self):
        self.s.close()


def code(reply):
    """None for success, else the error code."""
    op, pay = reply
    return struct.unpack(">I", pay[:4])[0] if op == OP_ERR else None


def name_pay(name):
    return struct.pack(">H", len(name)) + name


def mutate_pay(key, k1=0, k2=0, blob=b"", kind=1):
    if kind == 3:
        return struct.pack(">BIqH", 3, 0, key, 0)
    return (struct.pack(">BIqH", kind, 0, key, 2) + struct.pack(">HBqHBq", 1, 0, k1, 2, 0, k2)
            + struct.pack(">H", len(blob)) + blob)


PATCH_SET, PATCH_ADD = 0, 1


def patch_pay(key, cols, blob=b""):
    """MUTATE kind 2. cols: (column, op, value) entries."""
    return (struct.pack(">BIqH", 2, 0, key, len(cols)) + b"".join(struct.pack(">HBq", *c) for c in cols)
            + struct.pack(">H", len(blob)) + blob)


def batch_pay(frames):
    return struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)


def put_batch_pay(rows):
    return struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)


def get(c, key):
    """(k1, k2, blob), None if absent, or ('err', code)."""
    op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, key))
    if op != OP_ROW_DATA:
        e = code((op, pay))
        return None if e == 404 else ("err", e)
    raw, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
    assert raw == key and len(pay) == 26 + blen, (raw, key, len(pay), blen)
    return k1, k2, pay[26:]


def rows_page(reply, want_op):
    """The rows of an EVAL_PLAN / READ_VIEW reply and whether the cap truncated it."""
    op, pay = reply
    assert op == want_op, (op, pay[:16])
    n = struct.unpack(">H", pay[8:10])[0]
    end = 10 + 24 * n
    # A capped reply that left rows out ends with one extra byte 1
    assert pay[end:] in (b"", b"\x01"), (len(pay), n)
    return [struct.unpack(">qqq", pay[10 + 24 * i:34 + 24 * i]) for i in range(n)], pay[end:] == b"\x01"


def rows_reply(reply, want_op):
    return rows_page(reply, want_op)[0]


def eval_plan_page(c, after=None):
    """Every row with a key > after (legacy paged frame), up to one 4096-row page."""
    pay = b""
    if after is not None:
        pay = bytearray(19)
        pay[0] = pay[6] = pay[10] = 2
        pay[11:19] = struct.pack(">q", after)
    return rows_page(c.rpc(OP_EVAL_PLAN, bytes(pay)), OP_QUERY_RESULT)


def eval_plan(c, after=None):
    return eval_plan_page(c, after)[0]


def fts(c, word):
    op, pay = c.rpc(OP_FTS_SEARCH, name_pay(word))
    assert op == OP_FTS_HITS, (op, pay)
    n = struct.unpack(">H", pay[:2])[0]
    return list(struct.unpack(f">{n}q", pay[2:2 + 8 * n]))


def use_db(c, name):
    r = c.rpc(OP_USE_DB, name_pay(name))
    assert r[0] == OP_OK, code(r)


def tokens(blob):
    out, word = set(), bytearray()
    for ch in blob + b" ":
        if ch < 128 and chr(ch).isalnum():
            word.append(ch)
        else:
            if len(word) >= 2:
                out.add(bytes(word).lower())
            word.clear()
    return out


# ---------------------------------------------------------------- server process

LIVE = set()


@atexit.register
def _reap():
    for p in list(LIVE):
        p.kill()
        p.wait()


class Server:
    def __init__(self, mode, port, workdir, extra=()):
        self.mode, self.port, self.extra = mode, port, extra
        self.data = os.path.join(workdir, "d.img")
        self.sock = os.path.join(workdir, "s.sock")
        self.log = os.path.join(workdir, "server.log")
        self.p = None
        self.start()

    def args(self):
        args = [SRV_BIN, "--port", str(self.port), "--data", self.data, "--unix", self.sock, *self.extra]
        if self.mode == "uring":
            args.append("--uring")
        return args

    def start(self):
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        # Generous: protocol_fuzz_test starts this under valgrind. The Unix socket is
        # listening before the server reports the TCP port.
        self.p = strata_proc.start_server(self.args(), self.port, self.log, timeout=60)
        LIVE.add(self.p)

    def refuses_to_start(self, timeout=30):
        """Start the server expecting it to exit with an error by itself (e.g. on
        damaged data). The port must be free, so a stale server can't pass for this one."""
        strata_proc.wait_port_free(self.port)
        with open(self.log, "ab") as log:
            p = subprocess.Popen(self.args(), stdout=log, stderr=subprocess.STDOUT)
        try:
            return p.wait(timeout=timeout) != 0
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            return False

    def addr(self):
        """Address ordinary clients use in this mode."""
        return self.sock if self.mode == "unix" else self.port

    def conn(self):
        return Conn(self.addr())

    def kill(self):
        if self.p is None:
            return
        self.p.kill()
        self.p.wait()
        LIVE.discard(self.p)
        self.p = None

    def shutdown(self):
        c = self.conn()
        assert c.rpc(OP_SHUTDOWN)[0] == OP_OK
        c.close()
        rc = self.p.wait(timeout=30)
        assert rc == 0, f"graceful shutdown exited {rc}"
        LIVE.discard(self.p)
        self.p = None

    def check_alive(self):
        assert self.p.poll() is None, f"server died with {self.p.returncode}; see {self.log}"


class Subscriber:
    """Consumes a DB's delta stream on its own thread and rebuilds its rows."""

    def __init__(self, addr, db=b"default", snapshot=()):
        self.c = Conn(addr, timeout=60)
        use_db(self.c, db)
        r = self.c.rpc(OP_SUBSCRIBE)
        assert r[0] == OP_OK, f"SUBSCRIBE failed: {code(r)}"
        self.rows = dict(snapshot)
        self.count = 0
        self.error = None
        self.closing = False
        self.cv = threading.Condition()
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        try:
            while True:
                op, _, pay = self.c.read_frame()
                assert op == OP_DELTA and len(pay) == 44, (op, len(pay))
                _, _, key, k1, k2, weight = struct.unpack(">Iqqqqq", pay)
                with self.cv:
                    if weight == -1:
                        assert self.rows.get(key) == (k1, k2), \
                            f"delta retracts {(key, k1, k2)}, stream state has {self.rows.get(key)}"
                        del self.rows[key]
                    else:
                        assert weight == 1 and key not in self.rows, \
                            f"delta +{weight} for {(key, k1, k2)} over {self.rows.get(key)}"
                        self.rows[key] = (k1, k2)
                    self.count += 1
                    self.cv.notify_all()
        except Exception as e:
            with self.cv:
                if not self.closing:
                    self.error = e
                self.cv.notify_all()

    def expect(self, want, timeout=10):
        with self.cv:
            ok = self.cv.wait_for(lambda: self.error is not None or self.rows == want, timeout)
            assert self.error is None, f"subscriber stream: {self.error!r}"
            if not ok:
                keys = [k for k in set(want) | set(self.rows) if want.get(k) != self.rows.get(k)]
                raise AssertionError("subscriber state differs from model: " + ", ".join(
                    f"{k}: stream={self.rows.get(k)} model={want.get(k)}" for k in keys[:8]))

    def close(self):
        self.closing = True
        try:
            self.c.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.t.join(timeout=5)
        self.c.close()


# ---------------------------------------------------------------- sequential model

def match(v, op, val):
    return {0: True, 1: v == val, 2: v != val, 3: v > val, 4: v >= val, 5: v < val, 6: v <= val}.get(op, True)


def merge_patch(row, cols):
    """(k1, k2) of row after the PATCH entries, or None if an ADD overflows."""
    values = {1: row[0], 2: row[1]}
    for col, op, val in cols:
        if op == PATCH_ADD:
            val += values[col]
            if not I64_MIN <= val <= I64_MAX:
                return None
        values[col] = val
    return values[1], values[2]


def column(key, row, col):
    return row[0] if col == 1 else row[1] if col == 2 else key


class Row:
    def __init__(self, k1, k2, blob=b""):
        self.k1, self.k2, self.blob = k1, k2, blob
        self.expired = False  # TTL passed but the row has not been reaped yet
        self.ttl = False


class Tx:
    def __init__(self, tid, owner, snapshot):
        self.tid, self.owner, self.snapshot = tid, owner, snapshot
        self.reads, self.writes, self.images = set(), {}, {}
        self.commit_seq = None
        self.state = "active"


class Client:
    def __init__(self, server):
        self.c = server.conn()
        self.db = b"default"


class Seq:
    def __init__(self, server, rng, n_ops):
        self.srv, self.rng, self.n_ops = server, rng, n_ops
        self.dbs = {b"default": 0}
        self.rows = {b"default": {}}
        self.views = {}    # (db, name) -> (col, op, val)
        self.cons = []     # (db, col, op, val)
        self.seqs = Counter()
        self.rels = {}     # (db, name) -> [attr]
        self.txs = []
        self.commit_seq = 0
        self.key_commit = {}
        self.changes = Counter()  # (db, key) -> times the row's presence or values changed
        self.subs = {}     # db -> Subscriber
        self.step = 0
        self.stats = Counter()
        self.trace = []
        pool = [0, 1, 2, 16, 32, 48, KEY_MAX, KEY_MAX - 1, KEY_MAX - 16, 1 << 32]
        self.keys = pool + rng.sample(range(100, 5000), 14)
        self.clients = [Client(server) for _ in range(4)]

    # -- helpers
    def log(self, msg):
        self.trace.append(f"{self.step}: {msg}")
        del self.trace[:-40]

    def key(self):
        return self.rng.choice(self.keys)

    def k1(self):
        return self.rng.choice([0, 1, 99, 100, I64_MAX, self.rng.randrange(1000), self.rng.randrange(1000)])

    def k2(self):
        return self.rng.choice([-1, 0, I64_MIN, I64_MAX, 99, 100, self.rng.randrange(-500, 500)])

    def blob(self):
        r = self.rng.random()
        if r < 0.45:
            return b""
        if r < 0.48:
            return self.rng.choice([b"x", b"\x00"])
        if r < 0.52:  # maximum length the wire format can express
            word = self.rng.choice(WORDS)
            return (word + b" " + bytes([self.rng.randrange(256)]) * 65535)[:65535]
        if r < 0.55:
            return b"y" * self.rng.choice([65534, 4095, 4096])
        parts = [self.rng.choice(WORDS + [NOWORDS]) for _ in range(self.rng.randrange(1, 5))]
        return b" ".join(parts) + b" v%d" % self.step

    def live(self, db, key):
        row = self.rows[db].get(key)
        return None if row is None or row.expired else row

    def visible(self, db):
        return {k: r for k, r in self.rows[db].items() if not r.expired}

    def reap(self, db, key):
        row = self.rows[db].get(key)
        if row is not None and row.expired:
            self.apply_delete(db, key)

    def violates(self, db, key, k1, k2):
        return any(d == db and not match(column(key, (k1, k2), col), op, val) for d, col, op, val in self.cons)

    def check_row(self, db, key, k1, k2):
        """Error code the server must give for writing this row, or None."""
        if key in BAD_KEYS:
            return 400
        if k1 < 0 or self.violates(db, key, k1, k2):
            return 409
        return None

    def apply_upsert(self, db, key, k1, k2, blob=b""):
        self.reap(db, key)  # an expired row is absent: nothing of it survives
        old = self.rows[db].get(key)
        if old is None or (old.k1, old.k2) != (k1, k2):
            self.changes[db, key] += 1
        self.rows[db][key] = Row(k1, k2, blob or (old.blob if old else b""))

    def apply_delete(self, db, key):
        if self.rows[db].pop(key, None) is not None:
            self.changes[db, key] += 1

    def check_get(self, cl, key):
        got = get(cl.c, key)
        if key in BAD_KEYS:
            assert got == ("err", 400), (key, got)
            return
        row = self.live(cl.db, key)
        want = None if row is None else (row.k1, row.k2, row.blob)
        assert got == want, f"GET {cl.db} {key}: got {short(got)} want {short(want)}"
        self.reap(cl.db, key)

    # -- operations
    def op_get(self, cl):
        key = self.rng.choice(BAD_KEYS) if self.rng.random() < 0.05 else self.key()
        self.check_get(cl, key)

    def mutate_args(self, db):
        """(kind, key, k1, k2, blob, cols): cols is only used by PATCH (kind 2)."""
        key = self.rng.choice(BAD_KEYS) if self.rng.random() < 0.04 else self.key()
        kind = 3 if self.rng.random() < 0.2 else self.rng.choice([1, 1, 1, 2])
        if kind == 3:
            return kind, key, 0, 0, b"", ()
        k1 = self.rng.choice([-1, I64_MIN]) if self.rng.random() < 0.04 else self.k1()
        k2 = self.k2()
        cols = ()
        if kind == 2:
            cols = tuple((col, self.rng.choice([PATCH_SET, PATCH_ADD]),
                          self.rng.choice([k1 if col == 1 else k2, -1, 0, 1]))
                         for col in (self.rng.choice([1, 2]) for _ in range(self.rng.randrange(0, 4))))
        return kind, key, k1, k2, self.blob(), cols

    @staticmethod
    def mutation_pay(m):
        kind, key, k1, k2, blob, cols = m
        return patch_pay(key, cols, blob) if kind == 2 else mutate_pay(key, k1, k2, blob, kind)

    def static_error(self, db, m):
        """Error found by looking at the request alone (a PATCH's values need the row)."""
        kind, key, k1, k2, _, _ = m
        if kind == 1:
            return self.check_row(db, key, k1, k2)
        return 400 if key in BAD_KEYS else None

    def resolve(self, db, m, row):
        """(error, resulting (k1, k2) or None) of applying m to row ((k1, k2) or None)."""
        kind, key, k1, k2, _, cols = m
        if kind == 1:
            return None, (k1, k2)
        if kind == 3:
            return None, None
        if row is None:
            return 404, None
        merged = merge_patch(row, cols)
        if merged is None or merged[0] < 0 or self.violates(db, key, *merged):
            return 409, None
        return None, merged

    def stored(self, db, key):
        row = self.live(db, key)
        return None if row is None else (row.k1, row.k2)

    def apply_mutation(self, db, kind, key, values, blob):
        if kind == 3:
            self.apply_delete(db, key)
        else:
            self.apply_upsert(db, key, *values, blob)

    def op_mutate(self, cl):
        m = self.mutate_args(cl.db)
        kind, key, _, _, blob, cols = m
        err, values = self.static_error(cl.db, m), None
        if err is None:
            if kind != 3:
                self.reap(cl.db, key)  # an expired row is deleted even if the write then fails
            err, values = self.resolve(cl.db, m, self.stored(cl.db, key))
        self.log(f"MUTATE db={cl.db} kind={kind} key={key} cols={cols} values={values} blob={len(blob)} -> {err}")
        got = code(cl.c.rpc(OP_MUTATE, self.mutation_pay(m)))
        assert got == err, f"MUTATE kind={kind} key={key} {m[2:4]} cols={cols}: got {got} want {err}"
        if err is None:
            self.apply_mutation(cl.db, kind, key, values, blob)
            self.stats["patch_ok"] += kind == 2

    def put_batch_error(self, db, rows):
        """A batch is judged on the rows it stores: a row a later row of the batch
        rewrites only needs a valid key. Keys and negative k1 are checked first, in
        order, then the CHECK rules."""
        rewritten = [any(r[0] == later[0] for later in rows[i + 1:]) for i, r in enumerate(rows)]
        for (key, k1, _), later in zip(rows, rewritten):
            if key in BAD_KEYS:
                return 400
            if k1 < 0 and not later:
                return 409
        for (key, k1, k2), later in zip(rows, rewritten):
            if not later and self.violates(db, key, k1, k2):
                return 409
        return None

    def op_put_batch(self, cl):
        rows = []
        for _ in range(self.rng.choice([1, 2, 5, 20])):
            k1 = -1 if self.rng.random() < 0.01 else self.k1()
            key = self.rng.choice(BAD_KEYS) if self.rng.random() < 0.01 else self.key()
            rows.append((key, k1, self.k2()))
        if self.rng.random() < 0.02:
            rows = []
        err = 3 if not rows else self.put_batch_error(cl.db, rows)
        self.log(f"PUT_BATCH db={cl.db} {rows[:6]}... -> {err}")
        got = code(cl.c.rpc(OP_PUT_BATCH, put_batch_pay(rows)))
        assert got == err, f"PUT_BATCH: got {got} want {err}"
        if err is None:
            for r in rows:
                self.apply_upsert(cl.db, *r)

    def op_tx_batch(self, cl):
        muts = [self.mutate_args(cl.db) for _ in range(self.rng.randrange(1, 6))]
        # A sub-frame has a u16 length (at most 70 bytes + blob, also once a PATCH is
        # re-encoded), and the frame is capped at 128 KiB
        room = 125_000
        for i, m in enumerate(muts):
            blob = m[4][:min(65535 - 70, max(room, 0))]
            room -= len(blob)
            muts[i] = (*m[:4], blob, m[5])
        err = next(filter(None, (self.static_error(cl.db, m) for m in muts)), None)
        planned = []
        if err is None:
            # Expired rows are reaped before any PATCH is resolved or frame applied
            for m in muts:
                if m[0] != 3:
                    self.reap(cl.db, m[1])
            batch_rows = {}
            for m in muts:
                key = m[1]
                row = batch_rows[key] if key in batch_rows else self.stored(cl.db, key)
                # Only a PATCH depends on the row
                err, batch_rows[key] = self.resolve(cl.db, m, row)
                if err is not None:
                    break
                planned.append((m[0], key, batch_rows[key], m[4]))
        self.log(f"TX_BATCH db={cl.db} {[(m[0], m[1], m[5], len(m[4])) for m in muts]} -> {err}")
        got = code(cl.c.rpc(OP_TX_BATCH, batch_pay([self.mutation_pay(m) for m in muts])))
        assert got == err, f"TX_BATCH: got {got} want {err}"
        if err is None:
            for m in muts:
                self.reap(cl.db, m[1])
            for p in planned:
                self.apply_mutation(cl.db, *p)

    def op_set_ttl(self, cl):
        key = self.rng.choice(BAD_KEYS) if self.rng.random() < 0.05 else self.key()
        if self.rows[cl.db] and self.rng.random() < 0.7:
            key = self.rng.choice(list(self.rows[cl.db]))
        kind = self.rng.choice(["long", "clear", "short", "short"])
        ttl = {"long": self.rng.choice(LONG_TTL), "clear": self.rng.choice([0, -1, I64_MIN]),
               "short": SHORT_TTL_MS}[kind]
        row = self.live(cl.db, key)
        err = 400 if key in BAD_KEYS else 404 if row is None else None
        self.log(f"SET_TTL db={cl.db} key={key} {kind} -> {err}")
        got = code(cl.c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, ttl)))
        assert got == err, f"SET_TTL key={key} ttl={ttl}: got {got} want {err}"
        if err is None:
            row.ttl = kind != "clear"
            if kind == "short":
                time.sleep(SHORT_TTL_MS / 1000 + 0.015)
                row.expired = True

    def op_fts(self, cl):
        word = self.rng.choice(WORDS)
        got = fts(cl.c, word.upper() if self.rng.random() < 0.3 else word)
        want = {k for k, r in self.visible(cl.db).items() if word.lower() in tokens(r.blob)}
        assert len(got) == len(set(got)), f"FTS duplicates: {got}"
        assert set(got) == want, f"FTS {word} db={cl.db}: got {sorted(got)} want {sorted(want)}"

    def op_eval(self, cl):
        after = self.rng.choice([None, None, -1, 0, self.key(), KEY_MAX, I64_MAX])
        got = eval_plan(cl.c, after)
        want = sorted((k, r.k1, r.k2) for k, r in self.visible(cl.db).items() if after is None or k > after)
        assert got == want, f"EVAL_PLAN after={after}: got {got} want {want}"

    def op_view(self, cl):
        names = [b"HotPostsSum", b"v0", b"v1", b"v" * 32]
        name = self.rng.choice(names)
        what = self.rng.choice(["define", "drop", "read", "read", "read", "list"])
        db = cl.db
        if what == "define":
            name = self.rng.choice([b"v0", b"v1", b"v" * 32, b"v" * 33, b""])
            col, op = self.rng.choice([0, 1, 2]), self.rng.randrange(7)
            val = self.rng.choice([-1, 0, 100, I64_MIN, I64_MAX, 16])
            r = cl.c.rpc(OP_DEFINE_VIEW, name_pay(name) + struct.pack(">BBq", col, op, val))
            err = None if 0 < len(name) <= 32 else 4
            if err is None and (db, name) not in self.views and len(self.views) >= 15:
                err = 4
            assert code(r) == err, (name, code(r), err)
            if err is None:
                self.views[(db, name)] = (col, op, val)
        elif what == "drop":
            r = cl.c.rpc(OP_DROP_VIEW, name_pay(name))
            err = None if (db, name) in self.views else 404
            assert code(r) == err, (name, code(r), err)
            self.views.pop((db, name), None)
        elif what == "list":
            op, pay = cl.c.rpc(OP_LIST_VIEWS)
            assert op == OP_VIEW_LIST
            pos, got = 2, []
            for _ in range(struct.unpack(">H", pay[:2])[0]):
                n = struct.unpack(">H", pay[pos + 10:pos + 12])[0]
                got.append(pay[pos + 12:pos + 12 + n])
                pos += 12 + n
            assert sorted(got) == sorted([b"HotPostsSum"] + [n for d, n in self.views if d == db]), got
        else:
            spec = self.views.get((db, name)) or ((2, 4, 100) if name == b"HotPostsSum" else None)
            r = cl.c.rpc(OP_READ_VIEW, name_pay(name))
            if spec is None:
                assert code(r) == 404, (name, code(r))
                return
            got = sorted(rows_reply(r, OP_VIEW_ROWS))
            col, op, val = spec
            want = sorted((k, w.k1, w.k2) for k, w in self.visible(db).items()
                          if match(column(k, (w.k1, w.k2), col), op, val))
            assert got == want, f"READ_VIEW {name} {spec}: got {got} want {want}"

    def op_constraint(self, cl):
        if cl.db != b"cons":
            return
        # Mild predicates, so most writes still succeed
        col, op, val = self.rng.choice([(1, 2, 99), (2, 2, I64_MIN), (0, 2, 16), (1, 4, 0), (2, 6, I64_MAX)])
        bad_kind = self.rng.random() < 0.2
        r = cl.c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 99 if bad_kind else 3, 0, col, op, val))
        err = 400 if bad_kind else 4 if len(self.cons) >= 32 else None
        assert code(r) == err, ("ADD_CONSTRAINT", code(r), err)
        if err is None:
            self.cons.append((cl.db, col, op, val))

    def op_use_db(self, cl):
        r = self.rng.random()
        if r < 0.1:
            name = self.rng.choice([b"nope", b"", b"d" * 33])
            assert code(cl.c.rpc(OP_USE_DB, name_pay(name))) == 404, name
            return
        if r < 0.3:
            name = self.rng.choice([b"", b"d" * 33])
            assert code(cl.c.rpc(OP_CREATE_DB, name_pay(name))) == 400
            return
        name = self.rng.choice([b"default", b"tenant", b"cons", b"n" * 32])
        if r < 0.6 or name not in self.dbs:
            op, pay = cl.c.rpc(OP_CREATE_DB, name_pay(name))
            assert op == OP_OK, code((op, pay))
            dbid = struct.unpack(">I", pay[8:12])[0]
            assert dbid == self.dbs.setdefault(name, len(self.dbs)), (name, dbid, self.dbs)
            self.rows.setdefault(name, {})
        use_db(cl.c, name)
        cl.db = name
        self.log(f"client {self.clients.index(cl)} USE {name}")

    def op_list_dbs(self, cl):
        op, pay = cl.c.rpc(OP_LIST_DBS)
        assert op == OP_OK
        pos, got = 2, {}
        for _ in range(struct.unpack(">H", pay[:2])[0]):
            dbid, n = struct.unpack(">IH", pay[pos:pos + 6])
            got[pay[pos + 6:pos + 6 + n]] = dbid
            pos += 6 + n
        assert got == self.dbs, (got, self.dbs)

    def op_catalog(self, cl):
        db = cl.db
        if self.rng.random() < 0.6:
            seq = self.rng.choice([0, 1, 2, 18, 19, 0xFFFFFFFF])
            cnt = self.rng.choice([1, 7, 0, 0xFFFFFFFF])
            op, pay = cl.c.rpc(OP_RESERVE_IDS, struct.pack(">II", seq, cnt))
            if seq >= 19 or cnt == 0:
                assert code((op, pay)) == 4, (seq, cnt, op, pay)
                return
            assert op == OP_RESERVED, code((op, pay))
            first, n = struct.unpack(">qI", pay)
            assert n == cnt and first == max(self.seqs[(db, seq)], 1), (first, self.seqs[(db, seq)])
            self.seqs[(db, seq)] = first + cnt
        else:
            name = self.rng.choice([b"users", b"orders"])
            attrs = self.rng.sample([b"a", b"b", b"c", b"d"], self.rng.randrange(1, 4))
            op, pay = cl.c.rpc(OP_REGISTER_RELATION, name_pay(name) + struct.pack(">H", len(attrs))
                               + b"".join(map(name_pay, attrs)))
            assert op == OP_RELATION_DESC, code((op, pay))
            known = self.rels.setdefault((db, name), [])
            known += [a for a in attrs if a not in known]
            ids = list(struct.unpack(f">{len(attrs)}H", pay[10:]))
            assert ids == [known.index(a) + 1 for a in attrs], (ids, known, attrs)
        for (d, name), known in self.rels.items():
            if d == db:
                op, pay = cl.c.rpc(OP_DESCRIBE_RELATION, name_pay(name))
                assert op == OP_RELATION_DESC
                pos, got = 10, []
                for _ in range(struct.unpack(">H", pay[8:10])[0]):
                    n = struct.unpack(">H", pay[pos + 2:pos + 4])[0]
                    got.append(pay[pos + 4:pos + 4 + n])
                    pos += 4 + n
                assert got == known, (name, got, known)

    # -- transactions
    def active(self):
        return [t for t in self.txs if t.state == "active"]

    def forget_finished(self):
        """Drops committed TXs no active TX overlaps (they can't matter any more)."""
        low = min((t.snapshot for t in self.active()), default=self.commit_seq)
        dead = [t for t in self.txs if t.state != "active"
                and (t.state == "aborted" or t.commit_seq <= low)]
        for t in dead[:-3]:  # keep a few to probe operations on finished TXs
            self.txs.remove(t)

    def tx_begin(self, cl):
        op, pay = cl.c.rpc(OP_TX_BEGIN)
        if op == OP_ERR:  # all 64 slots pinned by an older snapshot
            assert code((op, pay)) == 503 and self.active(), code((op, pay))
            self.stats["tx_begin_503"] += 1
            return
        assert op == OP_TX_ID
        tid = struct.unpack(">q", pay)[0]
        self.txs = [t for t in self.txs if t.tid != tid]
        self.txs.append(Tx(tid, cl, self.commit_seq))
        self.log(f"TX_BEGIN {tid} client {self.clients.index(cl)}")

    def op_tx(self, cl):
        mine = [t for t in self.txs if t.owner is cl]
        act = [t for t in mine if t.state == "active"]
        if len(self.active()) < 4 and (not act or self.rng.random() < 0.2):
            self.tx_begin(cl)
            return
        r = self.rng.random()
        if r < 0.03 and mine:
            done = [t for t in mine if t.state != "active"]
            if done:  # finished TXs never work again
                t = self.rng.choice(done)
                for op, pay in [(OP_TX_READ, struct.pack(">qq", t.tid, 1)),
                                (OP_TX_WRITE, struct.pack(">qqqq", t.tid, 1, 1, 1)),
                                (OP_TX_COMMIT, struct.pack(">q", t.tid))]:
                    got = code(cl.c.rpc(op, pay))
                    assert got in (403, 409), f"op {op:#x} on finished TX: {got}"
            return
        others = [t for t in self.active() if t.owner is not cl]
        if r < 0.06 and others:
            t = self.rng.choice(others)
            got = code(cl.c.rpc(OP_TX_COMMIT, struct.pack(">q", t.tid)))
            assert got == 403, f"another connection's TX: {got}"
            return
        if not act:
            return
        t = self.rng.choice(act)
        r = self.rng.random()
        if r < 0.35:
            self.tx_read(cl, t)
        elif r < 0.7:
            self.tx_write(cl, t)
        elif r < 0.92:
            self.tx_commit(cl, t)
        else:
            self.log(f"TX_ABORT {t.tid}")
            assert code(cl.c.rpc(OP_TX_ABORT, struct.pack(">q", t.tid))) is None
            t.state = "aborted"
        self.forget_finished()

    def tx_key(self):
        return self.rng.choice(self.keys[:7] if self.rng.random() < 0.6 else self.keys)

    def tx_read(self, cl, t):
        key = self.tx_key()
        k = (cl.db, key)
        r = cl.c.rpc(OP_TX_READ, struct.pack(">qq", t.tid, key))
        self.log(f"TX_READ {t.tid} {k} -> {r[0]:#x} {code(r)}")
        t.reads.add(k)
        if k in t.writes:
            want = t.writes[k]
        elif self.key_commit.get(k, 0) > t.snapshot:
            assert code(r) == 409, f"TX_READ of a key committed after the snapshot: {r}"
            return
        else:
            self.reap(cl.db, key)
            want = self.stored(cl.db, key)
            image = (want is not None, self.changes[k])
            if t.images.setdefault(k, image) != image:
                assert code(r) == 409, f"re-read of a changed row {k}: {r}"
                self.stats["reread_409"] += 1
                return
        if want is None:
            assert code(r) == 404, (k, r)
        else:
            assert r[0] == OP_ROW_DATA, (k, code(r), want)
            raw, k1, k2, blen = struct.unpack(">qqqH", r[1])
            assert (raw, k1, k2, blen) == (key, *want, 0), f"TX_READ {k}: {(k1, k2)} want {want}"

    def tx_write(self, cl, t):
        key, k1, k2 = self.tx_key(), self.k1(), self.k2()
        k = (cl.db, key)
        if self.rng.random() < 0.03:
            k1 = -1
        got = code(cl.c.rpc(OP_TX_WRITE, struct.pack(">qqqq", t.tid, key, k1, k2)))
        err = self.check_row(cl.db, key, k1, k2)
        if err is None and (any(k in o.writes for o in self.active() if o is not t)
                            or self.key_commit.get(k, 0) > t.snapshot):
            err = 409
        self.log(f"TX_WRITE {t.tid} {k} ({k1},{k2}) -> {got} want {err}")
        if got == 503 and err is None:  # version table full, pinned by an older snapshot
            self.stats["tx_write_503"] += 1
            return
        assert got == err, f"TX_WRITE {k}: got {got} want {err}"
        if err is None:
            t.writes[k] = (k1, k2)

    def tx_commit(self, cl, t):
        for db, key in t.writes:
            self.reap(db, key)
        stale = []
        for (db, key), image in t.images.items():
            if (self.live(db, key) is not None, self.changes[db, key]) != image:
                stale.append((db, key))
        overlap = any(
            set(t.writes) & (o.reads | set(o.writes)) or t.reads & set(o.writes)
            for o in self.txs
            if o is not t and (o.state == "active" or (o.state == "committed" and o.commit_seq > t.snapshot)))
        got = code(cl.c.rpc(OP_TX_COMMIT, struct.pack(">q", t.tid)))
        self.log(f"TX_COMMIT {t.tid} writes={list(t.writes)} stale={stale} overlap={overlap} -> {got}")
        if stale:
            assert got == 409, f"commit over changed reads {stale}: {got}"
            self.stats["commit_409_stale"] += 1
        elif not overlap:
            assert got is None, f"TX without any concurrent overlap was refused: {got}"
        else:
            assert got in (None, 409), got
        if got is None:
            self.stats["commit_ok"] += 1
            t.state = "committed"
            self.commit_seq += 1
            t.commit_seq = self.commit_seq
            for (db, key), (k1, k2) in t.writes.items():
                self.key_commit[(db, key)] = self.commit_seq
                self.apply_upsert(db, key, k1, k2)
        else:
            self.stats["commit_409"] += 1
            t.state = "aborted"

    def op_reconnect(self, cl):
        cl.c.close()
        for t in self.active():
            if t.owner is cl:
                t.state = "aborted"
        self.txs = [t for t in self.txs if t.owner is not cl]
        time.sleep(0.05)  # the server aborts them when it notices the close
        cl.c = self.srv.conn()
        cl.db = b"default"

    # -- subscribers, checkpoints, restarts
    def sub_addr(self):
        return self.srv.sock if self.srv.mode == "unix" else self.srv.port

    def subscribe(self):
        for db in (b"default", b"tenant"):
            if db not in self.dbs:
                continue
            for key, row in list(self.rows[db].items()):
                if row.expired:
                    use_db(self.clients[0].c, db)
                    got = get(self.clients[0].c, key)
                    assert got is None, (key, got)
                    del self.rows[db][key]
            use_db(self.clients[0].c, self.clients[0].db)
            snap = {k: (r.k1, r.k2) for k, r in self.rows[db].items()}
            self.subs[db] = Subscriber(self.sub_addr(), db, snap)

    def check_subs(self):
        for db, sub in self.subs.items():
            # Deltas describe stored rows: an expired row leaves when it is reaped
            sub.expect({k: (r.k1, r.k2) for k, r in self.rows[db].items()})

    def close_subs(self):
        for sub in self.subs.values():
            self.stats["deltas"] += sub.count
            sub.close()
        self.subs = {}

    def verify_all(self):
        cl = Client(self.srv)
        for db in self.dbs:
            use_db(cl.c, db)
            cl.db = db
            want = sorted((k, r.k1, r.k2) for k, r in self.visible(db).items())
            got = eval_plan(cl.c)
            assert got == want, f"{db}: EVAL_PLAN got {got}\nwant {want}"
            for word in WORDS:
                hits = set(fts(cl.c, word))
                exp = {k for k, r in self.visible(db).items() if word.lower() in tokens(r.blob)}
                assert hits == exp, f"{db} FTS {word}: got {sorted(hits)} want {sorted(exp)}"
            for key in self.keys:
                self.check_get(cl, key)
        op, pay = cl.c.rpc(OP_VERIFY)
        assert op != OP_ERR and struct.unpack(">I", pay[4:8])[0] == 0, ("VERIFY", pay)
        cl.c.close()

    def restart(self, graceful):
        self.log("graceful restart" if graceful else "SIGKILL restart")
        self.check_subs()
        self.verify_all()
        self.close_subs()
        # Leave a TX open with an uncommitted write: it must vanish
        c = self.clients[0]
        op, pay = c.c.rpc(OP_TX_BEGIN)
        if op == OP_TX_ID:
            c.c.rpc(OP_TX_WRITE, pay + struct.pack(">qqq", self.keys[1], 777777, 7))
        old_tid = pay if op == OP_TX_ID else None
        if graceful:
            self.srv.shutdown()
        else:
            self.srv.kill()
        for cl in self.clients:
            cl.c.close()
        self.srv.start()
        self.clients = [Client(self.srv) for _ in range(4)]
        if old_tid:
            assert code(self.clients[0].c.rpc(OP_TX_COMMIT, old_tid)) == 403
        # Views and transactions live in memory only; constraint rules persist (README)
        self.views, self.txs = {}, []
        self.commit_seq, self.key_commit = 0, {}
        self.verify_all()
        self.subscribe()
        self.stats["restart_graceful" if graceful else "restart_kill"] += 1

    def run(self):
        ops = [(self.op_get, 12), (self.op_mutate, 18), (self.op_put_batch, 4), (self.op_tx_batch, 5),
               (self.op_set_ttl, 5), (self.op_fts, 4), (self.op_eval, 3), (self.op_view, 5),
               (self.op_constraint, 1), (self.op_use_db, 4), (self.op_list_dbs, 0.5), (self.op_catalog, 2),
               (self.op_tx, 32), (self.op_reconnect, 0.3)]
        funcs, weights = [o[0] for o in ops], [o[1] for o in ops]
        for name in (b"tenant", b"cons"):
            assert self.clients[0].c.rpc(OP_CREATE_DB, name_pay(name))[0] == OP_OK
            self.dbs[name] = len(self.dbs)
            self.rows[name] = {}
        self.subscribe()
        every = max(self.n_ops // 5, 1)
        restarts = [True, False, True, False]
        try:
            while self.step < self.n_ops:
                self.step += 1
                cl = self.rng.choice(self.clients)
                self.rng.choices(funcs, weights)[0](cl)
                if self.step % 97 == 0:
                    self.check_subs()
                if self.step % 131 == 0:
                    assert self.clients[0].c.rpc(OP_CHECKPOINT)[0] == OP_OK
                    self.stats["checkpoint"] += 1
                if self.step % every == 0 and self.step < self.n_ops and restarts:
                    # Sometimes restart right after a checkpoint, sometimes with WAL to replay
                    if self.rng.random() < 0.5:
                        assert self.clients[0].c.rpc(OP_CHECKPOINT)[0] == OP_OK
                    self.restart(restarts.pop(0))
            self.check_subs()
            self.verify_all()
            self.close_subs()
        except BaseException:
            print("\nlast operations:\n  " + "\n  ".join(self.trace), file=sys.stderr)
            print(f"failed at step {self.step}", file=sys.stderr)
            raise
        return self.stats


def short(v):
    if v and v[0] != "err" and len(v[2]) > 40:
        return (v[0], v[1], v[2][:40] + b"...(%d)" % len(v[2]))
    return v


# ---------------------------------------------------------------- linearizability

def apply_write(state, w):
    """w = None (delete) or (k1, k2, blob); an empty blob keeps the current one."""
    if w is None:
        return None
    k1, k2, blob = w
    return k1, k2, blob or (state[2] if state else b"")


def linearizable(history):
    """Wing & Gong search for one key. history: (invoke, response, kind, arg)."""
    history = sorted(history, key=lambda h: h[0])
    n = len(history)
    full = (1 << n) - 1
    seen = set()
    stack = [(0, None)]
    while stack:
        done, state = stack.pop()
        if done == full:
            return True
        min_ret = float("inf")
        candidates = []
        for i in range(n):
            if done >> i & 1:
                continue
            inv, ret, kind, arg = history[i]
            if inv > min_ret:
                break
            min_ret = min(min_ret, ret)
            candidates.append(i)
        for i in candidates:
            inv, ret, kind, arg = history[i]
            if inv > min_ret:
                continue
            if kind == "write":
                new = apply_write(state, arg)
            elif kind == "read":  # exact row and blob
                if state != arg:
                    continue
                new = state
            elif kind == "txread":  # row without blob
                if (None if state is None else state[:2]) != arg:
                    continue
                new = state
            else:  # "cas": a committed TX that had read arg[0] and wrote arg[1]
                expected, w = arg
                if (None if state is None else state[:2]) != expected:
                    continue
                new = apply_write(state, w)
            node = (done | 1 << i, new)
            if node not in seen:
                seen.add(node)
                stack.append(node)
    return False


def linear_phase(srv, seed, with_blobs, n_clients=6, ops_each=220):
    dbs = [b"default", b"lin"]
    c = srv.conn()
    assert c.rpc(OP_CREATE_DB, name_pay(b"lin"))[0] == OP_OK
    # Fresh keys each round so every history starts from "absent". Two of them
    # share a shard; one is the largest valid key.
    base = 1600 if with_blobs else 3200
    keys = [base + 1, base + 17, base + 2, base + 3, KEY_MAX - (0 if with_blobs else 5)]
    histories = {(d, k): [] for d in dbs for k in keys}
    lock = threading.Lock()
    errors = []
    stats = Counter()
    sub_addr = srv.sock if srv.mode != "tcp" else srv.port
    subs = {}
    for d in dbs:
        use_db(c, d)
        subs[d] = Subscriber(sub_addr, d, {k: (a, b) for k, a, b in eval_plan(c)})

    def client(tid):
        rng = random.Random(f"{seed}/linear/{with_blobs}/{tid}")
        db = dbs[0] if tid < n_clients - 2 else dbs[1]
        conn = srv.conn()
        use_db(conn, db)
        counter = 0

        def value():
            nonlocal counter
            counter += 1
            k1 = tid * 1_000_000 + counter
            blob = b""
            if with_blobs and rng.random() < 0.4:
                blob = b"blob-%d " % k1 * rng.choice([1, 3, 500])
            return k1, rng.choice([-1, k1, I64_MIN, I64_MAX]), blob

        def record(key, inv, ret, kind, arg):
            with lock:
                histories[(db, key)].append((inv, ret, kind, arg))

        try:
            for _ in range(ops_each):
                r = rng.random()
                key = rng.choice(keys)
                if r < 0.38:
                    inv = time.monotonic()
                    got = get(conn, key)
                    assert got is None or got[0] != "err", got
                    record(key, inv, time.monotonic(), "read", got)
                elif r < 0.58:
                    w = None if rng.random() < 0.2 else value()
                    pay = mutate_pay(key, kind=3) if w is None else mutate_pay(key, *w)
                    inv = time.monotonic()
                    assert code(conn.rpc(OP_MUTATE, pay)) is None
                    record(key, inv, time.monotonic(), "write", w)
                elif r < 0.68:
                    ks = rng.sample(keys, rng.randrange(2, 4))
                    if rng.random() < 0.5:
                        ws = [value()[:2] + (b"",) for _ in ks]
                        pay = put_batch_pay([(k, w[0], w[1]) for k, w in zip(ks, ws)])
                        op = OP_PUT_BATCH
                    else:
                        ws = [None if rng.random() < 0.2 else value() for _ in ks]
                        pay = batch_pay([mutate_pay(k, kind=3) if w is None else mutate_pay(k, *w)
                                         for k, w in zip(ks, ws)])
                        op = OP_TX_BATCH
                    inv = time.monotonic()
                    assert code(conn.rpc(op, pay)) is None
                    ret = time.monotonic()
                    for k, w in zip(ks, ws):
                        record(k, inv, ret, "write", w)
                elif r < 0.70:
                    assert code(conn.rpc(OP_CHECKPOINT)) is None
                else:
                    # read-modify-write transaction over one or two keys
                    rr = conn.rpc(OP_TX_BEGIN)
                    if rr[0] != OP_TX_ID:
                        assert code(rr) == 503, code(rr)
                        with lock:
                            stats["begin_503"] += 1
                        continue
                    tx = rr[1]
                    ks = rng.sample(keys, rng.choice([1, 2]))
                    images, writes, alive = {}, {}, True
                    for k in ks:
                        inv = time.monotonic()
                        rr = conn.rpc(OP_TX_READ, tx + struct.pack(">q", k))
                        ret = time.monotonic()
                        if rr[0] == OP_ROW_DATA:
                            images[k] = struct.unpack(">qqqH", rr[1])[1:3]
                        elif code(rr) == 404:
                            images[k] = None
                        else:
                            assert code(rr) == 409, code(rr)
                            alive = False
                            break
                        record(k, inv, ret, "txread", images[k])
                    for k in ks:
                        if not alive:
                            break
                        w = value()[:2] + (b"",)
                        e = code(conn.rpc(OP_TX_WRITE, tx + struct.pack(">qqq", k, w[0], w[1])))
                        assert e in (None, 409, 503), e
                        alive = e is None
                        writes[k] = w
                    if not alive:
                        conn.rpc(OP_TX_ABORT, tx)
                        with lock:
                            stats["tx_conflict"] += 1
                        continue
                    inv = time.monotonic()
                    e = code(conn.rpc(OP_TX_COMMIT, tx))
                    ret = time.monotonic()
                    assert e in (None, 409), f"TX_COMMIT: {e}"
                    if e is None:
                        with lock:
                            stats["tx_ok"] += 1
                        for k, w in writes.items():
                            record(k, inv, ret, "cas", (images[k], w))
                    else:
                        with lock:
                            stats["tx_conflict"] += 1
            conn.close()
        except BaseException as exc:
            errors.append((tid, repr(exc)))

    threads = [threading.Thread(target=client, args=(t,)) for t in range(n_clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
        assert not t.is_alive(), "client thread hung"
    srv.check_alive()
    assert not errors, errors

    # Final state: one last read of every key joins its history, and the delta
    # stream must have rebuilt exactly the rows the server holds
    for d in dbs:
        use_db(c, d)
        for k in keys:
            inv = time.monotonic()
            got = get(c, k)
            histories[(d, k)].append((inv, time.monotonic(), "read", got))
        subs[d].expect({k: (a, b) for k, a, b in eval_plan(c)})
        stats["deltas"] += subs[d].count
        subs[d].close()
    c.close()
    for (d, k), h in histories.items():
        stats["history_ops"] += len(h)
        if not linearizable(h):
            dump = os.path.join(tempfile.gettempdir(), f"strata-history-{seed}-{d.decode()}-{k}.txt")
            with open(dump, "w") as f:
                for rec in sorted(h, key=lambda x: x[0]):
                    f.write(repr(rec)[:300] + "\n")
            raise AssertionError(f"history of db={d} key={k} is not linearizable; dumped to {dump}")
    return stats


# ---------------------------------------------------------------- SIGKILL under load

def crash_phase(srv, seed, rounds=4, n_writers=4):
    rng = random.Random(f"{seed}/crash")
    stats = Counter()
    keysets = [[10_000 + w * 100 + i for i in (0, 1, 2, 3, 16, 17)] for w in range(n_writers)]
    acked = [{} for _ in range(n_writers)]  # key -> (k1, k2, blob)

    for rnd in range(rounds):
        inflight = [None] * n_writers
        errors = []
        stop = threading.Event()
        lock = threading.Lock()

        def writer(w):
            r = random.Random(f"{seed}/crash/{rnd}/{w}")
            counter = rnd * 1_000_000
            try:
                conn = srv.conn()
                while not stop.is_set():
                    counter += 1
                    ks = r.sample(keysets[w], r.randrange(1, 5))
                    kind = r.choice(["mutate", "put", "txbatch", "tx"])
                    if kind == "mutate":
                        ks = ks[:1]
                    after = dict(acked[w])
                    frames, rows = [], []
                    for k in ks:
                        blob = b""
                        if kind in ("mutate", "txbatch") and r.random() < 0.4:
                            blob = b"word%d " % counter * r.choice([1, 40, 3000])
                        if kind in ("mutate", "txbatch") and r.random() < 0.2:
                            frames.append(mutate_pay(k, kind=3))
                            after.pop(k, None)
                        else:
                            new = (counter, r.choice([-1, counter]), blob)
                            frames.append(mutate_pay(k, *new))
                            rows.append((k, new[0], new[1]))
                            after[k] = apply_write(after.get(k), new)
                    if kind == "tx":
                        op, tx = conn.rpc(OP_TX_BEGIN)
                        if op != OP_TX_ID:
                            continue
                        for k, a, b in rows:
                            assert code(conn.rpc(OP_TX_WRITE, tx + struct.pack(">qqq", k, a, b))) is None
                        req = (OP_TX_COMMIT, tx)
                    elif kind == "put":
                        req = (OP_PUT_BATCH, put_batch_pay(rows))
                    elif kind == "txbatch":
                        req = (OP_TX_BATCH, batch_pay(frames))
                    else:
                        req = (OP_MUTATE, frames[0])
                    inflight[w] = (kind, after)
                    e = code(conn.rpc(*req))
                    assert e is None, f"{kind}: {e}"
                    acked[w] = after
                    inflight[w] = None
                    with lock:
                        stats[kind] += 1
            except (ConnectionError, OSError) as exc:
                if not stop.is_set():
                    with lock:
                        errors.append((w, repr(exc)))
            except BaseException as exc:
                with lock:
                    errors.append((w, repr(exc)))

        def checkpointer():
            try:
                conn = srv.conn()
                while not stop.wait(0.07):
                    assert code(conn.rpc(OP_CHECKPOINT)) is None
                    with lock:
                        stats["checkpoint"] += 1
            except (ConnectionError, OSError) as exc:
                if not stop.is_set():
                    with lock:
                        errors.append(("checkpointer", repr(exc)))
            except BaseException as exc:
                with lock:
                    errors.append(("checkpointer", repr(exc)))

        threads = [threading.Thread(target=writer, args=(w,)) for w in range(n_writers)]
        if rnd % 2:
            threads.append(threading.Thread(target=checkpointer))
        for t in threads:
            t.start()
        time.sleep(rng.uniform(0.2, 0.9))
        srv.check_alive()
        stop.set()
        srv.kill()
        for t in threads:
            t.join(timeout=60)
            assert not t.is_alive()
        assert not errors, errors
        srv.start()

        c = srv.conn()
        for w in range(n_writers):
            seen = {}
            for k in keysets[w]:
                got = get(c, k)
                if got is not None:
                    seen[k] = got
            if inflight[w] is not None and seen == inflight[w][1]:
                stats["inflight_" + "applied"] += seen != acked[w]
                acked[w] = seen
            else:
                assert seen == acked[w], (
                    f"round {rnd} writer {w}: after SIGKILL the keys are neither the acked state nor the "
                    f"acked state plus the in-flight {inflight[w] and inflight[w][0]}:\n"
                    f" seen={ {k: short(v) for k, v in seen.items()} }\n"
                    f" acked={ {k: short(v) for k, v in acked[w].items()} }\n"
                    f" inflight={inflight[w] and {k: short(v) for k, v in inflight[w][1].items()} }")
        # The index, FTS and the WAL agree after recovery
        want = sorted((k, v[0], v[1]) for a in acked for k, v in a.items())
        assert [r for r in eval_plan(c) if 10_000 <= r[0] < 20_000] == want
        words = {t for a in acked for v in a.values() for t in tokens(v[2])}
        for word in sorted(words)[:20]:
            exp = {k for a in acked for k, v in a.items() if word in tokens(v[2])}
            assert set(fts(c, word)) == exp, (word, exp)
        op, pay = c.rpc(OP_VERIFY)
        assert struct.unpack(">I", pay[4:8])[0] == 0
        c.close()
        stats["kills"] += 1
    return stats


# ---------------------------------------------------------------- bulk

def bulk_phase(srv, seed):
    """One shard gets more rows than its initial table and WAL hold."""
    rng = random.Random(f"{seed}/bulk")
    c = srv.conn()
    assert c.rpc(OP_CREATE_DB, name_pay(b"bulk"))[0] == OP_OK
    use_db(c, b"bulk")
    want = {}
    for batch in range(16):
        start = rng.randrange(0, 1500) if batch % 4 == 3 else len(want)
        rows = [((start + i) * 16 + 5, rng.randrange(I64_MAX), rng.choice([-1, batch])) for i in range(2500)]
        assert code(c.rpc(OP_PUT_BATCH, put_batch_pay(rows))) is None
        want.update((k, (a, b)) for k, a, b in rows)
        k = rng.choice(list(want))
        assert code(c.rpc(OP_MUTATE, mutate_pay(k, kind=3))) is None
        del want[k]
    over = [(i, 1, 1) for i in range(2501)]
    assert code(c.rpc(OP_PUT_BATCH, put_batch_pay(over))) == 3

    def check():
        got, after = [], None
        while True:
            page, truncated = eval_plan_page(c, after)
            got += page
            assert len(page) <= 4096 and truncated == (len(got) < len(want)), (len(page), truncated)
            if not truncated:
                break
            after = page[-1][0]
        assert got == sorted((k, a, b) for k, (a, b) in want.items()), (len(got), len(want))
        for k in rng.sample(list(want), 200):
            assert get(c, k) == (*want[k], b"")

    check()
    srv.kill()
    srv.start()
    c = srv.conn()
    use_db(c, b"bulk")
    check()
    c.close()
    return Counter(rows=len(want))


def large_batch_subscriber(srv):
    """A PUT_BATCH far larger than a socket buffer reaches a subscriber that keeps
    reading, although its deltas are only sent once the whole batch is durable."""
    c = srv.conn()
    assert c.rpc(OP_CREATE_DB, name_pay(b"bigsub"))[0] == OP_OK
    use_db(c, b"bigsub")
    sub = Subscriber(srv.sock, b"bigsub")
    rows = [(i, 1, 2) for i in range(2000)]
    assert code(c.rpc(OP_PUT_BATCH, put_batch_pay(rows))) is None
    sub.expect({i: (1, 2) for i in range(2000)}, timeout=5)
    sub.close()
    c.close()


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, action="append")
    ap.add_argument("--mode", choices=["tcp", "uring", "unix"], action="append")
    ap.add_argument("--phase", choices=["seq", "linear", "crash", "bulk"], action="append")
    ap.add_argument("--ops", type=int, default=3000, help="operations in the seq phase")
    ap.add_argument("--port", type=int, default=17850)
    ap.add_argument("--keep", action="store_true", help="keep data directories")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    seeds = args.seed or [1, 2]
    modes = args.mode or ["tcp", "uring", "unix"]
    modes = [m for m in modes if m != "uring" or uring_available()]
    phases = args.phase or ["seq", "linear", "crash", "bulk"]
    port = args.port
    for seed in seeds:
        for mode in modes:
            for phase in phases:
                if phase == "bulk" and (mode != "tcp" or seed != seeds[0]):
                    continue
                td = tempfile.mkdtemp(prefix=f"strata-model-{phase}-")
                replay = f"--seed {seed} --mode {mode} --phase {phase} --ops {args.ops}"
                t0 = time.time()
                srv = None
                try:
                    srv = Server(mode, port, td)
                    if phase == "seq":
                        stats = Seq(srv, random.Random(f"{seed}/seq"), args.ops).run()
                    elif phase == "linear":
                        # without blobs GET is lock-free; with them it takes the shard lock
                        stats = linear_phase(srv, seed, False)
                        stats += linear_phase(srv, seed, True)
                        if seed == seeds[0]:
                            large_batch_subscriber(srv)
                    elif phase == "crash":
                        stats = crash_phase(srv, seed)
                    else:
                        stats = bulk_phase(srv, seed)
                    srv.check_alive()
                    srv.shutdown()
                except BaseException:
                    print(f"\nFAILED  seed={seed}  replay: python3 scripts/model_test.py {replay}\n"
                          f"data and server log kept in {td}", file=sys.stderr)
                    raise
                finally:
                    if srv is not None:
                        srv.kill()
                if not args.keep:
                    shutil.rmtree(td, ignore_errors=True)
                print(f"[PASS] seed={seed} mode={mode} phase={phase} {time.time() - t0:.1f}s "
                      + " ".join(f"{k}={v}" for k, v in sorted(stats.items())))
                port = args.port + (port - args.port + 1) % 20
    print("model test passed")


if __name__ == "__main__":
    main()
