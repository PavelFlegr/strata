#!/usr/bin/env python3
"""Seeded malformed and extreme wire input against a live standalone server.

For every opcode: truncations, wrong lengths and counts, negative and huge
integers, random and maximum-size payloads; bad headers; split and pipelined
frames; random byte mutations and garbage; authentication states and roles; the
metrics port and UDP. Asserts that the server keeps running and answering, that
every well-framed request gets exactly one reply (never 500), that broken framing
closes the connection, and that data the fuzzer had no right to touch is intact,
also after a restart.

Usage: protocol_fuzz_test.py [--seed N]... [--mode tcp|uring|unix|auth] [--rounds N]
                             [--valgrind] [--port BASE]
--valgrind runs the server under memcheck (slow; fails on any reported error).
"""
import argparse
import hashlib
import hmac
import os
import random
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model_test import *  # noqa: E402,F401,F403
import model_test as mt  # noqa: E402
from uring_support import uring_available

OP_ENCRYPTED, OP_RAFT_VOTE, OP_RAFT_APPEND, OP_RAFT_SNAPSHOT = 0x08, 0x30, 0x31, 0x32
MAX_FRAME = 131072
SECRET = b"fuzz-secret"
USERS = {"reader": b"r-pass", "writer": b"w-pass", "admin": b"a-pass"}
EXTREMES = [0, 1, -1, 2, 127, 128, 255, 256, 32767, 32768, 65535, 65536, (1 << 31) - 1, 1 << 31,
            (1 << 32) - 1, 1 << 32, (1 << 47), (1 << 48) - 1, 1 << 48, I64_MAX, I64_MIN]
# Every error code a standalone server may answer with for bad or unlucky input.
# 500 is absent on purpose: no input should make the server fail internally.
OK_CODES = {3, 4, 5, 400, 401, 403, 404, 409, 410, 413, 416, 501, 503, 507}


# ---------------------------------------------------------------- request templates

def i(fmt, v):
    """A field of struct format fmt; extreme values wrap to its width."""
    bits = struct.calcsize(">" + fmt) * 8
    return struct.pack(">" + fmt.upper(), v & ((1 << bits) - 1))


def template(op, rng, tid):
    """(fields, required): fields is a list of (kind, bytes) where kind is "int",
    "len" (a length or count that must not exceed the data) or "raw"; a payload
    shorter than `required` bytes must be refused."""
    name = rng.choice([b"a", b"HotPostsSum", b"tbl", b"n" * 32])
    key = rng.choice([0, 1, 7, 1 << 20, KEY_MAX])
    Q = lambda v: ("int", i("q", v))
    I = lambda v: ("int", i("i", v))
    H = lambda v: ("int", i("h", v))
    B = lambda v: ("int", i("b", v))
    L = lambda fmt, v: ("len", i(fmt, v))
    R = lambda b: ("raw", b)
    named = [L("h", len(name)), R(name)]

    def mutate():
        blob = b"fuzz blob %d" % rng.randrange(100)
        return [B(rng.choice([1, 2])), I(0), Q(key), L("h", 2), H(1), B(0), Q(5), H(2), B(0), Q(-1),
                L("h", len(blob)), R(blob)]

    def size(fields):
        return sum(len(f[1]) for f in fields)

    if op == OP_AUTH:
        # Without a secret every AUTH succeeds; with one an empty payload asks for a challenge
        return [R(rng.randbytes(32))], 0
    elif op == OP_USER_AUTH:
        f = named + [L("h", 3), R(b"pwd")]
    elif op in (OP_CREATE_DB, OP_USE_DB, OP_DESCRIBE_RELATION, OP_READ_VIEW, OP_DROP_VIEW, OP_FTS_SEARCH):
        f = named
    elif op == OP_DEFINE_VIEW:
        f = named + [B(1), B(3), Q(10)]
        return f, size(named)
    elif op == OP_MUTATE:
        f = mutate()
        return f, size(f[:10])  # the blob part is optional
    elif op == OP_GET:
        f = [I(0), Q(key)]
    elif op == OP_RESERVE_IDS:
        f = [I(rng.randrange(19)), I(3)]
    elif op == OP_REGISTER_RELATION:
        f = named + [L("h", 2), L("h", 1), R(b"x"), L("h", 2), R(b"yy")]
    elif op == OP_EVAL_PLAN:
        f = [B(2), R(b"\0" * 5), B(2), R(b"\0" * 3), B(2), Q(key)]
        return f, 0
    elif op == OP_TX_BATCH:
        f = [L("h", 2)]
        for _ in range(2):
            sub = mutate()
            f += [L("h", size(sub))] + sub
        # the second frame's blob is optional only if its own length shrinks too
    elif op == OP_TX_READ:
        f = [Q(tid), Q(key)]
    elif op == OP_TX_WRITE:
        f = [Q(tid), Q(key), Q(3), Q(4)]
    elif op in (OP_TX_COMMIT, OP_TX_ABORT):
        f = [Q(tid)]
    elif op == OP_ADD_CONSTRAINT:
        f = [B(3), I(0), B(2), I(4), Q(I64_MIN)]  # k2 >= MIN: accepts everything
    elif op == OP_SET_TTL:
        f = [I(0), Q(key), Q(10 ** 9)]
    elif op == OP_PUT_BATCH:
        f = [I(0), L("i", 3)] + [Q(v) for r in range(3) for v in (key + r if key < KEY_MAX - 3 else r, 1, -1)]
    elif op == OP_REPL_PULL:
        f = [Q(0), I(rng.randrange(16))]
    elif op in (OP_RAFT_VOTE, OP_RAFT_APPEND, OP_RAFT_SNAPSHOT):
        f = [Q(5), I(1), Q(0), Q(0), Q(0), I(0)]
        return f, size(f)  # standalone: always 501
    else:
        return [R(rng.randbytes(rng.choice([0, 0, 8])))], 0
    return f, size(f)


ALL_OPS = [o for name, o in vars(mt).items() if name.startswith("OP_") and o < 0x80 and o != OP_SHUTDOWN]
ALL_OPS += [OP_ENCRYPTED, OP_RAFT_VOTE, OP_RAFT_APPEND, OP_RAFT_SNAPSHOT]
ALL_OPS = sorted(set(ALL_OPS))


def join(fields):
    return b"".join(f[1] for f in fields)


def variants(op, rng, tid):
    """Yields (label, payload, must_fail)."""
    fields, required = template(op, rng, tid)
    good = join(fields)
    yield "valid", good, False
    cuts = range(len(good)) if len(good) <= 48 else sorted(rng.sample(range(len(good)), 40) + [0, len(good) - 1])
    for n in cuts:
        yield f"truncated to {n}", good[:n], n < required
    yield "trailing garbage", good + rng.randbytes(rng.choice([1, 7, 64])), False
    for idx, (kind, raw) in enumerate(fields):
        if kind == "raw":
            continue
        width = len(raw)
        values = EXTREMES
        if op == OP_SET_TTL and idx == 2:  # nothing that would expire mid-test
            values = [0, 1, -1, 1 << 31, I64_MAX, I64_MIN]
        for v in rng.sample(values, min(len(values), 9)):
            mutated = list(fields)
            mutated[idx] = (kind, i({1: "b", 2: "h", 4: "i", 8: "q"}[width], v))
            yield f"field {idx} = {v}", join(mutated), False
        if kind == "len":
            have = len(good) - len(join(fields[:idx + 1]))
            for v in (have + 1, (1 << (8 * width)) - 1, 1 << (8 * width - 1)):
                if v < (1 << (8 * width)) and v > have:
                    mutated = list(fields)
                    mutated[idx] = (kind, v.to_bytes(width, "big"))
                    yield f"length field {idx} = {v} past the end", join(mutated), required > 0
    for n in (1, 12, 100):
        yield f"random {n}", rng.randbytes(n), False
    if rng.random() < 0.25:
        yield "maximum frame, zeros", b"\0" * MAX_FRAME, False
        yield "maximum frame, ones", b"\xff" * MAX_FRAME, False
        yield "maximum frame, valid prefix", good + rng.randbytes(MAX_FRAME - len(good)), False


# ---------------------------------------------------------------- helpers

class Fuzz:
    def __init__(self, srv, seed, mode, rounds, slow):
        self.srv, self.seed, self.mode, self.rounds = srv, seed, mode, rounds
        self.rng = random.Random(f"{seed}/{mode}")
        self.timeout = 120 if slow else 15
        self.stats = Counter()
        self.last = "start"
        self.canary_db = b"canary-%016x" % self.rng.getrandbits(64)

    def conn(self, admin=True):
        c = Conn(self.srv.addr(), timeout=self.timeout)
        if admin and self.mode == "auth":
            login(c)
        return c

    def alive(self):
        """The server still runs and serves a new client."""
        self.srv.check_alive()
        try:
            c = Conn(self.srv.addr(), timeout=self.timeout)
            assert c.rpc(OP_PING)[0] == OP_OK
            c.close()
        except (OSError, AssertionError) as e:
            raise AssertionError(f"server stopped answering after: {self.last}: {e!r}")

    def reply_for(self, c, rid):
        while True:
            try:
                op, r, pay = c.read_frame()
            except socket.timeout:
                raise AssertionError(f"no reply (hang) for: {self.last}")
            except ConnectionError:
                raise AssertionError(f"connection closed instead of a reply for: {self.last}")
            if op != OP_DELTA:
                assert r == rid, f"reply id {r} != {rid} for: {self.last}"
                return op, pay

    def send_one(self, c, op, pay):
        c.rid += 1
        c.s.sendall(frame(op, c.rid, pay))
        rop, rpay = self.reply_for(c, c.rid)
        self.stats["frames"] += 1
        assert 0x80 <= rop <= 0x92, f"bad reply opcode {rop:#x} for: {self.last}"
        if rop == OP_ERR:
            e = struct.unpack(">I", rpay[:4])[0]
            assert e in OK_CODES, f"error {e} for: {self.last}"
        return rop, rpay

    def expect_closed(self, s, half_close):
        """Drains s until the server closes it; returns what arrived."""
        if half_close:
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        got = bytearray()
        s.settimeout(self.timeout)
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return bytes(got)
                got += chunk
        except socket.timeout:
            raise AssertionError(f"connection neither answered nor closed (hang) after: {self.last}")
        except ConnectionError:
            return bytes(got)

    # ------------------------------------------------------------ canary

    def seed_canary(self):
        c = self.conn()
        # Created up front: fuzzed CREATE_DBs can use up the 64 slots. Pipelines get
        # their own DB because fuzzed CHECK constraints pile up in the default one.
        assert c.rpc(OP_CREATE_DB, name_pay(b"pipes"))[0] == OP_OK
        assert c.rpc(OP_CREATE_DB, name_pay(self.canary_db))[0] == OP_OK
        use_db(c, self.canary_db)
        rng = random.Random(f"{self.seed}/canary")
        self.canary = {}
        for k in [0, 1, KEY_MAX, *rng.sample(range(2, 10 ** 6), 40)]:
            blob = rng.choice([b"", b"canaryword %d" % k, b"z" * 65535 if k < 2 else b"canaryword"])
            row = (rng.randrange(I64_MAX), rng.choice([-1, I64_MIN, k]), blob)
            assert code(c.rpc(OP_MUTATE, mutate_pay(k, *row))) is None
            self.canary[k] = row
        assert code(c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 1, 10 ** 9))) is None
        r = c.rpc(OP_REGISTER_RELATION, name_pay(b"keeper") + struct.pack(">H", 1) + name_pay(b"col"))
        assert r[0] == OP_RELATION_DESC
        self.canary_rel = r[1][:8]
        assert c.rpc(OP_RESERVE_IDS, struct.pack(">II", 0, 41))[0] == OP_RESERVED
        c.close()

    def check_canary(self):
        c = self.conn()
        use_db(c, self.canary_db)
        assert eval_plan(c) == sorted((k, v[0], v[1]) for k, v in self.canary.items()), \
            f"canary rows changed after: {self.last}"
        for k, row in self.canary.items():
            assert get(c, k) == row, f"canary key {k} changed after: {self.last}"
        hits = set(fts(c, b"canaryword"))
        assert hits == {k for k, v in self.canary.items() if v[2].startswith(b"canaryword")}, self.last
        r = c.rpc(OP_DESCRIBE_RELATION, name_pay(b"keeper"))
        assert r[0] == OP_RELATION_DESC and r[1][:8] == self.canary_rel, (r, self.last)
        op, pay = c.rpc(OP_VERIFY)
        assert struct.unpack(">I", pay[4:8])[0] == 0, "WAL verify reports corruption"
        c.close()

    def dump_all(self):
        """Every database's rows and blobs, to compare across a restart."""
        c = self.conn()
        op, pay = c.rpc(OP_LIST_DBS)
        pos, names = 2, []
        for _ in range(struct.unpack(">H", pay[:2])[0]):
            n = struct.unpack(">H", pay[pos + 4:pos + 6])[0]
            names.append(pay[pos + 6:pos + 6 + n])
            pos += 6 + n
        state = {}
        for name in names:
            use_db(c, name)
            rows = eval_plan(c)
            state[name] = [(r, get(c, r[0])) for r in rows]
        c.close()
        return state

    # ------------------------------------------------------------ cases

    def opcode_cases(self):
        ops = list(ALL_OPS) + self.rng.sample(range(0x30, 0x100), 12)
        self.rng.shuffle(ops)
        for op in ops:
            if op == OP_SHUTDOWN:
                continue
            c = self.conn()
            tid = 1
            if op in (OP_TX_READ, OP_TX_WRITE, OP_TX_COMMIT, OP_TX_ABORT):
                r = c.rpc(OP_TX_BEGIN)
                tid = struct.unpack(">q", r[1])[0] if r[0] == OP_TX_ID else 1
            for label, pay, must_fail in variants(op, self.rng, tid):
                self.last = f"op {op:#04x} {label} payload={pay[:80].hex()} ({len(pay)} bytes)"
                rop, _ = self.send_one(c, op, pay)
                if must_fail:
                    assert rop == OP_ERR, f"accepted ({rop:#x}): {self.last}"
                    self.stats["refused"] += 1
                # A fuzzed USE_DB, AUTH or USER_AUTH may have changed this connection
                if op == OP_USE_DB and rop == OP_OK:
                    use_db(c, b"default")
                if op in (OP_USER_AUTH, OP_AUTH) and self.mode == "auth":
                    c.close()
                    c = self.conn()
            c.close()
            self.alive()

    def rejected_batches_write_nothing(self):
        c = self.conn()
        keys = [900_000_000 + n for n in range(5)]
        good = [mutate_pay(k, 1, 1, b"must not appear") for k in keys[:4]]
        rows = [(k, 1, 1) for k in keys[:4]]
        cases = [
            (OP_PUT_BATCH, put_batch_pay(rows + [(-1, 1, 1)])),
            (OP_PUT_BATCH, put_batch_pay(rows + [(keys[4], -1, 1)])),
            (OP_PUT_BATCH, put_batch_pay(rows)[:-1]),
            (OP_PUT_BATCH, struct.pack(">II", 0, 5) + put_batch_pay(rows)[8:]),
            (OP_TX_BATCH, batch_pay(good + [mutate_pay(1 << 48, 1)])),
            (OP_TX_BATCH, batch_pay(good + [mutate_pay(keys[4], -1)])),
            (OP_TX_BATCH, batch_pay(good + [mutate_pay(keys[4], 1)[:20]])),
            (OP_TX_BATCH, batch_pay(good)[:-1]),
            (OP_TX_BATCH, struct.pack(">H", 5) + batch_pay(good)[2:]),
            (OP_TX_BATCH, batch_pay(good * 65)),
        ]
        for op, pay in cases:
            self.last = f"invalid batch op {op:#x} ({len(pay)} bytes)"
            assert self.send_one(c, op, pay)[0] == OP_ERR, self.last
            for k in keys:
                assert get(c, k) is None, f"rejected batch wrote key {k}: {self.last}"
        c.close()

    def header_cases(self):
        rng = self.rng
        ping = frame(OP_PING, 1)
        bad = {
            "bad magic": b"\x53\x55" + ping[2:],
            "bad version": ping[:2] + b"\x02" + ping[3:],
            "http request": b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            "zeros": b"\0" * 64,
        }
        for plen in (MAX_FRAME + 1, 1 << 20, (1 << 31) - 1, 1 << 31, (1 << 32) - 1, (1 << 32) - 12):
            bad[f"plen {plen}"] = struct.pack(">HBBII", 0x5354, 1, rng.choice([OP_PING, OP_MUTATE]), 1, plen)
        for label, data in bad.items():
            # The server must close on its own: the client keeps its side open
            for prefix in (b"", frame(OP_PING, 77)):
                self.last = f"{label}{' after a valid frame' if prefix else ''}"
                c = self.conn()
                c.s.sendall(prefix + data)
                got = self.expect_closed(c.s, half_close=False)
                want = 36 if prefix else 0
                assert len(got) == want, f"{len(got)} reply bytes, want {want}: {self.last}"
                c.close()
                self.stats["closed"] += 1
        # Connections that end in the middle of a header or payload
        whole = frame(OP_MUTATE, 5, mutate_pay(900_000_100, 1, 1, b"partial"))
        for n in [*range(1, 13), 13, len(whole) // 2, len(whole) - 1]:
            self.last = f"close after {n} bytes of a MUTATE"
            c = self.conn()
            c.s.sendall(whole[:n])
            got = self.expect_closed(c.s, half_close=True)
            assert got == b"", (self.last, got)
            c.close()
        c = self.conn()
        assert get(c, 900_000_100) is None, "a partial frame was executed"
        c.close()
        self.alive()

    def stalled_clients(self):
        """Many connections parked mid-frame must not block anyone else."""
        held = []
        self.last = "64 connections stalled mid-frame"
        for n in range(64):
            c = self.conn()
            whole = frame(OP_PING, 9) if n % 2 else frame(OP_MUTATE, 9, b"x" * MAX_FRAME)
            cut = self.rng.randrange(1, len(whole))
            c.s.sendall(whole[:cut])
            held.append((c, whole[cut:], n))
        self.alive()
        self.check_canary()
        for c, rest, n in held:
            if n % 4 == 1:  # complete some of them late
                c.s.sendall(rest)
                op, _ = self.reply_for(c, 9)
                assert op == OP_OK
            c.close()
        self.alive()

    def split_and_pipelined(self):
        """Correct pipelines cut at random places; every reply is checked."""
        rng = self.rng
        big = b"B" * 65535
        for rnd in range(self.rounds):
            reqs, want, model = [], [], {}
            base = 800_000_000 + rnd * 1000
            huge = rnd % 3 == 0  # replies far beyond the 256 KiB send buffer
            for n in range(rng.randrange(20, 200)):
                k = base + rng.randrange(8)
                r = rng.random()
                if r < 0.3:
                    blob = big if huge and rng.random() < 0.3 else b""
                    if rng.random() < 0.1:
                        blob = b"small"
                    row = (n, -1, blob or model.get(k, (0, 0, b""))[2])
                    reqs.append((OP_MUTATE, mutate_pay(k, n, -1, blob)))
                    model[k] = row
                    want.append(("ok",))
                elif r < 0.4:
                    reqs.append((OP_MUTATE, mutate_pay(k, kind=3)))
                    model.pop(k, None)
                    want.append(("ok",))
                elif r < 0.9:
                    reqs.append((OP_GET, struct.pack(">Iq", 0, k)))
                    want.append(("row", k, model.get(k)))
                else:
                    reqs.append((OP_PING, b""))
                    want.append(("ok",))
            data = b"".join(frame(op, n + 1, pay) for n, (op, pay) in enumerate(reqs))
            self.last = f"pipeline round {rnd}: {len(reqs)} frames, {len(data)} bytes"
            c = self.conn()
            use_db(c, b"pipes")

            errors = []

            def send(c=c, data=data, r=random.Random(f"{self.seed}/split/{rnd}")):
                try:
                    pos = 0
                    style = r.choice(["tiny", "mixed", "whole"])
                    while pos < len(data):
                        if style == "whole":
                            n = len(data)
                        elif style == "tiny" and pos < 2000:
                            n = r.randrange(1, 6)
                        else:
                            n = r.choice([r.randrange(1, 30), r.randrange(1, 5000), 70000])
                        c.s.sendall(data[pos:pos + n])
                        pos += n
                        if r.random() < 0.05:
                            time.sleep(0.001)
                except BaseException as exc:
                    errors.append(exc)

            t = threading.Thread(target=send)
            t.start()
            if rnd % 4 == 1:
                time.sleep(0.05)  # let replies back up before reading
            for n, w in enumerate(want):
                op, pay = self.reply_for(c, n + 1)
                if w[0] == "ok":
                    assert op == OP_OK, (n, op, pay[:4], self.last)
                elif w[2] is None:
                    assert code((op, pay)) == 404, (n, op, self.last)
                else:
                    assert op == OP_ROW_DATA, (n, op, pay[:4], w[1], self.last)
                    k, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
                    assert (k, (k1, k2, pay[26:])) == (w[1], w[2]), (n, self.last)
                self.stats["pipelined"] += 1
            t.join(timeout=self.timeout)
            assert not t.is_alive()
            assert not errors, errors
            for k in range(base, base + 8):  # keep the blob arena small
                assert code(c.rpc(OP_MUTATE, mutate_pay(k, kind=3))) is None
            c.close()
        self.alive()

    def random_stream(self, rng):
        """Valid frames, then damaged; never contains a well-framed SHUTDOWN."""
        frames = []
        for n in range(rng.randrange(1, 20)):
            op = rng.choice(ALL_OPS)
            pay = join(template(op, rng, rng.randrange(0, 8))[0])
            if rng.random() < 0.5 and pay:
                pay = bytearray(pay)
                for _ in range(rng.randrange(1, 5)):
                    pay[rng.randrange(len(pay))] = rng.choice([0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)])
            frames.append(frame(op, n, bytes(pay)))
        data = bytearray(b"".join(frames))
        damage = rng.choice(["none", "flip", "flip", "insert", "delete", "duplicate", "garbage"])
        if damage == "flip":
            for _ in range(rng.randrange(1, 6)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif damage == "insert":
            at = rng.randrange(len(data))
            data[at:at] = rng.randbytes(rng.randrange(1, 40))
        elif damage == "delete":
            at = rng.randrange(len(data))
            del data[at:at + rng.randrange(1, 40)]
        elif damage == "duplicate":
            at = rng.randrange(len(data))
            data[at:at] = data[at:at + rng.randrange(1, 200)]
        elif damage == "garbage":
            data = bytearray(rng.randbytes(rng.randrange(1, 4000)))
            if rng.random() < 0.7:
                data[:3] = b"ST\x01"
        pos = 0  # walk it as the server will and disarm any SHUTDOWN
        while pos + 12 <= len(data):
            magic, ver, op, _, plen = struct.unpack(">HBBII", data[pos:pos + 12])
            if magic != 0x5354 or ver != 1 or plen > MAX_FRAME:
                break
            if op == OP_SHUTDOWN:
                data[pos + 3] = OP_PING
            pos += 12 + plen
        return bytes(data)

    def damaged_streams(self, count, rng, stream_id):
        for n in range(count):
            data = self.random_stream(rng)
            self.last = f"damaged stream {stream_id}/{n}: {data[:120].hex()} ({len(data)} bytes)"
            c = self.conn()
            # Drain while sending so a reply backlog can't deadlock the two sides
            got = bytearray()
            c.s.setblocking(False)
            pos, deadline, half = 0, time.time() + self.timeout, False
            while True:
                assert time.time() < deadline, f"hang after: {self.last}"
                rd, wr, _ = select.select([c.s], [c.s] if pos < len(data) else [], [], 1)
                try:
                    if wr:
                        pos += c.s.send(data[pos:pos + rng.choice([1, 50, 4096, 1 << 20])])
                    if pos >= len(data) and not half:
                        c.s.shutdown(socket.SHUT_WR)
                        half = True
                    if rd:
                        chunk = c.s.recv(65536)
                        if not chunk:
                            break
                        got += chunk
                except BlockingIOError:
                    pass
                except OSError:
                    break  # the server closed first
            c.close()
            # Whatever came back is a sequence of whole frames (a reset may cut the last)
            at = 0
            while at + 12 <= len(got):
                magic, ver, op, _, plen = struct.unpack(">HBBII", got[at:at + 12])
                assert magic == 0x5354 and ver == 1 and op >= 0x80, f"garbled reply after: {self.last}"
                if op == OP_ERR and at + 16 <= len(got):
                    e = struct.unpack(">I", got[at + 12:at + 16])[0]
                    assert e in OK_CODES, f"error {e} after: {self.last}"
                at += 12 + plen
            self.stats["streams"] += 1
            if n % 25 == 0:
                self.alive()

    def concurrent(self):
        errors = []

        def worker(t):
            try:
                self.damaged_streams(self.rounds * 4, random.Random(f"{self.seed}/{self.mode}/c{t}"), t)
            except BaseException as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=600)
            assert not t.is_alive(), "fuzz thread hung"
        assert not errors, errors[0]
        self.alive()

    # ------------------------------------------------------------ authentication

    def auth_cases(self):
        rng = self.rng

        def err(c, op, pay=b""):
            self.last = f"auth: op {op:#x} {pay[:40].hex()}"
            return code(self.send_one(c, op, pay))

        # Not logged in: only PING, AUTH and USER_AUTH are reachable
        c = self.conn(admin=False)
        for op in [*ALL_OPS, OP_SHUTDOWN, 0x00, 0x7F, 0xFF]:
            if op in (OP_PING, OP_AUTH, OP_USER_AUTH):
                continue
            for _, pay, _ in list(variants(op, rng, 1))[:6]:
                assert err(c, op, pay) == 401, f"unauthenticated {op:#x} not refused"
                self.stats["unauth_refused"] += 1
        # Bad, replayed and challenge-less proofs
        assert err(c, OP_AUTH, bytes(32)) == 401
        for bad in (bytes(32), rng.randbytes(31), rng.randbytes(33), rng.randbytes(1)):
            r = self.send_one(c, OP_AUTH, b"")
            assert r[0] == OP_AUTH_CHALLENGE
            assert err(c, OP_AUTH, bad) == 401
        nonce = self.send_one(c, OP_AUTH, b"")[1]
        proof = hmac.new(SECRET, nonce, hashlib.sha256).digest()
        assert err(c, OP_AUTH, proof[:-1] + bytes([proof[-1] ^ 1])) == 401
        assert err(c, OP_AUTH, proof) == 401, "a nonce survived a failed attempt"
        other = self.conn(admin=False)
        nonce = self.send_one(c, OP_AUTH, b"")[1]
        proof = hmac.new(SECRET, nonce, hashlib.sha256).digest()
        assert err(other, OP_AUTH, proof) == 401, "a proof worked on another connection"
        assert err(c, OP_AUTH, proof) is None
        nonce = self.send_one(other, OP_AUTH, b"")[1]
        assert err(other, OP_AUTH, proof) == 401, "an old proof was replayed"
        for user, pw in [(b"reader", b"w-pass"), (b"nobody", b"x"), (b"", b""), (b"reader", b"")]:
            assert err(other, OP_USER_AUTH, name_pay(user) + name_pay(pw)) == 401, (user, pw)
        # A name over 32 bytes or a password over 1024 is refused as a bad payload, unhashed
        for user, pw in [(b"reader" * 20, b"r-pass"), (b"reader", b"r-pass" * 1000)]:
            assert err(other, OP_USER_AUTH, name_pay(user) + name_pay(pw)) == 3, (user, pw)
        assert err(other, OP_GET, struct.pack(">Iq", 0, 1)) == 401
        c.close()
        other.close()

        # Roles
        reader_ops = {OP_PING, OP_GET, OP_STATS, OP_VERIFY, OP_EVAL_PLAN, OP_EXPLAIN, OP_READ_VIEW,
                      OP_LIST_VIEWS, OP_DESCRIBE_RELATION, OP_FTS_SEARCH, OP_LIST_DBS, OP_USE_DB,
                      OP_TX_BEGIN, OP_TX_READ, OP_TX_COMMIT, OP_TX_ABORT, OP_AUTH, OP_USER_AUTH,
                      OP_SUBSCRIBE, OP_UNSUBSCRIBE,
                      OP_ENCRYPTED}  # the inner request is checked against the role
        admin_only = {OP_SHUTDOWN, OP_CHECKPOINT, OP_CREATE_DB, OP_REPL_PULL, OP_RAFT_VOTE,
                      OP_RAFT_APPEND, OP_RAFT_SNAPSHOT}
        for user in ("reader", "writer"):
            c = self.conn(admin=False)
            assert err(c, OP_USER_AUTH, name_pay(user.encode()) + name_pay(USERS[user])) is None
            use_db(c, self.canary_db)
            for op in [*ALL_OPS, OP_SHUTDOWN]:
                forbidden = op not in reader_ops if user == "reader" else op in admin_only
                if not forbidden:
                    continue
                for _, pay, _ in list(variants(op, rng, 1))[:6]:
                    assert err(c, op, pay) == 403, f"{user} may run {op:#x}"
                    self.stats["role_refused"] += 1
            if user == "reader":  # a reader's transaction can't write either
                r = self.send_one(c, OP_TX_BEGIN, b"")
                assert err(c, OP_TX_WRITE, r[1] + struct.pack(">qqq", 1, 9, 9)) == 403
                assert err(c, OP_TX_COMMIT, r[1]) is None
            c.close()
        self.alive()

    # ------------------------------------------------------------ side ports

    def metrics_and_udp(self, mport):
        rng = self.rng
        requests = [b"", b"GET", b"GET /healthz", b"GET /healthzz HTTP/1.1\r\n\r\n", b"\0" * 5000,
                    b"GET /healthz HTTP/1.1\r\nX: " + b"a" * 100_000 + b"\r\n\r\n",
                    *[rng.randbytes(rng.randrange(1, 2000)) for _ in range(10)]]
        for req in requests:
            self.last = f"metrics request {req[:40]!r}"
            s = socket.create_connection(("127.0.0.1", mport), timeout=self.timeout)
            try:
                s.sendall(req)
            except OSError:
                pass
            got = self.expect_closed(s, half_close=True)
            assert got == b"" or got.startswith(b"HTTP/1.1 "), (self.last, got[:80])
            s.close()
        s = socket.create_connection(("127.0.0.1", mport), timeout=self.timeout)
        s.sendall(b"GET /healthz HTTP/1.1\r\n\r\n")
        assert self.expect_closed(s, half_close=False).startswith(b"HTTP/1.1 200"), "healthz broken"
        s.close()

        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(0.002)
        good = [frame(OP_PING, 1), frame(OP_GET, 2, struct.pack(">Iq", 0, 1))]
        for n in range(400):
            op = rng.choice([*ALL_OPS, OP_SHUTDOWN])
            pkt = bytearray(frame(op, n, join(template(op, rng, 1)[0])))
            r = rng.random()
            if r < 0.3:
                del pkt[rng.randrange(len(pkt)):]
            elif r < 0.5:
                pkt[8:12] = rng.choice([len(pkt), 5000, (1 << 31) - 1, 1 << 31, (1 << 32) - 1]).to_bytes(4, "big")
            elif r < 0.6:
                pkt = bytearray(rng.randbytes(rng.randrange(1, 3000)))
            elif r < 0.7:
                pkt = bytearray(rng.choice(good)) + rng.randbytes(20000)
            u.sendto(bytes(pkt), ("127.0.0.1", self.srv.port))
            try:
                reply = u.recv(65536)
                assert len(reply) <= 1400, "oversized UDP reply"
                # A late reply to an earlier datagram has another id
                if r >= 0.7 and op not in (OP_PING, OP_GET):
                    assert reply[4:8] != n.to_bytes(4, "big"), f"UDP answered opcode {op:#x}"
            except socket.timeout:
                pass
        u.settimeout(self.timeout)
        while select.select([u], [], [], 0.1)[0]:
            u.recv(65536)
        u.sendto(frame(OP_PING, 4242), ("127.0.0.1", self.srv.port))
        assert u.recv(65536)[3] == OP_OK, "UDP listener died"
        u.close()
        self.alive()


def login(c):
    op, nonce = c.rpc(OP_AUTH)
    assert op == OP_AUTH_CHALLENGE, op
    assert c.rpc(OP_AUTH, hmac.new(SECRET, nonce, hashlib.sha256).digest())[0] == OP_OK


OP_AUTH_CHALLENGE = 0x88


class FuzzServer(mt.Server):
    """model_test.Server, optionally under valgrind and with authentication."""

    def __init__(self, mode, port, workdir, extra, valgrind):
        self.valgrind = valgrind
        self.vg_log = os.path.join(workdir, "valgrind-%p.log")
        super().__init__("tcp" if mode == "auth" else mode, port, workdir, extra)

    def start(self):
        real = mt.SRV_BIN
        if self.valgrind:
            wrapper = os.path.join(os.path.dirname(self.data), "valgrind.sh")
            with open(wrapper, "w") as f:
                f.write(f'#!/bin/sh\nexec valgrind --tool=memcheck --error-exitcode=99 --leak-check=no '
                        f'--max-threads=2000 --log-file="{self.vg_log}" "{real}" "$@"\n')
            os.chmod(wrapper, 0o755)
            mt.SRV_BIN = wrapper
        try:
            super().start()
        finally:
            mt.SRV_BIN = real

    def shutdown(self):
        c = Conn(self.addr(), timeout=120)
        if "--auth-secret" in self.extra:
            login(c)
        assert c.rpc(OP_SHUTDOWN)[0] == OP_OK
        c.close()
        rc = self.p.wait(timeout=180)
        mt.LIVE.discard(self.p)
        self.p = None
        assert rc != 99, f"valgrind reported memory errors: see {os.path.dirname(self.data)}/valgrind-*.log"
        assert rc == 0, f"server exited {rc}"


def run(seed, mode, port, rounds, valgrind):
    td = tempfile.mkdtemp(prefix="strata-fuzz-")
    mport, extra = port + 1, ["--metrics-port", str(port + 1)]
    if mode != "uring":
        extra.append("--udp")
    if mode == "auth":
        extra += ["--auth-secret", SECRET.decode()]
        for user, pw in USERS.items():
            extra += ["--user", f"{user}:{pw.decode()}:{user}"]
    srv = f = None
    t0 = time.time()
    try:
        srv = FuzzServer(mode, port, td, extra, valgrind)
        f = Fuzz(srv, seed, mode, rounds, valgrind)
        f.seed_canary()
        steps = [f.opcode_cases, f.rejected_batches_write_nothing, f.header_cases, f.stalled_clients,
                 f.split_and_pipelined,
                 lambda: f.damaged_streams(rounds * 25, f.rng, "main"), f.concurrent,
                 lambda: f.metrics_and_udp(mport) if mode != "uring" else None]
        if mode == "auth":
            steps = [f.auth_cases, f.opcode_cases, f.header_cases, f.split_and_pipelined, f.auth_cases]
        for step in steps:
            step()
            f.alive()
            f.check_canary()
        # Everything stored must survive a clean restart and a SIGKILL unchanged
        before = f.dump_all()
        for graceful in (True, False):
            f.last = "restart after fuzzing (%s)" % ("graceful" if graceful else "SIGKILL")
            if graceful:
                srv.shutdown()
            else:
                srv.kill()
            srv.start()
            f.check_canary()
            after = f.dump_all()
            assert after == before, "stored data differs after " + f.last + ": " + ", ".join(
                repr(db) for db in set(before) | set(after) if before.get(db) != after.get(db))
        srv.shutdown()
        if valgrind:
            logs = [open(os.path.join(td, n)).read() for n in os.listdir(td) if n.startswith("valgrind-")]
            summaries = [m for text in logs for m in re.findall(r"ERROR SUMMARY: (\d+) errors", text)]
            assert summaries and all(s == "0" for s in summaries), f"valgrind errors: {summaries}; see {td}"
            f.stats["valgrind_runs"] = len(summaries)
    except BaseException:
        print(f"\nFAILED  seed={seed} mode={mode}  replay: python3 scripts/protocol_fuzz_test.py --seed {seed} "
              f"--mode {mode} --rounds {rounds}{' --valgrind' if valgrind else ''}\n"
              f"last input: {f.last if f else 'startup'}\ndata and server log kept in {td}", file=sys.stderr)
        raise
    finally:
        if srv is not None:
            srv.kill()
    shutil.rmtree(td, ignore_errors=True)
    print(f"[PASS] seed={seed} mode={mode}{' valgrind' if valgrind else ''} {time.time() - t0:.1f}s "
          + " ".join(f"{k}={v}" for k, v in sorted(f.stats.items())))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, action="append")
    ap.add_argument("--mode", choices=["tcp", "uring", "unix", "auth"], action="append")
    ap.add_argument("--rounds", type=int, default=40)
    ap.add_argument("--valgrind", action="store_true")
    ap.add_argument("--port", type=int, default=17870)
    args = ap.parse_args()
    modes = args.mode or ["tcp", "uring", "unix", "auth"]
    modes = [m for m in modes if m != "uring" or uring_available()]
    if args.valgrind and not shutil.which("valgrind"):
        sys.exit("valgrind is not installed")
    port = args.port
    for seed in args.seed or [1, 2]:
        for mode in modes:
            run(seed, mode, port, args.rounds, args.valgrind)
            port = args.port + (port - args.port + 2) % 30
    print("protocol fuzz test passed")


if __name__ == "__main__":
    main()
