#!/usr/bin/env python3
"""Disk fault injection tests, using the LD_PRELOAD shim scripts/faultinject/faultfs.c
(built here with gcc into a temp dir; the server is unmodified).

For each scenario a fault-free run under the shim lists every disk call the workload
makes; then each call is re-run with each fault (I/O error, short write, death before /
after / halfway through the call, with or without loss of everything not yet fsynced).
After each run the server is restarted and must satisfy:

  * every acknowledged write is present (also after power loss);
  * a write that got no reply is entirely present or entirely absent;
  * a write reported failed is absent, both live and after restart (CREATE_DB,
    REGISTER_RELATION and RESERVE_IDS promise less: a failed one may survive, but an
    acknowledged one must, and ids are never issued twice);
  * the server starts, or (faults during startup only) refuses loudly; it never serves
    anything else, including after further writes and another restart.

Usage: fault_injection_test.py [--only REGEX] [--keep] [-j N]
Ports 17800-17849; all data under a temp dir."""
import argparse
import concurrent.futures
import copy
import os
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    OP_CHECKPOINT, OP_CREATE_DB, OP_ERR, OP_FTS_SEARCH, OP_MUTATE, OP_OK, OP_PUT_BATCH,
    OP_ROW_DATA, OP_SET_TTL, OP_TX_BATCH, OP_TX_BEGIN, OP_TX_COMMIT, OP_TX_ID, OP_TX_READ,
    OP_TX_WRITE, OP_USE_DB, SRV_BIN, Conn, err_code, get_row, mutate_pay, name_pay)

OP_STATS = 0x05
OP_LIST_DBS = 0x0D
OP_RESERVE_IDS = 0x13
OP_REGISTER_RELATION = 0x14
OP_DESCRIBE_RELATION = 0x15
OP_RESERVED = 0x82
OP_RELATION_DESC = 0x84
OP_STATS_DATA = 0x87

SHIM_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "faultinject", "faultfs.c")
FIRST_PORT, LAST_PORT = 17800, 17849
LONG_TTL = 3_600_000
SHIM = None  # path of the built shim


class Violation(Exception):
    pass


class Lost(Exception):
    """No usable reply: the write's outcome is unknown."""


# --- Server control ----------------------------------------------------------

class Server:
    def __init__(self, case, port, cluster=False, rules=None, arm=False, powerloss=False,
                 keep="", shim=True, extra=()):
        self.case, self.port, self.cluster = case, port, cluster
        self.data = os.path.join(case, "data", "d.img")
        self.log = os.path.join(case, "server.log")
        self.trace = os.path.join(case, "trace")
        self.arm_file = os.path.join(case, "arm")
        for path in (self.trace, self.arm_file):
            if os.path.exists(path):
                os.unlink(path)
        env = dict(os.environ)
        if shim:
            env.update(LD_PRELOAD=SHIM, FAULTFS_DIR=os.path.join(case, "data"),
                       FAULTFS_TRACE=self.trace, FAULTFS_POWERLOSS="1" if powerloss else "0",
                       FAULTFS_KEEP=keep)
            if rules is not None:
                env["FAULTFS_RULES"] = rules
            if arm:
                env["FAULTFS_ARM"] = self.arm_file
        args = [SRV_BIN, "--port", str(port), "--data", self.data, *extra]
        if cluster:
            args += ["--raft-id", "0", "--raft-peers", f"127.0.0.1:{port}"]
        with open(self.log, "ab") as out:
            self.proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, env=env)

    def wait_ready(self):
        """True once serving; False if the process exited first."""
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                c = Conn(self.port)
            except OSError:
                time.sleep(0.005)
                continue
            try:
                if not self.cluster:
                    return True
                op, pay = c.rpc(OP_STATS)
                role, _, _, commit, applied = struct.unpack(">5q", pay[24:64])
                if op == OP_STATS_DATA and role == 3 and commit > 0 and applied == commit:
                    return True
                time.sleep(0.01)
            except (OSError, ConnectionError):
                time.sleep(0.01)
            finally:
                c.close()
        self.kill()
        raise Violation("server neither started nor exited within 15 s")

    def start(self):
        if not self.wait_ready():
            raise Violation(f"server refused to start (rc={self.proc.returncode}): {self.tail()}")
        return self

    def arm(self, rules):
        with open(self.arm_file + ".tmp", "w") as f:
            f.write(rules)
        os.rename(self.arm_file + ".tmp", self.arm_file)

    def tail(self):
        with open(self.log, "rb") as f:
            return f.read()[-400:].decode(errors="replace").strip()

    def fired(self):
        if not os.path.exists(self.trace):
            return False
        with open(self.trace) as f:
            return any(line.startswith("FIRED") for line in f)

    def alive(self):
        return self.proc.poll() is None

    def check_exit(self):
        """A server that stopped by itself must have done so deliberately."""
        rc = self.proc.wait(timeout=10)
        if rc not in (1, -signal.SIGKILL):
            raise Violation(f"server crashed (rc={rc}): {self.tail()}")

    def crash(self, powerloss):
        if not self.alive():
            self.check_exit()
            return
        self.proc.send_signal(signal.SIGUSR2 if powerloss else signal.SIGKILL)
        try:
            rc = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.kill()
            raise Violation("server did not die on request")
        if rc != -signal.SIGKILL:
            raise Violation(f"server crashed (rc={rc}): {self.tail()}")

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


def copy_sparse(src, dst):
    """Copies a data dir, leaving holes for the zero pages of the preallocated files."""
    os.makedirs(dst)
    for name in os.listdir(src):
        if ".fibak" in name:  # the shim's own backups
            continue
        with open(os.path.join(src, name), "rb") as f:
            buf = f.read()
        with open(os.path.join(dst, name), "wb") as f:
            for off in range(0, len(buf), 4096):
                page = buf[off:off + 4096]
                if page.count(0) != len(page):
                    f.seek(off)
                    f.write(page)
            f.truncate(len(buf))


# --- Model of what the database should contain -------------------------------

class State:
    def __init__(self):
        self.rows = {}      # (db name, key) -> (k1, k2, blob)
        self.ttl = set()    # (db name, key) that carry a TTL
        self.dbs = set()    # acknowledged CREATE_DBs
        self.rels = {}      # acknowledged relation -> (rel id, seq id)
        self.id_floor = 0   # every id below this was handed out

    def copy(self):
        return copy.deepcopy(self)

    def upsert(self, key, k1, k2=0, blob=b"", db="default"):
        old = self.rows.get((db, key))
        self.rows[(db, key)] = (k1, k2, blob or (old[2] if old else b""))
        self.ttl.discard((db, key))

    def delete(self, key, db="default"):
        self.rows.pop((db, key), None)
        self.ttl.discard((db, key))

    def set_ttl(self, key, ms, db="default"):
        assert (db, key) in self.rows
        (self.ttl.add if ms > 0 else self.ttl.discard)((db, key))


# --- Requests ----------------------------------------------------------------

def reply(c, op, pay=b""):
    """(op, payload) of a reply; Lost if there is none or it says 'unknown'."""
    try:
        rop, rpay = c.rpc(op, pay)
    except socket.timeout:
        raise Violation("server hung on a request")
    except (OSError, ConnectionError):
        raise Lost()
    if rop == OP_ERR and err_code(rpay) == 504:
        raise Lost()
    return rop, rpay


def ok(c, op, pay=b""):
    return reply(c, op, pay)[0] == OP_OK


def use_db(c, db):
    return ok(c, OP_USE_DB, name_pay(db.encode()))


def tx_batch_pay(frames):
    return struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)


class Step:
    """run(conn) sends one logical write and returns True (acknowledged), False
    (reported failed) or raises Lost; apply(state) is what it does."""

    def __init__(self, name, run, apply=lambda s: None):
        self.name, self.run, self.apply = name, run, apply


def mutate(key, k1, k2=0, blob=b"", db="default"):
    def run(c):
        if not use_db(c, db):
            return False
        return ok(c, OP_MUTATE, mutate_pay(key, k1, k2, blob))
    return Step(f"MUTATE {db}/{key}", run, lambda s: s.upsert(key, k1, k2, blob, db))


def delete(key):
    return Step(f"DELETE {key}", lambda c: ok(c, OP_MUTATE, mutate_pay(key, 0, kind=3)),
                lambda s: s.delete(key))


def set_ttl(key, ms):
    return Step(f"SET_TTL {key} {ms}", lambda c: ok(c, OP_SET_TTL, struct.pack(">Iqq", 0, key, ms)),
                lambda s: s.set_ttl(key, ms))


def put_batch(rows, label="PUT_BATCH"):
    pay = struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)

    def apply(s):
        for r in rows:
            s.upsert(*r)
    return Step(label, lambda c: ok(c, OP_PUT_BATCH, pay), apply)


def tx_commit(rows):
    def run(c):
        op, pay = reply(c, OP_TX_BEGIN)
        if op != OP_TX_ID:
            return False
        tid = struct.unpack(">q", pay[:8])[0]
        if reply(c, OP_TX_READ, struct.pack(">qq", tid, rows[0][0]))[0] not in (OP_ROW_DATA, OP_ERR):
            return False
        for r in rows:
            if not ok(c, OP_TX_WRITE, struct.pack(">qqqq", tid, *r)):
                return False
        return ok(c, OP_TX_COMMIT, struct.pack(">q", tid))

    def apply(s):
        for r in rows:
            s.upsert(*r)
    return Step("TX_COMMIT", run, apply)


def tx_batch(ops, label="TX_BATCH"):
    """ops: ("put", key, k1, k2, blob) or ("del", key)."""
    frames = [mutate_pay(o[1], o[2], o[3], o[4]) if o[0] == "put" else mutate_pay(o[1], 0, kind=3)
              for o in ops]

    def apply(s):
        for o in ops:
            if o[0] == "put":
                s.upsert(*o[1:])
            else:
                s.delete(o[1])
    return Step(label, lambda c: ok(c, OP_TX_BATCH, tx_batch_pay(frames)), apply)


def checkpoint():
    return Step("CHECKPOINT", lambda c: ok(c, OP_CHECKPOINT))


def create_db(name):
    return Step(f"CREATE_DB {name}", lambda c: ok(c, OP_CREATE_DB, name_pay(name.encode())),
                lambda s: s.dbs.add(name))


def register_relation(name, attr):
    seen = {}

    def run(c):
        if not use_db(c, "default"):
            return False
        op, pay = reply(c, OP_REGISTER_RELATION,
                        name_pay(name.encode()) + struct.pack(">H", 1) + name_pay(attr.encode()))
        if op != OP_RELATION_DESC:
            return False
        seen[id(c)] = struct.unpack(">II", pay[:8])
        seen["last"] = seen[id(c)]
        return True
    return Step(f"REGISTER {name}", run, lambda s: s.rels.__setitem__(name, seen.get("last")))


def reserve_ids(seq, count):
    seen = {}

    def run(c):
        if not use_db(c, "default"):
            return False
        op, pay = reply(c, OP_RESERVE_IDS, struct.pack(">II", seq, count))
        if op != OP_RESERVED:
            return False
        seen["end"] = struct.unpack(">q", pay[:8])[0] + count
        return True

    def apply(s):
        s.id_floor = max(s.id_floor, seen.get("end", 0))
    return Step("RESERVE_IDS", run, apply)


# --- Reading back ------------------------------------------------------------

def ttl_keys_on_disk(data):
    """Effective TTL entries according to the TTL log (as startup would replay it)."""
    ttls = {}
    with open(data + ".ttls", "rb") as f:
        buf = f.read()
    for off in range(16, len(buf) - 47, 48):
        key, exp = struct.unpack_from("<qq", buf, off)
        if key >= 0:
            ttls[key] = exp
    return {k for k, exp in ttls.items() if exp > 0}


def tokens(blob):
    return set(re.findall(rb"[a-z0-9]+", blob))


class Scenario:
    def __init__(self, name, setup, steps, post, cluster=False):
        self.name, self.setup, self.steps, self.post, self.cluster = name, setup, steps, post, cluster
        state = State()
        self.keys, self.tokens = set(), set()
        for step in setup + steps + post:
            step.apply(state)
            self.keys |= set(state.rows)
            for row in state.rows.values():
                self.tokens |= tokens(row[2])
        self.base = None      # data dir after setup
        self.base_state = None

    def observe(self, srv):
        """Everything a client can see of the scenario's rows, as comparable data."""
        rows, ttl, fts = {}, set(), {}
        c = Conn(srv.port)
        try:
            op, pay = c.rpc(OP_LIST_DBS)
            dbs, pos = {}, 2
            for _ in range(struct.unpack(">H", pay[:2])[0]):
                dbid, nlen = struct.unpack_from(">IH", pay, pos)
                dbs[pay[pos + 6:pos + 6 + nlen].decode()] = dbid
                pos += 6 + nlen
            on_disk = ttl_keys_on_disk(srv.data)
            for db in sorted({d for d, _ in self.keys}):
                if db not in dbs:
                    continue
                assert c.rpc(OP_USE_DB, name_pay(db.encode()))[0] == OP_OK
                for key in sorted(k for d, k in self.keys if d == db):
                    row = get_row(c, key)
                    if row is not None:
                        rows[(db, key)] = row
                        if (dbs[db] << 48 | key) in on_disk:
                            ttl.add((db, key))
                for tok in sorted(self.tokens):
                    op, pay = c.rpc(OP_FTS_SEARCH, name_pay(tok))
                    for i in range(struct.unpack(">H", pay[:2])[0]):
                        fts.setdefault((db, tok), set()).add(struct.unpack_from(">q", pay, 2 + 8 * i)[0])
        except socket.timeout:
            raise Violation("server hung on a read")
        except (OSError, ConnectionError):
            raise Violation(f"server died while being read: {srv.tail()}")
        finally:
            c.close()
        return rows, ttl, fts

    def matching(self, srv, candidates, when):
        """The candidate State the server's contents equal, else a Violation."""
        rows, ttl, fts = self.observe(srv)
        for state in candidates:
            want = {k: v for k, v in state.rows.items() if k in self.keys}
            want_fts = {}
            for (db, key), row in want.items():
                for tok in tokens(row[2]):
                    want_fts.setdefault((db, tok), set()).add(key)
            if rows == want and ttl == state.ttl and fts == want_fts:
                return state
        raise Violation(f"{when}: {describe_diff(candidates, rows, ttl, fts)}")

    def check_metadata(self, srv, state):
        c = Conn(srv.port)
        try:
            op, pay = c.rpc(OP_LIST_DBS)
            for name in state.dbs:
                if name_pay(name.encode()) not in pay:
                    raise Violation(f"acknowledged CREATE_DB {name} lost")
            for name, ids in state.rels.items():
                op, pay = c.rpc(OP_DESCRIBE_RELATION, name_pay(name.encode()))
                if op != OP_RELATION_DESC or struct.unpack(">II", pay[:8]) != ids:
                    raise Violation(f"acknowledged relation {name} lost or renumbered")
            if state.id_floor:
                op, pay = c.rpc(OP_RESERVE_IDS, struct.pack(">II", 0, 1))
                if op != OP_RESERVED or struct.unpack(">q", pay[:8])[0] < state.id_floor:
                    raise Violation("RESERVE_IDS handed out an id twice")
                state.id_floor += 1
        finally:
            c.close()

    def prepare(self, workdir, port):
        """Runs the setup once; every case starts from a copy of the result."""
        case = os.path.join(workdir, f"base-{self.name}")
        os.makedirs(os.path.join(case, "data"))
        srv = Server(case, port, self.cluster, shim=False).start()
        try:
            state = State()
            c = Conn(port)
            for step in self.setup:
                assert step.run(c), f"{self.name} setup: {step.name} failed"
                step.apply(state)
            c.close()
            self.matching(srv, [state], "after setup")
        finally:
            srv.kill()
        self.base, self.base_state = os.path.join(case, "data"), state

    def new_case(self, workdir, name, base=None):
        case = os.path.join(workdir, re.sub(r"[^A-Za-z0-9_.+=-]+", "_", name))
        copy_sparse(base or self.base, os.path.join(case, "data"))
        return case

    def run_steps(self, srv):
        """Runs the workload until it ends or the server stops answering. Returns the
        acknowledged state and the states a restart may legitimately show."""
        state = self.base_state.copy()
        c = Conn(srv.port)
        try:
            for step in self.steps:
                try:
                    done = step.run(c)
                except Lost:
                    if srv.alive():
                        # Dying, not just dropping the connection
                        try:
                            srv.proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            if not self.cluster:
                                raise Violation(f"no reply to {step.name} but the server lives on")
                    maybe = state.copy()
                    step.apply(maybe)
                    return state, [state, maybe]
                if done:
                    step.apply(state)
                else:
                    # A failed write must not be visible, now or later
                    self.matching(srv, [state], f"live after failed {step.name}")
        finally:
            c.close()
        return state, [state]

    def verify_restarts(self, case, port, candidates):
        """Restart (no faults): contents are one of candidates. Then write more, kill
        and restart again, which catches damage that only later writes expose."""
        srv = Server(case, port, self.cluster, shim=False).start()
        try:
            state = self.matching(srv, candidates, "after restart").copy()
            self.check_metadata(srv, state)
            c = Conn(port)
            for step in self.post:
                if not step.run(c):
                    raise Violation(f"{step.name} refused after recovery")
                step.apply(state)
            c.close()
            self.matching(srv, [state], "after post-recovery writes")
        finally:
            srv.kill()
        srv = Server(case, port, self.cluster, shim=False).start()
        try:
            self.matching(srv, [state], "after second restart")
            self.check_metadata(srv, state)
        finally:
            srv.kill()


def describe_diff(candidates, rows, ttl, fts):
    want = candidates[0]
    out = []
    for k in sorted(set(want.rows) | set(rows)):
        if want.rows.get(k) != rows.get(k):
            show = lambda r: None if r is None else (r[0], r[1], r[2][:16])
            out.append(f"row {k}: want {show(want.rows.get(k))} got {show(rows.get(k))}")
    if want.ttl != ttl:
        out.append(f"ttl: missing {sorted(want.ttl - ttl)} extra {sorted(ttl - want.ttl)}")
    if not out:
        out.append(f"full-text index disagrees with the blobs: {dict(list(fts.items())[:6])}")
    note = f" (also differs from the {len(candidates) - 1} other allowed state)" if len(candidates) > 1 else ""
    return "; ".join(out[:5]) + (f" (+{len(out) - 5} more)" if len(out) > 5 else "") + note


# --- Scenarios ---------------------------------------------------------------
# Keys are chosen per shard (key % 16) so a batch spans shards 1-4.

def words(word, n):
    return b" ".join([word] * n)


BASE = [
    mutate(17, 10), mutate(18, 20, blob=words(b"alpha", 20)), mutate(19, 30),
    mutate(20, 40, blob=words(b"bravo", 40)), set_ttl(17, LONG_TTL), set_ttl(19, LONG_TTL),
    set_ttl(20, LONG_TTL), checkpoint(),
]

POST = [
    mutate(81, 1, blob=b"zulu"), set_ttl(81, LONG_TTL), mutate(82, 2), delete(82),
    put_batch([(83, 3, 4), (84, 5, 6)]), checkpoint(), mutate(85, 7, blob=b"yankee"),
]


def main_scenario():
    steps = [
        mutate(33, 1, 2),
        mutate(34, 3, blob=words(b"charlie", 200)),
        mutate(18, 21, blob=b"delta"),
        mutate(19, 31),
        delete(20),
        set_ttl(33, LONG_TTL),
        put_batch([(17, 11, 1), (19, 32, 2), (35, 5, 5), (36, 6, 6)]),
        tx_commit([(33, 100, 1), (49, 101, 2), (50, 102, 3)]),
        tx_batch([("put", 35, 7, 7, b""), ("del", 36), ("put", 51, 8, 8, b"")]),
        tx_batch([("put", 34, 9, 0, b"echo"), ("put", 52, 10, 0, words(b"foxtrot", 50)), ("del", 18)],
                 "TX_BATCH blobs"),
        set_ttl(49, LONG_TTL), set_ttl(49, 0), set_ttl(50, LONG_TTL),
        checkpoint(),
        mutate(65, 12, blob=words(b"golf", 100)),
        mutate(66, 13, blob=b"hotel"),
        create_db("t1"),
        mutate(17, 14, blob=b"india", db="t1"),
        register_relation("posts", "title"),
        reserve_ids(0, 10),
        checkpoint(),
        mutate(67, 15),
        mutate(65, 16, blob=b"kilo"),
    ]
    return Scenario("main", BASE, steps, POST)


def cluster_scenario():
    steps = [
        mutate(34, 3, blob=words(b"charlie", 50)),
        mutate(18, 21, blob=b"delta"),
        delete(20),
        set_ttl(34, LONG_TTL),
        put_batch([(17, 11, 1), (35, 5, 5)]),
        tx_batch([("put", 35, 7, 7, b"echo"), ("del", 19)]),
        create_db("t1"),
        register_relation("posts", "title"),
        reserve_ids(0, 10),
        reserve_ids(0, 10),
        checkpoint(),
        mutate(65, 12, blob=b"golf"),
    ]
    return Scenario("cluster", BASE, steps, POST, cluster=True)


def rotation_scenario():
    """Shard 0's WAL holds 32767 of its 32768 records, so the next batch there must
    rotate it from inside the write path (not CHECKPOINT)."""
    def rows(n, salt):
        return [((i + 1) * 16, i + salt, salt) for i in range(n)]
    setup = [put_batch(rows(2500, salt)) for salt in range(13)] + [put_batch(rows(267, 13))]
    steps = [put_batch([(16, 900, 1), (32, 901, 1), (48, 902, 1)], "PUT_BATCH that rotates"),
             mutate(64, 903), tx_batch([("put", 80, 904, 0, b""), ("del", 96)])]
    scn = Scenario("rotation", setup, steps, [mutate(112, 1), put_batch([(128, 2, 2), (144, 3, 3)])])
    # Reading 2500 rows per check is slow: the rows written plus a spread suffice
    scn.keys = {("default", 16 * i) for i in (*range(1, 12), 267, 268, 2500)}
    return scn


# --- Fault sweep -------------------------------------------------------------

def classify(name):
    """Groups a traced file name into the glob used in rules."""
    if name == "@dir":
        return name
    for pat, glob in ((r"\.s\d+\.wal$", "d.img.s*.wal"), (r"\.s\d+\.idx\.new$", "d.img.s*.idx.new"),
                      (r"\.s\d+\.idx$", "d.img.s*.idx"), (r"\.pitr\.\d+\.seg$", "d.img.pitr.*.seg")):
        if re.search(pat, name):
            return glob
    return name


def list_calls(trace):
    """Counter of (op, glob) over a fault-free trace."""
    calls = Counter()
    with open(trace) as f:
        for line in f:
            op, name = line.split()
            calls[(op, classify(name))] += 1
    return calls


ACTIONS = {
    # op: [(action, does the crash lose unsynced data)]. "err" runs both ways: power
    # loss shows lost acknowledged writes, a surviving page cache shows failed ones
    # reappearing.
    "pwrite": [("err", True), ("err", False), ("shortfail", False), ("short", True), ("kill", True),
               ("killafter", False), ("torn", False)],
    "fdatasync": [("err", True), ("err", False), ("errdrop", True), ("kill", True), ("kill", False),
                  ("killafter", True)],
    "ftruncate": [("err", True), ("err", False), ("kill", True), ("killafter", False)],
    "rename": [("err", True), ("err", False), ("kill", True), ("killafter", False)],
    "open": [("err", True), ("kill", True)],
    "unlink": [("err", True), ("kill", True)],
    "pread": [("err", True)],
    "msync": [("err", True), ("kill", True)],  # older servers
}
ACTIONS["fsync"] = ACTIONS["fdatasync"]
# Power loss in which the kernel had already written back some of the files
KEEPS = ["*.wal", "*.blobs,*.ttls,*.txlog", "*.idx*,*.replbase"]


def case_name(scn, op, glob, n, action, powerloss, keep=""):
    mode = ("powerloss" if powerloss else "pagecache") + (f"+keep={keep}" if keep else "")
    return f"{scn.name}/{op}:{glob}:{n}:{action}/{mode}"


def fault_case(scn, workdir, port, name, rule, action, powerloss, keep):
    case = scn.new_case(workdir, name)
    killing = action in ("kill", "killafter", "torn")
    srv = Server(case, port, scn.cluster, arm=True, powerloss=powerloss, keep=keep)
    try:
        srv.start()
        srv.arm(rule)
        _, candidates = scn.run_steps(srv)
        if not srv.fired():
            raise Violation("the fault never fired (workload not deterministic?)")
        if killing and srv.alive():
            try:
                srv.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise Violation("killed server still running")
        srv.crash(powerloss)
    finally:
        srv.kill()
    scn.verify_restarts(case, port, candidates)
    return case


def sweep_cases(scn, workdir, port):
    """One fault-free run under the shim lists the calls; returns the cases."""
    case = scn.new_case(workdir, f"trace-{scn.name}")
    srv = Server(case, port, scn.cluster, arm=True)
    try:
        srv.start()
        srv.arm("")
        state, candidates = scn.run_steps(srv)
        assert len(candidates) == 1, f"{scn.name}: the fault-free run lost the server"
        scn.matching(srv, [state], "fault-free run")
        srv.crash(True)
    finally:
        srv.kill()
    calls = list_calls(srv.trace)
    scn.verify_restarts(case, port, [state])
    shutil.rmtree(case)

    cases = []
    for (op, glob), count in sorted(calls.items()):
        for n in range(1, count + 1):
            for action, powerloss in ACTIONS[op]:
                # The files the cluster shares with standalone mode are swept there;
                # here only death at each call, which re-applies the log entry
                if scn.cluster and ".raft" not in glob and (action, powerloss) != ("kill", True):
                    continue
                cases.append((op, glob, n, action, powerloss, ""))
            # The disk stays broken from here on
            if op in ("pwrite", "fdatasync", "fsync") and n == 1 and not scn.cluster:
                cases.append((op, glob, f"{n}+", "err", True, ""))
            # Reordered write-back, at the durability barriers
            if op in ("fdatasync", "fsync", "rename") and not scn.cluster:
                cases += [(op, glob, n, "kill", True, keep) for keep in KEEPS]
    return calls, [
        (case_name(scn, *c), lambda wd, p, nm, c=c: fault_case(
            scn, wd, p, nm, f"{c[0]}:{c[1]}:{c[2]}:{c[3]}", c[3], c[4], c[5]))
        for c in cases
    ]


# --- Faults during startup recovery -------------------------------------------

def crashed_image(scn, workdir, port, label, rule, powerloss):
    """Data dir left behind by a crash at `rule`, plus the states it may recover to."""
    case = scn.new_case(workdir, f"image-{label}")
    srv = Server(case, port, scn.cluster, arm=True, powerloss=powerloss)
    try:
        srv.start()
        srv.arm(rule)
        _, candidates = scn.run_steps(srv)
        assert srv.fired(), f"image {label}: {rule} never fired"
        srv.crash(powerloss)
    finally:
        srv.kill()
    return os.path.join(case, "data"), candidates


def recovery_case(scn, workdir, port, name, image, candidates, rule, action):
    case = scn.new_case(workdir, name, base=image)
    srv = Server(case, port, scn.cluster, rules=rule, powerloss=True)
    try:
        if srv.wait_ready():
            # Started despite the fault: what it serves must be right, and stay right
            state = scn.matching(srv, candidates, "served under a startup fault")
            scn.check_metadata(srv, state)
            if action == "err" and srv.fired():
                state = state.copy()
                c = Conn(port)
                for step in scn.post:
                    try:
                        if step.run(c):
                            step.apply(state)
                    except Lost:
                        maybe = state.copy()
                        step.apply(maybe)
                        candidates = [state, maybe]
                        break
                else:
                    candidates = [state]
                c.close()
                srv.crash(False)
            else:
                candidates = [state]
                srv.crash(True)
        else:
            srv.check_exit()
            if srv.proc.returncode == 1 and "FATAL" not in srv.tail():
                raise Violation(f"startup failed without saying why: {srv.tail()!r}")
    finally:
        srv.kill()
    # The post writes may already be in the image, and are idempotent to repeat
    scn.verify_restarts(case, port, candidates)
    return case


def recovery_cases(scn, workdir, port):
    """Crash images with recovery work to do; then a fault at every startup call."""
    images = {
        # .txlog intent of a blob TX_BATCH durable, rows not yet
        "batch-intent": ("fdatasync:d.img.txlog:7:killafter", True),
        "batch-intent-cache": ("pwrite:d.img.s*.wal:12:killafter", False),
        # blob records written, the row's WAL record not: startup must cancel them
        "coupled-blob": ("pwrite:d.img.s*.wal:2:kill", False),
        # rotation pending in .replbase, WAL not yet / already truncated
        "rotation-pending": ("ftruncate:d.img.s*.wal:1:kill", True),
        "rotation-truncated": ("ftruncate:d.img.s*.wal:2:kill", True),
        "torn-blob": ("pwrite:d.img.blobs:4:torn", False),
        "torn-txlog": ("pwrite:d.img.txlog:1:torn", False),
        # half of a large blob at the end of the log
        "torn-big-blob": ("pwrite:d.img.blobs:2:torn", False),
        # an overwrite's blob record logged, its row not: must be cancelled for good
        "coupled-overwrite": ("pwrite:d.img.s*.wal:3:kill", False),
        # PUT_BATCH intent durable, nothing applied, not even its TTL clears
        "put-batch-intent": ("fdatasync:d.img.txlog:1:killafter", False),
        # databases, relations and sequences on disk
        "metadata": ("pwrite:d.img.seqs:1:killafter", False),
    }
    cases = []
    for label, (rule, powerloss) in images.items():
        image, candidates = crashed_image(scn, workdir, port, label, rule, powerloss)
        probe = scn.new_case(workdir, f"probe-{label}", base=image)
        srv = Server(probe, port, scn.cluster, rules="")
        try:
            srv.start()
        finally:
            srv.kill()
        calls = list_calls(srv.trace)
        shutil.rmtree(probe)
        for (op, glob), count in sorted(calls.items()):
            for n in range(1, count + 1):
                # 16 shards do the same thing; first, second and last are enough
                if glob.startswith("d.img.s*") and n not in (1, 2, 3, count):
                    continue
                for action in ("err",) if op == "pread" else ("err", "kill"):  # dying in a read is moot
                    name = f"recovery-{label}/{op}:{glob}:{n}:{action}"
                    cases.append((name, lambda wd, p, nm, i=image, cd=candidates, r=f"{op}:{glob}:{n}:{action}",
                                  a=action: recovery_case(scn, wd, p, nm, i, cd, r, a)))
    return cases


# --- Targeted tests ----------------------------------------------------------

def expect_fatal(srv, c, step, message):
    """The write gets no reply and the server stops, saying why."""
    try:
        done = step.run(c)
    except Lost:
        srv.check_exit()
        assert srv.proc.returncode == 1 and message in srv.tail(), \
            f"want FATAL {message!r}, got rc={srv.proc.returncode} {srv.tail()!r}"
        return
    raise Violation(f"{step.name} was answered ({'OK' if done else 'error'}) instead of stopping the server")


def armed_server(scn, case, port, rule, powerloss=False):
    srv = Server(case, port, scn.cluster, arm=True, powerloss=powerloss).start()
    srv.arm(rule)
    return srv


def test_txlog_sync_failure(scn, workdir, port, name):
    """A failed fdatasync of the .txlog intent must stop the server, never answer
    'failed': the record may still reach disk and be replayed."""
    for i, step in enumerate((tx_commit([(33, 1, 1), (50, 2, 2)]), put_batch([(33, 1, 1), (50, 2, 2)]),
                              tx_batch([("put", 33, 1, 1, b"echo"), ("del", 18)]))):
        for powerloss in (False, True):
            case = scn.new_case(workdir, f"{name}-{i}-{powerloss}")
            srv = armed_server(scn, case, port, "fdatasync:d.img.txlog:1:err", powerloss)
            try:
                c = Conn(port)
                expect_fatal(srv, c, step, ".txlog")
            finally:
                srv.kill()
            maybe = scn.base_state.copy()
            step.apply(maybe)
            scn.verify_restarts(case, port, [scn.base_state, maybe])
            shutil.rmtree(case)


def test_rotation_failures(scn, workdir, port, name):
    """Every failing truncate / fsync / rename during CHECKPOINT's WAL rotation is either
    reported or fatal, and no acknowledged write is lost or resurrected afterwards."""
    faults = [("ftruncate:d.img.s*.wal:1:err", "ftruncate"), ("ftruncate:d.img.s*.wal:2:err", "ftruncate"),
              ("fdatasync:d.img.s*.wal:1:err", "fdatasync"), ("fdatasync:d.img.s*.idx.new:1:err", None),
              ("rename:d.img.s*.idx:1:err", None), ("fsync:@dir:1:err", None), ("fsync:@dir:2:err", None),
              ("fdatasync:d.img.replbase:1:err", None), ("fdatasync:d.img.replbase:2:err", ".replbase")]
    for i, (rule, fatal) in enumerate(faults):
        try:
            rotation_failure(scn, scn.new_case(workdir, f"{name}-{i}"), port, rule, fatal)
        except (Violation, Lost, AssertionError) as e:
            raise Violation(f"{rule}: {type(e).__name__} {e}")


def rotation_failure(scn, case, port, rule, fatal):
    srv = Server(case, port, arm=True).start()
    try:
        c = Conn(port)
        state = scn.base_state.copy()
        for step in (mutate(17, 500), mutate(33, 501)):
            assert step.run(c)
            step.apply(state)
        srv.arm(rule)  # count calls from the CHECKPOINT on
        if fatal:
            expect_fatal(srv, c, checkpoint(), fatal)
        else:
            assert not checkpoint().run(c), "CHECKPOINT succeeded despite the fault"
            # Still serving: later writes must survive a crash too
            for step in (mutate(17, 502), mutate(49, 503), delete(33)):
                assert step.run(c), f"{step.name} failed afterwards"
                step.apply(state)
        assert srv.fired(), "the fault never fired"
        srv.crash(False)
    finally:
        srv.kill()
    scn.verify_restarts(case, port, [state])
    shutil.rmtree(case)


def test_set_ttl_log_failure(scn, workdir, port, name):
    """SET_TTL whose log write fails answers 500 and changes nothing, judged by the
    keys really expiring (or not): on the live server, which goes by its in-memory
    table, and again after a restart, which goes by the log."""
    def check(c, when):
        assert get_row(c, 97) is not None, f"{when}: failed SET_TTL shortened the TTL"
        assert get_row(c, 98) is None, f"{when}: failed TTL removal removed the TTL"
        assert get_row(c, 99) is not None, f"{when}: failed SET_TTL left a TTL behind"
    case = scn.new_case(workdir, name)
    srv = armed_server(scn, case, port, "pwrite:d.img.ttls:2:err;pwrite:d.img.ttls:4:shortfail;"
                                        "pwrite:d.img.ttls:6:err")
    ttl = lambda c, key, ms: c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, ms))
    try:
        c = Conn(port)
        for key in (97, 98, 99):
            assert mutate(key, key).run(c)
        # write 1: 97 gets a long TTL. Write 2 (shortening it) fails: long TTL stays.
        assert ttl(c, 97, LONG_TTL)[0] == OP_OK
        op, pay = ttl(c, 97, 300)
        assert op == OP_ERR and err_code(pay) == 500, (op, pay)
        # write 3: 98 gets a short TTL; write 4+ (removing it) fails: it still expires
        assert ttl(c, 98, 1200)[0] == OP_OK
        op, pay = ttl(c, 98, 0)
        assert op == OP_ERR and err_code(pay) == 500, (op, pay)
        # first TTL on 99 fails (write 6): it never expires
        op, pay = ttl(c, 99, 300)
        assert op == OP_ERR and err_code(pay) == 500, (op, pay)
        time.sleep(1.4)
        check(c, "live")
        c.close()
        srv.crash(False)
    finally:
        srv.kill()
    srv = Server(case, port, shim=False).start()
    try:
        c = Conn(port)
        check(c, "after restart")
        c.close()
    finally:
        srv.kill()


def test_short_blob_write_leaves_no_garbage(scn, workdir, port, name):
    """A blob record cut off by a failed write must not stay in the log: a shorter
    record written over its start would leave a tail that startup reads as records."""
    case = scn.new_case(workdir, name)
    srv = armed_server(scn, case, port, "pwrite:d.img.blobs:2:shortfail")
    try:
        c = Conn(port)
        op, pay = c.rpc(OP_MUTATE, mutate_pay(33, 1, blob=b"\x07" * 4000))
        assert op == OP_ERR and err_code(pay) == 500
        assert mutate(34, 2, blob=b"echo").run(c)
        srv.crash(False)
    finally:
        srv.kill()
    state = scn.base_state.copy()
    state.upsert(34, 2, 0, b"echo")
    scn.verify_restarts(case, port, [state])


def test_failed_rotation_then_writes(scn, workdir, port, name):
    """The pending-rotation mark in .replbase must not outlive a rotation that was
    abandoned, or restart discards the WAL including writes acknowledged later."""
    case = scn.new_case(workdir, name)
    srv = armed_server(scn, case, port, "fdatasync:d.img.replbase:1:err")
    try:
        c = Conn(port)
        state = scn.base_state.copy()
        first = mutate(17, 600)
        assert first.run(c) and not checkpoint().run(c)
        first.apply(state)
        later = mutate(33, 601)
        assert later.run(c)
        later.apply(state)
        srv.crash(False)
    finally:
        srv.kill()
    scn.verify_restarts(case, port, [state])


def test_catalog_rename_failure_reported(scn, workdir, port, name):
    """A REGISTER_RELATION whose rename fails must not be acknowledged."""
    case = scn.new_case(workdir, name)
    srv = armed_server(scn, case, port, "rename:d.img.catalog:1:err")
    try:
        c = Conn(port)
        assert not register_relation("posts", "title").run(c), "acknowledged an unpersisted relation"
        assert srv.fired()
    finally:
        srv.kill()


def test_power_loss_model(scn, workdir, port, name):
    """Checks the shim itself: without fsyncs, a simulated power loss must lose the
    write that a plain SIGKILL keeps. (Otherwise the durability cases prove nothing.)"""
    for powerloss in (False, True):
        case = scn.new_case(workdir, f"{name}-{powerloss}")
        srv = Server(case, port, extra=("--no-fsync",)).start()
        try:
            c = Conn(port)
            assert mutate(33, 1).run(c)
            srv.crash(powerloss)
        finally:
            srv.kill()
        written = scn.base_state.copy()
        written.upsert(33, 1)
        scn.verify_restarts(case, port, [scn.base_state if powerloss else written])
        shutil.rmtree(case)


SHIM_CHILD = r"""
import os, signal, sys
d = sys.argv[1]
p = lambda name: os.path.join(d, name)
def synced_dir():
    fd = os.open(d, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)
def failing(call, *args):
    try:
        call(*args)
    except OSError:
        return
    sys.exit(f"{call.__name__} did not fail")
step = sys.argv[2]
if step == "rename-open-fd":
    # The rule names the file's new name; the fd was opened under the old one
    fd = os.open(p("f.tmp"), os.O_CREAT | os.O_WRONLY, 0o644)
    os.pwrite(fd, b"a", 0)
    os.rename(p("f.tmp"), p("f"))
    os.pwrite(fd, b"b", 1)
    failing(os.fdatasync, fd)
elif step == "dir-errdrop":
    fd = os.open(p("old.tmp"), os.O_CREAT | os.O_WRONLY, 0o644)
    os.fsync(fd)
    os.close(fd)
    synced_dir()  # 1: old.tmp is durable
    fd = os.open(p("new"), os.O_CREAT | os.O_WRONLY, 0o644)
    os.close(fd)
    os.rename(p("old.tmp"), p("old"))
    dfd = os.open(d, os.O_RDONLY)
    failing(os.fsync, dfd)  # 2: errdrop
    os.close(dfd)
    print(" ".join(sorted(n for n in os.listdir(d) if ".fibak" not in n)))
elif step == "many-files":
    for i in range(1500):
        fd = os.open(p(f"m{i}"), os.O_CREAT | os.O_WRONLY, 0o644)
        os.pwrite(fd, b"x", 0)
        os.fdatasync(fd)
        os.close(fd)
        if i % 100 == 99:
            synced_dir()  # the shim holds at most 1024 unsynced directory ops
elif step == "exec":
    fd = os.open(p("e"), os.O_CREAT | os.O_WRONLY, 0o644)
    os.pwrite(fd, b"durable", 0)
    os.fdatasync(fd)
    os.pwrite(fd, b"+lost", 7)
    os.close(fd)
    synced_dir()
    os.close(os.open(p("never-synced"), os.O_CREAT | os.O_WRONLY, 0o644))
    os.execv(sys.executable, [sys.executable, "-c", sys.argv[3], d, "after-exec"])
elif step == "after-exec":
    os.kill(os.getpid(), signal.SIGUSR2)  # power loss
    signal.pause()
"""


def test_shim_model_details(scn, workdir, port, name):
    """Checks the shim's bookkeeping directly, with a small Python process doing the
    disk calls: a rename renames the fds open on it, errdrop on a directory fsync
    undoes the directory's unsynced entries, closed files don't pile up, and power
    loss after an exec still loses what was not synced before it."""
    def run(step, rules="", powerloss=False):
        case = scn.new_case(workdir, f"{name}-{step}")
        data = os.path.join(case, "shim")  # an empty dir, not the base image
        os.makedirs(data)
        trace = os.path.join(case, "trace")
        env = dict(os.environ, LD_PRELOAD=SHIM, FAULTFS_DIR=data, FAULTFS_TRACE=trace,
                   FAULTFS_RULES=rules, FAULTFS_POWERLOSS="1" if powerloss else "0")
        proc = subprocess.run([sys.executable, "-c", SHIM_CHILD, data, step, SHIM_CHILD], env=env,
                              capture_output=True, text=True, timeout=60)
        with open(trace) as f:
            return proc, data, f.read()

    proc, _, trace = run("rename-open-fd", "fdatasync:f:1:err")
    assert proc.returncode == 0, f"rename-open-fd: {proc.stderr}"
    assert "pwrite f\n" in trace and "FIRED fdatasync:f:1:err" in trace, \
        f"calls through an fd opened before a rename are not matched under the new name: {trace!r}"

    proc, _, _ = run("dir-errdrop", "fsync:@dir:2:errdrop")
    assert proc.returncode == 0, f"dir-errdrop: {proc.stderr}"
    assert proc.stdout.split() == ["old.tmp"], \
        f"errdrop on a directory fsync kept its unsynced entries: {proc.stdout!r}"

    proc, _, _ = run("many-files")
    assert proc.returncode == 0, f"1500 synced and closed files: rc={proc.returncode} {proc.stderr}"

    proc, data, _ = run("exec", powerloss=True)
    assert proc.returncode == -signal.SIGKILL, f"exec: rc={proc.returncode} {proc.stderr}"
    with open(os.path.join(data, "e"), "rb") as f:
        content = f.read()
    assert content == b"durable", f"power loss after exec kept unsynced data: {content!r}"
    assert not os.path.exists(os.path.join(data, "never-synced")), \
        "power loss after exec kept a file created before it without a directory fsync"


TARGETED = [test_power_loss_model, test_shim_model_details, test_txlog_sync_failure, test_rotation_failures, test_set_ttl_log_failure,
            test_short_blob_write_leaves_no_garbage, test_failed_rotation_then_writes,
            test_catalog_rename_failure_reported]

# Cases that fail for a reason not fixed (yet): (regex over the case name, why).
# They run and are reported, but don't fail the run.
KNOWN_FAILING = []


# --- Runner ------------------------------------------------------------------

def known_failure_entry(name, error):
    """The KNOWN_FAILING entry that excuses this failure, or None. An entry may add a
    third item, a regex the error must match, so that a different failure of the same
    case still fails the run."""
    for entry in KNOWN_FAILING:
        name_pattern, _, *error_pattern = entry
        if re.search(name_pattern, name) and all(re.search(p, error) for p in error_pattern):
            return entry
    return None

def build_shim(workdir):
    out = os.path.join(workdir, "faultfs.so")
    subprocess.run(["gcc", "-shared", "-fPIC", "-O1", "-Wall", "-o", out, SHIM_SRC, "-ldl", "-lpthread"],
                   check=True)
    return out


def main():
    global SHIM
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="run only cases whose name matches this regex")
    ap.add_argument("--keep", action="store_true", help="keep the data of failed cases")
    ap.add_argument("-j", type=int, default=12, help="parallel cases (default 12)")
    args = ap.parse_args()
    jobs = max(1, min(args.j, LAST_PORT - FIRST_PORT))
    if not os.path.exists(SRV_BIN):
        sys.exit("build the server first: make lats-server")
    started = time.time()
    workdir = tempfile.mkdtemp(prefix="strata_fault_")
    failures, known, total = [], [], 0
    try:
        SHIM = build_shim(workdir)
        ports = queue.Queue()
        for p in range(FIRST_PORT, FIRST_PORT + jobs):
            ports.put(p)
        setup_port = LAST_PORT

        scenarios = [main_scenario(), rotation_scenario(), cluster_scenario()]
        main_scn = scenarios[0]
        for scn in scenarios:
            scn.prepare(workdir, setup_port)

        cases = [(f"targeted/{t.__name__[5:]}",
                  lambda wd, p, nm, t=t: t(main_scn, wd, p, nm.replace("/", "-"))) for t in TARGETED]
        def generate(label, fn):
            # Building the cases already runs the server: report that like a case
            try:
                return fn()
            except (Violation, AssertionError) as e:
                failures.append((f"{label}/without-faults-under-test", str(e)))
                return []

        for scn in scenarios:
            def swept(scn=scn):
                calls, found = sweep_cases(scn, workdir, setup_port)
                print(f"{scn.name}: {sum(calls.values())} disk calls at {len(calls)} call sites, "
                      f"{len(found)} fault cases")
                return found
            cases += generate(scn.name, swept)
        recov = generate("recovery", lambda: recovery_cases(main_scn, workdir, setup_port))
        print(f"recovery: {len(recov)} startup fault cases")
        cases += recov
        if args.only:
            cases = [c for c in cases if re.search(args.only, c[0])]

        def run_one(item):
            name, fn = item
            port = ports.get()
            try:
                case = fn(workdir, port, name)
                if case:
                    shutil.rmtree(case)
                return name, None
            except Exception as e:  # report every case, whatever went wrong
                return name, f"{type(e).__name__}: {e}" if not isinstance(e, Violation) else str(e)
            finally:
                ports.put(port)

        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            for name, error in pool.map(run_one, cases):
                total += 1
                if error is None:
                    continue
                entry = known_failure_entry(name, error)
                if entry:
                    known.append((name, entry))
                else:
                    failures.append((name, error))
    finally:
        if args.keep and failures:
            print(f"data kept in {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    for entry in KNOWN_FAILING:
        pattern, why, *_ = entry
        hits = [name for name, matched in known if matched == entry]
        if hits:
            print(f"  [KNOWN-FAIL] {len(hits)} cases like {hits[0]}: {why}")
        elif not args.only:  # a filtered run may simply not have run its cases
            failures.append((f"KNOWN_FAILING {pattern}", "stale entry: no case fails this way any more; remove it"))
    for name, error in failures:
        print(f"  [FAIL] {name}: {error}")
    print(f"{total} cases, {len(failures)} failed, {len(known)} known failures, "
          f"{time.time() - started:.0f} s")
    if failures:
        sys.exit(1)
    print("ALL FAULT INJECTION TESTS PASSED!")


if __name__ == "__main__":
    main()
