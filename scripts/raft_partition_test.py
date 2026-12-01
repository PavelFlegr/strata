#!/usr/bin/env python3
"""Cluster-mode tests under network faults, with no root and no iptables/tc.

Every node gets its own --raft-peers list: its own entry is its real port (that is
how a node knows itself: --raft-id indexes the list), every other entry is a
userspace TCP proxy for that directed link. The proxy can blackhole traffic per
direction (symmetric, asymmetric and majority/minority partitions; held bytes are
delivered late or dropped on heal), delay it, reset connections, or cut a link only
for some request opcodes. Clients and /healthz talk to the nodes directly.

Checks, over a recorded history of concurrent clients while partitions, delays,
resets, SIGKILL/restart and snapshot catch-up happen:
  - at most one leader per term (from every node's log);
  - writes and leader reads of each register are linearizable, including final reads
    after healing (so no acknowledged write is lost);
  - every acknowledged unique-key write survives, TX_BATCHes are all-or-nothing;
  - a write answered 421 is never seen anywhere;
  - RESERVE_IDS ranges never overlap and respect real-time order;
  - follower reads never go backwards on one node;
  - after healing all nodes converge to identical state.
plus deterministic scenarios for individual hazards.

--seed N replays the same fault schedule and client choices (thread and network
timing still vary). Known failures (open design questions) are reported but do not
fail the run unless --strict.

Ports 17900-17944; data under a temp dir. Takes about two to three minutes."""
import argparse
import asyncio
import collections
import contextlib
import ctypes
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raft_cluster_test import (  # noqa: E402
    ERR_NOT_LEADER, OP_RAFT_VOTE, OP_RESERVE_IDS, OP_RESERVED, OP_STATS, OP_STATS_DATA, Node, wait_for,
    wait_for_leader, wait_caught_up)
from review_regression_test import (  # noqa: E402
    OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PUT_BATCH, OP_ROW_DATA, OP_TX_BATCH, Conn, err_code, frame, mutate_pay,
    read_frame)

OP_RAFT_APPEND = 0x31
OP_RAFT_SNAPSHOT = 0x32
ALL_OPS = "all"
APPENDS = frozenset({OP_RAFT_APPEND, OP_RAFT_SNAPSHOT})
VOTES = frozenset({OP_RAFT_VOTE})
ERR_UNKNOWN = 504

CLIENT_BASE, METRICS_BASE, PROXY_BASE = 17900, 17910, 17920


# --- Proxy -------------------------------------------------------------------

class Net:
    """Directed links between nodes. Rules are plain attributes read by the proxy's
    event loop; a packet from a to b is subject to the state of (a, b)."""

    def __init__(self, n, seed):
        self.n = n
        self.rng = random.Random(seed)
        self.blocked = set()       # (a, b): bytes from a to b are held
        self.reset_ops = {}        # (src, dst): request opcodes that reset the link
        self.delay = {}            # (a, b): (min_s, max_s) per forwarded chunk
        self.flaky = 0.0           # probability a forwarded chunk resets its connection
        self.generation = collections.Counter()  # bumping a link's count resets its connections
        self.stats = collections.Counter()
        self.loop = asyncio.new_event_loop()
        self.servers = []
        self.writers = set()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        for src in range(n):
            for dst in range(n):
                if src != dst:
                    asyncio.run_coroutine_threadsafe(self._listen(src, dst), self.loop).result(5)

    def port(self, src, dst):
        return PROXY_BASE + src * 5 + dst

    def peers_for(self, nid):
        return ",".join(f"127.0.0.1:{CLIENT_BASE + j if j == nid else self.port(nid, j)}" for j in range(self.n))

    async def _listen(self, src, dst):
        async def accept(reader, writer):
            await self._serve(src, dst, reader, writer)
        self.servers.append(await asyncio.start_server(accept, "127.0.0.1", self.port(src, dst)))

    async def _serve(self, src, dst, creader, cwriter):
        gen = self.generation[(src, dst)]
        try:
            sreader, swriter = await asyncio.open_connection("127.0.0.1", CLIENT_BASE + dst)
        except OSError:
            cwriter.transport.abort()
            return
        self.writers.update((cwriter, swriter))
        pumps = [asyncio.ensure_future(self._requests(src, dst, gen, creader, swriter)),
                 asyncio.ensure_future(self._replies(src, dst, gen, sreader, cwriter))]
        try:
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            # A sender that gave up on a partitioned link leaves its bytes in flight:
            # let the other pump finish (it delivers or drops them on heal)
            await asyncio.wait(pumps, timeout=0.2)
            while not all(p.done() for p in pumps) and ((src, dst) in self.blocked or (dst, src) in self.blocked) \
                    and gen == self.generation[(src, dst)]:
                await asyncio.sleep(0.05)
                if pumps[0].done():
                    break
        finally:
            for p in pumps:
                p.cancel()
            for w in (cwriter, swriter):
                w.transport.abort()
                self.writers.discard(w)

    async def _forward(self, a, b, link, gen, data, writer):
        """Applies the faults of direction a -> b to one chunk. False: drop the connection."""
        lo, hi = self.delay.get((a, b), (0, 0))
        if hi:
            await asyncio.sleep(self.rng.uniform(lo, hi))
        if (a, b) in self.blocked:
            self.stats["held"] += 1
            while (a, b) in self.blocked:
                if gen != self.generation[link]:
                    return False
                await asyncio.sleep(0.01)
            # Healed: like TCP retransmission the bytes may still arrive, or be lost
            if self.rng.random() < 0.5:
                return False
            self.stats["delivered_late"] += 1
        if gen != self.generation[link]:
            return False
        if self.flaky and self.rng.random() < self.flaky:
            self.stats["flaky_reset"] += 1
            return False
        writer.write(data)
        await writer.drain()
        return True

    async def _requests(self, src, dst, gen, reader, writer):
        try:
            while True:
                hdr = await reader.readexactly(12)
                op, plen = hdr[3], struct.unpack(">I", hdr[8:12])[0]
                body = await reader.readexactly(plen) if plen else b""
                rule = self.reset_ops.get((src, dst))
                if rule and (rule == ALL_OPS or op in rule):
                    self.stats["op_reset"] += 1
                    return
                if not await self._forward(src, dst, (src, dst), gen, hdr + body, writer):
                    return
        except (OSError, asyncio.IncompleteReadError):
            pass

    async def _replies(self, src, dst, gen, reader, writer):
        try:
            while True:
                data = await reader.read(65536)
                if not data or not await self._forward(dst, src, (src, dst), gen, data, writer):
                    return
        except OSError:
            pass

    # Fault controls

    def links(self):
        return [(a, b) for a in range(self.n) for b in range(self.n) if a != b]

    def block(self, pairs):
        self.blocked = self.blocked | set(pairs)

    def partition(self, group):
        """Symmetric partition between `group` and everyone else."""
        group = set(group)
        self.block((a, b) for a, b in self.links() if (a in group) != (b in group))

    def reset(self, pairs):
        for p in pairs:
            self.generation[p] += 1

    def heal(self):
        self.blocked = set()
        self.reset_ops = {}
        self.delay = {}
        self.flaky = 0.0

    def close(self):
        async def shutdown():
            for s in self.servers:
                s.close()
            for w in list(self.writers):
                w.transport.abort()
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        asyncio.run_coroutine_threadsafe(shutdown(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()


# --- Cluster -----------------------------------------------------------------

# Resolve prctl once before fork() so preexec_fn never calls into dlopen/ctypes setup.
_LIBC = ctypes.CDLL(None)
_PRCTL = _LIBC.prctl


def die_with_parent():
    _PRCTL(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


class PNode(Node):
    """A Node whose process cannot outlive this test."""

    def start(self):
        real = subprocess.Popen

        def popen(*a, **kw):
            return real(*a, preexec_fn=die_with_parent, **kw)
        subprocess.Popen = popen
        try:
            return super().start()
        finally:
            subprocess.Popen = real


class Cluster:
    def __init__(self, td, name, size, seed, extra=()):
        self.net = Net(size, seed)
        root = os.path.join(td, name)
        os.makedirs(root, exist_ok=True)
        self.nodes = [PNode(root, i, CLIENT_BASE + i, METRICS_BASE + i, self.net.peers_for(i), extra)
                      for i in range(size)]
        self.size = size
        self.name = name

    def __enter__(self):
        for n in self.nodes:
            n.start()
        return self

    def __exit__(self, et, ev, tb):
        if et is not None:
            for n in self.nodes:
                print(f"--- {self.name} node {n.nid} log tail ---\n{n.log_text()[-1500:]}")
        for n in self.nodes:
            n.kill()
        self.net.close()

    def leader(self, among=None, timeout=15):
        return wait_for_leader_among(among or self.nodes, timeout)

    def check_processes(self):
        for n in self.nodes:
            if n.proc is not None and n.proc.poll() is not None:
                raise AssertionError(f"node {n.nid} exited by itself ({n.proc.returncode}):\n{n.log_text()[-2000:]}")
            assert "FATAL" not in n.log_text(), f"node {n.nid} logged FATAL:\n{n.log_text()[-2000:]}"

    def check_one_leader_per_term(self):
        leaders = collections.defaultdict(set)
        for n in self.nodes:
            for nid, term in re.findall(r"raft: node (\d+) is leader for term (\d+)", n.log_text()):
                leaders[int(term)].add(int(nid))
        two = {t: s for t, s in leaders.items() if len(s) > 1}
        assert not two, f"two leaders in one term: {two}"
        return len(leaders)

    def converge(self):
        """Heals everything, restarts dead nodes and waits until all agree."""
        self.net.heal()
        for n in self.nodes:
            if not n.alive():
                n.start()
        lead = wait_for_leader(self.nodes)

        def settled():
            hs = [n.health() for n in self.nodes]
            return (len({(h["term"], h["leader"]) for h in hs}) == 1 and hs[0]["leader"] >= 0
                    and len({h["commit"] for h in hs} | {h["applied"] for h in hs}) == 1)
        wait_for(settled, "all nodes to apply the same log", 30)
        return self.nodes[lead.health()["leader"]]


def wait_for_leader_among(nodes, timeout):
    """One node of `nodes` leads, at a term none of the others in `nodes` exceeds."""
    def check():
        hs = {n.nid: n.health() for n in nodes if n.alive()}
        top = max(h["term"] for h in hs.values())
        lead = [n for n in nodes if n.alive() and hs[n.nid]["role"] == "leader" and hs[n.nid]["term"] == top]
        return lead[0] if len(lead) == 1 else None
    return wait_for(check, "a leader", timeout)


def try_health(node):
    try:
        return node.health()
    except (OSError, ValueError):
        return None


def raft_log(node):
    """[(index, term, entry bytes)] of the node's .raftlog."""
    with open(node.data + ".raftlog", "rb") as f:
        buf = f.read()
    out, off = [], 32
    while off + 40 <= len(buf):
        magic, dlen, idx, term = struct.unpack_from("<IIqq", buf, off)
        if magic != 0x32524C52 or off + 40 + dlen > len(buf):
            break
        out.append((idx, term, buf[off + 40:off + 40 + dlen]))
        off += 40 + dlen
    return out


def persisted_term(node):
    """current_term in the node's .raft: the valid slot with the larger seq (see
    raft_persist_hard_state), else an older version's single record."""
    with open(node.data + ".raft", "rb") as f:
        buf = f.read()
    slots = []
    for off in (0, 512):
        rec = buf[off:off + 32]
        if len(rec) == 32:
            term, _, seq, check = struct.unpack("<qqqQ", rec)
            if check == zlib.crc32(rec[:24]) | (0x32545352 << 32):
                slots.append((seq, term))
    if slots:
        return max(slots)[1]
    return struct.unpack("<q", buf[:8])[0]


# --- Client operations -------------------------------------------------------

def get_pay(key):
    return struct.pack(">Iq", 0, key)


def read_value(c, key):
    """(status, value): ("ok", v or None), or ("421"/"504"/..., None)."""
    op, pay = c.rpc(OP_GET, get_pay(key))
    if op == OP_ROW_DATA:
        return "ok", struct.unpack(">q", pay[8:16])[0]
    assert op == OP_ERR, op
    code = err_code(pay)
    return ("ok", None) if code == 404 else (str(code), None)


def one_shot(node, op, pay, timeout=8):
    c = Conn(node.port)
    c.s.settimeout(timeout)
    try:
        return c.rpc(op, pay)
    finally:
        c.close()


def write_status(op, pay):
    """"ok", "no" (421: did not happen) or "unknown"."""
    if op != OP_ERR:
        return "ok"
    code = err_code(pay)
    if code == ERR_NOT_LEADER:
        return "no"
    assert code in (ERR_UNKNOWN, 503), f"unexpected error {code} for a write"
    return "unknown"


def tx_batch_pay(frames):
    return struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)


REGISTERS = 6


class History:
    def __init__(self):
        self.writes = []    # (key, value, invoke, return, status)
        self.reads = []     # (key, value, invoke, return, node, led)
        self.groups = []    # (keys, values, status): unique keys written together
        self.reserves = []  # (first, count, invoke, return)
        self.counts = collections.Counter()


class Client(threading.Thread):
    def __init__(self, cluster, cid, seed, history, stop):
        super().__init__(daemon=True)
        self.cluster, self.cid, self.history, self.stop = cluster, cid, history, stop
        self.rng = random.Random(seed)
        self.seq = 0
        self.conns = {}
        self.target = cid % cluster.size
        self.error = None

    def unique(self):
        self.seq += 1
        return (self.cid + 1) * 10_000_000 + self.seq

    def rpc(self, nid, op, pay):
        """Sends one request. None: not sent. ("lost",): sent, no reply."""
        c = self.conns.get(nid)
        if c is None:
            try:
                c = Conn(self.cluster.nodes[nid].port)
            except OSError:
                return None
            c.s.settimeout(8)
            self.conns[nid] = c
        try:
            return c.rpc(op, pay)
        except (OSError, ConnectionError):
            del self.conns[nid]
            c.close()
            return ("lost",)

    def follow(self, nid, reply):
        """Picks the next node to talk to from a reply."""
        if reply is None or reply[0] == "lost":
            self.target = self.rng.randrange(self.cluster.size)
        elif reply[0] == OP_ERR and err_code(reply[1]) == ERR_NOT_LEADER:
            hint = struct.unpack(">i", reply[1][4:8])[0]
            self.target = hint if hint >= 0 else self.rng.randrange(self.cluster.size)

    def write(self, nid, op, pay):
        t0 = time.monotonic()
        reply = self.rpc(nid, op, pay)
        if reply is None:
            self.follow(nid, reply)
            return None
        status = "unknown" if reply[0] == "lost" else write_status(*reply)
        self.history.counts[f"write_{status}"] += 1
        self.follow(nid, reply)
        return status, t0, time.monotonic(), reply

    def step(self):
        # Mostly the believed leader; sometimes anyone, including a stale leader
        nid = self.target if self.rng.random() < 0.75 else self.rng.randrange(self.cluster.size)
        h = self.history
        roll = self.rng.random()
        if roll < 0.40:
            key = self.rng.randrange(REGISTERS) + 1
            node = self.cluster.nodes[nid]
            before = try_health(node)
            t0 = time.monotonic()
            reply = self.rpc(nid, OP_GET, get_pay(key))
            t1 = time.monotonic()
            after = try_health(node)
            if reply is None or reply[0] == "lost":
                self.follow(nid, reply)
                return
            op, pay = reply
            if op == OP_ERR and err_code(pay) != 404:
                assert err_code(pay) in (ERR_NOT_LEADER, ERR_UNKNOWN), f"read error {err_code(pay)}"
                h.counts[f"read_{err_code(pay)}"] += 1
                self.follow(nid, reply)
                return
            value = struct.unpack(">q", pay[8:16])[0] if op == OP_ROW_DATA else None
            # A node can't lead, follow and lead again within one term, so leader at
            # one term before and after means it led for the whole read
            led = bool(before and after and before["role"] == after["role"] == "leader"
                       and before["term"] == after["term"])
            h.reads.append((key, value, t0, t1, nid, led))
            h.counts["read_leader" if led else "read_other"] += 1
        elif roll < 0.70:
            key = self.rng.randrange(REGISTERS) + 1
            value = self.unique()
            r = self.write(nid, OP_MUTATE, mutate_pay(key, value))
            if r:
                h.writes.append((key, value, r[1], r[2], r[0]))
        elif roll < 0.82:
            value = self.unique()
            r = self.write(nid, OP_MUTATE, mutate_pay(value, value, 0, b"x" * self.rng.choice((0, 0, 300))))
            if r:
                h.groups.append(((value,), (value,), r[0]))
        elif roll < 0.92:
            values = (self.unique(), self.unique(), self.unique())
            if self.rng.random() < 0.5:
                r = self.write(nid, OP_TX_BATCH, tx_batch_pay([mutate_pay(v, v) for v in values]))
            else:
                pay = struct.pack(">II", 0, len(values)) + b"".join(struct.pack(">qqq", v, v, 0) for v in values)
                r = self.write(nid, OP_PUT_BATCH, pay)
            if r:
                h.groups.append((values, values, r[0]))
        else:
            count = self.rng.randrange(1, 5)
            r = self.write(nid, OP_RESERVE_IDS, struct.pack(">II", 0, count))
            if r and r[0] == "ok":
                op, pay = r[3]
                assert op == OP_RESERVED, op
                h.reserves.append((struct.unpack(">q", pay[:8])[0], count, r[1], r[2]))

    def run(self):
        try:
            while not self.stop.is_set():
                self.step()
                time.sleep(self.rng.uniform(0, 0.01))
        except Exception as e:  # surfaced by the main thread
            self.error = e
        finally:
            for c in self.conns.values():
                c.close()


# --- Checkers ----------------------------------------------------------------

def linearizable(ops):
    """Wing & Gong search with memoisation for one register, initially None.
    ops: (invoke, return, is_write, value); return may be inf."""
    ops = sorted(ops, key=lambda o: o[0])
    n = len(ops)
    full = (1 << n) - 1
    seen = set()
    stack = [(0, None)]
    while stack:
        done, state = stack.pop()
        if done == full:
            return True
        # Only ops invoked before the earliest pending return can be next
        first = 0
        while done >> first & 1:
            first += 1
        min_ret = float("inf")
        cands = []
        for i in range(first, n):
            if done >> i & 1:
                continue
            inv, ret, is_write, value = ops[i]
            if inv > min_ret:
                break
            min_ret = min(min_ret, ret)
            cands.append(i)
        for i in reversed(cands):
            inv, ret, is_write, value = ops[i]
            if inv > min_ret or (not is_write and value != state):
                continue
            nxt = (done | 1 << i, value if is_write else state)
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return False


def checker_self_test():
    inf = float("inf")
    w = lambda a, b, v: (a, b, True, v)   # noqa: E731
    r = lambda a, b, v: (a, b, False, v)  # noqa: E731
    assert linearizable([w(0, 1, 1), r(2, 3, 1), w(4, 9, 2), r(5, 6, 2), r(7, 8, 2)])
    assert linearizable([w(0, inf, 1), r(2, 3, None), r(4, 5, 1)])
    assert not linearizable([w(0, 1, 1), w(2, 3, 2), r(4, 5, 1)]), "stale read accepted"
    assert not linearizable([w(0, 1, 1), r(2, 3, None)]), "lost write accepted"
    assert not linearizable([w(0, 9, 1), r(1, 2, 1), r(3, 4, None)]), "new-old inversion accepted"


def check_history(h, final):
    """final: {node id: {key: value}} read after convergence."""
    # All nodes identical
    ref = final[0]
    for nid, state in final.items():
        diff = {k: (ref.get(k), state.get(k)) for k in set(ref) | set(state) if ref.get(k) != state.get(k)}
        assert not diff, f"node {nid} diverged from node 0: {list(diff.items())[:5]}"

    # Unique-key writes: acked survive, 421 never happened, batches are atomic
    for keys, values, status in h.groups:
        present = [ref.get(k) == v for k, v in zip(keys, values)]
        assert all(present) or not any(present), f"batch {keys} applied partially ({status})"
        if status == "ok":
            assert all(present), f"acknowledged write of {keys} lost"
        if status == "no":
            assert not any(present), f"write of {keys} was answered 421 but happened"

    rejected = {v for _, v, _, _, s in h.writes if s == "no"}
    written = {v: (k, inv, ret if s == "ok" else float("inf")) for k, v, inv, ret, s in h.writes}
    seen = {(k, v) for k, v, *_ in h.reads} | {(k, ref.get(k)) for k in range(1, REGISTERS + 1)}
    for key, value in seen:
        assert value not in rejected, f"value {value} of key {key} was answered 421 but is visible"
        assert value is None or (value in written and written[value][0] == key), f"key {key}: alien value {value}"

    # Registers: writes + leader reads + final reads are linearizable
    end = time.monotonic()
    for key in range(1, REGISTERS + 1):
        observed = {v for k, v in seen if k == key}
        ops = []
        for k, v, inv, ret, status in h.writes:
            if k != key or status == "no":
                continue
            if status == "ok":
                ops.append((inv, ret, True, v))
            elif v in observed:  # an unseen unknown write may simply never have happened
                ops.append((inv, float("inf"), True, v))
        ops += [(inv, ret, False, v) for k, v, inv, ret, _, led in h.reads if k == key and led]
        ops += [(end + nid, end + nid + 0.5, False, final[nid].get(key)) for nid in final]
        assert linearizable(ops), f"register {key} is not linearizable (seed-dependent history):\n" + \
            "\n".join(f"  {'W' if w else 'R'} {v} [{a:.4f}, {b:.4f}]" for a, b, w, v in sorted(ops))

    # Follower reads may be stale but one node never goes back to an older value
    by_node = collections.defaultdict(list)
    for key, value, inv, ret, nid, _ in h.reads:
        by_node[(nid, key)].append((inv, ret, value))
    for (nid, key), reads in by_node.items():
        reads.sort()
        done, newest_start = sorted(reads, key=lambda r: r[1]), float("-inf")
        newest, j = None, 0
        for inv, ret, value in reads:
            while j < len(done) and done[j][1] < inv:
                v = done[j][2]
                if v is not None and written[v][1] > newest_start:
                    newest_start, newest = written[v][1], v
                j += 1
            if newest is None:
                continue
            older = value is None or written[value][2] < newest_start
            assert not older, f"node {nid} key {key} went back from {newest} to {value}"

    # Sequence: ranges disjoint, and later reservations get later ids
    ranges = sorted((first, count) for first, count, _, _ in h.reserves)
    for (f1, c1), (f2, _) in zip(ranges, ranges[1:]):
        assert f1 + c1 <= f2, f"RESERVE_IDS ranges overlap: {(f1, c1)} and {f2}"
    hi, j = 0, 0
    done = sorted(h.reserves, key=lambda r: r[3])
    for first, _, inv, _ in sorted(h.reserves, key=lambda r: r[2]):
        while j < len(done) and done[j][3] < inv:
            hi = max(hi, done[j][0] + done[j][1])
            j += 1
        assert first >= hi, f"RESERVE_IDS went backwards: {first} after ids up to {hi}"


# --- Random fault run --------------------------------------------------------

FAULTS = ("isolate_leader", "split", "asym_leader_deaf", "asym_leader_mute", "random_links", "delay", "flaky",
          "kill_leader", "kill_follower", "partition_and_kill", "snapshot_lag")


def inject(cluster, rng, fault):
    """Starts one fault; returns how long to keep it."""
    net, nodes, size = cluster.net, cluster.nodes, cluster.size
    hs = {n.nid: try_health(n) for n in nodes if n.alive()}
    leaders = sorted((h["term"], nid) for nid, h in hs.items() if h and h["role"] == "leader")
    lead = leaders[-1][1] if leaders else rng.randrange(size)
    others = [i for i in range(size) if i != lead]
    rng.shuffle(others)
    minority = (size - 1) // 2
    hold = rng.uniform(1.0, 2.2)
    if fault == "isolate_leader":
        net.partition([lead])
    elif fault == "split":
        # Leader on the minority or on the majority side
        group = [lead] + others[:minority - 1] if rng.random() < 0.6 else others[:minority]
        net.partition(group)
    elif fault == "asym_leader_deaf":
        net.block((i, lead) for i in others)
    elif fault == "asym_leader_mute":
        net.block((lead, i) for i in others)
    elif fault == "random_links":
        net.block(rng.sample(net.links(), rng.randrange(1, len(net.links()) // 2 + 1)))
    elif fault == "delay":
        hi = rng.choice((0.02, 0.1, 0.4))
        net.delay = {p: (0, hi) for p in net.links()}
    elif fault == "flaky":
        net.flaky = rng.uniform(0.02, 0.15)
        net.delay = {p: (0, 0.01) for p in net.links()}
    elif fault == "kill_leader":
        nodes[lead].kill()
    elif fault == "kill_follower":
        nodes[others[0]].kill()
    elif fault == "partition_and_kill":
        nodes[others[0]].kill()
        net.partition([others[1]] if size > 3 else [lead])
    elif fault == "snapshot_lag":
        nodes[others[0]].kill()
        hold = rng.uniform(2.0, 3.0)
    return hold


def random_run(td, size, seed, seconds):
    rng = random.Random(seed * 1000 + size)
    with Cluster(td, f"random{size}", size, rng.randrange(1 << 30), ("--raft-snapshot-every", "40")) as cluster:
        cluster.leader()
        history, stop = History(), threading.Event()
        clients = [Client(cluster, i, rng.randrange(1 << 30), history, stop) for i in range(6)]
        for c in clients:
            c.start()
        deck, used = [], collections.Counter()
        end = time.monotonic() + seconds
        try:
            while time.monotonic() < end:
                if not deck:
                    deck = list(FAULTS)
                    rng.shuffle(deck)
                    if not used:
                        deck.append("snapshot_lag")  # first of every run
                fault = deck.pop()
                used[fault] += 1
                time.sleep(inject(cluster, rng, fault))
                cluster.check_processes()
                # Sometimes let faults pile up instead of healing in between
                if rng.random() < 0.75 or sum(not n.alive() for n in cluster.nodes) >= (size - 1) // 2 + 1:
                    cluster.net.heal()
                    for n in cluster.nodes:
                        if not n.alive():
                            n.start()
                    time.sleep(rng.uniform(0.3, 1.2))
        finally:
            stop.set()
            for c in clients:
                c.join(20)
        for c in clients:
            assert not c.is_alive(), "client stuck"
            if c.error:
                raise c.error
        lead = cluster.converge()
        # The healed cluster accepts writes again
        op, pay = one_shot(lead, OP_MUTATE, mutate_pay(999, 1))
        assert op == OP_OK, (op, pay)
        lead = cluster.converge()
        keys = list(range(1, REGISTERS + 1)) + [k for g in history.groups for k in g[0]]
        final = {}
        for n in cluster.nodes:
            c = Conn(n.port)
            final[n.nid] = {}
            for k in keys:
                status, value = read_value(c, k)
                assert status == "ok", (n.nid, k, status)
                if value is not None:
                    final[n.nid][k] = value
            c.close()
        counts = {n.nid: one_shot(n, OP_STATS, b"") for n in cluster.nodes}
        assert all(op == OP_STATS_DATA for op, _ in counts.values())
        assert len({pay[8:16] for _, pay in counts.values()}) == 1, "row counts differ between nodes"
        cluster.check_processes()
        terms = cluster.check_one_leader_per_term()
        check_history(history, final)
        installs = sum(n.log_text().count("installed snapshot") for n in cluster.nodes)
        assert installs > 0, "no snapshot catch-up happened (coverage)"
        c = history.counts
        assert c["write_ok"] > 50 and c["read_leader"] > 20, f"too little progress: {dict(c)}"
        print(f"  [PASS] {size} nodes, {seconds}s: writes ok={c['write_ok']} 421={c['write_no']} "
              f"unknown={c['write_unknown']}; reads leader={c['read_leader']} other={c['read_other']}; "
              f"{len(history.reserves)} id ranges; {terms} leader terms; {installs} snapshot installs")
        print(f"         faults: {dict(used)}")
        print(f"         proxy: {dict(cluster.net.stats)}")


# --- Deterministic scenarios ---------------------------------------------------

def put_value(node, key, value):
    op, pay = one_shot(node, OP_MUTATE, mutate_pay(key, value))
    assert op == OP_OK, (op, pay)


def value_on(node, key):
    c = Conn(node.port)
    try:
        return read_value(c, key)
    finally:
        c.close()


class Pending(threading.Thread):
    def __init__(self, node, key, value):
        super().__init__(daemon=True)
        self.node, self.pay, self.status, self.error = node, mutate_pay(key, value), None, None
        self.start()

    def run(self):
        try:
            self.status = write_status(*one_shot(self.node, OP_MUTATE, self.pay))
        except (OSError, ConnectionError):
            self.status = "unknown"
        except BaseException as exc:
            self.error = exc

    def join(self, timeout=None):
        super().join(timeout)
        if self.error is not None:
            raise self.error


known_failures = []


def scenario_partitioned_leader(td):
    """An isolated leader: its writes do not happen, the majority moves on, and it
    never serves stale data while it claims to lead."""
    with Cluster(td, "isolated", 3, 1) as cluster:
        old = cluster.leader()
        put_value(old, 1, 1)
        wait_caught_up(cluster.nodes, old)
        cluster.net.partition([old.nid])
        doomed = Pending(old, 2, 2)
        rest = [n for n in cluster.nodes if n is not old]
        stale_led, stale_after, refused = 0, 0, 0
        new = cluster.leader(rest)
        put_value(new, 1, 3)
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            before = old.health()
            status, value = value_on(old, 1)
            after = old.health()
            if status != "ok":
                refused += 1
            elif value != 3:
                if before["role"] == after["role"] == "leader" and before["term"] == after["term"]:
                    stale_led += 1
                else:
                    stale_after += 1
        assert stale_led == 0, f"{stale_led} stale reads from a node claiming to lead"
        doomed.join(10)
        assert doomed.status in ("no", "unknown"), f"isolated leader acknowledged a write: {doomed.status}"
        lead = cluster.converge()
        for n in cluster.nodes:
            assert value_on(n, 1) == ("ok", 3), (n.nid, value_on(n, 1))
            assert value_on(n, 2) == ("ok", None), "uncommitted write of an isolated leader survived"
        cluster.check_one_leader_per_term()
        assert lead
    print(f"  [PASS] Isolated leader: write {doomed.status}, majority continues, no stale read while leading")
    if stale_after:
        print(f"  [INFO] partitioned old leader answered {stale_after} reads with stale data "
              f"(and refused {refused}) after check-quorum made it a follower "
              "(documented behaviour: followers serve local reads)")


def scenario_isolated_follower(td):
    """Pre-vote: a follower cut off for many election timeouts asks in vain and never
    raises its term, so its return doesn't depose the working leader."""
    with Cluster(td, "prevote", 3, 3) as cluster:
        lead = cluster.leader()
        put_value(lead, 1, 1)
        wait_caught_up(cluster.nodes, lead)
        term = lead.health()["term"]
        cut = next(n for n in cluster.nodes if n is not lead)
        cluster.net.partition([cut.nid])
        time.sleep(3.0)
        assert cut.health()["term"] == term, f"isolated follower raised its term: {cut.health()}"
        cluster.net.heal()
        put_value(lead, 1, 2)
        wait_caught_up(cluster.nodes, lead)
        time.sleep(1.0)
        h = lead.health()
        assert (h["role"], h["term"]) == ("leader", term), f"leader was deposed after the follower returned: {h}"
        assert value_on(cut, 1) == ("ok", 2)
        cluster.check_one_leader_per_term()
    print("  [PASS] Isolated follower: term unchanged for 3 s cut off, leader kept after it returns (pre-vote)")


PTRACE_DETACH, PTRACE_SEIZE, PTRACE_INTERRUPT, WALL = 17, 0x4206, 0x4207, 0x40000000


@contextlib.contextmanager
def frozen_ticker(node):
    """Stops only the node's ticker thread (no elections, no check-quorum). Threads
    start in order main, apply, ticker (raft_cluster_start)."""
    libc = ctypes.CDLL(None, use_errno=True)
    tid = sorted(int(t) for t in os.listdir(f"/proc/{node.proc.pid}/task"))[2]

    def ptrace(request):
        if libc.ptrace(request, tid, None, None) != 0:
            raise OSError(ctypes.get_errno(), "ptrace")
    ptrace(PTRACE_SEIZE)
    ptrace(PTRACE_INTERRUPT)
    os.waitpid(tid, WALL)
    try:
        yield
    finally:
        ptrace(PTRACE_DETACH)


def scenario_stale_leader(td):
    """A cut-off leader that still believes it leads, while the rest elect another
    and write: read-index alone must keep it from answering. Check-quorum would
    normally make it step down first, so its ticker thread is held stopped."""
    with Cluster(td, "staleleader", 3, 2) as cluster:
        old = cluster.leader()
        put_value(old, 1, 1)
        wait_caught_up(cluster.nodes, old)
        term = old.health()["term"]
        try:
            with frozen_ticker(old):
                cluster.net.partition([old.nid])
                new = cluster.leader([n for n in cluster.nodes if n is not old])
                put_value(new, 1, 2)
                h = old.health()
                assert (h["role"], h["term"]) == ("leader", term), f"old leader stepped down anyway: {h}"
                conns = [Conn(old.port) for _ in range(6)]
                for c in conns:
                    c.s.settimeout(10)
                    c.s.sendall(frame(OP_GET, 7, get_pay(1)))
                replies = [read_frame(c.s) for c in conns]
                for c in conns:
                    c.close()
                h = old.health()
                assert h["role"] == "leader", f"old leader changed role during the reads: {h}"
        except PermissionError:
            print("  [SKIP] read-index on a leader that never steps down (ptrace not permitted)")
            return
        codes = collections.Counter(err_code(pay) if op == OP_ERR else "data" for op, _, pay in replies)
        assert codes == {ERR_UNKNOWN: 6}, f"a cut-off leader must answer 504 to reads, got {dict(codes)}"
        cluster.converge()
        cluster.check_one_leader_per_term()
    print("  [PASS] Leader that never steps down: reads after the majority moved on get 504, never old data")


def scenario_overwritten_entry(td):
    """Raft figure 8: entry e is on leader L and B only. C (or D, E) is elected and
    overwrites e on L, but not on B; B then wins and commits e. L's client must not
    have been told 421 (did not happen)."""
    for attempt in range(1, 6):
        with Cluster(td, f"fig8-{attempt}", 5, attempt) as cluster:
            net, nodes = cluster.net, cluster.nodes
            lead = cluster.leader()
            put_value(lead, 1, 1)
            wait_caught_up(nodes, lead)
            lid = lead.nid
            bid, *rest = [i for i in range(5) if i != lid]
            key, value = 500, 0x1122334455
            marker = struct.pack(">q", value)

            def has_entry(i):
                return any(marker in data for _, _, data in raft_log(nodes[i]))

            # Phase 1: L reaches only B. C, D, E may elect one of themselves; its
            # appends reach L but not each other, so its no-op cannot commit
            rules = {}
            for i in rest:
                rules[(lid, i)] = ALL_OPS
                rules[(bid, i)] = ALL_OPS
                rules[(i, bid)] = ALL_OPS
                rules[(i, lid)] = VOTES
                for j in rest:
                    if i != j:
                        rules[(i, j)] = APPENDS
            rules[(bid, lid)] = ALL_OPS
            net.reset_ops = rules
            pending = Pending(lead, key, value)
            wait_for(lambda: has_entry(bid), "B to receive the entry", 2)
            net.reset_ops = {**rules, (lid, bid): ALL_OPS}
            # Phase 2: wait until a newer leader has overwritten e on L
            try:
                wait_for(lambda: not has_entry(lid), "L's entry to be overwritten", 3)
            except AssertionError:
                continue  # L's own elections outran the others; try again
            time.sleep(0.2)
            early = pending.status
            # Phase 3: only B campaigns and replicates, to D/E and anyone else but L
            rules = {(i, j): ALL_OPS for i in range(5) for j in range(5) if i != j and i != bid}
            rules[(bid, lid)] = ALL_OPS
            net.reset_ops = rules

            def b_committed():
                h = nodes[bid].health()
                return h["role"] == "leader" and value_on(nodes[bid], key) == ("ok", value)
            wait_for(b_committed, "B to be elected and commit the entry", 8)
            net.heal()
            pending.join(10)
            cluster.converge()
            states = [value_on(n, key) for n in nodes]
            assert all(s == ("ok", value) for s in states), states
            cluster.check_one_leader_per_term()
            assert early != "no" and pending.status in ("ok", "unknown"), \
                f"write answered {pending.status!r} (expected 'ok' or 'unknown', not 421) but it committed on all nodes: {states}"
        print(f"  [PASS] Entry overwritten on its leader but committed later: client got "
              f"{pending.status!r}, not 421 (attempt {attempt})")
        return
    raise AssertionError("could not set up the overwritten-entry scenario in 5 attempts")


def scenario_term_before_log(td):
    """A follower that learns a new term from an append must persist the term before
    the entries: a crash in between leaves a log newer than current_term, and the
    node can then be elected in a term older than entries it holds. Stops the
    follower in gdb at the term write and kills it there."""
    if not shutil.which("gdb"):
        print("  [SKIP] term-before-log crash ordering (needs gdb)")
        return
    with Cluster(td, "termlog", 3, 3) as cluster:
        lead = cluster.leader()
        put_value(lead, 1, 1)
        wait_caught_up(cluster.nodes, lead)
        victim, other = [n for n in cluster.nodes if n is not lead]
        old_term = persisted_term(victim)
        victim.kill()
        lead.kill()
        lead.start()  # with `other` it elects a new term while the victim is down
        new = cluster.leader([lead, other])
        assert new.health()["term"] > old_term
        # Keep the victim from campaigning or voting: only appends must teach it the term
        cluster.net.reset_ops = {(i, victim.nid): VOTES for i in (lead.nid, other.nid)}
        cluster.net.reset_ops.update({(victim.nid, i): ALL_OPS for i in (lead.nid, other.nid)})
        # Break on both raft_persist_hard_state and raft_sync_if_changed so the test
        # works regardless of which one the compiler inlines.
        r = subprocess.run(
            ["gdb", "--batch", "--nx", "-iex", "set debuginfod enabled off",
             "-ex", "break raft_persist_hard_state", "-ex", "break raft_sync_if_changed",
             "-ex", "run", "-ex", "bt", "-ex", "kill", "--args", *victim.args],
            capture_output=True, text=True, timeout=30, preexec_fn=die_with_parent)
        # "Breakpoint N at" only says it was set; "Breakpoint N, " is the stop itself
        assert re.search(r"Breakpoint \d+(\.\d+)?, ", r.stdout) and (
            "raft_persist_hard_state" in r.stdout or "raft_sync_if_changed" in r.stdout
        ), r.stdout[-2000:] + r.stderr[-500:]
        if "raft_handle_append" not in r.stdout and "raft_handle_rpc" not in r.stdout:
            print("  [SKIP] term-before-log: the victim persisted a term outside an append (timing)")
            return
        log_term = max((t for _, t, _ in raft_log(victim)), default=0)
        saved = persisted_term(victim)
        assert log_term <= saved, \
            f"crash left entries of term {log_term} in the log but current_term {saved} on disk"
    print("  [PASS] Follower persists a new term before appending entries of it (crash at the term write)")


def scenario_compaction_under_load(td):
    """Bursts of concurrent writes while every apply compacts the log: each must
    commit promptly on a healthy node."""
    node = PNode(os.path.join(td), 0, CLIENT_BASE, METRICS_BASE, f"127.0.0.1:{CLIENT_BASE}",
                 ("--raft-snapshot-every", "1"), name="compact")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead")
        deadline, rounds = time.monotonic() + 15, 0
        while time.monotonic() < deadline:
            rounds += 1
            burst = [Pending(node, rounds * 100 + i + 1, 1) for i in range(8)]
            for p in burst:
                p.join(10)
            assert all(p.status == "ok" for p in burst), \
                f"burst {rounds}: writes not committed on a healthy node: {[p.status for p in burst]}"
    finally:
        node.kill()
    print(f"  [PASS] {rounds} write bursts with compaction after every entry: all committed")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=1, help="fault schedule and client choices (default 1)")
    ap.add_argument("--seconds", type=int, default=45, help="length of each random run (default 45)")
    ap.add_argument("--only", action="append", help="run only these: partitioned_leader, stale_leader, isolated_follower, "
                    "overwritten_entry, term_before_log, compaction_under_load, random3, random5")
    ap.add_argument("--strict", action="store_true", help="known failures fail the run")
    ap.add_argument("--keep", action="store_true", help="keep the data directory and node logs")
    args = ap.parse_args()
    checker_self_test()
    tests = {
        "partitioned_leader": scenario_partitioned_leader,
        "stale_leader": scenario_stale_leader,
        "isolated_follower": scenario_isolated_follower,
        "overwritten_entry": scenario_overwritten_entry,
        "term_before_log": scenario_term_before_log,
        "compaction_under_load": scenario_compaction_under_load,
        "random3": lambda td: random_run(td, 3, args.seed, args.seconds),
        "random5": lambda td: random_run(td, 5, args.seed, args.seconds),
    }
    td = tempfile.mkdtemp(prefix="strata-raft-partition-")
    print(f"seed {args.seed}" + (f", data in {td}" if args.keep else ""))
    failed = []
    try:
        for name in args.only or tests:
            try:
                tests[name](td)
            except Exception as e:
                failed.append(name)
                print(f"  [FAIL] {name}: {type(e).__name__}: {e}", flush=True)
            sys.stdout.flush()
    finally:
        if not args.keep:
            shutil.rmtree(td, ignore_errors=True)
    for k in known_failures:
        print(f"  [KNOWN FAILURE] {k}")
    if failed or (args.strict and known_failures):
        print(f"RAFT PARTITION TESTS FAILED: {failed or 'known failures (--strict)'} (--seed {args.seed})")
        sys.exit(1)
    print("RAFT PARTITION TESTS PASSED" + (f" ({len(known_failures)} known failure(s))" if known_failures else "!"))


if __name__ == "__main__":
    main()
