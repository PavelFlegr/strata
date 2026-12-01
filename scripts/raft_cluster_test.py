#!/usr/bin/env python3
"""Cluster-mode (Raft) tests: leader election, replicated writes visible on every
node, follower writes rejected with the leader hint, leader SIGKILL without losing
acked writes, restart catch-up, catch-up via snapshot after log compaction, a
single-node cluster, and standalone mode unaffected.

Ports 17700-17730 (client) and 17740-17760 (/healthz); data under a temp dir."""
import hashlib
import hmac
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from review_regression_test import (  # noqa: E402
    OP_CREATE_DB, OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PUT_BATCH, OP_ROW_DATA, OP_SET_TTL,
    OP_TX_BATCH, OP_TX_BEGIN, OP_ADD_CONSTRAINT, OP_DEFINE_VIEW, OP_USE_DB, OP_TX_ID, SRV_BIN, Conn, err_code,
    mutate_pay, name_pay)
from strata_proc import start_server, wait_port_free  # noqa: E402

OP_STATS = 0x05
OP_AUTH = 0x06
OP_RESERVE_IDS = 0x13
OP_STATS_DATA = 0x87
OP_RESERVED = 0x82
OP_AUTH_CHALLENGE = 0x88
OP_RAFT_VOTE = 0x30
OP_RAFT_VOTE_RESP = 0x8D
ERR_NOT_LEADER = 421
ERR_UNSUPPORTED = 501
CLI_BIN = os.path.join(os.path.dirname(SRV_BIN), "strata-lats-cli")
SECRET = b"raft-test-secret"


class Node:
    def __init__(self, td, nid, port, mport, peers, extra=(), name=None, env=None):
        """env: the server's environment (None: this process's), kept across restarts."""
        self.nid, self.port, self.mport = nid, port, mport
        self.env = env
        name = name or f"node{nid}"
        self.data = os.path.join(td, name, "data.img")
        os.makedirs(os.path.dirname(self.data), exist_ok=True)
        self.log = os.path.join(td, f"{name}.log")
        self.args = [SRV_BIN, "--port", str(port), "--metrics-port", str(mport), "--data", self.data]
        if peers:
            self.args += ["--raft-id", str(nid), "--raft-peers", peers]
        self.args += list(extra)
        self.proc = None

    def start(self):
        """Start the node and wait until this process (not a stale server left on
        the port by an earlier run) reports it is listening. The output is appended
        to self.log, so a restarted node's log keeps the earlier runs."""
        # /healthz answers would come from a stale server too, so its port must be free
        wait_port_free(self.mport)
        try:
            self.proc = start_server(self.args, self.port, self.log, env=self.env)
        except RuntimeError as exc:
            raise RuntimeError(f"node {self.nid}: {exc}") from None
        return self

    def kill(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
        self.proc = None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def health(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.mport}/healthz", timeout=2) as r:
            return json.loads(r.read())

    def conn(self, secret=None):
        c = Conn(self.port)
        if secret:
            op, nonce = c.rpc(OP_AUTH)
            assert op == OP_AUTH_CHALLENGE, op
            assert c.rpc(OP_AUTH, hmac.new(secret, nonce, hashlib.sha256).digest())[0] == OP_OK
        return c

    def log_text(self):
        with open(self.log) as f:
            return f.read()


def peers_arg(ports):
    return ",".join(f"127.0.0.1:{p}" for p in ports)


def wait_for(cond, what, timeout=10.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = cond()
            if last:
                return last
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what} (last: {last})")


def wait_for_leader(nodes):
    """Exactly one leader among the live nodes, and every live node follows it."""
    def check():
        live = [n for n in nodes if n.alive()]
        hs = {n.nid: n.health() for n in live}
        leaders = [n for n in live if hs[n.nid]["role"] == "leader"]
        if len(leaders) != 1:
            return None
        lead = leaders[0]
        term = hs[lead.nid]["term"]
        if all(h["term"] == term and h["leader"] == lead.nid for h in hs.values()):
            return lead
        return None
    return wait_for(check, "a single agreed leader")


def wait_caught_up(nodes, leader):
    """Every live node has applied everything the leader has committed."""
    def check():
        target = leader.health()["commit"]
        return all(n.health()["applied"] >= target for n in nodes if n.alive())
    wait_for(check, "followers to apply the leader's commits")


def get_row(c, key):
    op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, key))
    if op != OP_ROW_DATA:
        assert op == OP_ERR, op
        return None
    _, k1, k2, blen = struct.unpack(">qqqH", pay[:26])
    return k1, k2, pay[26:26 + blen]


def put(c, key, k1, k2=0, blob=b""):
    op, pay = c.rpc(OP_MUTATE, mutate_pay(key, k1, k2, blob))
    assert op == OP_OK, (op, pay)


def reserve(c, seq_id, cnt):
    op, pay = c.rpc(OP_RESERVE_IDS, struct.pack(">II", seq_id, cnt))
    assert op == OP_RESERVED, (op, pay)
    return struct.unpack(">q", pay[:8])[0]


def not_leader_hint(op, pay):
    assert op == OP_ERR and err_code(pay) == ERR_NOT_LEADER, (op, pay)
    leader_id, alen = struct.unpack(">iH", pay[4:10])
    return leader_id, pay[10:10 + alen].decode()


def test_election_and_replication(nodes):
    leader = wait_for_leader(nodes)
    c = leader.conn(SECRET)
    for k in range(1, 41):
        put(c, k, k * 10, k, b"doc %d" % k)
    rows = [(1000 + i, i, 7) for i in range(50)]
    pay = struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)
    assert c.rpc(OP_PUT_BATCH, pay)[0] == OP_OK
    frames = [mutate_pay(2000, 1, 2), mutate_pay(2001, 3, 4), mutate_pay(5, 0, kind=3)]
    batch = struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames)
    assert c.rpc(OP_TX_BATCH, batch)[0] == OP_OK
    assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 6, 3600 * 1000))[0] == OP_OK
    assert c.rpc(OP_CREATE_DB, name_pay(b"tenant"))[0] == OP_OK
    first_ids = reserve(c, 0, 10)
    assert c.rpc(OP_USE_DB, name_pay(b"tenant"))[0] == OP_OK
    put(c, 1, 555)
    c.close()
    wait_caught_up(nodes, leader)
    for n in nodes:
        r = n.conn(SECRET)
        assert get_row(r, 3) == (30, 3, b"doc 3"), (n.nid, get_row(r, 3))
        assert get_row(r, 5) is None, "TX_BATCH delete not replicated"
        assert get_row(r, 1049)[:2] == (49, 7) and get_row(r, 2001)[:2] == (3, 4)
        assert r.rpc(OP_USE_DB, name_pay(b"tenant"))[0] == OP_OK
        assert get_row(r, 1)[0] == 555, "write in a created DB not replicated"
        r.close()
    print("  [PASS] Leader elected; MUTATE/PUT_BATCH/TX_BATCH/SET_TTL/CREATE_DB/RESERVE_IDS replicated to all nodes")
    return first_ids


def test_follower_rejects_writes(nodes):
    leader = wait_for_leader(nodes)
    follower = next(n for n in nodes if n is not leader)
    c = follower.conn(SECRET)
    lid, addr = not_leader_hint(*c.rpc(OP_MUTATE, mutate_pay(77, 1)))
    assert lid == leader.nid and addr == f"127.0.0.1:{leader.port}", (lid, addr)
    assert get_row(c, 77) is None
    # Interactive TX and CHECK constraints are refused in cluster mode
    op, pay = c.rpc(OP_TX_BEGIN)
    assert op == OP_ERR and err_code(pay) == ERR_UNSUPPORTED, (op, pay)
    op, pay = c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 1, 0, 1, 0, 0) + b"\0")
    assert op == OP_ERR and err_code(pay) == ERR_UNSUPPORTED, (op, pay)
    op, pay = c.rpc(OP_DEFINE_VIEW, name_pay(b"v"))
    assert op == OP_ERR and err_code(pay) == ERR_UNSUPPORTED, (op, pay)
    # Follower reads are served locally
    assert get_row(c, 2)[:2] == (20, 2)
    c.close()
    # The CLI reports the role
    out = subprocess.run([CLI_BIN, "--port", str(follower.port), "--auth-secret", SECRET.decode(), "stats"],
                         capture_output=True, text=True, timeout=5).stdout
    assert "role=follower" in out and f"leader={leader.nid}" in out, out
    print("  [PASS] Follower write -> 421 with leader id/address; TX/constraints/views -> 501; CLI stats shows role")


def test_leader_failover(nodes, first_ids):
    leader = wait_for_leader(nodes)
    c = leader.conn(SECRET)
    acked = []
    for k in range(3000, 3030):
        put(c, k, k + 1)
        acked.append(k)
    c.close()
    leader.kill()
    new_leader = wait_for_leader(nodes)
    assert new_leader is not leader
    c = new_leader.conn(SECRET)
    for k in acked:
        assert get_row(c, k) == (k + 1, 0, b""), f"acked write {k} lost after leader failover"
    # Sequences continue: a new leader never hands out ids issued before
    assert reserve(c, 0, 5) >= first_ids + 10
    for k in range(3100, 3110):
        put(c, k, 1)
    c.close()
    print(f"  [PASS] SIGKILL of leader {leader.nid}: node {new_leader.nid} elected, all {len(acked)} acked writes kept")
    return leader


def test_restart_catches_up(nodes, dead):
    dead.start()
    leader = wait_for_leader(nodes)
    wait_caught_up(nodes, leader)
    c = dead.conn(SECRET)
    assert get_row(c, 3105) == (1, 0, b""), "restarted node missed writes made while it was down"
    assert get_row(c, 3001)[0] == 3002
    c.close()
    print(f"  [PASS] Restarted node {dead.nid} caught up from the log")


def test_snapshot_catch_up(nodes):
    leader = wait_for_leader(nodes)
    lagger = next(n for n in nodes if n is not leader)
    lagger.kill()
    c = leader.conn(SECRET)
    # Far more entries than --raft-snapshot-every: the leader compacts them away
    for k in range(4000, 4120):
        put(c, k, k * 2, 0, b"snap %d" % k)
    c.close()
    wait_for(lambda: "log compacted" in leader.log_text(), "leader log compaction")
    assert os.path.exists(leader.data + ".snap.meta")
    # The lagging node is the leader's only live follower during the transfer, so
    # the cluster needs it back to commit anything
    other = next(n for n in nodes if n is not leader and n is not lagger)
    other.kill()
    lagger.start()
    wait_for(lambda: "installed snapshot" in lagger.log_text(), "snapshot install on the lagging node", 20)
    leader = wait_for_leader(nodes)
    wait_caught_up(nodes, leader)
    c = leader.conn(SECRET)
    put(c, 4500, 9)
    c.close()
    wait_caught_up(nodes, leader)
    r = lagger.conn(SECRET)
    assert get_row(r, 4007) == (8014, 0, b"snap 4007"), get_row(r, 4007)
    assert get_row(r, 3105) == (1, 0, b""), "state from before the snapshot missing"
    assert get_row(r, 4500)[0] == 9, "entries after the snapshot not applied"
    assert r.rpc(OP_USE_DB, name_pay(b"tenant"))[0] == OP_OK and get_row(r, 1)[0] == 555
    r.close()
    other.start()
    wait_caught_up(nodes, wait_for_leader(nodes))
    r = other.conn(SECRET)
    assert get_row(r, 4500)[0] == 9
    r.close()
    print(f"  [PASS] Node {lagger.nid} behind the compacted log caught up via snapshot transfer")


def test_cluster(td):
    ports = [17701, 17702, 17703]
    peers = peers_arg(ports)
    nodes = [Node(td, i, ports[i], 17741 + i, peers,
                  ("--auth-secret", SECRET.decode(), "--raft-snapshot-every", "25")) for i in range(3)]
    try:
        for n in nodes:
            n.start()
        first_ids = test_election_and_replication(nodes)
        test_follower_rejects_writes(nodes)
        dead = test_leader_failover(nodes, first_ids)
        test_restart_catches_up(nodes, dead)
        test_snapshot_catch_up(nodes)
    except Exception:
        for n in nodes:
            print(f"--- node {n.nid} log ---\n{n.log_text()[-3000:]}")
        raise
    finally:
        for n in nodes:
            n.kill()


def test_single_node(td):
    node = Node(td, 0, 17709, 17749, peers_arg([17709]), name="single")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead")
        c = node.conn()
        for k in range(1, 11):
            put(c, k, k)
        assert get_row(c, 4) == (4, 0, b"")
        c.close()
        node.kill()
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead again")
        c = node.conn()
        assert get_row(c, 10) == (10, 0, b"")
        put(c, 11, 11)
        c.close()
        h = node.health()
        assert h["applied"] == h["commit"] and h["leader"] == 0
    finally:
        node.kill()
    print("  [PASS] Single-node cluster elects itself, commits, and recovers across SIGKILL")


def raft_record(index, term, data, mark=0):
    """A .raftlog record as the server writes it (mark: last index known durable)."""
    head = struct.pack("<IIqq", 0x32524C52, len(data), index, term)
    rec = bytearray(head + struct.pack("<IIq", 0, zlib.crc32(head), mark) + data)
    struct.pack_into("<I", rec, 24, zlib.crc32(rec))
    return bytes(rec)


def last_record_offset(log):
    """Offset of the last record in .raftlog bytes."""
    off, last = 32, None
    while off + 40 <= len(log):
        last = off
        off += 40 + struct.unpack_from("<I", log, off + 4)[0]
    return last


def test_raftlog_recovery(td):
    node = Node(td, 0, 17710, 17750, peers_arg([17710]), name="logrec")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead")
        c = node.conn()
        for k in range(1, 6):
            put(c, k, k, 0, b"x" * 100)
        c.close()
        node.kill()
        log = node.data + ".raftlog"
        good = open(log, "rb").read()
        # A torn tail (half a record) is cut off and the node starts
        with open(log, "ab") as f:
            f.write(good[32:32 + 40])
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "restart after torn tail")
        c = node.conn()
        assert get_row(c, 5) == (5, 0, b"x" * 100)
        c.close()
        node.kill()
        assert open(log, "rb").read()[:len(good)] == good
        # Power lost mid-sync: a torn record, then a later one that reached the disk.
        # Its durable mark (an index before the torn one) shows the torn one was never
        # synced, so it is a torn tail too
        idx = struct.unpack_from("<q", good, last_record_offset(good) + 8)[0]
        torn = bytearray(raft_record(idx + 1, 1, b"y" * 64, mark=idx))
        torn[50] ^= 0xFF
        with open(log, "ab") as f:
            f.write(bytes(torn) + raft_record(idx + 2, 1, b"z" * 64, mark=idx))
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "restart after an unsynced torn record")
        node.kill()
        assert open(log, "rb").read()[:len(good)] == good
        # A damaged record with valid ones after it refuses to start
        damaged = bytearray(open(log, "rb").read())
        damaged[32 + 40] ^= 0xFF
        open(log, "wb").write(bytes(damaged))
        r = subprocess.run(node.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and "corrupt at byte 32" in r.stdout, (r.returncode, r.stdout)
    finally:
        node.kill()
    print("  [PASS] .raftlog: torn tail truncated on restart, mid-log corruption refuses to start")


def test_standalone_unchanged(td):
    node = Node(td, 0, 17708, 17748, None, name="standalone")
    try:
        node.start()
        assert node.health()["role"] == "standalone"
        c = node.conn()
        put(c, 1, 2)
        op, pay = c.rpc(OP_TX_BEGIN)
        assert op == OP_TX_ID, "interactive TX must still work standalone"
        op, pay = c.rpc(OP_STATS)
        assert op == OP_STATS_DATA and pay[24:64] == bytes(40), "standalone STATS changed"
        # Standalone takes no part in Raft
        op, pay = c.rpc(OP_RAFT_VOTE, struct.pack(">qIqq", 1, 1, 0, 0))
        assert op == OP_ERR and err_code(pay) == ERR_UNSUPPORTED
        c.close()
        for suffix in (".raft", ".raftlog", ".raftapply"):
            assert not os.path.exists(node.data + suffix), suffix
        out = subprocess.run([CLI_BIN, "--port", str(node.port), "stats"], capture_output=True, text=True,
                             timeout=5).stdout
        assert out.startswith("STATS") and "role=standalone" in out, out
    finally:
        node.kill()
    print("  [PASS] Standalone mode: role standalone, interactive TX works, no Raft files or RPCs")


def test_bad_flags(td):
    data = os.path.join(td, "bad.img")
    for extra in (["--raft-id", "0"], ["--raft-id", "3", "--raft-peers", peers_arg([1, 2, 3])],
                  ["--raft-id", "0", "--raft-peers", "127.0.0.1"]):
        r = subprocess.run([SRV_BIN, "--port", "17707", "--data", data, *extra], capture_output=True,
                           text=True, timeout=5)
        assert r.returncode == 2, (extra, r.returncode, r.stdout)
    print("  [PASS] Invalid --raft-id/--raft-peers refuse to start")


def main():
    td = tempfile.mkdtemp(prefix="strata-raft-")
    try:
        test_bad_flags(td)
        test_standalone_unchanged(td)
        test_single_node(td)
        test_raftlog_recovery(td)
        test_cluster(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print("ALL RAFT CLUSTER TESTS PASSED!")


if __name__ == "__main__":
    main()
