#!/usr/bin/env python3
"""Cluster-mode regression tests for hazards around snapshots, durability and
malformed input:
  - a snapshot file the leader can't read, or that is damaged, is never installed
    (and never replaced by an empty one);
  - snapshot catch-up finishes when the follower's fsync outlasts the RPC timeout,
    and while writes keep triggering new snapshots;
  - the leader does not apply entries before its own log is durable;
  - a deposed leader waits a full election timeout before campaigning;
  - appends a follower rejects still keep it from campaigning, and say where its
    log conflicts;
  - a replicated entry whose frame length disagrees with the entry is refused;
  - a torn log entry holding record-shaped client data doesn't stop startup;
  - a standalone data directory can't be turned into a cluster member, and a
    member's can't be run standalone;
  - with --uring, blocked client writes don't delay a peer's RPCs;
  - a member list naming one server twice (or this node in another slot, i.e. a
    wrong --raft-id) is refused at startup;
  - a reply naming another member than the one dialled, and an RPC claiming our
    own id, count for nothing, so a misconfigured node can't elect itself;
  - .raft term/vote survives a torn write of its newest record, and a file in the
    older single-record format is read;
  - a leader read waits for writes proposed before it, so a PATCH proposed before a
    TTL expired can't revive a row a read in between saw as absent.

Ports 18100-18199; data under a temp dir. The slow-disk cases need gcc."""
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raft_cluster_test import (  # noqa: E402
    OP_RAFT_VOTE, OP_RAFT_VOTE_RESP, Node, get_row, peers_arg, put, wait_caught_up, wait_for, wait_for_leader)
from review_regression_test import (  # noqa: E402
    OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_SET_TTL, Conn, err_code, frame, mutate_pay, read_frame)
from model_test import PATCH_ADD, patch_pay  # noqa: E402
from uring_support import uring_available  # noqa: E402

OP_RAFT_APPEND = 0x31
OP_RAFT_APPEND_RESP = 0x8E
OP_RAFT_SNAPSHOT = 0x32
OP_RAFT_SNAPSHOT_RESP = 0x92
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
KEYS = range(1, 101)


def make_cluster(td, name, base_port, extra=(), env=None):
    """Three nodes on base_port..+2 (/healthz on base_port+5..+7). env, if given, is
    every node's environment (e.g. SlowDisk.env() to slow all their disks)."""
    ports = [base_port + i for i in range(3)]
    return [Node(os.path.join(td, name), i, ports[i], base_port + 5 + i, peers_arg(ports), extra, env=env)
            for i in range(3)]


def kill_all(nodes):
    for n in nodes:
        n.kill()


def put_all(node, keys, offset=1000):
    c = node.conn()
    for k in keys:
        put(c, k, offset + k)
    c.close()


def assert_has_all(node, keys, offset=1000):
    c = node.conn()
    missing = [k for k in keys if get_row(c, k) != (offset + k, 0, b"")]
    c.close()
    assert not missing, f"node {node.nid} is missing or has wrong rows for keys {missing[:10]}"


def leave_one_behind(nodes):
    """Kills a follower and writes until the leader compacted what it missed."""
    for n in nodes:
        n.start()
    leader = wait_for_leader(nodes)
    lagger = next(n for n in nodes if n is not leader)
    lagger.kill()
    # Long enough for the leader to stop keeping log entries for it
    time.sleep(1)
    put_all(leader, KEYS)
    wait_for(lambda: "log compacted" in leader.log_text(), "leader log compaction")
    time.sleep(0.5)
    return leader, lagger


def test_unreadable_or_damaged_snapshot_file(td):
    nodes = make_cluster(td, "damaged", 18100, ("--raft-snapshot-every", "20"))
    try:
        leader, lagger = leave_one_behind(nodes)
        files = [leader.data + f".snap.s{i}.wal" for i in range(16)]
        victim = max(files, key=os.path.getsize)
        good = open(victim, "rb").read()
        assert good

        def expect_not_installed(message, node):
            wait_for(lambda: message in node.log_text(), f"'{message}'")
            time.sleep(0.5)
            assert "installed snapshot" not in lagger.log_text(), "a bad snapshot was installed"
            assert lagger.health()["applied"] < leader.health()["applied"]

        # Unreadable (root ignores the mode bits, so a symlink loop: open fails ELOOP)
        os.rename(victim, victim + ".bak")
        os.symlink(victim, victim)
        lagger.start()
        expect_not_installed("snapshot transfer aborted", leader)
        lagger.kill()
        os.unlink(victim)
        # Missing altogether
        lagger.start()
        time.sleep(1)
        assert "installed snapshot" not in lagger.log_text(), "a snapshot with a missing file was installed"
        lagger.kill()
        # Same length, different content: only the manifest CRC can tell
        with open(victim, "wb") as f:
            f.write(bytes([good[0] ^ 0xFF]) + good[1:])
        lagger.start()
        expect_not_installed("does not match the manifest", lagger)
        with open(victim, "wb") as f:
            f.write(good)
        os.unlink(victim + ".bak")
        wait_for(lambda: "installed snapshot" in lagger.log_text(), "install of the repaired snapshot", 20)
        wait_caught_up(nodes, wait_for_leader(nodes))
        assert_has_all(lagger, KEYS)
    finally:
        kill_all(nodes)
    print("  [PASS] Unreadable, missing or damaged snapshot files are never installed")


def build_slowsync(td):
    if not shutil.which("gcc"):
        return None
    so = os.path.join(td, "slowsync.so")
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-o", so, os.path.join(SCRIPTS, "faultinject", "slowsync.c"),
                    "-ldl"], check=True)
    return so


class SlowDisk:
    """The slowsync shim: while armed, fdatasync/fsync of a file whose path contains
    pattern takes ms longer in nodes run with env(). Every delay appends the file's
    path to a record file, so a test can check the slow path really ran."""

    def __init__(self, td, so, pattern, ms):
        tag = f"slow-{pattern.strip('.')}-{ms}"
        self.trigger = os.path.join(td, tag)
        self.record = os.path.join(td, tag + ".delays")
        self.shim_vars = {"LD_PRELOAD": so, "SLOW_TRIGGER": self.trigger, "SLOW_PATTERN": pattern,
                          "SLOW_MS": str(ms), "SLOW_RECORD": self.record}

    def env(self):
        return {**os.environ, **self.shim_vars}

    def start(self, node):
        """Starts node with the shim, which it then keeps across restarts."""
        node.env = self.env()
        node.start()

    def arm(self):
        open(self.trigger, "w").close()

    def disarm(self):
        os.unlink(self.trigger)

    def delayed_paths(self):
        """The paths whose syncs were delayed so far, one entry per delay."""
        try:
            with open(self.record) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []


def transfers(node):
    return node.log_text().count("raft: received snapshot at index")


def test_snapshot_with_slow_follower_fsync(td, so):
    nodes = make_cluster(td, "slowsnap", 18110, ("--raft-snapshot-every", "20"))
    disk = SlowDisk(td, so, "snapin.blobs", 1500)
    try:
        leader, lagger = leave_one_behind(nodes)
        disk.arm()
        disk.start(lagger)
        wait_for(lambda: "installed snapshot" in lagger.log_text(), "install despite a 1.5 s fsync", 20)
        # Otherwise the test would pass just as well if the shim never matched the file
        delayed = disk.delayed_paths()
        assert any(path.startswith(lagger.data + ".snapin.blobs") for path in delayed), \
            f"the follower's snapshot fsync was never slowed (delayed: {delayed})"
        wait_caught_up(nodes, wait_for_leader(nodes))
        assert_has_all(lagger, KEYS)
        assert transfers(lagger) == 1, lagger.log_text()
    finally:
        kill_all(nodes)
    print("  [PASS] Snapshot catch-up finishes when one fsync takes 3x the RPC timeout")


def test_snapshot_under_writes(td, so):
    nodes = make_cluster(td, "busysnap", 18120, ("--raft-snapshot-every", "20"))
    disk = SlowDisk(td, so, ".snapin.", 25)
    stop = threading.Event()
    errors = []
    try:
        leader, lagger = leave_one_behind(nodes)

        def writer():
            # Rewrites the same values; follows the leader should a loaded host cause an election
            c = None
            try:
                c, k = leader.conn(), 0
                while not stop.is_set():
                    key = 1 + k % 100
                    try:
                        ok = c.rpc(OP_MUTATE, mutate_pay(key, 1000 + key))[0] == OP_OK
                    except (OSError, ConnectionError):
                        ok = False
                    if not ok:
                        c.close()
                        c = None
                        if stop.is_set():
                            break
                        c = wait_for_leader([n for n in nodes if n.alive()]).conn()
                    k += 1
                    time.sleep(0.005)
            except BaseException as exc:
                errors.append(exc)
            finally:
                if c is not None:
                    c.close()

        def lag():
            return wait_for_leader(nodes).health()["applied"] - lagger.health()["applied"]

        def compactions():
            return sum(n.log_text().count("log compacted") for n in nodes)

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        disk.arm()
        disk.start(lagger)
        wait_for(lambda: "installed snapshot" in lagger.log_text(), "install while writes continue", 20)
        # It must then keep up from the log instead of needing snapshot after snapshot
        wait_for(lambda: lag() < 20, "the follower to catch up")
        before = transfers(lagger)
        time.sleep(3)
        # Each election may cost one more transfer; without retained entries there were dozens
        assert transfers(lagger) - before <= 3, f"{transfers(lagger)} snapshot transfers under steady writes"
        count = compactions()
        wait_for(lambda: compactions() > count, "snapshots to go on after the transfer")
        stop.set()
        thread.join(10)
        assert not thread.is_alive(), "writer thread hung"
        assert not errors, errors
        wait_caught_up(nodes, wait_for_leader(nodes))
        assert_has_all(lagger, KEYS)
    finally:
        stop.set()
        kill_all(nodes)
    print("  [PASS] Snapshot catch-up finishes while writes keep triggering snapshots")


def test_leader_applies_only_durable_entries(td, so):
    nodes = make_cluster(td, "durable", 18130)
    disk = SlowDisk(td, so, ".raftlog", 3000)
    try:
        # Only node 0's disk is slow, and it must lead: start it with node 1 first
        disk.start(nodes[0])
        nodes[1].start()
        nodes[2].start()
        leader = wait_for_leader(nodes)
        for _ in range(30):
            if leader is nodes[0]:
                break
            other = leader
            other.kill()
            leader = wait_for_leader(nodes)
            other.start()
            leader = wait_for_leader(nodes)
        assert leader is nodes[0], "could not make the slow node lead"
        put_all(leader, [1])
        wait_caught_up(nodes, leader)
        before = leader.health()["applied"]
        disk.arm()
        replies = []
        c = leader.conn()
        thread = threading.Thread(target=lambda: replies.append(c.rpc(OP_MUTATE, mutate_pay(2, 22))), daemon=True)
        thread.start()
        wait_for(lambda: leader.health()["commit"] > before, "the followers to commit the entry", 2)
        time.sleep(0.5)
        assert leader.health()["applied"] == before and not replies, \
            f"applied before the leader's log was durable: {leader.health()} {replies}"
        thread.join(10)
        assert replies and replies[0][0] == OP_OK, replies
        disk.disarm()
        c.close()
    finally:
        kill_all(nodes)
    print("  [PASS] Leader applies (and acks) an entry only once its own log holds it durably")


def vote_rpc(conn, term, candidate, last_index=0, last_term=0):
    op, pay = conn.rpc(OP_RAFT_VOTE, struct.pack(">qIqq", term, candidate, last_index, last_term))
    assert op == OP_RAFT_VOTE_RESP, (op, pay)
    return struct.unpack(">qIB", pay[:13])


def test_deposed_leader_waits(td):
    nodes = make_cluster(td, "deposed", 18140)
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        # Well past the election deadline the leader had when it won
        time.sleep(1)
        term = leader.health()["term"]
        c = leader.conn()
        # A candidate with a newer term but an empty log: deposes, gets no vote
        _, _, granted = vote_rpc(c, term + 1, (leader.nid + 1) % 3)
        assert not granted
        c.close()
        time.sleep(0.15)
        h = leader.health()
        assert h["term"] == term + 1 and h["role"] == "follower", f"deposed leader campaigned at once: {h}"
        wait_for_leader(nodes)
    finally:
        kill_all(nodes)
    print("  [PASS] A deposed leader waits a full election timeout before campaigning")


def append_with_entry(term, leader_id, entry):
    return struct.pack(">qIqqqI", term, leader_id, 0, 0, 0, 1) + struct.pack(">qI", term, len(entry)) + entry


def test_malformed_entry_refused(td):
    node = make_cluster(td, "malformed", 18150)[0]
    try:
        node.start()
        prefix = struct.pack("<qq", 0, 0)
        frame = struct.pack(">HBBII", 0x5354, 1, OP_MUTATE, 1, 100000) + b"x" * 10
        for entry in (prefix + frame, prefix + frame[:5], prefix[:8]):
            c = node.conn()
            op, pay = c.rpc(OP_RAFT_APPEND, append_with_entry(1000, 1, entry))
            assert op == OP_ERR and err_code(pay) == 400, (op, pay)
            c.close()
        assert node.alive() and node.health()["term"] < 1000
    finally:
        node.kill()
    print("  [PASS] APPEND with an entry whose frame length disagrees with it is refused")


def append(conn, term, prev_idx, prev_term, entry_terms=()):
    """An APPEND of no-op entries from node 1. Returns (ok, conflict_term, conflict_index)."""
    pay = struct.pack(">qIqqqI", term, 1, prev_idx, prev_term, 0, len(entry_terms))
    pay += b"".join(struct.pack(">qI", t, 16) + struct.pack("<qq", 0, 0) for t in entry_terms)
    op, reply = conn.rpc(OP_RAFT_APPEND, pay)
    assert op == OP_RAFT_APPEND_RESP and len(reply) == 37, (op, reply)
    _, _, _, ok, conflict_term, conflict_index = struct.unpack(">qIqBqq", reply)
    return ok, conflict_term, conflict_index


def test_rejected_appends_keep_follower_waiting(td):
    """A leader looking for where a divergent log matches only sends appends that
    are rejected. The follower must not campaign against it meanwhile."""
    node = make_cluster(td, "rejects", 18180)[0]  # the other two members never start
    term = 1000
    try:
        node.start()
        c = node.conn()
        assert append(c, term, 0, 0, (5, 5, 5))[0] == 1
        assert append(c, term, 3, 6) == (0, 5, 1), "conflicting term and its first index"
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            assert append(c, term, 100, 7) == (0, 0, 4), "log end + 1 of a shorter log"
            time.sleep(0.05)
        h = node.health()
        assert (h["role"], h["term"]) == ("follower", term), f"campaigned against a live leader: {h}"
        c.close()
    finally:
        node.kill()
    print("  [PASS] Rejected appends report the conflict and still count as hearing from the leader")


def test_standalone_data_refused(td):
    standalone = Node(td, 0, 18160, 18165, None, name="convert")
    clustered = Node(td, 0, 18160, 18165, peers_arg([18160]), name="convert")
    try:
        standalone.start()
        put_all(standalone, [1])
        standalone.kill()
        r = subprocess.run(clustered.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and "standalone data" in r.stdout, (r.returncode, r.stdout)
        assert not os.path.exists(clustered.data + ".raft")
        standalone.start()
        assert_has_all(standalone, [1])
        standalone.kill()
        # An empty standalone directory holds nothing followers could miss
        empty = Node(td, 0, 18160, 18165, None, name="empty")
        empty.start()
        empty.kill()
        member = Node(td, 0, 18160, 18165, peers_arg([18160]), name="empty")
        member.start()
        wait_for(lambda: member.health()["role"] == "leader", "single node to lead")
        put_all(member, [1])
        member.kill()
        member.start()
        member.kill()
    finally:
        standalone.kill()
        clustered.kill()
    print("  [PASS] Cluster mode refuses a directory with standalone data, which stays usable standalone")


def test_member_data_refused_standalone(td):
    member = Node(td, 0, 18162, 18167, peers_arg([18162]), name="leaver")
    standalone = Node(td, 0, 18162, 18167, None, name="leaver")
    try:
        member.start()
        wait_for(lambda: member.health()["role"] == "leader", "single node to lead")
        put_all(member, [1])
        member.kill()
        r = subprocess.run(standalone.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and "belongs to a cluster member" in r.stdout, (r.returncode, r.stdout)
        assert "To leave the cluster" in r.stdout, r.stdout
        # Leaving deliberately, as the message says, keeps the data and is one-way
        for suffix in (".raft", ".raftlog", ".raftapply", ".raftredo"):
            os.unlink(standalone.data + suffix)
        standalone.start()
        assert_has_all(standalone, [1])
        standalone.kill()
        r = subprocess.run(member.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and "standalone data" in r.stdout, (r.returncode, r.stdout)
    finally:
        member.kill()
        standalone.kill()
    print("  [PASS] A member's directory doesn't start standalone until it deliberately leaves the cluster")


def log_record(index, term, data, mark=0):
    """A .raftlog record as the server writes it (mark: last index known durable)."""
    head = struct.pack("<IIqq", 0x32524C52, len(data), index, term)
    rec = bytearray(head + struct.pack("<IIq", 0, zlib.crc32(head), mark) + data)
    struct.pack_into("<I", rec, 24, zlib.crc32(rec))
    return bytes(rec)


def test_torn_entry_holding_a_record(td):
    """Client data shaped like a log record, inside the entry a crash cut short, is
    not a record following it. A damaged length must still not hide later records."""
    node = Node(td, 0, 18163, 18168, peers_arg([18163]), name="tornrec")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead")
        put_all(node, [1])
        h = node.health()
        node.kill()
        # What a crash in the middle of appending the next entry leaves behind
        log = node.data + ".raftlog"
        data = log_record(7, 1, b"abcd") + b"x" * 200
        with open(log, "ab") as f:
            f.write(log_record(h["applied"] + 1, h["term"], data)[:-20])
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "restart after the torn entry")
        assert_has_all(node, [1])
        put_all(node, [3])
        node.kill()
        # The first record's length, now reaching past the end of the file
        damaged = bytearray(open(log, "rb").read())
        struct.pack_into("<I", damaged, 32 + 4, 100000)
        open(log, "wb").write(bytes(damaged))
        r = subprocess.run(node.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and "corrupt at byte 32" in r.stdout, (r.returncode, r.stdout)
    finally:
        node.kill()
    print("  [PASS] .raftlog: record-shaped data in a torn entry is truncated with it; a bad length still refuses")


def test_uring_peer_not_blocked_by_client_writes(td):
    if not uring_available():
        print("  [SKIP] --uring peer connections: io_uring is not available")
        return
    nodes = make_cluster(td, "uring", 18170, ("--uring",))
    clients = []
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        put_all(leader, [1])
        peer = leader.conn()
        vote_rpc(peer, 0, (leader.nid + 1) % 3)  # stale term: only makes this a peer connection
        writers = [leader.conn() for _ in range(64)]
        for n in nodes:
            if n is not leader:
                n.kill()
        # Without a quorum each write holds its ring thread for the client timeout
        for i, c in enumerate(writers):
            c.s.sendall(struct.pack(">HBBII", 0x5354, 1, OP_MUTATE, 1, len(mutate_pay(i + 10, 1))) + mutate_pay(i + 10, 1))
        clients = writers + [peer]
        time.sleep(1)
        start = time.monotonic()
        for _ in range(5):
            vote_rpc(peer, 0, (leader.nid + 1) % 3)
        took = time.monotonic() - start
        assert took < 1.0, f"peer RPCs waited {took:.1f}s behind blocked client writes"
    finally:
        for c in clients:
            c.close()
        kill_all(nodes)
    print("  [PASS] --uring: a peer connection is served while client writes block the rings")


def own_lan_ipv4():
    """A non-loopback IPv4 address of one of this machine's interfaces, or None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # no packet is sent; picks the outgoing interface
        ip = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    return None if ip.startswith("127.") or ip == "0.0.0.0" else ip


def test_misconfigured_members_refused(td):
    ports = [18190, 18191, 18192]
    cases = [
        # localhost is 127.0.0.1, so these name one server twice
        (0, f"127.0.0.1:{ports[0]},localhost:{ports[1]},127.0.0.1:{ports[1]}", "are the same address"),
        (0, f"127.0.0.1:{ports[0]},127.0.0.1:{ports[1]},127.0.0.2:{ports[1]}", "are the same address"),
        # The node started on member 0's port with the id of member 1: it would dial
        # itself as member 0 and count its own vote twice
        (1, peers_arg(ports), "is this node's own --port"),
    ]
    # One of this machine's own interface addresses is this machine too
    lan = own_lan_ipv4()
    if lan:
        cases += [
            (0, f"127.0.0.1:{ports[0]},{lan}:{ports[0]},127.0.0.1:{ports[2]}", "are the same address"),
            (1, f"{lan}:{ports[0]},127.0.0.1:{ports[1]},127.0.0.1:{ports[2]}", "is this node's own --port"),
        ]
    else:
        print("  [SKIP] own-interface address cases: no non-loopback IPv4 address")
    for nid, peers, message in cases:
        node = Node(td, nid, ports[0], 18195, peers, name="misconf")
        r = subprocess.run(node.args, capture_output=True, text=True, timeout=10)
        assert r.returncode == 2 and message in r.stdout, (peers, nid, r.returncode, r.stdout)
    print("  [PASS] A member list naming one server twice, or this node under another id, is refused")


class FakeMember:
    """A server on a member's address that grants every vote and append, but whose
    replies name member `claims` as the responder."""

    def __init__(self, port, claims):
        self.claims = claims
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            while True:
                op, rid, pay = read_frame(conn)
                term = struct.unpack(">q", pay[:8])[0]
                if op == OP_RAFT_VOTE:
                    conn.sendall(frame(OP_RAFT_VOTE_RESP, rid, struct.pack(">qIB", term, self.claims, 1)))
                elif op == OP_RAFT_APPEND:
                    reply = struct.pack(">qIqBqq", term, self.claims, 0, 1, 0, 0)
                    conn.sendall(frame(OP_RAFT_APPEND_RESP, rid, reply))
                else:
                    break
        except (OSError, ConnectionError, struct.error):
            pass
        conn.close()

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)  # wakes the accept thread
        self.sock.close()


def never_leader(node, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        h = node.health()
        assert h["role"] != "leader", f"node {node.nid} elected itself: {h}"
        time.sleep(0.05)


def test_replies_from_wrong_member_ignored(td):
    """Member 0's peers answer as each other: crediting each reply to the slot that
    was dialled would hand it a quorum of votes no real member gave."""
    ports = [18193, 18194, 18196]
    fakes = [FakeMember(ports[1], 2), FakeMember(ports[2], 1)]
    node = Node(td, 0, ports[0], 18198, peers_arg(ports), name="wrongpeer")
    try:
        node.start()
        term = node.health()["term"]
        never_leader(node, 2.0)
        # The misattributed pre-vote grants make no quorum, so it never even campaigns
        assert node.health()["term"] == term, "misattributed pre-vote grants started an election"
        assert "answers as member" in node.log_text(), node.log_text()
    finally:
        node.kill()
        for f in fakes:
            f.close()
    print("  [PASS] A reply naming another member than the one dialled is ignored")


def test_rpcs_from_own_id_ignored(td):
    ports = [18190, 18191, 18192]  # the other two members never start
    node = Node(td, 0, ports[0], 18199, peers_arg(ports), name="ownid")
    try:
        node.start()
        time.sleep(0.5)
        term = node.health()["term"]
        c = node.conn()
        _, voter, granted = vote_rpc(c, term + 100, 0, 1000, 1000)
        assert (voter, granted) == (0, 0), (voter, granted)
        op, reply = c.rpc(OP_RAFT_APPEND, append_with_entry(term + 100, 0, struct.pack("<qq", 0, 0)))
        assert op == OP_RAFT_APPEND_RESP and reply[20] == 0, (op, reply)
        snap = struct.pack(">qIqqIqB", term + 100, 0, 5, 1, 0, 0, 0)
        op, reply = c.rpc(OP_RAFT_SNAPSHOT, snap)
        assert op == OP_RAFT_SNAPSHOT_RESP and reply[12] == 0, (op, reply)
        c.close()
        h = node.health()
        assert h["term"] < term + 100 and h["leader"] != 0, f"adopted an RPC from its own id: {h}"
        assert "claim to come from our own id" in node.log_text()
    finally:
        node.kill()
    print("  [PASS] Raft RPCs claiming our own id change nothing")


def hard_state_slot(term, vote, seq):
    rec = struct.pack("<qqq", term, vote, seq)
    return rec + struct.pack("<Q", zlib.crc32(rec) | (0x32545352 << 32))


def test_hard_state_survives_torn_write(td):
    node = Node(td, 0, 18197, 18198, peers_arg([18197]), name="hardstate")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "single node to lead")
        put_all(node, [1])
        term = node.health()["term"]
        node.kill()
        # A term bump to term + 50 was cut off mid-write: the previous record holds
        with open(node.data + ".raft", "wb") as f:
            f.write(hard_state_slot(term + 5, 0, 7).ljust(512, b"\0"))
            f.write(hard_state_slot(term + 50, 0, 8)[:20] + b"\xff" * 12)
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "node with a torn .raft to lead")
        assert node.health()["term"] == term + 6, node.health()
        node.kill()
        # An older version's single record, written in place
        legacy = struct.pack("<qq", term + 20, 0)
        with open(node.data + ".raft", "wb") as f:
            f.write(legacy + struct.pack("<q", zlib.crc32(legacy)))
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "node with an old-format .raft to lead")
        assert node.health()["term"] == term + 21, node.health()
        node.kill()
        with open(node.data + ".raft", "rb") as f:
            buf = f.read()
        assert buf[:16] == legacy, "the old record was overwritten before a new one was durable"
        assert buf[512:544] == hard_state_slot(term + 21, 0, 1), buf[512:544]
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "migrated node to lead")
        assert node.health()["term"] == term + 22
        assert_has_all(node, [1])
    finally:
        node.kill()
    print("  [PASS] .raft keeps the previous term/vote when its newest record is torn, and reads the old format")


def test_read_waits_for_writes_proposed_before_it(td, so):
    """A PATCH proposed before a key's TTL passes is judged by its proposal clock, so
    it finds the row live even if it commits after the expiry. A leader read in
    between must not answer "absent" (expired): the PATCH, acked later, would then
    contradict it and bring the row back. The read waits for the PATCH instead."""
    disk = SlowDisk(td, so, ".raftlog", 2500)
    node = Node(td, 0, 18188, 18189, peers_arg([18188]), name="ttlread")
    try:
        disk.start(node)
        wait_for(lambda: node.health()["role"] == "leader", "the single node to lead")
        c = node.conn()
        put(c, 1, 100)
        assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 1, 1000))[0] == OP_OK
        ttl_set = time.monotonic()
        time.sleep(0.5)
        disk.arm()
        replies = []
        patcher = node.conn()
        thread = threading.Thread(target=lambda: replies.append(
            patcher.rpc(OP_MUTATE, patch_pay(1, [(1, PATCH_ADD, 1)]))), daemon=True)
        thread.start()
        time.sleep(0.2)
        disk.disarm()  # only the PATCH's log sync is slow
        time.sleep(max(0.0, 1.3 - (time.monotonic() - ttl_set)))  # past the expiry
        assert not replies, "the PATCH committed too early for this test"
        during = get_row(c, 1)
        thread.join(10)
        assert replies and replies[0][0] == OP_OK, replies
        after = get_row(c, 1)
        assert not (during is None and after is not None), \
            f"read saw the key expired, then the PATCH revived it: {during} -> {after}"
        assert during == after and after[0] == 101, (during, after)
        c.close()
        patcher.close()
    finally:
        node.kill()
    print("  [PASS] A leader read waits for writes proposed before it (no TTL'd row revived after reading absent)")


def test_read_clock_is_fixed_before_later_writes(td, so):
    """A read held back by an earlier slow write judges TTLs by the clock it got when it
    arrived, and a write proposed after that is stamped no earlier: a PATCH proposed
    while the read waits, before the key's TTL passes, must not find the row live if
    the read (served after the expiry) reported it absent."""
    disk = SlowDisk(td, so, ".raftlog", 2500)
    node = Node(td, 0, 18183, 18184, peers_arg([18183]), name="readclock")
    try:
        disk.start(node)
        wait_for(lambda: node.health()["role"] == "leader", "the single node to lead")
        c = node.conn()
        put(c, 1, 100)
        put(c, 2, 200)
        assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 1, 1000))[0] == OP_OK
        ttl_set = time.monotonic()
        time.sleep(0.5)
        disk.arm()
        writer, reader, patcher = node.conn(), node.conn(), node.conn()
        results = {}

        def run(name, conn, op, pay):
            results[name] = conn.rpc(op, pay)

        threads = [threading.Thread(target=run, args=("write", writer, OP_MUTATE, mutate_pay(2, 201)), daemon=True)]
        threads[0].start()
        time.sleep(0.2)
        disk.disarm()  # only the unrelated write's log sync is slow
        time.sleep(0.1)
        threads.append(threading.Thread(target=run, args=("read", reader, OP_GET, struct.pack(">Iq", 0, 1)), daemon=True))
        threads[1].start()
        time.sleep(0.1)  # the PATCH is proposed after the read arrived, before the expiry
        threads.append(threading.Thread(target=run, args=("patch", patcher, OP_MUTATE,
                                                          patch_pay(1, [(1, PATCH_ADD, 1)])), daemon=True))
        threads[2].start()
        assert time.monotonic() - ttl_set < 1.0, "too slow to propose the PATCH before the expiry"
        for t in threads:
            t.join(10)
        read_absent = results["read"][0] == OP_ERR
        patched = results["patch"][0] == OP_OK
        after = get_row(c, 1)
        assert not (read_absent and (patched or after is not None)), \
            f"read saw key 1 expired, yet the PATCH found it live: {results['patch']} -> {after}"
        for conn in (c, writer, reader, patcher):
            conn.close()
    finally:
        node.kill()
    print("  [PASS] A leader read's clock is fixed when it arrives; later writes are not stamped earlier")


def test_expired_row_stays_expired_after_failover(td, restart=False):
    """A leader read that showed a TTL'd row expired commits its clock to the log, so a
    new leader whose wall clock lags 20 s still sees the row expired (no write finds it
    live again). With restart, every node compacts its log after each entry and the
    lagging ones restart: the stamp must survive in .raftapply."""
    if not shutil.which("gcc"):
        print("  [SKIP] clock skew: gcc not found")
        return
    so = os.path.join(td, "clockskew.so")
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-o", so,
                    os.path.join(SCRIPTS, "faultinject", "clockskew.c"), "-ldl"], check=True)
    ports = [18103, 18104, 18108]
    skews = [0, -20000, -20000]
    extra = ("--raft-snapshot-every", "1") if restart else ()
    nodes = [Node(td, i, ports[i], [18109, 18113, 18114][i], peers_arg(ports), extra,
                  name=f"skew{i}{'r' if restart else ''}",
                  env=dict(os.environ, LD_PRELOAD=so, SKEW_MS=str(skews[i]))) for i in range(3)]
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        for _ in range(20):
            if leader is nodes[0]:
                break
            leader.kill()
            wait_for_leader([n for n in nodes if n is not leader])
            leader.start()
            leader = wait_for_leader(nodes)
        assert leader is nodes[0], "could not make the node with the right clock lead"
        c = leader.conn()
        put(c, 777, 5)
        assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 777, 3000))[0] == OP_OK
        wait_caught_up(nodes, leader)
        time.sleep(3.5)
        assert get_row(c, 777) is None, "row not expired on the leader"
        wait_caught_up(nodes, leader)
        c.close()
        if restart:
            time.sleep(1)
            kill_all(nodes)
            nodes[1].start()
            nodes[2].start()
        else:
            nodes[0].kill()
        new_leader = wait_for_leader(nodes[1:])
        c = new_leader.conn()
        assert get_row(c, 777) is None, "expired row is back after the failover"
        op, pay = c.rpc(OP_MUTATE, patch_pay(777, [(1, PATCH_ADD, 100)]))
        assert op == OP_ERR and err_code(pay) == 404, (op, pay)
        c.close()
    finally:
        kill_all(nodes)
    print("  [PASS] A row a leader read showed expired stays expired after failover to a lagging clock"
          + (", also after compaction and restart" if restart else ""))


def test_read_does_not_advance_expiry(td):
    """A leader read that sees no expiry commits nothing and moves no clock: a 150 ms
    TTL read right after it is set is live, and a PATCH right after the read finds it."""
    node = Node(td, 0, 18143, 18144, peers_arg([18143]), name="noearly")
    try:
        node.start()
        wait_for(lambda: node.health()["role"] == "leader", "the single node to lead")
        c = node.conn()
        # Whether the old code's read ran ahead of the newest stamp was a matter of
        # milliseconds, so try often enough to hit it
        for trial in range(20):
            key = 100 + trial
            put(c, key, 1)
            time.sleep(0.05)
            assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, 150))[0] == OP_OK
            assert get_row(c, key) is not None, "a 150 ms TTL expired at once"
            assert c.rpc(OP_MUTATE, patch_pay(key, [(1, PATCH_ADD, 1)]))[0] == OP_OK
        c.close()
    finally:
        node.kill()
    print("  [PASS] A leader read that sees no expiry doesn't move the clock writes are judged by")


def test_expired_row_stays_expired_after_snapshot_install(td):
    """Snapshots carry no stamps: a node brought up to date by installing one, whose
    clock lags 20 s, must still not find live a row a leader read showed expired when
    it leads later (the leader appends a stamp no-op after each snapshot)."""
    if not shutil.which("gcc"):
        print("  [SKIP] snapshot install stamp: gcc not found")
        return
    so = os.path.join(td, "clockskew.so")
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-o", so,
                    os.path.join(SCRIPTS, "faultinject", "clockskew.c"), "-ldl"], check=True)
    ports = [18118, 18119, 18123]
    skews = [0, -20000, -20000]
    nodes = [Node(td, i, ports[i], [18124, 18128, 18129][i], peers_arg(ports), ("--raft-snapshot-every", "1"),
                  name=f"install{i}", env=dict(os.environ, LD_PRELOAD=so, SKEW_MS=str(skews[i]))) for i in range(3)]
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        for _ in range(20):
            if leader is nodes[0]:
                break
            leader.kill()
            wait_for_leader([n for n in nodes if n is not leader])
            leader.start()
            leader = wait_for_leader(nodes)
        assert leader is nodes[0], "could not make the node with the right clock lead"
        c = leader.conn()
        put(c, 1, 1)
        wait_caught_up(nodes, leader)
        nodes[2].kill()  # misses the TTL and the read, then catches up by snapshot
        put(c, 777, 5)
        assert c.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, 777, 3000))[0] == OP_OK
        time.sleep(3.5)
        assert get_row(c, 777) is None, "row not expired on the leader"
        wait_caught_up(nodes[:2], leader)
        c.close()
        nodes[2].start()
        wait_for(lambda: "installed snapshot" in nodes[2].log_text(), "snapshot install on node 2", 30)
        wait_caught_up(nodes, leader)
        nodes[1].kill()
        nodes[0].kill()
        time.sleep(2)
        nodes[1].start()
        new_leader = wait_for_leader(nodes[1:])
        c = new_leader.conn()
        assert get_row(c, 777) is None, f"expired row is back on node {new_leader.nid}"
        op, pay = c.rpc(OP_MUTATE, patch_pay(777, [(1, PATCH_ADD, 100)]))
        assert op == OP_ERR and err_code(pay) == 404, (op, pay)
        c.close()
    finally:
        kill_all(nodes)
    print("  [PASS] A row a leader read showed expired stays expired on a node that installed a snapshot")


def main():
    td = tempfile.mkdtemp(prefix="strata-raft-hard-")
    try:
        test_malformed_entry_refused(td)
        test_standalone_data_refused(td)
        test_member_data_refused_standalone(td)
        test_torn_entry_holding_a_record(td)
        test_deposed_leader_waits(td)
        test_rejected_appends_keep_follower_waiting(td)
        test_unreadable_or_damaged_snapshot_file(td)
        so = build_slowsync(td)
        if so:
            test_snapshot_with_slow_follower_fsync(td, so)
            test_snapshot_under_writes(td, so)
            test_leader_applies_only_durable_entries(td, so)
            test_read_waits_for_writes_proposed_before_it(td, so)
            test_read_clock_is_fixed_before_later_writes(td, so)
        else:
            print("  [SKIP] slow-disk cases: gcc not found")
        test_expired_row_stays_expired_after_failover(td)
        test_expired_row_stays_expired_after_failover(td, restart=True)
        test_expired_row_stays_expired_after_snapshot_install(td)
        test_read_does_not_advance_expiry(td)
        test_uring_peer_not_blocked_by_client_writes(td)
        test_misconfigured_members_refused(td)
        test_replies_from_wrong_member_ignored(td)
        test_rpcs_from_own_id_ignored(td)
        test_hard_state_survives_torn_write(td)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print("ALL RAFT HARDENING TESTS PASSED!")


if __name__ == "__main__":
    main()
