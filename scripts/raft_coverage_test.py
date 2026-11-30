#!/usr/bin/env python3
"""Cluster-mode (Raft) contracts from the README "Cluster mode" section that the
other raft suites don't cover:
  - TTL expiry is decided by the leader's clock: an expired key reads as absent on
    every node (also on one that applies the SET_TTL only after it expired), yet it
    is not deleted on read; overwriting or deleting it removes it;
  - a cluster member refuses to start with constraint rules in <data>.cons;
  - a follower that needs a snapshot while the leader is taking one keeps getting
    heartbeats, so it doesn't depose the leader; also when the leader lost its
    .snap.meta and has no snapshot at all until it writes a new one.

Ports 19100-19199; data under a temp dir. The snapshot case needs gcc."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raft_cluster_test import (  # noqa: E402
    Node, get_row, peers_arg, put, wait_caught_up, wait_for, wait_for_leader)
from raft_hardening_test import (  # noqa: E402
    KEYS, SlowDisk, assert_has_all, build_slowsync, kill_all, make_cluster, put_all)
from review_regression_test import (  # noqa: E402
    OP_ADD_CONSTRAINT, OP_MUTATE, OP_OK, OP_SET_TTL, mutate_pay)

RULE_UNIQUE = 1


def set_ttl(conn, key, ttl_ms):
    op, pay = conn.rpc(OP_SET_TTL, struct.pack(">Iqq", 0, key, ttl_ms))
    assert op == OP_OK, (op, pay)


def delete(conn, key):
    op, pay = conn.rpc(OP_MUTATE, mutate_pay(key, 0, kind=3))
    assert op == OP_OK, (op, pay)


def read_on(node, key):
    conn = node.conn()
    try:
        return get_row(conn, key)
    finally:
        conn.close()


def stored_rows(node):
    """Rows the node holds, expired or not (/healthz "posts")."""
    return node.health()["posts"]


# --- TTLs --------------------------------------------------------------------

TTL_MS = 1500
EXPIRING, OVERWRITTEN, DELETED, PERMANENT = 1, 2, 3, 4


def test_ttl_expiry_by_leader_clock(td):
    nodes = make_cluster(td, "ttl", 19100)
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        late, other = [n for n in nodes if n is not leader]
        c = leader.conn()
        for key in (EXPIRING, OVERWRITTEN, DELETED, PERMANENT):
            put(c, key, 100 + key)
        wait_caught_up(nodes, leader)
        rows_before = stored_rows(leader)

        # `late` applies the SET_TTLs only after they have expired. Were the expiry
        # computed from the clock at apply time, the keys would live on there for
        # another TTL_MS; from the leader's clock in the entry they are already gone.
        late.kill()
        for key in (EXPIRING, OVERWRITTEN, DELETED):
            set_ttl(c, key, TTL_MS)
        assert get_row(c, EXPIRING) == (101, 0, b""), "a key with a TTL vanished before it expired"
        time.sleep(TTL_MS / 1000 + 0.5)
        late.start()
        wait_caught_up(nodes, wait_for_leader(nodes))

        for n in nodes:
            for key in (EXPIRING, OVERWRITTEN, DELETED):
                assert read_on(n, key) is None, f"node {n.nid} still serves key {key} after its TTL"
            assert read_on(n, PERMANENT) == (104, 0, b""), f"node {n.nid} lost the key without a TTL"
            # Deleting on read would be a local write outside the log, so the reads
            # above must have left every expired row in place
            assert stored_rows(n) == rows_before, f"node {n.nid}: {stored_rows(n)} rows, expected {rows_before}"

        # Overwriting an expired key replaces it (without the old TTL); deleting one removes it
        put(c, OVERWRITTEN, 202)
        delete(c, DELETED)
        c.close()
        wait_caught_up(nodes, leader)
        for n in nodes:
            assert read_on(n, OVERWRITTEN) == (202, 0, b""), f"node {n.nid}: overwrite of an expired key"
            assert read_on(n, DELETED) is None
            assert stored_rows(n) == rows_before - 1, f"node {n.nid}: delete of an expired key not applied"
    finally:
        kill_all(nodes)
    print("  [PASS] TTLs follow the leader's clock: expired keys read as absent on every node, "
          "even one applying late, and stay stored until overwritten or deleted")


# --- Constraint rules ----------------------------------------------------------

RULES_REFUSED = "FATAL: a cluster member can't have constraint rules (.cons)"


def rules_file_from_standalone(td):
    """A .cons holding one UNIQUE rule, made by a standalone server."""
    node = Node(td, 0, 19110, 19115, None, name="rules-source")
    try:
        node.start()
        c = node.conn()
        op, pay = c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", RULE_UNIQUE, 0, 1, 0, 0))
        assert op == OP_OK, (op, pay)
        c.close()
    finally:
        node.kill()
    return node.data + ".cons"


def run_to_exit(node):
    """Runs the node's command line, expecting it to refuse to start."""
    return subprocess.run(node.args, capture_output=True, text=True, timeout=10)


def test_member_with_rules_refused(td):
    rules = rules_file_from_standalone(td)
    member = Node(td, 0, 19111, 19116, peers_arg([19111]), name="rules-member")
    try:
        # A member that has run writes an empty rule set, which is fine
        member.start()
        wait_for(lambda: member.health()["role"] == "leader", "single member to lead")
        member.kill()
        no_rules = open(member.data + ".cons", "rb").read()

        shutil.copyfile(rules, member.data + ".cons")
        r = run_to_exit(member)
        assert r.returncode == 1 and RULES_REFUSED in r.stdout, (r.returncode, r.stdout)

        # The rules are the only reason: without them the same directory starts again
        with open(member.data + ".cons", "wb") as f:
            f.write(no_rules)
        member.start()
        wait_for(lambda: member.health()["role"] == "leader", "member to lead again without rules")
        member.kill()

        # Rules are no data a follower would miss, so a directory holding only them
        # passes the standalone-data check; the rules check must still refuse it,
        # before it becomes a member (no .raft), so it stays usable standalone
        rules_only = Node(td, 0, 19112, 19117, peers_arg([19112]), name="rules-source")
        r = run_to_exit(rules_only)
        assert r.returncode == 1 and RULES_REFUSED in r.stdout, (r.returncode, r.stdout)
        assert not os.path.exists(rules_only.data + ".raft"), "refused directory was made a member"
    finally:
        member.kill()
    print("  [PASS] A cluster member with rules in <data>.cons refuses to start (and starts once they're gone)")


# --- Heartbeats during a snapshot transfer ------------------------------------

SNAPSHOT_EVERY = 20
SLOW_SNAPSHOT_SYNC_MS = 3000
WRITES_TO_NEXT_SNAPSHOT = range(200, 225)  # 25 > SNAPSHOT_EVERY, after the 100 KEYS


def write_in_background(leader, keys):
    """Writes keys on the leader in a thread; returns (thread, list of acked keys).
    Writes may fail (421/504) if the leader is deposed meanwhile."""
    acked = []

    def run():
        try:
            c = leader.conn()
            for key in keys:
                if c.rpc(OP_MUTATE, mutate_pay(key, 1000 + key))[0] != OP_OK:
                    break
                acked.append(key)
            c.close()
        except (OSError, ConnectionError):
            pass
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, acked


class TermWatch:
    """What /healthz of the live nodes showed while being watched."""

    def __init__(self):
        self.terms = set()
        self.leaders = set()
        # Whether a term change was seen before the lagger had installed the snapshot
        self.term_changed_during_transfer = False


def watch_terms(nodes, lagger, term_before, seconds):
    """Samples every node's /healthz for `seconds` (a restarting node is skipped
    while it doesn't answer, and while it hasn't heard of term_before yet)."""
    watch = TermWatch()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        transferring = "installed snapshot" not in lagger.log_text()
        for n in nodes:
            try:
                h = n.health()
            except (OSError, ValueError):
                continue
            if h["term"] < term_before:
                continue
            watch.terms.add(h["term"])
            if h["role"] == "leader":
                watch.leaders.add(h["leader"])
            if transferring and h["term"] != term_before:
                watch.term_changed_during_transfer = True
        time.sleep(0.05)
    return watch


def test_snapshot_transfer_keeps_heartbeats(td, so):
    disk = SlowDisk(td, so, ".snap.seqs", SLOW_SNAPSHOT_SYNC_MS)
    nodes = make_cluster(td, "starve", 19120, ("--raft-snapshot-every", str(SNAPSHOT_EVERY)), env=disk.env())
    writer = None
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        lagger = next(n for n in nodes if n is not leader)
        lagger.kill()
        # Long enough for the leader to stop keeping log entries for it
        time.sleep(1)
        put_all(leader, KEYS)
        wait_for(lambda: "log compacted" in leader.log_text(), "leader log compaction")
        term_before = leader.health()["term"]

        # The next writes cross a --raft-snapshot-every boundary, so the leader takes a
        # snapshot whose .snap.seqs fsync takes 3 s; the lagger, restarted meanwhile,
        # needs a snapshot (its entries were compacted away) and asks for one then.
        disk.arm()
        writer, acked = write_in_background(leader, WRITES_TO_NEXT_SNAPSHOT)
        time.sleep(0.5)
        lagger.start()
        watch = watch_terms(nodes, lagger, term_before, SLOW_SNAPSHOT_SYNC_MS / 1000 + 3)
        disk.disarm()
        writer.join(10)

        delayed = disk.delayed_paths()
        assert any(path.startswith(leader.data + ".snap.seqs") for path in delayed), \
            f"the leader's snapshot fsync was never slowed, so nothing was tested (delayed: {delayed})"

        seen = f"terms {term_before} -> {sorted(watch.terms)}, leaders seen {sorted(watch.leaders)}"
        # The leader's peer thread for the lagger can't send a snapshot while one is
        # being taken; without heartbeats meanwhile the lagger campaigns
        assert not watch.term_changed_during_transfer, \
            f"the term moved while the lagger waited for a snapshot: {seen}"
        assert watch.terms == {term_before} and watch.leaders == {leader.nid}, \
            f"leader {leader.nid} was deposed: {seen}"

        # The lagger must end up with every acked write
        wait_for(lambda: "installed snapshot" in lagger.log_text(), "snapshot install on the lagger", 20)
        wait_caught_up(nodes, wait_for_leader(nodes))
        assert_has_all(lagger, KEYS)
        assert_has_all(lagger, acked)
    finally:
        kill_all(nodes)
        if writer is not None:
            writer.join(5)
    print("  [PASS] A follower needing a snapshot while the leader takes one keeps the leader and term")


def test_lost_snapshot_meta_keeps_heartbeats(td, so):
    disk = SlowDisk(td, so, ".snap.seqs", SLOW_SNAPSHOT_SYNC_MS)
    nodes = make_cluster(td, "lostmeta", 19130, ("--raft-snapshot-every", str(SNAPSHOT_EVERY)), env=disk.env())
    try:
        for n in nodes:
            n.start()
        leader = wait_for_leader(nodes)
        lagger = next(n for n in nodes if n is not leader)
        lagger.kill()
        time.sleep(1)
        put_all(leader, KEYS)
        # Both up-to-date nodes take snapshots of their own (whichever leads next must
        # have a compacted log)
        up_to_date = [n for n in nodes if n is not lagger]
        for n in up_to_date:
            wait_for(lambda: "log compacted" in n.log_text(), f"log compaction on node {n.nid}")
        # Both up-to-date nodes lose .snap.meta (as if a crash came between its unlink
        # and rewrite): whichever of them leads next starts without a snapshot to send
        # and writes a new one at startup, whose .snap.seqs fsync takes 3 s
        kill_all(up_to_date)
        for n in up_to_date:
            # A node killed during a later snapshot, between that unlink and the
            # rewrite, has already lost it: the state this test sets up anyway
            if os.path.exists(n.data + ".snap.meta"):
                os.unlink(n.data + ".snap.meta")
        disk.arm()
        for n in up_to_date:
            n.start()
        new_leader = wait_for_leader(nodes)
        term_before = new_leader.health()["term"]
        snapshots_before = new_leader.log_text().count("raft: snapshot at index")
        lagger.start()
        watch = watch_terms(nodes, lagger, term_before, SLOW_SNAPSHOT_SYNC_MS / 1000 + 3)
        disk.disarm()

        delayed = disk.delayed_paths()
        assert any(path.startswith(new_leader.data + ".snap.seqs") for path in delayed), \
            f"the new leader's snapshot fsync was never slowed, so nothing was tested (delayed: {delayed})"
        seen = f"terms {term_before} -> {sorted(watch.terms)}, leaders seen {sorted(watch.leaders)}"
        assert not watch.term_changed_during_transfer, \
            f"the term moved while the lagger waited for the leader's first snapshot: {seen}"
        assert watch.terms == {term_before} and watch.leaders == {new_leader.nid}, \
            f"leader {new_leader.nid} was deposed: {seen}"

        # The leader wrote a new snapshot and the lagger got it
        wait_for(lambda: new_leader.log_text().count("raft: snapshot at index") > snapshots_before,
                 "a new snapshot on the leader")
        wait_for(lambda: "installed snapshot" in lagger.log_text(), "snapshot install on the lagger", 20)
        wait_caught_up(nodes, wait_for_leader(nodes))
        assert_has_all(lagger, KEYS)
    finally:
        kill_all(nodes)
    print("  [PASS] A follower needing a snapshot while the leader has none (lost .snap.meta) keeps the leader and term")


def main():
    td = tempfile.mkdtemp(prefix="strata-raft-cov-")
    try:
        test_ttl_expiry_by_leader_clock(td)
        test_member_with_rules_refused(td)
        so = build_slowsync(td)
        if so:
            test_snapshot_transfer_keeps_heartbeats(td, so)
            test_lost_snapshot_meta_keeps_heartbeats(td, so)
        else:
            print("  [SKIP] snapshot heartbeat case: gcc not found")
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print("ALL RAFT COVERAGE TESTS PASSED!")


if __name__ == "__main__":
    main()
