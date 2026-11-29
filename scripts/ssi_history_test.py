#!/usr/bin/env python3
"""Serializability check of TX histories from a live server.

Random interleavings of transactions (several connections, few keys, some of them
absent at first) and plain MUTATE writes. Every written value is unique, so each
read names the transaction that produced it. The committed transactions (a plain
write is one of its own) and their write-write, write-read and read-write
dependencies form a graph; a cycle means the history is not serializable. After
each scenario every key is read back: it must hold the last committed write, which
catches a committed write that was lost and that nothing happened to read.

Usage: ssi_history_test.py [--port P] [--scenarios N] [--seed S]
"""
import argparse
import itertools
import random
import struct
import sys
import tempfile
from collections import Counter

from model_test import (OP_GET, OP_MUTATE, OP_ROW_DATA, OP_TX_ABORT, OP_TX_BEGIN, OP_TX_COMMIT, OP_TX_ID,
                        OP_TX_READ, OP_TX_WRITE, Server, code, mutate_pay)


def find_cycle(edges):
    """Some cycle of the directed graph {node: set of successors}, or None."""
    state = {}  # node -> 1 while on the DFS path, 2 when done
    for root in edges:
        if root in state:
            continue
        path = [(root, iter(edges[root]))]
        state[root] = 1
        while path:
            node, successors = path[-1]
            for nxt in successors:
                if state.get(nxt) == 1:
                    names = [n for n, _ in path]
                    return names[names.index(nxt):] + [nxt]
                if nxt not in state:
                    state[nxt] = 1
                    path.append((nxt, iter(edges[nxt])))
                    break
            else:
                state[node] = 2
                path.pop()
    return None


def dependency_graph(history, initial):
    """history: committed (reads {key: value}, writes {key: value}) in commit order.
    initial: {key: value before any of them, None if absent}."""
    versions = {key: [(value, None)] for key, value in initial.items()}  # [(value, writer)]
    for tx, (_, writes) in enumerate(history):
        for key, value in writes.items():
            versions[key].append((value, tx))
    edges = {tx: set() for tx in range(len(history))}

    def depend(before, after):
        if before is not None and after is not None and before != after:
            edges[before].add(after)

    for chain in versions.values():
        for (_, older), (_, newer) in zip(chain, chain[1:]):
            depend(older, newer)  # write-write
    for tx, (reads, _) in enumerate(history):
        for key, value in reads.items():
            values = [v for v, _ in versions[key]]
            assert value in values, f"tx {tx} read {value} of key {key}, which nobody committed"
            position = values.index(value)
            depend(versions[key][position][1], tx)  # write-read
            if position + 1 < len(values):
                depend(tx, versions[key][position + 1][1])  # read-write
    return edges


def lost_writes(history, initial, final):
    """{key: (expected, found)} for keys whose final value is not the last one committed."""
    expected = dict(initial)
    for _, writes in history:
        expected.update(writes)
    return {key: (value, final[key]) for key, value in expected.items() if final[key] != value}


def check_checker():
    """The checker must reject the classic anomalies, or a passing run means nothing."""
    write_skew = [({1: 10, 2: 20}, {1: 11}), ({1: 10, 2: 20}, {2: 21})]
    lost_update = [({1: 10}, {1: 11}), ({1: 10}, {1: 12})]
    serial = [({1: 10}, {1: 11}), ({1: 11, 2: 20}, {2: 21})]
    initial = {1: 10, 2: 20}
    assert find_cycle(dependency_graph(write_skew, initial))
    assert find_cycle(dependency_graph(lost_update, initial))
    assert find_cycle(dependency_graph(serial, initial)) is None
    assert lost_writes(serial, initial, {1: 11, 2: 21}) == {}
    assert lost_writes(serial, initial, {1: 11, 2: 20}) == {2: (21, 20)}


def plain_read(conn, key):
    """The stored value of key, or None if absent."""
    op, pay = conn.rpc(OP_GET, struct.pack(">Iq", 0, key))
    if op == OP_ROW_DATA:
        return struct.unpack(">q", pay[8:16])[0]
    assert code((op, pay)) == 404, f"GET {key}: {code((op, pay))}"
    return None


def tx_read(conn, tid, key):
    """(True, value or None if absent), or (False, None) if the read was refused."""
    op, pay = conn.rpc(OP_TX_READ, struct.pack(">qq", tid, key))
    if op == OP_ROW_DATA:
        return True, struct.unpack(">q", pay[8:16])[0]
    return code((op, pay)) == 404, None


def run_scenario(conns, rng, keys, values, stats):
    """One random interleaving. Returns (history, initial)."""
    initial, history = {}, []

    def plain_write(key):
        value = next(values)
        assert code(conns[-1].rpc(OP_MUTATE, mutate_pay(key, value))) is None
        return value

    for key in keys:
        initial[key] = plain_write(key) if rng.random() < 0.7 else None

    open_txs = {}  # connection index -> (tid, reads, writes)
    for _ in range(rng.randrange(20, 100)):
        i = rng.randrange(len(conns) - 1)
        conn = conns[i]
        if i not in open_txs:
            op, pay = conn.rpc(OP_TX_BEGIN)
            if op == OP_TX_ID:
                open_txs[i] = (struct.unpack(">q", pay)[0], {}, {})
            continue
        tid, reads, writes = open_txs[i]
        key, roll = rng.choice(keys), rng.random()
        if roll < 0.4:
            ok, value = tx_read(conn, tid, key)
            if not ok:
                continue
            if key in writes:
                assert value == writes[key], f"TX does not see its own write of {key}"
            else:
                assert reads.setdefault(key, value) == value, f"read of {key} was not repeatable"
        elif roll < 0.65:
            value = next(values)
            if code(conn.rpc(OP_TX_WRITE, struct.pack(">qqqq", tid, key, value, 0))) is None:
                writes[key] = value
        elif roll < 0.88:
            if code(conn.rpc(OP_TX_COMMIT, struct.pack(">q", tid))) is None:
                history.append((reads, writes))
                stats["committed"] += 1
            del open_txs[i]
        elif roll < 0.93:
            history.append(({}, {key: plain_write(key)}))
            stats["plain_writes"] += 1
        else:
            conn.rpc(OP_TX_ABORT, struct.pack(">q", tid))
            del open_txs[i]
    for i, (tid, _, _) in open_txs.items():
        conns[i].rpc(OP_TX_ABORT, struct.pack(">q", tid))
    return history, initial


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=18640)
    parser.add_argument("--scenarios", type=int, default=600)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    check_checker()
    stats, values = Counter(), itertools.count(1)
    with tempfile.TemporaryDirectory() as workdir:
        server = Server("tcp", args.port, workdir, extra=("--no-fsync",))
        conns = [server.conn() for _ in range(6)]
        for scenario in range(args.scenarios):
            rng = random.Random(args.seed * 100_000 + scenario)
            keys = [scenario * 8 + n for n in range(rng.choice([2, 3, 4]))]
            history, initial = run_scenario(conns, rng, keys, values, stats)
            cycle = find_cycle(dependency_graph(history, initial))
            if cycle:
                print(f"NOT SERIALIZABLE (seed {args.seed}, scenario {scenario}): cycle {cycle}")
                for tx in cycle[:-1]:
                    print(f"  tx {tx}: reads {history[tx][0]} writes {history[tx][1]}")
                sys.exit(1)
            lost = lost_writes(history, initial, {key: plain_read(conns[-1], key) for key in keys})
            if lost:
                print(f"LOST WRITE (seed {args.seed}, scenario {scenario}): {{key: (committed, stored)}} {lost}")
                sys.exit(1)
        server.kill()
    assert stats["committed"] > args.scenarios, f"too few commits to mean anything: {stats}"
    print(f"[PASS] no dependency cycles or lost writes in {args.scenarios} scenarios {dict(stats)}")


if __name__ == "__main__":
    main()
