#!/usr/bin/env python3
"""Regression tests for the networking review findings: UDP reply loops, GET vs blob
deletion, io_uring counter wrap, command-line validation, /healthz starvation,
SUBSCRIBE after USE_DB, resending after a send timeout, connection limits, large
batches to subscribers, pipelining after SUBSCRIBE, trailing bytes in writes and
unpredictable AUTH challenges."""
import hashlib
import hmac
import itertools
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

import strata_proc
from uring_support import uring_available
from review_regression_test import (OP_CREATE_DB, OP_DELTA, OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PING,
                                    OP_PUT_BATCH, OP_ROW_DATA, OP_SUBSCRIBE, OP_TX_BATCH, OP_TX_BEGIN, OP_TX_COMMIT,
                                    OP_TX_ID, OP_TX_WRITE, OP_USE_DB, SRV_BIN, Conn,
                                    err_code, frame, get_row, mutate_pay, name_pay, read_frame, server_modes,
                                    start_srv)

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OP_UNSUBSCRIBE = 0x03
OP_SHUTDOWN = 0x04
OP_AUTH = 0x06
OP_AUTH_CHALLENGE = 0x88
PORT = 22800
MPORT = 22801
SECRET = "net-secret"
# Tests that start several servers use a new port for each: a killed --uring
# server's listeners linger for a moment and reset clients of the next one
FRESH_PORTS = itertools.count(PORT + 10)


def stop(p):
    p.kill()
    p.wait()


def login(c):
    op, nonce = c.rpc(OP_AUTH)
    assert op == OP_AUTH_CHALLENGE, op
    assert c.rpc(OP_AUTH, hmac.new(SECRET.encode(), nonce, hashlib.sha256).digest())[0] == OP_OK


def get_pay(key):
    return struct.pack(">Iq", 0, key)


def put_batch_pay(rows):
    return struct.pack(">II", 0, len(rows)) + b"".join(struct.pack(">qqq", *r) for r in rows)


def closed_by_server(c, timeout):
    c.s.settimeout(timeout)
    try:
        return c.s.recv(1) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def admitted(c):
    try:
        return c.rpc(OP_PING)[0] == OP_OK
    except (ConnectionError, OSError):
        return False


def test_udp_only_answers_reads(td):
    p = start_srv(PORT, os.path.join(td, "udp.img"), extra=("--udp",))
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(0.5)
        for _ in range(20):  # the UDP thread binds asynchronously after startup
            u.sendto(frame(OP_PING, 1), ("127.0.0.1", PORT))
            try:
                assert u.recv(2048)[3] == OP_OK
                break
            except socket.timeout:
                pass
        else:
            raise AssertionError("UDP listener did not respond to PING")
        # Replies (OP_OK, OP_ERR, rows), writes and unknown ops must all be ignored
        for n, op in enumerate([OP_ERR, OP_OK, OP_ROW_DATA, OP_MUTATE, OP_SUBSCRIBE, 0x7F, 0xFF]):
            u.sendto(frame(op, 100 + n, mutate_pay(1, 1)), ("127.0.0.1", PORT))
        u.sendto(frame(OP_GET, 2, get_pay(1)), ("127.0.0.1", PORT))
        reply = u.recv(2048)
        assert reply[4:8] == struct.pack(">I", 2), f"UDP answered a non-read datagram: {reply!r}"
        assert reply[3] == OP_ERR and err_code(reply[12:]) == 404, "UDP ran a write"
        u.close()
    finally:
        stop(p)
    print("  [PASS] UDP answers PING/GET only, so error replies can't loop between servers")


def test_get_never_returns_blobless_row(td):
    """Every write of the key carries a blob, so a row without one never existed."""
    key, blob = 16, b"x" * 64
    for n, (mode, auth) in enumerate([(m, a) for m in server_modes() for a in (False, True)]):
        extra = mode + (("--auth-secret", SECRET) if auth else ())
        port = next(FRESH_PORTS)
        p = start_srv(port, os.path.join(td, f"torn{n}.img"), extra=extra)
        try:
            def conn():
                c = Conn(port)
                if auth:
                    login(c)
                return c

            done = threading.Event()
            lock = threading.Lock()
            seen = [0, 0]  # rows, rows without their blob
            errors = []

            def writer():
                c = None
                try:
                    c = conn()
                    while not done.is_set():
                        c.rpc(OP_MUTATE, mutate_pay(key, 1, blob=blob))
                        c.rpc(OP_MUTATE, mutate_pay(key, 0, kind=3))  # removes the only blob
                except BaseException as exc:
                    with lock:
                        errors.append(("writer", repr(exc)))
                finally:
                    if c is not None:
                        c.close()

            def reader():
                c = None
                try:
                    c = conn()
                    while not done.is_set():
                        c.s.sendall(frame(OP_GET, 1, get_pay(key)) * 64)
                        for _ in range(64):
                            op, _, pay = read_frame(c.s)
                            if op == OP_ROW_DATA:
                                with lock:
                                    seen[0] += 1
                                    seen[1] += len(pay) != 26 + len(blob)
                except BaseException as exc:
                    with lock:
                        errors.append(("reader", repr(exc)))
                finally:
                    if c is not None:
                        c.close()

            threads = [threading.Thread(target=writer)] + [threading.Thread(target=reader) for _ in range(3)]
            for t in threads:
                t.start()
            time.sleep(2)
            done.set()
            for t in threads:
                t.join()
            assert not errors, errors
            assert seen[0] > 0 and seen[1] == 0, f"{seen[1]} of {seen[0]} rows lacked their blob ({extra})"
        finally:
            stop(p)
    print("  [PASS] GET never returns a row without the blob it was written with")


def test_uring_counter_wrap(td):
    lattice = os.environ.get("LATTICE")
    if not lattice:
        common = subprocess.run(["git", "-C", ROOT, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                capture_output=True, text=True).stdout.strip()
        main_checkout = os.path.dirname(common) if common else ROOT
        # Lattice review-9-fixes, as the Makefile's default (lattice main can't compile strata)
        lattice = os.path.join(main_checkout, "..", "lattice-r9", "lattice")
    if not shutil.which(lattice):
        print("[SKIP] Lattice compiler not found (set LATTICE): io_uring counter wrap test not run")
        return
    exe = os.path.join(td, "uring_seq_test")
    subprocess.run([lattice, "compile", "src/test/uring_seq_test.lats", "-o", exe], cwd=ROOT, check=True,
                   capture_output=True)
    r = subprocess.run([exe], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout
    print("  [PASS] io_uring head/tail arithmetic survives the 2^32 wrap")


def test_command_line_is_validated(td):
    data = os.path.join(td, "args.img")
    bad = [["--auth-secert", "s"], ["--auth-secret"], ["--auth-secret", ""], ["--auth-secret", "--uring"],
           ["--auth-secret=s"], ["stray"], ["--data"], ["--max-connections", "0"],
           ["--max-connections", "many"], ["--unauth-timeout", "-1"],
           *[[flag, value] for flag in ("--port", "--metrics-port")
             for value in ("abc", "", "0", "65536", "7430x", "-1")]]
    for extra in bad:
        r = subprocess.run([SRV_BIN, "--port", str(PORT), "--data", data, *extra],
                           capture_output=True, text=True, timeout=5)
        assert r.returncode == 2, (extra, r.returncode, r.stdout)
    p = start_srv(PORT, data, extra=("--no-sync", "--metrics-port", str(MPORT), "--max-connections", "9",
                                     "--unauth-timeout", "0", "--auth-secret", SECRET,
                                     "--user", "bob:pw:reader", "--raft-snapshot-every", "50",
                                     "--raft-id", "0", "--raft-peers", f"127.0.0.1:{PORT}"))
    stop(p)
    print("  [PASS] Unknown, valueless or empty flags stop the server instead of disabling auth")


def healthz(port=MPORT):
    start = time.monotonic()
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"GET /healthz HTTP/1.1\r\n\r\n")
    status = s.recv(100)[:15]
    s.close()
    return status, time.monotonic() - start


def test_healthz_not_starved(td):
    p = start_srv(PORT, os.path.join(td, "hz.img"), extra=("--metrics-port", str(MPORT)))
    try:
        time.sleep(0.2)
        for silent in (30, 100):  # fewer and more than the server serves at once
            idle = [socket.create_connection(("127.0.0.1", MPORT), timeout=5) for _ in range(silent)]
            status, took = healthz()
            assert status == b"HTTP/1.1 200 OK" and took < 0.5, (silent, status, took)
            for s in idle:
                s.close()
        # A silent client is still dropped after its deadline
        s = socket.create_connection(("127.0.0.1", MPORT), timeout=5)
        assert s.recv(100).startswith(b"HTTP/1.1 404")
        s.close()
    finally:
        stop(p)
    print("  [PASS] Silent /healthz clients don't delay other probes")


def next_delta(c, timeout=5):
    c.s.settimeout(timeout)
    op, _, pay = read_frame(c.s)
    assert op == OP_DELTA, f"expected a delta, got {op:#x}"
    return struct.unpack(">qqqq", pay[12:44])  # key, k1, k2, weight


def test_subscribe_follows_use_db(td):
    p = start_srv(PORT, os.path.join(td, "sub.img"))
    try:
        admin = Conn(PORT)
        for name in (b"aaa", b"bbb"):
            assert admin.rpc(OP_CREATE_DB, name_pay(name))[0] == OP_OK
        writers = {}
        for name in (b"aaa", b"bbb"):
            writers[name] = Conn(PORT)
            assert writers[name].rpc(OP_USE_DB, name_pay(name))[0] == OP_OK
        sub = Conn(PORT)
        for name, other, key in ((b"aaa", b"bbb", 1), (b"bbb", b"aaa", 2), (b"aaa", b"bbb", 3)):
            assert sub.rpc(OP_USE_DB, name_pay(name))[0] == OP_OK
            assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK
            assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK  # repeating it changes nothing
            assert writers[other].rpc(OP_MUTATE, mutate_pay(100 + key, 5))[0] == OP_OK
            assert writers[name].rpc(OP_MUTATE, mutate_pay(key, 7))[0] == OP_OK
            assert next_delta(sub) == (key, 7, 0, 1), f"wrong delta after switching to {name}"
        assert sub.rpc(OP_UNSUBSCRIBE)[0] == OP_OK
        assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK
        assert writers[b"aaa"].rpc(OP_MUTATE, mutate_pay(4, 8))[0] == OP_OK
        assert next_delta(sub) == (4, 8, 0, 1)
        sub.close()
    finally:
        stop(p)
    print("  [PASS] SUBSCRIBE moves the stream to the database selected by USE_DB")


def test_send_timeout_never_resends(td):
    p = start_srv(PORT, os.path.join(td, "dup.img"))
    try:
        assert Conn(PORT).rpc(OP_MUTATE, mutate_pay(16, 1, blob=b"x" * 60000))[0] == OP_OK
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        s.connect(("127.0.0.1", PORT))
        s.settimeout(10)
        s.sendall(frame(OP_SUBSCRIBE, 0))  # subscribers have a send timeout
        assert read_frame(s)[0] == OP_OK
        s.sendall(b"".join(frame(OP_GET, i, get_pay(16)) for i in range(400)))
        time.sleep(6.5)  # stop reading until the server's send gives up
        data = bytearray()
        while True:
            try:
                chunk = s.recv(1 << 20)
            except ConnectionResetError:
                break
            if not chunk:
                break
            data += chunk
        pos = count = 0
        while pos + 12 <= len(data):
            magic, _, _, rid, plen = struct.unpack(">HBBII", data[pos:pos + 12])
            assert magic == 0x5354 and rid == count, f"stream corrupted at byte {pos}: reply {rid} after {count}"
            pos += 12 + plen
            count += 1
        assert 0 < count < 400, f"the send never timed out ({count} replies)"
        s.close()
    finally:
        stop(p)
    print("  [PASS] A send timeout mid-pipeline ends the connection without resending")


def test_large_batch_reaches_subscriber(td):
    p = start_srv(PORT, os.path.join(td, "batch.img"))
    try:
        sub = Conn(PORT)
        sub.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK
        w = Conn(PORT)
        rows = 2500
        for value in (1, 2):  # inserts, then the largest case: 2 deltas per row
            assert w.rpc(OP_PUT_BATCH, put_batch_pay([(k, value, 0) for k in range(rows)]))[0] == OP_OK
            time.sleep(0.3)  # most of it has to wait on the server for the reader
            sub.s.sendall(frame(OP_PING, 55))  # its reply must not land inside a delta
            deltas, pinged = 0, False
            sub.s.settimeout(5)
            while deltas < rows * value or not pinged:
                op, rid, _ = read_frame(sub.s)
                if op == OP_DELTA:
                    deltas += 1
                else:
                    assert (op, rid) == (OP_OK, 55)
                    pinged = True
            assert deltas == rows * value
        # A subscriber that never reads is still cut off once its queue overflows
        for value in range(3, 40):
            assert w.rpc(OP_PUT_BATCH, put_batch_pay([(k, value, 0) for k in range(rows)]))[0] == OP_OK
        sub.s.settimeout(5)
        total = 0
        while True:
            try:
                chunk = sub.s.recv(1 << 20)
            except ConnectionResetError:
                break
            if not chunk:
                break
            total += len(chunk)
        assert total < 37 * rows * 2 * 56
        sub.close()
    finally:
        stop(p)
    print("  [PASS] A full PUT_BATCH reaches a subscriber; one that stops reading is still dropped")


def test_connection_limit(td):
    for n, mode in enumerate(server_modes()):
        port = next(FRESH_PORTS)
        p = start_srv(port, os.path.join(td, f"limit{n}.img"), extra=mode + ("--max-connections", "4"))
        try:
            time.sleep(0.2)  # let the start-up probe connection go away
            held = [Conn(port) for _ in range(4)]
            assert all(admitted(c) for c in held), mode
            assert not admitted(Conn(port)), f"a 5th connection was served ({mode})"
            held.pop().close()
            time.sleep(0.2)
            assert admitted(Conn(port)), f"a closed connection did not free its place ({mode})"
        finally:
            stop(p)
    # Cluster mode keeps room above the limit for connections from peer addresses
    port = next(FRESH_PORTS)
    p = start_srv(port, os.path.join(td, "peers.img"),
                  extra=("--max-connections", "2", "--raft-id", "0", "--raft-peers", f"127.0.0.1:{port}"))
    try:
        time.sleep(0.2)
        held = [Conn(port) for _ in range(18)]
        assert all(admitted(c) for c in held), "peer reserve missing"
        assert not admitted(Conn(port)), "peer reserve is unbounded"
    finally:
        stop(p)
    print("  [PASS] --max-connections bounds clients and leaves room for Raft peers")


def test_subscribe_on_uring(td):
    if len(server_modes()) == 1:
        return  # server_modes has already reported the skip
    port = next(FRESH_PORTS)
    p = start_srv(port, os.path.join(td, "uringsub.img"), extra=("--uring", "--auth-secret", SECRET))
    try:
        stranger = Conn(port)
        for op in (OP_SUBSCRIBE, OP_UNSUBSCRIBE):
            reply, pay = stranger.rpc(op)
            assert reply == OP_ERR and err_code(pay) == 401, (op, reply, pay)

        sub, writer = Conn(port), Conn(port)
        login(sub)
        login(writer)
        assert sub.rpc(OP_UNSUBSCRIBE)[0] == OP_OK
        assert sub.rpc(OP_CREATE_DB, name_pay(b"other"))[0] == OP_OK
        assert sub.rpc(OP_USE_DB, name_pay(b"other"))[0] == OP_OK
        assert writer.rpc(OP_USE_DB, name_pay(b"other"))[0] == OP_OK
        op, pay = sub.rpc(OP_TX_BEGIN)
        assert op == OP_TX_ID, op
        tid = struct.unpack(">q", pay)[0]
        assert sub.rpc(OP_TX_WRITE, struct.pack(">qqqq", tid, 5, 50, 0))[0] == OP_OK

        # One packet: a reply still due from the ring, the SUBSCRIBE that moves the
        # connection, and a request the new thread finds already buffered
        sub.s.sendall(frame(OP_PING, 1) + frame(OP_SUBSCRIBE, 2) + frame(OP_PING, 3))
        assert [read_frame(sub.s)[:2] for _ in range(3)] == [(OP_OK, 1), (OP_OK, 2), (OP_OK, 3)]

        # Login, database and the open transaction moved with the connection
        assert writer.rpc(OP_MUTATE, mutate_pay(7, 70))[0] == OP_OK
        op, _, pay = read_frame(sub.s)
        assert op == OP_DELTA and struct.unpack(">Iqqqqq", pay)[2:4] == (7, 70), (op, pay)
        # The commit's own delta may come before or after its reply
        sub.s.sendall(frame(OP_TX_COMMIT, 4, struct.pack(">q", tid)))
        assert sorted(read_frame(sub.s)[0] for _ in range(2)) == [OP_OK, OP_DELTA]
        assert writer.rpc(OP_GET, get_pay(5))[0] == OP_ROW_DATA
    finally:
        stop(p)
    print("  [PASS] --uring connections can subscribe, keeping their login, database and TXs")


def test_second_server_cannot_share_port(td):
    for n, mode in enumerate(server_modes()):
        port = next(FRESH_PORTS)
        first = start_srv(port, os.path.join(td, f"first{n}.img"), extra=mode)
        try:
            for other_mode in server_modes():
                r = subprocess.run([SRV_BIN, "--port", str(port), "--data", os.path.join(td, f"second{n}.img"),
                                    "--no-fsync", *other_mode], capture_output=True, text=True, timeout=20)
                assert r.returncode == 1, (mode, other_mode, r.returncode, r.stdout)
        finally:
            stop(first)
    print("  [PASS] A second server refuses a port that is already being served")


def refuses_to_start(td, *args, status=1):
    r = subprocess.run([SRV_BIN, "--port", str(next(FRESH_PORTS)), "--data", os.path.join(td, "refused.img"),
                        "--no-fsync", *args], capture_output=True, text=True, timeout=20)
    assert r.returncode == status, (args, r.returncode, r.stdout)


def unix_ping(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(frame(OP_PING, 1))
    reply = read_frame(s)[0]
    s.close()
    return reply


def test_unix_socket_is_not_taken_over(td):
    path = os.path.join(td, "strata.sock")
    port = next(FRESH_PORTS)
    first = start_srv(port, os.path.join(td, "unix.img"), extra=("--unix", path))
    try:
        refuses_to_start(td, "--unix", path)
        assert unix_ping(path) == OP_OK, "the live socket was taken over"
    finally:
        stop(first)
    # What a killed server leaves behind is replaced
    assert os.path.exists(path)
    again = start_srv(port, os.path.join(td, "unix.img"), extra=("--unix", path))
    try:
        assert unix_ping(path) == OP_OK
    finally:
        stop(again)

    regular = os.path.join(td, "notes.txt")
    with open(regular, "w") as f:
        f.write("keep me")
    refuses_to_start(td, "--unix", regular)
    with open(regular) as f:
        assert f.read() == "keep me"
    for bad in ("", os.path.join(td, "x" * 108)):
        refuses_to_start(td, "--unix", bad, status=2)
    print("  [PASS] --unix never takes over a live socket or another file, nor cuts a path short")


def test_listener_failures_stop_the_server(td):
    for flag, kind in (("--udp", socket.SOCK_DGRAM), ("--metrics-port", socket.SOCK_STREAM)):
        port = next(FRESH_PORTS)
        with socket.socket(socket.AF_INET, kind) as holder:
            holder.bind(("0.0.0.0", port))
            if kind == socket.SOCK_STREAM:
                holder.listen()
            # --udp takes the server's own port, so that one is given last
            args = ["--port", str(port), "--udp"] if flag == "--udp" else [flag, str(port)]
            refuses_to_start(td, *args)
    refuses_to_start(td, "--unix", os.path.join(td, "missing-dir", "s.sock"))
    print("  [PASS] A UDP, Unix or metrics listener that can't be set up stops the server")


def test_healthz_reports_shutdown(td):
    so = os.path.join(td, "slowsync.so")
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-Wall", "-o", so,
                    os.path.join(ROOT, "scripts", "faultinject", "slowsync.c"), "-ldl"], check=True)
    trigger = os.path.join(td, "slow")
    port, metrics_port = next(FRESH_PORTS), next(FRESH_PORTS)
    # Syncing to disk, so that a write can be held in its fsync while the server drains
    data = os.path.join(td, "drain.img")
    p = strata_proc.start_server([SRV_BIN, "--port", str(port), "--metrics-port", str(metrics_port), "--data", data],
                                 port, data + ".server.log",
                                 env=dict(os.environ, LD_PRELOAD=so, SLOW_TRIGGER=trigger, SLOW_PATTERN=".wal",
                                          SLOW_MS="2000"))
    writer = None
    stopper = None
    try:
        writer = Conn(port)
        stopper = Conn(port)
        assert healthz(metrics_port)[0] == b"HTTP/1.1 200 OK"
        open(trigger, "w").close()
        writer.s.sendall(frame(OP_MUTATE, 1, mutate_pay(1, 1)))
        time.sleep(0.3)
        assert stopper.rpc(OP_SHUTDOWN)[0] == OP_OK
        time.sleep(0.2)
        assert healthz(metrics_port)[0] == b"HTTP/1.1 503 Se"
        assert p.wait(timeout=20) == 0
    finally:
        if writer is not None:
            writer.close()
        if stopper is not None:
            stopper.close()
        stop(p)
    print("  [PASS] /healthz answers 503 while the server drains for shutdown")


def test_unauthenticated_idle_timeout(td):
    for n, mode in enumerate(server_modes()):
        port = next(FRESH_PORTS)
        p = start_srv(port, os.path.join(td, f"idle{n}.img"),
                      extra=mode + ("--auth-secret", SECRET, "--unauth-timeout", "1"))
        try:
            authed, subscriber, silent, partial = (Conn(port) for _ in range(4))
            login(authed)
            login(subscriber)
            assert subscriber.rpc(OP_SUBSCRIBE)[0] == OP_OK
            partial.s.sendall(frame(OP_PING, 1)[:5])
            assert admitted(Conn(port))
            assert closed_by_server(silent, 4), f"idle unauthenticated connection kept ({mode})"
            assert closed_by_server(partial, 4), f"half-sent frame kept the connection ({mode})"
            time.sleep(1.5)
            assert admitted(authed) and admitted(subscriber), f"authenticated connection dropped ({mode})"
        finally:
            stop(p)
    print("  [PASS] Idle unauthenticated connections are closed; authenticated ones are kept")


def test_pipeline_after_subscribe_fills_buffer(td):
    path = os.path.join(td, "pipe.sock")
    p = start_srv(next(FRESH_PORTS), os.path.join(td, "pipe.img"), extra=("--unix", path))
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(10)
        s.connect(path)
        # Together 24 bytes over the 256 KiB receive buffer: the last PING is still
        # incomplete when the buffer is full, right after a SUBSCRIBE that sent its reply
        s.sendall(frame(OP_PING, 1, b"a" * 131060) + frame(OP_SUBSCRIBE, 2) + frame(OP_PING, 3, b"b" * 131072))
        rids = []
        while len(rids) < 3:
            op, rid, _ = read_frame(s)
            if op != OP_DELTA:
                assert op == OP_OK, (op, rid)
                rids.append(rid)
        assert rids == [1, 2, 3], rids
        s.close()
    finally:
        stop(p)
    print("  [PASS] A frame cut off by a full buffer after SUBSCRIBE is still read")


def test_trailing_bytes_in_writes_are_refused(td):
    p = start_srv(PORT, os.path.join(td, "trail.img"))
    try:
        c = Conn(PORT)
        delete = struct.pack(">BIqH", 3, 0, 5, 0)
        refused = [mutate_pay(1, 1) + b"\x00", mutate_pay(2, 1, blob=b"xy") + b"z", delete + b"\x00",
                   delete + b"\x00\x00\x00", mutate_pay(3, 1)[:-1]]
        for n, pay in enumerate(refused):
            op, rpay = c.rpc(OP_MUTATE, pay)
            assert op == OP_ERR and err_code(rpay) == 400, (n, op, rpay)
        for frames, tail in (([mutate_pay(4, 1)], b"\x00"), ([mutate_pay(4, 1), mutate_pay(5, 1) + b"\x00"], b"")):
            pay = struct.pack(">H", len(frames)) + b"".join(struct.pack(">H", len(f)) + f for f in frames) + tail
            op, rpay = c.rpc(OP_TX_BATCH, pay)
            assert op == OP_ERR and err_code(rpay) == 400, (frames, op, rpay)
        for key in (1, 2, 4, 5):
            assert get_row(c, key) is None, key
        # Well-formed writes, with and without a blob section, still go through
        assert c.rpc(OP_MUTATE, mutate_pay(1, 1, blob=b"xy"))[0] == OP_OK
        assert c.rpc(OP_MUTATE, struct.pack(">BIqH", 1, 0, 2, 1) + struct.pack(">HBq", 1, 0, 7))[0] == OP_OK
        assert c.rpc(OP_MUTATE, delete)[0] == OP_OK
        pay = struct.pack(">H", 2) + b"".join(struct.pack(">H", len(f)) + f for f in (mutate_pay(4, 1), mutate_pay(5, 1)))
        assert c.rpc(OP_TX_BATCH, pay)[0] == OP_OK
        assert get_row(c, 5) is not None
    finally:
        stop(p)
    print("  [PASS] MUTATE and TX_BATCH with bytes past their last field get 400")


def test_auth_challenges_are_random(td):
    port = next(FRESH_PORTS)
    data = os.path.join(td, "nonce.img")
    nonces = []
    for _ in range(2):
        p = start_srv(port, data, extra=("--auth-secret", SECRET))
        try:
            for _ in range(10):
                c = Conn(port)
                op, nonce = c.rpc(OP_AUTH)
                assert op == OP_AUTH_CHALLENGE and len(nonce) == 16, (op, nonce)
                nonces.append(nonce)
                assert c.rpc(OP_AUTH, hmac.new(SECRET.encode(), nonce, hashlib.sha256).digest())[0] == OP_OK
                c.close()
        finally:
            stop(p)
    assert len(set(nonces)) == len(nonces), "a challenge was handed out twice"
    # The old challenge ended in a counter that restarted at 1 with every run
    assert all(struct.unpack(">Q", n[8:])[0] >= 1 << 32 for n in nonces), nonces
    print("  [PASS] AUTH challenges are random, also across restarts")


def replies_until_closed(c, timeout=5):
    """(op, req_id) of every reply until the server closes the connection."""
    c.s.settimeout(timeout)
    got = []
    try:
        while True:
            hdr = b""
            while len(hdr) < 12:
                chunk = c.s.recv(12 - len(hdr))
                if not chunk:
                    return got
                hdr += chunk
            _, _, op, rid, plen = struct.unpack(">HBBII", hdr)
            while plen:
                chunk = c.s.recv(plen)
                if not chunk:
                    return got
                plen -= len(chunk)
            got.append((op, rid))
    except (ConnectionResetError, socket.timeout):
        return got


def test_ping_shutdown_and_healthz(td):
    for n, mode in enumerate(server_modes()):
        port, metrics_port = next(FRESH_PORTS), next(FRESH_PORTS)
        p = start_srv(port, os.path.join(td, f"ping{n}.img"),
                      extra=mode + ("--auth-secret", SECRET, "--metrics-port", str(metrics_port)))
        try:
            admin = Conn(port)
            login(admin)
            assert admin.rpc(OP_PUT_BATCH, put_batch_pay([(k, 1, 1) for k in range(1, 43)]))[0] == OP_OK
            # Before login PING must not reveal what STATS refuses (row count, epoch)
            op, pay = Conn(port).rpc(OP_PING)
            assert op == OP_OK and struct.unpack(">qI", pay[:12]) == (0, 0), (mode, pay[:12])
            op, pay = admin.rpc(OP_PING)
            assert struct.unpack(">qI", pay[:12])[1] == 42, (mode, pay[:12])
            # HEAD gets the headers only; replies say how long their body is
            for method, has_body in ((b"GET", True), (b"HEAD", False)):
                s = socket.create_connection(("127.0.0.1", metrics_port), timeout=5)
                s.sendall(method + b" /healthz HTTP/1.1\r\n\r\n")
                resp = b""
                while chunk := s.recv(4096):
                    resp += chunk
                s.close()
                head, _, body = resp.partition(b"\r\n\r\n")
                length = [int(h.split(b":")[1]) for h in head.split(b"\r\n") if h.lower().startswith(b"content-length:")]
                assert length and length[0] > 0, (mode, method, head)
                assert len(body) == (length[0] if has_body else 0), (mode, method, resp)
            # No frame pipelined after SHUTDOWN is answered, in either mode
            admin.s.sendall(frame(OP_PING, 1) + frame(OP_SHUTDOWN, 2) + frame(OP_PING, 3) + frame(OP_GET, 4, get_pay(1)))
            assert replies_until_closed(admin) == [(OP_OK, 1), (OP_OK, 2)], mode
            assert p.wait(timeout=20) == 0
        finally:
            stop(p)
    print("  [PASS] PING reveals nothing before login; nothing after SHUTDOWN is answered; HEAD /healthz has no body")


def test_uring_ring_holds_the_connection_limit(td):
    """SO_REUSEPORT spreads clients over the 16 rings unevenly, so every ring must be
    able to hold as many as --max-connections allows, not a fixed share."""
    if not uring_available():
        print("  [SKIP] --uring: io_uring unavailable")
        return
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 4000
    if hard < want + 200:
        print("  [SKIP] ring capacity: open-file limit too low")
        return
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want + 200), hard))
    port = next(FRESH_PORTS)
    p = start_srv(port, os.path.join(td, "rings.img"), extra=("--uring", "--max-connections", str(want + 100)))
    conns = []
    try:
        conns = [Conn(port) for _ in range(want)]
        answered = sum(admitted(c) for c in conns)
        assert answered == want, f"only {answered} of {want} connections served under the limit"
    finally:
        for c in conns:
            c.close()
        stop(p)
    print(f"  [PASS] --uring serves {want} connections under --max-connections (rings sized to the limit)")


def main():
    with tempfile.TemporaryDirectory(prefix="strata_net_") as td:
        for test in (test_udp_only_answers_reads, test_get_never_returns_blobless_row,
                     test_uring_counter_wrap, test_command_line_is_validated, test_healthz_not_starved,
                     test_subscribe_follows_use_db, test_send_timeout_never_resends,
                     test_large_batch_reaches_subscriber, test_connection_limit,
                     test_subscribe_on_uring, test_second_server_cannot_share_port,
                     test_unix_socket_is_not_taken_over, test_listener_failures_stop_the_server,
                     test_healthz_reports_shutdown,
                     test_unauthenticated_idle_timeout, test_pipeline_after_subscribe_fills_buffer,
                     test_trailing_bytes_in_writes_are_refused, test_auth_challenges_are_random,
                     test_ping_shutdown_and_healthz, test_uring_ring_holds_the_connection_limit):
            test(td)
    print("ALL NET REGRESSION TESTS PASSED!")


if __name__ == "__main__":
    main()
