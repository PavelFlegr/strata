#!/usr/bin/env python3
"""Per-connection state: OP_ENCRYPTED, transaction ownership and subscriber streams."""
import hashlib
import hmac
import os
import struct
import sys
import tempfile
import threading
import time

from model_test import (OP_AUTH, OP_DELTA, OP_ERR, OP_GET, OP_MUTATE, OP_OK, OP_PING, OP_PUT_BATCH,
                        OP_ROW_DATA, OP_SUBSCRIBE, OP_TX_BEGIN, OP_TX_COMMIT, OP_TX_ID, OP_TX_READ,
                        OP_USE_DB, OP_CREATE_DB, OP_USER_AUTH, SRV_BIN, Conn, code, frame, mutate_pay,
                        name_pay, put_batch_pay)
from odin_parity_test import chacha20_xor
from review_regression_test import CheckedThread
import strata_proc
from uring_support import uring_available

# Three servers on PORT .. PORT + 2, their metrics ports 5 higher
PORT = 18320
SECRET = b"session-test-secret"
OP_ENCRYPTED, OP_AUTH_CHALLENGE = 0x08, 0x88
FROM_CLIENT, FROM_SERVER = 0, 1


def start(td, name, port, *extra):
    sock = os.path.join(td, name + ".sock")
    args = [SRV_BIN, "--port", str(port), "--metrics-port", str(port + 5),
            "--data", os.path.join(td, name + ".img"), "--unix", sock, *extra]
    proc = strata_proc.start_server(args, port, os.path.join(td, name + ".log"))
    return proc, sock


def stop(proc):
    proc.terminate()
    proc.wait(timeout=10)


def get_pay(key):
    return struct.pack(">Iq", 0, key)


class Envelope:
    """Client side of OP_ENCRYPTED for one authenticated connection."""

    def __init__(self, conn):
        self.conn = conn
        op, challenge = conn.rpc(OP_AUTH)
        assert op == OP_AUTH_CHALLENGE
        response = hmac.new(SECRET, challenge, hashlib.sha256).digest()
        assert conn.rpc(OP_AUTH, response)[0] == OP_OK
        self.key = hmac.new(SECRET, response, hashlib.sha256).digest()
        self.counter = 0

    def tag(self, nonce, db, ct):
        return hmac.new(self.key, nonce + struct.pack(">I", db) + ct, hashlib.sha256).digest()

    def seal(self, op, pay=b"", db=0, counter=None):
        if counter is None:
            self.counter += 1
            counter = self.counter
        nonce = struct.pack(">IQ", FROM_CLIENT, counter)
        ct = chacha20_xor(self.key, nonce, 1, frame(op, 7, pay))
        return nonce + ct + self.tag(nonce, db, ct)

    def rpc(self, op, pay=b"", db=0):
        """Returns (opcode, payload) of the reply inside the sealed answer."""
        rop, sealed = self.conn.rpc(OP_ENCRYPTED, self.seal(op, pay, db))
        assert rop == OP_ENCRYPTED, f"reply not sealed: {rop:#x} {sealed[:8]}"
        nonce, ct, tag = sealed[:12], sealed[12:-32], sealed[-32:]
        assert nonce == struct.pack(">IQ", FROM_SERVER, self.counter)
        assert hmac.compare_digest(tag, self.tag(nonce, db, ct)), "bad reply tag"
        plain = chacha20_xor(self.key, nonce, 1, ct)
        _, _, inner_op, rid, plen = struct.unpack(">HBBII", plain[:12])
        assert rid == 7 and plen == len(plain) - 12
        return inner_op, plain[12:]


def check_envelope(td):
    proc, _ = start(td, "enc", PORT, "--auth-secret", SECRET.decode(), "--user", "bob:pw:reader")
    try:
        conn = Conn(PORT)
        env = Envelope(conn)
        old = env.seal(OP_MUTATE, mutate_pay(5, 111, 1))
        assert conn.rpc(OP_ENCRYPTED, old)[0] == OP_ENCRYPTED
        assert env.rpc(OP_MUTATE, mutate_pay(5, 222, 2))[0] == OP_OK

        # Replayed on the same session, on another session, or reflected back
        assert code(conn.rpc(OP_ENCRYPTED, old)) == 401
        other = Conn(PORT)
        Envelope(other)
        assert code(other.rpc(OP_ENCRYPTED, old)) == 401
        _, reply = conn.rpc(OP_ENCRYPTED, env.seal(OP_PING))
        assert code(conn.rpc(OP_ENCRYPTED, reply)) == 401
        op, row = env.rpc(OP_GET, get_pay(5))
        assert op == OP_ROW_DATA and struct.unpack(">qqq", row[:24]) == (5, 222, 2)

        # Sealed for one database, delivered while the connection is in another
        assert conn.rpc(OP_CREATE_DB, name_pay(b"other"))[0] == OP_OK
        stray = env.seal(OP_MUTATE, mutate_pay(5, 333, 3), db=0)
        assert conn.rpc(OP_USE_DB, name_pay(b"other"))[0] == OP_OK
        assert code(conn.rpc(OP_ENCRYPTED, stray)) == 401

        op, err = env.rpc(OP_AUTH, db=1)
        assert op == OP_ERR and struct.unpack(">I", err)[0] == 400

        # The inner request is checked against the connection's role
        assert conn.rpc(OP_USER_AUTH, name_pay(b"bob") + name_pay(b"pw"))[0] == OP_OK
        op, err = env.rpc(OP_GET, get_pay(5), db=1)  # bob may read; "other" has no row 5
        assert op == OP_ERR and struct.unpack(">I", err)[0] == 404, (op, err)
        op, err = env.rpc(OP_MUTATE, mutate_pay(6, 1, 1), db=1)
        assert op == OP_ERR and struct.unpack(">I", err)[0] == 403

        # Password login alone gives no envelope key
        user = Conn(PORT)
        assert user.rpc(OP_USER_AUTH, name_pay(b"bob") + name_pay(b"pw"))[0] == OP_OK
        assert code(user.rpc(OP_ENCRYPTED, bytes(80))) == 401
    finally:
        stop(proc)
    print("  [PASS] OP_ENCRYPTED: sealed replies; replay, reflection and database swaps refused")


def check_tx_quota(td, mode):
    proc, _ = start(td, "tx" + mode.strip("-"), PORT + 1, *([mode] if mode else []))
    try:
        holder = Conn(PORT + 1)  # keeps the committed transactions below from being collected
        assert holder.rpc(OP_TX_BEGIN)[0] == OP_TX_ID
        worker = Conn(PORT + 1)
        for _ in range(31):
            op, tid = worker.rpc(OP_TX_BEGIN)
            assert op == OP_TX_ID
            worker.rpc(OP_TX_READ, tid[:8] + struct.pack(">q", 1))
            assert worker.rpc(OP_TX_COMMIT, tid[:8])[0] == OP_OK
        worker.close()
        time.sleep(0.2)
        for _ in range(40):
            fresh = Conn(PORT + 1)
            ids = [fresh.rpc(OP_TX_BEGIN) for _ in range(2)]
            assert all(op == OP_TX_ID for op, _ in ids), f"inherited a quota: {ids}"
            fresh.close()
            time.sleep(0.005)
    finally:
        stop(proc)
    print(f"  [PASS] {mode or 'threads'}: a closed connection's transactions stay its own")


def check_subscriber(td, mode):
    proc, sock = start(td, "sub" + mode.strip("-"), PORT + 2, *([mode] if mode else []))
    try:
        writer = Conn(PORT + 2)
        done = threading.Event()

        def write_until_done():
            other = Conn(PORT + 2)
            while not done.is_set():
                assert code(other.rpc(OP_MUTATE, mutate_pay(1, 1, 1))) is None, "MUTATE failed"

        thread = CheckedThread(target=write_until_done)
        thread.start()
        try:
            for _ in range(100):
                sub = Conn(sock)
                assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK, "delta overtook the SUBSCRIBE reply"
                sub.close()
        finally:
            done.set()
            thread.join()

        sub = Conn(sock, timeout=10)
        assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK
        rows = 8000
        for first in range(0, rows, 2000):
            pay = put_batch_pay([(k + 10, k, 0) for k in range(first, first + 2000)])
            error = code(writer.rpc(OP_PUT_BATCH, pay))
            assert error is None, f"PUT_BATCH of rows {first}.. failed with {error}"
        # A whole header but only part of the payload; the rest after every delta
        request = frame(OP_GET, 99, get_pay(1))
        sub.s.sendall(request[:16])
        time.sleep(0.2)
        received = 0
        while received < rows:
            op, _, pay = sub.read_frame()
            assert op == OP_DELTA
            received += 1
        sub.s.sendall(request[16:])
        assert sub.read_frame()[1] == 99
    finally:
        stop(proc)
    print(f"  [PASS] {mode or 'threads'}: SUBSCRIBE reply comes first; deltas drain mid-request")


def main():
    modes = [""] + (["--uring"] if uring_available() else [])
    with tempfile.TemporaryDirectory() as td:
        check_envelope(td)
        for mode in modes:
            check_tx_quota(td, mode)
            check_subscriber(td, mode)
    if "--uring" not in modes:
        print("  [SKIP] --uring: io_uring unavailable")


if __name__ == "__main__":
    sys.exit(main())
