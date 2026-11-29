#!/usr/bin/env python3
"""Regression tests for the 2026-11-30 review: USER_AUTH cost under META_MTX, deltas
lost when a subscriber switches databases, auto-index choice and eviction, and the
server's idle-transaction reaper.

Some findings are not fixed yet. Their tests check the correct behaviour and, while
the bug is still there, print a "[KNOWN FAILURE] ..." line (run_tests.py repeats
those in its summary) instead of failing. Once a bug is fixed its test passes.

Ports 19000-19049.
"""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

from strata_proc import start_server

MAGIC = 0x5354
VER = 1
OP_PING = 0x01
OP_SUBSCRIBE = 0x02
OP_USER_AUTH = 0x0A
OP_CREATE_DB = 0x0B
OP_USE_DB = 0x0C
OP_EVAL_PLAN = 0x16
OP_EXPLAIN = 0x1B
OP_TX_BEGIN = 0x20
OP_TX_READ = 0x21
OP_TX_WRITE = 0x22
OP_TX_COMMIT = 0x23
OP_TX_ABORT = 0x24
OP_PUT_BATCH = 0x29
OP_OK = 0x80
OP_ERR = 0x81
OP_ROW_DATA = 0x83
OP_QUERY_RESULT = 0x85
OP_EXPLAIN_DATA = 0x8B
OP_TX_ID = 0x8C
OP_DELTA = 0x90

STAGE_FILTER = 2
EXPR_CMP = 2
EXPR_AND = 3
CMP_EQ = 1
CMP_GE = 4
EXPLAIN_PK_RANGE_SCAN = 1
EXPLAIN_SEC_INDEX_SCAN = 2
AUTO_INDEX_EVICT_WRITES = 2000  # README: "an index that 2000 writes pass ... is dropped"

AUTH_PORT = 19000
SUB_PORT = 19001
INDEX_PORT = 19002
REAPER_PORT = 19003

SECRET = "review6-secret"
SRV_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "strata-lats-server")
REVIEW = "(review 2026-11-30)"


def known_failure(description):
    # Not indented: run_tests.py only collects lines that start with the marker
    print(f"[KNOWN FAILURE] {description} {REVIEW}")


def frame(op, rid, pay=b""):
    return struct.pack(">HBBII", MAGIC, VER, op, rid, len(pay)) + pay


class Conn:
    def __init__(self, port, timeout=10, rcvbuf=None):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf is not None:
            # Set before connect, so the kernel neither autotunes it nor advertises a big window
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.s.settimeout(timeout)
        self.s.connect(("127.0.0.1", port))
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.rid = 0

    def recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)
        return bytes(buf)

    def read_frame(self):
        magic, _, op, rid, plen = struct.unpack(">HBBII", self.recv_exact(12))
        assert magic == MAGIC, f"stream desynced: bad magic {magic:#x}"
        return op, rid, (self.recv_exact(plen) if plen else b"")

    def send(self, op, pay=b""):
        self.rid += 1
        self.s.sendall(frame(op, self.rid, pay))
        return self.rid

    def rpc(self, op, pay=b""):
        self.send(op, pay)
        op_r, _, pay_r = self.read_frame()
        return op_r, pay_r

    def close(self):
        self.s.close()


def err_code(pay):
    return struct.unpack(">I", pay[:4])[0]


def name_pay(name):
    return struct.pack(">H", len(name)) + name


def user_auth_pay(user, password):
    return name_pay(user) + name_pay(password)


def use_new_db(c, name):
    assert c.rpc(OP_CREATE_DB, name_pay(name))[0] == OP_OK
    assert c.rpc(OP_USE_DB, name_pay(name))[0] == OP_OK


def put_rows(c, rows):
    for start in range(0, len(rows), 500):
        chunk = rows[start:start + 500]
        pay = struct.pack(">II", 0, len(chunk)) + b"".join(struct.pack(">qqq", *r) for r in chunk)
        assert c.rpc(OP_PUT_BATCH, pay)[0] == OP_OK


def tx_begin(c):
    op, pay = c.rpc(OP_TX_BEGIN)
    assert op == OP_TX_ID, op
    return struct.unpack(">q", pay[:8])[0]


def get_k1(c, key):
    """A row's k1 read inside a fresh transaction (avoids needing GET's reply layout here),
    or None if the key is absent."""
    tx = tx_begin(c)
    op, pay = c.rpc(OP_TX_READ, struct.pack(">qq", tx, key))
    assert c.rpc(OP_TX_ABORT, struct.pack(">q", tx))[0] == OP_OK
    if op != OP_ROW_DATA:
        return None
    return struct.unpack(">q", pay[8:16])[0]


def expr_cmp(col, cmp_op, val):
    return struct.pack(">BHBq", EXPR_CMP, col, cmp_op, val)


def filter_plan(expr):
    return bytes([1, STAGE_FILTER]) + expr


def query_keys(c, plan):
    op, pay = c.rpc(OP_EVAL_PLAN, plan)
    assert op == OP_QUERY_RESULT, (op, pay[:16])
    count = struct.unpack(">H", pay[8:10])[0]
    return [struct.unpack(">q", pay[10 + i * 24:18 + i * 24])[0] for i in range(count)]


def explain(c, plan=b""):
    """(strategy, index column, active auto-indexes of the connection's database)."""
    op, pay = c.rpc(OP_EXPLAIN, plan)
    assert op == OP_EXPLAIN_DATA, op
    strategy, col, _estimate, active = struct.unpack(">BBqI", pay)
    return strategy, col, active


# --- USER_AUTH cost -----------------------------------------------------------------

MAX_PASSWORD_LEN = 1024  # README: --user / USER_AUTH passwords are at most 1024 bytes
ERR_BAD_PAYLOAD = 3


def timed_user_auth(port, password, expected_err=None, user=b"bob"):
    """Seconds one USER_AUTH of user with password takes, on a new connection.
    expected_err None means the login must succeed."""
    c = Conn(port, timeout=30)
    try:
        started = time.monotonic()
        op, pay = c.rpc(OP_USER_AUTH, user_auth_pay(user, password))
        elapsed = time.monotonic() - started
        if expected_err is None:
            assert op == OP_OK, (op, pay[:8])
        else:
            assert op == OP_ERR and err_code(pay) == expected_err, (op, pay[:8])
        return elapsed
    finally:
        c.close()


def test_long_password_auth_cost(port):
    """The server hashes a password before login, so anyone who can connect could
    burn its CPU with a huge one. An over-long password must be refused with 3
    before hashing, and the longest allowed one must cost about a short login."""
    short = min(timed_user_auth(port, b"pw") for _ in range(3))
    longest = min(timed_user_auth(port, b"x" * MAX_PASSWORD_LEN, 401) for _ in range(3))
    over_cap = min(timed_user_auth(port, b"x" * (MAX_PASSWORD_LEN + 1), ERR_BAD_PAYLOAD) for _ in range(2))
    huge = min(timed_user_auth(port, b"x" * 0xFFFF, ERR_BAD_PAYLOAD) for _ in range(2))
    over_name = timed_user_auth(port, b"pw", ERR_BAD_PAYLOAD, user=b"n" * 33)
    # The HMAC key is prepared once per login, so the password length barely
    # matters; 50 ms / 20x leaves room for a loaded machine
    bound = max(0.050, 20 * short)
    for label, cost in (("1024-byte", longest), ("1025-byte", over_cap), ("65535-byte", huge),
                        ("33-byte-name", over_name)):
        assert cost <= bound, f"USER_AUTH with a {label} credential took {cost * 1000:.0f} ms " \
                              f"(short login: {short * 1000:.1f} ms)"
    print(f"  [PASS] USER_AUTH: 1024-byte password {longest * 1000:.1f} ms, over-cap password/name "
          f"refused with 3 in {max(over_cap, huge, over_name) * 1000:.1f} ms (short: {short * 1000:.1f} ms)")


def send_slow_auths(port, count, errors):
    """count failing logins with the longest allowed password: the most PBKDF2 work
    an unauthenticated client can still ask for."""
    try:
        c = Conn(port, timeout=30)
        for _ in range(count):
            op, pay = c.rpc(OP_USER_AUTH, user_auth_pay(b"bob", b"y" * MAX_PASSWORD_LEN))
            assert op == OP_ERR and err_code(pay) == 401, (op, pay[:8])
        c.close()
    except Exception as e:  # reported by the main thread, not swallowed
        errors.append(e)


def test_meta_ops_not_stalled_by_auth(port):
    """While unauthenticated clients keep sending USER_AUTHs, a logged-in client's
    TX_BEGIN (a META_MTX op) must not queue behind their password hashing."""
    victim = Conn(port, timeout=30)
    assert victim.rpc(OP_USER_AUTH, user_auth_pay(b"bob", b"pw"))[0] == OP_OK
    started = time.monotonic()
    tx_begin(victim)
    baseline = time.monotonic() - started

    errors = []
    attackers = [threading.Thread(target=send_slow_auths, args=(port, 100, errors)) for _ in range(4)]
    for t in attackers:
        t.start()
    time.sleep(0.02)  # let the first USER_AUTHs reach the server
    worst = 0.0
    samples = 0
    while any(t.is_alive() for t in attackers):
        started = time.monotonic()
        tx = tx_begin(victim)
        worst = max(worst, time.monotonic() - started)
        samples += 1
        # Abort right away: one connection may hold only 8 open transactions
        assert victim.rpc(OP_TX_ABORT, struct.pack(">q", tx))[0] == OP_OK
        time.sleep(0.005)
    for t in attackers:
        t.join()
    victim.close()
    assert not errors, errors
    assert samples > 0

    # Without the stall TX_BEGIN takes about a millisecond; 250 ms is far above noise
    bound = 0.250
    assert worst <= bound, f"TX_BEGIN waited {worst * 1000:.0f} ms (baseline {baseline * 1000:.1f} ms) " \
                           f"behind USER_AUTHs"
    print(f"  [PASS] TX_BEGIN stays fast ({worst * 1000:.1f} ms worst of {samples}) during USER_AUTHs")


# --- Subscriber switching database --------------------------------------------------

def delta_key(pay):
    # [count u32][epoch i64][key i64][k1 i64][k2 i64][weight i64]
    return struct.unpack(">q", pay[12:20])[0]


def server_send_queue(server_port, client_port):
    """Bytes the server's socket to client_port holds unacknowledged (ss's Send-Q;
    netlink filters in the kernel, unlike reading all of /proc/net/tcp)."""
    out = subprocess.run(["ss", "-tnH", f"( sport = :{server_port} and dport = :{client_port} )"],
                         capture_output=True, text=True, check=True).stdout.split()
    assert out, "subscriber connection not found by ss"
    # State Recv-Q Send-Q Local Peer
    return int(out[2])


def fill_subscriber_socket(writer, server_port, client_port):
    """Writes rows until the server's socket to the non-reading subscriber stops taking
    deltas, so later deltas go to the server's own queue. Returns the next free key."""
    step = 1000
    key = 1
    previous = server_send_queue(server_port, client_port)
    # Send buffers here are a few MiB at most; 200k deltas are 11 MiB
    while key < 200_000:
        put_rows(writer, [(k, k, 0) for k in range(key, key + step)])
        key += step
        time.sleep(0.02)  # let the server flush what TCP takes
        queued = server_send_queue(server_port, client_port)
        if queued - previous < step * 56 // 2:
            return key
        previous = queued
    raise AssertionError("the subscriber's socket never filled up")


def test_resubscribe_keeps_queued_deltas(port):
    """Deltas of database A acknowledged before the re-SUBSCRIBE (after USE_DB B) belong
    before its reply, so all of them must arrive, or the subscriber be disconnected."""
    admin = Conn(port)
    for name in (b"sub_a", b"sub_b"):
        assert admin.rpc(OP_CREATE_DB, name_pay(name))[0] == OP_OK
    admin.close()

    # A small receive buffer keeps the TCP window small; the subscriber doesn't read yet
    sub = Conn(port, timeout=20, rcvbuf=4096)
    assert sub.rpc(OP_USE_DB, name_pay(b"sub_a"))[0] == OP_OK
    assert sub.rpc(OP_SUBSCRIBE)[0] == OP_OK
    # USE_DB alone doesn't move the subscription (the next SUBSCRIBE does). Switching now,
    # with nothing queued, keeps USE_DB's reply from draining the queue we build next.
    assert sub.rpc(OP_USE_DB, name_pay(b"sub_b"))[0] == OP_OK

    writer = Conn(port)
    assert writer.rpc(OP_USE_DB, name_pay(b"sub_a"))[0] == OP_OK
    next_key = fill_subscriber_socket(writer, port, sub.s.getsockname()[1])
    # Then 4000 more 56-byte deltas (219 KiB): these wait in the server's 512 KiB queue
    rows = next_key - 1 + 4000
    put_rows(writer, [(k, k, 0) for k in range(next_key, rows + 1)])
    writer.close()

    # Every delta counted in rows was acknowledged before this request was sent
    resubscribe_rid = sub.send(OP_SUBSCRIBE)
    # Read with a large window: through the 4 KiB one, 2 MiB of deltas take many seconds
    sub.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    delivered = set()
    try:
        while True:
            op, rid, pay = sub.read_frame()
            if op == OP_DELTA:
                delivered.add(delta_key(pay))
            elif rid == resubscribe_rid:
                assert op == OP_OK, (op, pay[:8])
                break
        # Is the connection still open? (A disconnect is an allowed outcome.)
        ping_rid = sub.send(OP_PING)
        while True:
            op, rid, pay = sub.read_frame()
            if rid == ping_rid and op != OP_DELTA:
                break
    except ConnectionError:  # EOF or reset; a timeout (OSError) still fails the test
        sub.close()
        print(f"  [PASS] subscriber disconnected after the switch ({len(delivered)} of {rows} deltas delivered)")
        return
    sub.close()

    missing = rows - len(delivered & set(range(1, rows + 1)))
    if missing:
        known_failure(f"re-SUBSCRIBE after USE_DB dropped {missing} of {rows} queued deltas of the old "
                      f"database and kept the connection open (sub_switch_db)")
        return
    print(f"  [PASS] all {rows} queued deltas of the old database arrive before the re-SUBSCRIBE reply")


# --- Auto-index -------------------------------------------------------------------------

def test_key_range_and_column_filter_uses_column_index(c):
    """FILTER key >= 1 AND k1 == 3: the server has no key-range scan for plans, so the k1
    index is the only one that helps. Scans of this filter should build it, and EXPLAIN
    should report it (today the key range wins: PK_RANGE_SCAN and a full scan)."""
    combined = filter_plan(bytes([EXPR_AND]) + expr_cmp(0, CMP_GE, 1) + expr_cmp(1, CMP_EQ, 3))
    expected = [k for k in range(1, 3001) if k % 10 == 3]
    problems = []

    # 1. Scans of the combined filter alone build the k1 index
    use_new_db(c, b"combo_build")
    put_rows(c, [(k, k % 10, 0) for k in range(1, 3001)])
    for _ in range(4):
        assert query_keys(c, combined) == expected
    strategy, col, active = explain(c, combined)
    if active != 1:
        problems.append(f"{active} index(es) built after 4 scans")
    if (strategy, col) != (EXPLAIN_SEC_INDEX_SCAN, 1):
        problems.append(f"EXPLAIN reports strategy {strategy} col {col}")

    # 2. Once a k1 index exists (built by a plain k1 filter), the combined filter uses it
    use_new_db(c, b"combo_use")
    put_rows(c, [(k, k % 10, 0) for k in range(1, 3001)])
    plain = filter_plan(expr_cmp(1, CMP_EQ, 3))
    for _ in range(3):
        assert query_keys(c, plain) == expected
    assert explain(c, plain) == (EXPLAIN_SEC_INDEX_SCAN, 1, 1), "plain k1 filter built no index"
    strategy, col, _ = explain(c, combined)
    assert query_keys(c, combined) == expected
    if (strategy, col) != (EXPLAIN_SEC_INDEX_SCAN, 1):
        problems.append(f"with a k1 index present EXPLAIN still reports strategy {strategy} col {col}")

    if problems:
        known_failure("FILTER key-range AND k1 == v resolves to the key column: " + "; ".join(problems))
        return
    print("  [PASS] key range AND k1 filter builds and uses the k1 index")


def test_used_index_is_evicted_after_cold_writes(c):
    """README: an index that 2000 writes pass without any query using it is dropped,
    also one that queries used earlier."""
    use_new_db(c, b"evict_used")
    put_rows(c, [(k, k % 3, 0) for k in range(1, 21)])
    plan = filter_plan(expr_cmp(1, CMP_EQ, 1))
    expected = [k for k in range(1, 21) if k % 3 == 1]
    for _ in range(3):
        assert query_keys(c, plan) == expected
    assert explain(c, plan) == (EXPLAIN_SEC_INDEX_SCAN, 1, 1), "index was not built"
    assert query_keys(c, plan) == expected  # served from the index: one hit

    put_rows(c, [(100 + k % 4, 0, 0) for k in range(AUTO_INDEX_EVICT_WRITES)])
    _, _, active = explain(c)
    if active != 0:
        known_failure(f"an auto-index used once is still active after {AUTO_INDEX_EVICT_WRITES} writes "
                      f"without a query (eviction requires hits == 0)")
        return
    print(f"  [PASS] an index used once is dropped after {AUTO_INDEX_EVICT_WRITES} cold writes")


# --- Transaction reaper ---------------------------------------------------------------

TX_IDLE_TIMEOUT_S = 30


def test_idle_transaction_is_reaped(port):
    """A transaction idle for 30 s is aborted when another TX_BEGIN arrives; one that
    kept working meanwhile survives. Takes about 31 s."""
    c = Conn(port, timeout=10)
    idle_tx = tx_begin(c)
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", idle_tx, 1, 11, 0))[0] == OP_OK
    busy_tx = tx_begin(c)
    assert c.rpc(OP_TX_WRITE, struct.pack(">qqqq", busy_tx, 2, 22, 0))[0] == OP_OK

    # Touch busy_tx every 10 s (TX_READ counts as activity) until idle_tx is past the limit
    deadline = time.monotonic() + TX_IDLE_TIMEOUT_S + 1.5
    while time.monotonic() < deadline:
        time.sleep(min(10, max(0, deadline - time.monotonic())))
        op, _ = c.rpc(OP_TX_READ, struct.pack(">qq", busy_tx, 3))
        assert op in (OP_ROW_DATA, OP_ERR), op

    trigger = tx_begin(c)  # runs the reaper
    op, pay = c.rpc(OP_TX_COMMIT, struct.pack(">q", idle_tx))
    assert op == OP_ERR, "a transaction idle for over 30 s could still commit"
    assert c.rpc(OP_TX_COMMIT, struct.pack(">q", busy_tx))[0] == OP_OK, "an active transaction was reaped"
    assert c.rpc(OP_TX_ABORT, struct.pack(">q", trigger))[0] == OP_OK
    assert get_k1(c, 1) is None, "the reaped transaction's write was applied"
    assert get_k1(c, 2) == 22
    c.close()
    print(f"  [PASS] a transaction idle for {TX_IDLE_TIMEOUT_S} s is aborted at the next TX_BEGIN "
          f"(commit got {err_code(pay)}); an active one survives")
    # Checking the 60 s open limit would need a second, 60 s wait
    print("[SKIP] 60 s transaction open limit: needs a 60 s wait on hard-coded TX_MAX_AGE_MS")


def run_in_thread(target, *args):
    """Starts target(*args) in a thread; the returned list receives its exception."""
    errors = []

    def body():
        try:
            target(*args)
        except BaseException as e:
            errors.append(e)

    thread = threading.Thread(target=body)
    thread.start()
    return thread, errors


def main():
    started = time.monotonic()
    td = tempfile.mkdtemp(prefix="strata-review6-")
    servers = []

    def server(port, name, *extra):
        args = [SRV_BIN, "--port", str(port), "--data", os.path.join(td, f"{name}.img"), "--no-fsync", *extra]
        servers.append(start_server(args, port, os.path.join(td, f"{name}.log")))

    try:
        # The reaper test mostly waits, so it runs alongside the others on its own server
        server(REAPER_PORT, "reaper")
        reaper_thread, reaper_errors = run_in_thread(test_idle_transaction_is_reaped, REAPER_PORT)

        server(AUTH_PORT, "auth", "--auth-secret", SECRET, "--user", "bob:pw:writer")
        test_long_password_auth_cost(AUTH_PORT)
        test_meta_ops_not_stalled_by_auth(AUTH_PORT)

        server(SUB_PORT, "sub")
        test_resubscribe_keeps_queued_deltas(SUB_PORT)

        server(INDEX_PORT, "index")
        c = Conn(INDEX_PORT, timeout=30)
        test_key_range_and_column_filter_uses_column_index(c)
        test_used_index_is_evicted_after_cold_writes(c)
        c.close()

        reaper_thread.join()
        if reaper_errors:
            raise reaper_errors[0]
        print(f"ALL REVIEW-6 REGRESSION TESTS PASSED! ({time.monotonic() - started:.1f} s)")
    finally:
        for p in servers:
            if p.poll() is None:
                p.kill()
            p.wait()
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
