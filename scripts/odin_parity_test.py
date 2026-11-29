#!/usr/bin/env python3
"""End-to-end tests for recovered Odin functionality in strata-lats-server:
  1. Workload-driven automatic secondary indexing (OP_EVAL_PLAN + OP_EXPLAIN + live maintenance)
  2. Full Plan IR execution (FILTER AND/OR/NOT, ORDER_BY ASC/DESC, GROUP_BY, DISTINCT, LIMIT)
  3. Auto-indexed LiveView reads (OP_DEFINE_VIEW + OP_READ_VIEW)
  4. UNIQUE and FOREIGN KEY (RESTRICT + CASCADE) constraints (OP_ADD_CONSTRAINT)
  5. Authenticated encrypted wire envelope (OP_ENCRYPTED, ChaCha20 + HMAC-SHA256)
"""
import hashlib
import hmac
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRV_BIN = os.path.join(ROOT, "build", "strata-lats-server")

WIRE_MAGIC = 0x5354
WIRE_VER = 1

OP_PING = 0x01
OP_AUTH = 0x06
OP_ENCRYPTED = 0x08
OP_CREATE_DB = 0x0B
OP_USE_DB = 0x0C
OP_DEFINE_VIEW = 0x10
OP_MUTATE = 0x11
OP_GET = 0x12
OP_EVAL_PLAN = 0x16
OP_READ_VIEW = 0x17
OP_EXPLAIN = 0x1B
OP_ADD_CONSTRAINT = 0x26
OP_PUT_BATCH = 0x29

OP_OK = 0x80
OP_ERR = 0x81
OP_ROW_DATA = 0x83
OP_QUERY_RESULT = 0x85
OP_VIEW_ROWS = 0x86
OP_AUTH_CHALLENGE = 0x88
OP_EXPLAIN_DATA = 0x8B

# Plan IR stage & expression tags
STAGE_SCAN = 1
STAGE_FILTER = 2
STAGE_LIMIT = 4
STAGE_GROUP_BY = 5
STAGE_ORDER_BY = 6
STAGE_DISTINCT = 7

EXPR_TRUE = 1
EXPR_CMP = 2
EXPR_AND = 3
EXPR_OR = 4
EXPR_NOT = 5

CMP_EQ = 1
CMP_NE = 2
CMP_GT = 3
CMP_GE = 4
CMP_LT = 5
CMP_LE = 6


class Client:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.rid = 0

    def close(self):
        self.s.close()

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)
        return bytes(buf)

    def rpc(self, op, payload=b""):
        self.rid += 1
        hdr = struct.pack(">HBBII", WIRE_MAGIC, WIRE_VER, op, self.rid, len(payload))
        self.s.sendall(hdr + payload)
        rh = self._recv_exact(12)
        _, _, rop, _, rlen = struct.unpack(">HBBII", rh)
        rpay = self._recv_exact(rlen) if rlen else b""
        return rop, rpay


def err_code(pay):
    return struct.unpack(">I", pay[:4])[0]


def mutate_upsert(k0, k1, k2=0):
    cols = struct.pack(">HBqHBq", 1, 0, k1, 2, 0, k2)
    return struct.pack(">BIqH", 1, 0, k0, 2) + cols + struct.pack(">H", 0)


def mutate_patch(k0, col, op, val):
    return struct.pack(">BIqHHBqH", 2, 0, k0, 1, col, op, val, 0)


def mutate_delete(k0):
    return struct.pack(">BIqHH", 3, 0, k0, 0, 0)


def parse_query_rows(op, pay):
    assert op == OP_QUERY_RESULT, f"expected QUERY_RESULT, got {op:#x} ({pay!r})"
    cnt = struct.unpack(">H", pay[8:10])[0]
    rows = []
    for i in range(cnt):
        rows.append(struct.unpack(">qqq", pay[10 + i * 24:10 + (i + 1) * 24]))
    return rows


def parse_view_rows(op, pay):
    assert op == OP_VIEW_ROWS, f"expected VIEW_ROWS, got {op:#x} ({pay!r})"
    cnt = struct.unpack(">H", pay[8:10])[0]
    rows = []
    for i in range(cnt):
        rows.append(struct.unpack(">qqq", pay[10 + i * 24:10 + (i + 1) * 24]))
    return rows


def expr_cmp(col, cmp_op, val):
    return struct.pack(">BHBq", EXPR_CMP, col, cmp_op, val)


def build_plan(stages):
    return bytes([len(stages)]) + b"".join(stages)


def start_server(td, port, extra=()):
    p = subprocess.Popen(
        [SRV_BIN, "--port", str(port), "--metrics-port", str(port + 1000), "--data", os.path.join(td, "d.img"), "--no-sync", *extra],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        try:
            c = Client(port)
            op, _ = c.rpc(OP_PING)
            c.close()
            if op == OP_OK:
                return p
        except OSError:
            time.sleep(0.05)
    p.kill()
    raise RuntimeError(f"server failed to start: {p.stdout.read().decode(errors='replace')}")


def test_auto_index_and_plan_ir(c):
    # Seed 50 rows: k0=1..50, k1=(k0 % 10), k2=k0*10
    for i in range(1, 51):
        assert c.rpc(OP_MUTATE, mutate_upsert(i, i % 10, i * 10))[0] == OP_OK

    # Plan: FILTER (k1 == 3)
    plan_eq3 = build_plan([bytes([STAGE_FILTER]) + expr_cmp(1, CMP_EQ, 3)])

    # Before 3 scans: EXPLAIN should report Full_Scan (0), active_auto_indexes=0
    op, pay = c.rpc(OP_EXPLAIN, plan_eq3)
    assert op == OP_EXPLAIN_DATA
    strat, icol, est, active = struct.unpack(">BBqI", pay)
    assert strat == 0 and active == 0, f"expected Full_Scan before threshold, got strat={strat} active={active}"

    # Run 3 scans -> crosses AUTO_INDEX_SCAN_THRESHOLD (3), builds secondary index on k1!
    for _ in range(3):
        rows = parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan_eq3))
        assert [r[0] for r in rows] == [3, 13, 23, 33, 43]

    # Now EXPLAIN must report Auto_Secondary_Index_Scan (2), col=1, active=1!
    op, pay = c.rpc(OP_EXPLAIN, plan_eq3)
    assert op == OP_EXPLAIN_DATA
    strat, icol, est, active = struct.unpack(">BBqI", pay)
    assert strat == 2 and icol == 1 and active == 1, f"auto-index did not activate: strat={strat} icol={icol} active={active}"

    # Verify live index maintenance across UPSERT, PATCH, DELETE, PUT_BATCH
    assert c.rpc(OP_MUTATE, mutate_upsert(53, 3, 530))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_patch(13, 1, 0, 9))[0] == OP_OK  # move k0=13 from k1=3 to k1=9
    assert c.rpc(OP_MUTATE, mutate_delete(23))[0] == OP_OK
    assert c.rpc(OP_PUT_BATCH, struct.pack(">IIqqq", 0, 1, 63, 3, 630))[0] == OP_OK
    rows = parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan_eq3))
    assert [r[0] for r in rows] == [3, 33, 43, 53, 63], f"auto-index stale after writes: {rows}"

    # Range query + ORDER_BY DESC + LIMIT on auto-indexed k1: (k1 >= 2 AND k1 <= 3) ORDER BY k2 DESC LIMIT 3
    and_expr = bytes([EXPR_AND]) + expr_cmp(1, CMP_GE, 2) + expr_cmp(1, CMP_LE, 3)
    plan_complex = build_plan([
        bytes([STAGE_FILTER]) + and_expr,
        struct.pack(">BHB", STAGE_ORDER_BY, 2, 1),
        struct.pack(">BI", STAGE_LIMIT, 3),
    ])
    rows = parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan_complex))
    assert [r[0] for r in rows] == [63, 53, 43], f"ORDER_BY DESC + LIMIT failed: {rows}"

    # GROUP_BY k1 SUM(k2) for k1 == 3 -> single group (3, count=5, sum=30+330+430+530+630=1950)
    plan_group = build_plan([
        bytes([STAGE_FILTER]) + expr_cmp(1, CMP_EQ, 3),
        struct.pack(">BHH", STAGE_GROUP_BY, 1, 2),
    ])
    rows = parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan_group))
    assert rows == [(3, 5, 1950)], f"GROUP_BY failed: {rows}"

    # OR, NOT, DISTINCT and ORDER_BY ASC against a model of the writes above
    model = {i: (i % 10, i * 10) for i in range(1, 51)}
    model.update({53: (3, 530), 13: (9, 130), 63: (3, 630)})
    del model[23]
    table = [(k, k1, k2) for k, (k1, k2) in sorted(model.items())]

    or_expr = bytes([EXPR_OR]) + expr_cmp(1, CMP_EQ, 3) + expr_cmp(1, CMP_EQ, 9)
    not_expr = bytes([EXPR_NOT]) + expr_cmp(2, CMP_LT, 300)
    plan_logic = build_plan([
        bytes([STAGE_FILTER]) + or_expr,
        bytes([STAGE_FILTER]) + not_expr,
        bytes([STAGE_DISTINCT]),
        struct.pack(">BHB", STAGE_ORDER_BY, 1, 0),
    ])
    rows = parse_query_rows(*c.rpc(OP_EVAL_PLAN, plan_logic))
    expected = sorted((r for r in table if r[1] in (3, 9) and not r[2] < 300), key=lambda r: (r[1], r[0]))
    assert rows == expected, f"OR/NOT/DISTINCT/ORDER_BY ASC: got {rows}, want {expected}"

    # Auto-indexed LiveView on k2 >= 400
    vname = b"HighK2"
    assert c.rpc(OP_DEFINE_VIEW, struct.pack(">H", len(vname)) + vname + struct.pack(">BBq", 2, CMP_GE, 400))[0] == OP_OK
    for _ in range(4):
        vrows = parse_view_rows(*c.rpc(OP_READ_VIEW, struct.pack(">H", len(vname)) + vname))
        assert vrows == [r for r in table if r[2] >= 400], f"view rows: {vrows}"
    plan_k2 = build_plan([bytes([STAGE_FILTER]) + expr_cmp(2, CMP_GE, 400)])
    op, pay = c.rpc(OP_EXPLAIN, plan_k2)
    strat, icol, _, active = struct.unpack(">BBqI", pay)
    assert strat == 2 and icol == 2 and active == 2, f"view auto-index on k2 failed: strat={strat} icol={icol} active={active}"
    print("  [PASS] Auto-index (k1 + k2), live maintenance, full Plan IR (FILTER/ORDER_BY/GROUP_BY/LIMIT), EXPLAIN")


def test_unique_and_fk_constraints(c):
    # Create isolated DB for constraint tests
    db = b"cons_db"
    assert c.rpc(OP_CREATE_DB, struct.pack(">H", len(db)) + db)[0] == OP_OK
    assert c.rpc(OP_USE_DB, struct.pack(">H", len(db)) + db)[0] == OP_OK

    # Add UNIQUE on col 1 (kind=1, tid=0, col=1, op_ref=0, val=0)
    assert c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 1, 0, 1, 0, 0))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_upsert(1, 100, 0))[0] == OP_OK
    # Duplicate k1=100 on different PK -> 409
    op, pay = c.rpc(OP_MUTATE, mutate_upsert(2, 100, 0))
    assert op == OP_ERR and err_code(pay) == 409, f"UNIQUE failed to reject dup: {op:#x} {pay!r}"
    # Self-update same PK with same k1=100 -> OK
    assert c.rpc(OP_MUTATE, mutate_upsert(1, 100, 0))[0] == OP_OK

    # Add FOREIGN KEY RESTRICT on col 2 -> table 0 PK (kind=2, tid=0, col=2, op_ref=0, val=0=RESTRICT)
    assert c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 2, 0, 2, 0, 0))[0] == OP_OK
    # Referencing missing parent 999 -> 409
    op, pay = c.rpc(OP_MUTATE, mutate_upsert(2, 200, 999))
    assert op == OP_ERR and err_code(pay) == 409, "FK failed to reject missing parent"
    # Referencing existing parent 1 -> OK
    assert c.rpc(OP_MUTATE, mutate_upsert(2, 200, 1))[0] == OP_OK
    # Deleting parent 1 while child 2 references it -> 409 (RESTRICT)
    op, pay = c.rpc(OP_MUTATE, mutate_delete(1))
    assert op == OP_ERR and err_code(pay) == 409, "FK RESTRICT failed to block parent delete"
    # Delete child 2 first, then parent 1 -> OK
    assert c.rpc(OP_MUTATE, mutate_delete(2))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_delete(1))[0] == OP_OK

    # Test FK CASCADE in a separate DB
    db2 = b"casc_db"
    assert c.rpc(OP_CREATE_DB, struct.pack(">H", len(db2)) + db2)[0] == OP_OK
    assert c.rpc(OP_USE_DB, struct.pack(">H", len(db2)) + db2)[0] == OP_OK
    assert c.rpc(OP_ADD_CONSTRAINT, struct.pack(">BIBIq", 2, 0, 2, 0, 1))[0] == OP_OK  # val=1=CASCADE
    assert c.rpc(OP_MUTATE, mutate_upsert(10, 1, 0))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_upsert(11, 2, 10))[0] == OP_OK
    assert c.rpc(OP_MUTATE, mutate_upsert(12, 3, 10))[0] == OP_OK
    # Deleting parent 10 cascades to children 11 and 12
    assert c.rpc(OP_MUTATE, mutate_delete(10))[0] == OP_OK
    for k in (10, 11, 12):
        op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, k))
        assert op == OP_ERR and err_code(pay) == 404, f"FK CASCADE left orphan {k}"
    print("  [PASS] UNIQUE and FOREIGN KEY (RESTRICT + CASCADE) constraints")


def chacha20_xor(key32, nonce12, counter, data):
    def rotl32(v, c):
        return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl32(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl32(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl32(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl32(s[b] ^ s[c], 7)

    out = bytearray(len(data))
    pos = 0
    while pos < len(data):
        st = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key32)) + [counter] + list(struct.unpack("<3I", nonce12))
        w = st[:]
        for _ in range(10):
            qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
            qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
        ks = struct.pack("<16I", *((w[i] + st[i]) & 0xFFFFFFFF for i in range(16)))
        take = min(64, len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ ks[i]
        pos += take
        counter = (counter + 1) & 0xFFFFFFFF
    return bytes(out)


def test_encrypted_envelope(td, port):
    secret = b"top-secret-key"
    p = start_server(td, port, extra=("--auth-secret", secret.decode()))
    try:
        c = Client(port)
        # Authenticate via HMAC-SHA256 challenge
        op, nonce = c.rpc(OP_AUTH, b"")
        assert op == OP_AUTH_CHALLENGE and len(nonce) == 16
        sig = hmac.new(secret, nonce, hashlib.sha256).digest()
        assert c.rpc(OP_AUTH, sig)[0] == OP_OK

        # Wrap an OP_MUTATE inside OP_ENCRYPTED
        skey = hmac.new(secret, sig, hashlib.sha256).digest()
        inner_pay = mutate_upsert(77, 123, 456)
        inner_frame = struct.pack(">HBBII", WIRE_MAGIC, WIRE_VER, OP_MUTATE, 42, len(inner_pay)) + inner_pay
        n12 = struct.pack(">IQ", 0, 1)  # from the client, request counter 1
        db = struct.pack(">I", 0)
        ct = chacha20_xor(skey, n12, 1, inner_frame)
        tag = hmac.new(skey, n12 + db + ct, hashlib.sha256).digest()
        assert c.rpc(OP_ENCRYPTED, n12 + ct + tag)[0] == OP_ENCRYPTED

        # Verify tampered ciphertext is rejected with 401
        bad_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        op, pay = c.rpc(OP_ENCRYPTED, n12 + bad_ct + tag)
        assert op == OP_ERR and err_code(pay) == 401

        # Verify row 77 was stored
        op, pay = c.rpc(OP_GET, struct.pack(">Iq", 0, 77))
        assert op == OP_ROW_DATA
        assert struct.unpack(">qqq", pay[:24]) == (77, 123, 456)
        c.close()
    finally:
        p.terminate()
        p.wait(timeout=5)
    print("  [PASS] OP_ENCRYPTED ChaCha20 + HMAC-SHA256 authenticated wire envelope")


def main():
    td = tempfile.mkdtemp(prefix="strata-odin-parity-")
    try:
        p = start_server(td, 18720)
        try:
            c = Client(18720)
            test_auto_index_and_plan_ir(c)
            test_unique_and_fk_constraints(c)
            c.close()
        finally:
            p.terminate()
            p.wait(timeout=5)
        td2 = os.path.join(td, "enc")
        os.makedirs(td2)
        test_encrypted_envelope(td2, 18721)
        print("ALL ODIN PARITY TESTS PASSED!")
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
