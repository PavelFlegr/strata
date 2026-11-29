"""Start strata-lats-server processes for tests and make sure the test talks to them.

Ports are fixed, so a server left behind by an earlier failed run can still be
listening. Waiting for "the port accepts" would then hand the test that old server
while the new one fails to bind and exits. These helpers refuse a busy port up front
and wait for the started process itself to print its "listening on :PORT" line.
"""
import os
import socket
import subprocess
import time

LISTENING_LINE = "listening on :{port}"


def port_accepts(port, host="127.0.0.1"):
    try:
        socket.create_connection((host, port), timeout=0.2).close()
        return True
    except ConnectionRefusedError:
        return False
    except OSError:
        # Timeouts and resets: something may be there, treat the port as busy
        return True


def wait_port_free(port, timeout=5.0):
    """Wait until nothing accepts on port. io_uring listeners of a killed server can
    linger briefly while the kernel tears the rings down."""
    deadline = time.monotonic() + timeout
    while port_accepts(port):
        if time.monotonic() > deadline:
            raise RuntimeError(f"port {port} is already in use (a stale strata-lats-server? "
                               f"check `pgrep -af strata-lats-server`)")
        time.sleep(0.05)


def log_text(log_path):
    try:
        with open(log_path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def wait_listening(proc, log_path, port, timeout=30.0, start_offset=0):
    """Wait until proc (writing to log_path) reports it listens on port.

    start_offset skips log text written by earlier runs appended to the same file."""
    needle = LISTENING_LINE.format(port=port)
    deadline = time.monotonic() + timeout
    while True:
        if proc.poll() is not None:
            raise RuntimeError(f"server on :{port} exited with {proc.returncode} at startup:\n"
                               f"{log_text(log_path)[start_offset:][-4000:]}")
        if needle in log_text(log_path)[start_offset:]:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"server on :{port} did not report listening within {timeout:.0f}s")
        time.sleep(0.02)


def start_server(args, port, log_path, env=None, timeout=30.0, check_port=True):
    """Start a server process (args include --port port), with its output appended to
    log_path (a file, never a pipe nobody drains), and wait until it listens."""
    if check_port:
        wait_port_free(port)
    start_offset = os.path.getsize(log_path) if os.path.exists(log_path) else 0
    with open(log_path, "ab") as out:
        proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, env=env)
    try:
        wait_listening(proc, log_path, port, timeout, start_offset)
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise
    return proc
