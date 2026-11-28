"""Lets test scripts skip their --uring cases where the kernel refuses io_uring
(seccomp in containers, kernel.io_uring_disabled, old kernels)."""
import ctypes
import functools
import os

SYS_IO_URING_SETUP = 425


@functools.lru_cache(maxsize=None)  # one [SKIP] line per test script
def uring_available():
    """True if an io_uring can be created; otherwise prints a [SKIP] line."""
    libc = ctypes.CDLL(None, use_errno=True)
    params = (ctypes.c_uint8 * 120)()  # struct io_uring_params, zeroed
    fd = libc.syscall(SYS_IO_URING_SETUP, 1, params)
    if fd < 0:
        print(f"[SKIP] io_uring unavailable ({os.strerror(ctypes.get_errno())}): --uring cases not run")
        return False
    os.close(fd)
    return True
