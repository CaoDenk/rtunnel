#!/usr/bin/env python3
"""Call libfrpc through ctypes.

Build the library first:

    cargo build --release

Then:

    python3 examples/python/frpc_demo.py examples/client.json
"""

import ctypes
import json
import os
import pathlib
import sys
import time

LIB = os.environ.get("RTUNNEL_LIBFRPC", "target/release/libfrpc.so")


def load():
    lib = ctypes.CDLL(LIB)
    lib.frpc_new.argtypes = [ctypes.c_char_p]
    lib.frpc_new.restype = ctypes.c_void_p
    lib.frpc_start.argtypes = [ctypes.c_void_p]
    lib.frpc_start.restype = ctypes.c_int
    lib.frpc_stop.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.frpc_stop.restype = ctypes.c_int
    lib.frpc_free.argtypes = [ctypes.c_void_p]
    lib.frpc_status_json.argtypes = [ctypes.c_void_p]
    lib.frpc_status_json.restype = ctypes.c_void_p
    lib.frpc_string_free.argtypes = [ctypes.c_void_p]
    lib.frpc_last_error.restype = ctypes.c_char_p
    return lib


def last_error(lib):
    raw = lib.frpc_last_error()
    return raw.decode() if raw else "unknown error"


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(f"usage: {sys.argv[0]} client.json [seconds]")

    seconds = float(sys.argv[2]) if len(sys.argv) == 3 else 2
    lib = load()
    config = pathlib.Path(sys.argv[1]).read_bytes()

    handle = lib.frpc_new(config)
    if not handle:
        sys.exit(f"frpc_new: {last_error(lib)}")

    try:
        if lib.frpc_start(handle) != 0:
            sys.exit(f"frpc_start: {last_error(lib)}")

        raw = lib.frpc_status_json(handle)
        if not raw:
            sys.exit(f"frpc_status_json: {last_error(lib)}")
        try:
            print(json.dumps(json.loads(ctypes.string_at(raw)), indent=2))
        finally:
            lib.frpc_string_free(raw)

        time.sleep(seconds)
    finally:
        lib.frpc_stop(handle, 1000)
        lib.frpc_free(handle)


if __name__ == "__main__":
    main()
