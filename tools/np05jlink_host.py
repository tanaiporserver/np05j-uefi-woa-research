#!/usr/bin/env python3
"""PC-side host client for Np05jLink (VID 0x1209 / PID 0x8753, USB device-mode RPC)."""
from __future__ import annotations

import argparse
import os
import struct
import sys
import time

VID, PID = 0x1209, 0x8753
EP_IN, EP_OUT = 0x81, 0x01
MAX_CHUNK = 56000
_rxbuf = bytearray()


def _import_usb():
    import usb.core  # type: ignore
    import usb.util  # type: ignore
    return usb.core, usb.util


def find_dev(wait: float = 0):
    usb_core, _ = _import_usb()
    deadline = time.time() + wait
    while True:
        dev = usb_core.find(idVendor=VID, idProduct=PID)
        if dev is not None:
            return dev
        if time.time() >= deadline:
            raise SystemExit(f"device {VID:04x}:{PID:04x} not found")
        time.sleep(1)


def open_dev(wait: float = 0):
    usb_core, _ = _import_usb()
    dev = find_dev(wait)
    try:
        dev.get_active_configuration()
    except usb_core.USBError:
        try:
            dev.set_configuration()
        except usb_core.USBError:
            pass
    return dev


def read_exact(dev, n: int, timeout: int = 60000) -> bytes:
    global _rxbuf
    while len(_rxbuf) < n:
        b = dev.read(EP_IN, 65536, timeout=timeout)
        if not b:
            raise SystemExit("short USB read")
        _rxbuf.extend(b)
    out = bytes(_rxbuf[:n])
    del _rxbuf[:n]
    return out


def rpc(dev, op: int, payload: bytes = b"", timeout: int = 120000) -> bytes:
    body = bytes([op]) + payload
    if len(body) > 60000:
        raise SystemExit("request too large")
    pkt = struct.pack("<I", len(body)) + body
    dev.write(EP_OUT, pkt, timeout=5000)
    hdr = read_exact(dev, 4, timeout)
    ln = struct.unpack("<I", hdr)[0]
    if ln > 60008:
        raise SystemExit(f"bad response length {ln}")
    return read_exact(dev, ln, timeout)


def maybe_auth(dev, token: str | None) -> None:
    if not token:
        return
    r = rpc(dev, 0x10, token.encode("utf-8"), timeout=10000)
    status = struct.unpack("<I", r[:4])[0]
    if status != 0:
        raise SystemExit(f"AUTH failed: win error {status:#x}")


def main() -> int:
    ap = argparse.ArgumentParser(description="NP05J USB Recovery Link Host Client (1209:8753)")
    ap.add_argument("--wait", type=float, default=0)
    ap.add_argument("--token", default=os.environ.get("NP05JLINK_TOKEN"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ping")
    p = sub.add_parser("exec")
    p.add_argument("args", nargs=argparse.REMAINDER)
    p = sub.add_parser("read")
    p.add_argument("winpath")
    p.add_argument("localpath")
    p = sub.add_parser("write")
    p.add_argument("localpath")
    p.add_argument("winpath")
    p = sub.add_parser("set-role")
    p.add_argument("role", choices=("host", "function", "ucm"))
    a = ap.parse_args()

    dev = open_dev(a.wait)
    if a.cmd == "ping":
        r = rpc(dev, 1, timeout=10000)
        print(r[4:].decode("utf-8", "replace"), end="")
        return 0
    maybe_auth(dev, a.token)
    if a.cmd == "exec":
        r = rpc(dev, 2, " ".join(a.args).encode("utf-8", "replace"))
        status, code = struct.unpack("<II", r[:8])
        if status:
            raise SystemExit(f"rpc status {status:#x}")
        out = r[8:]
        sys.stdout.buffer.write(out)
        if out and not out.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")
        return 0 if code == 0 else (code & 0xFF or 1)
    if a.cmd == "read":
        off = 0
        total = 0
        with open(a.localpath, "wb") as f:
            while True:
                r = rpc(dev, 3, struct.pack("<II", off, MAX_CHUNK) + a.winpath.encode("utf-8"))
                status = struct.unpack("<I", r[:4])[0]
                if status:
                    raise SystemExit(f"read failed: win error {status:#x}")
                n = struct.unpack("<I", r[4:8])[0]
                f.write(r[8 : 8 + n])
                total += n
                off += n
                if n < MAX_CHUNK:
                    break
        print(f"read {total} bytes -> {a.localpath}")
        return 0
    if a.cmd == "write":
        data = open(a.localpath, "rb").read()
        wp = a.winpath.encode("utf-8")
        chunk = 56000 - 4 - len(wp) - 1
        off = 0
        while off < len(data) or (len(data) == 0 and off == 0):
            part = data[off : off + chunk]
            r = rpc(dev, 4, struct.pack("<I", off) + wp + b"\0" + part)
            status, written = struct.unpack("<II", r[:8])
            if status:
                raise SystemExit(f"write failed: win error {status:#x}")
            off += written
            if len(data) == 0:
                break
        print(f"wrote {off} bytes to {a.winpath}")
        return 0
    if a.cmd == "set-role":
        rmap = {"host": 1, "function": 2, "ucm": 6}
        r = rpc(dev, 5, struct.pack("<I", rmap[a.role]), timeout=10000)
        status = struct.unpack("<I", r[:4])[0]
        if status:
            raise SystemExit(f"set-role failed: win error {status:#x}")
        print(f"requested USB role: {a.role} ({rmap[a.role]})")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
