#!/usr/bin/env python3
"""
Cross-platform Pure-Python Windows Offline `regf` SYSTEM Hive Inspector & In-Place
INTSTEERING Value Patcher (for macOS/Linux over USB Mass Storage).

Inspects existing subkeys in ControlSet00x\\Control\\Power\\User\\PowerSchemes for:
  - 2bfc24f9-5ea2-4801-8213-3dbae01aa39d (INTSTEERMODE)  -> AC/DCSettingIndex
  - 73cde64d-d720-4bb2-a860-c755afe77ef2 (INTSTEERLOAD)  -> AC/DCSettingIndex (100)
  - 0cc5b647-c1df-4637-891a-dec35c318583 (CPMINCORES)    -> AC/DCSettingIndex (100)
  - 0cc5b647-c1df-4637-891a-dec35c318584 (CPMINCORES1)   -> AC/DCSettingIndex (100)
When --apply is specified, patches existing inline REG_DWORD (Size & 0x80000000 != 0)
values in-place and recomputes the `regf` baseblock XOR32 checksum at offset 0x1FC.
For creating brand-new missing keys cleanly offline, run BootShell_NP05J_IntSteering.ps1
inside WinPE or register Np05jIntSteerBoot.exe in BootExecute.
"""

import argparse
import pathlib
import struct
import sys
import tempfile

HIVE_DATA_OFF = 0x1000
TARGET_SUBKEYS = {
    "2bfc24f9-5ea2-4801-8213-3dbae01aa39d": "INTSTEERMODE",
    "73cde64d-d720-4bb2-a860-c755afe77ef2": "INTSTEERLOAD",
    "0cc5b647-c1df-4637-891a-dec35c318583": "CPMINCORES",
    "0cc5b647-c1df-4637-891a-dec35c318584": "CPMINCORES1",
}


def calc_regf_checksum(buf: bytes) -> int:
    acc = 0
    for i in range(0, 0x1FC, 4):
        acc ^= struct.unpack_from("<I", buf, i)[0]
    if acc == 0:
        acc = 1
    elif acc == 0xFFFFFFFF:
        acc = 0xFFFFFFFE
    return acc


def read_nk(buf: bytes, rel_off: int) -> dict:
    off = HIVE_DATA_OFF + rel_off
    sz = struct.unpack_from("<i", buf, off)[0]
    sig = buf[off + 4:off + 6]
    if sig != b"nk":
        return {}
    flags, _, _, _, _, sub_cnt, _, sub_list, _, _, val_cnt, val_list = struct.unpack_from("<HQII I I I I I I I I", buf, off + 6) if False else (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    # Exact nk offsets relative to cell body (off+4):
    # +0x00 sig 'nk' (2), +0x02 flags (2), +0x04 ts(8), +0x0c access(4), +0x10 parent(4),
    # +0x14 subkey_count(4), +0x18 vol_sub_cnt(4), +0x1c subkey_list(4), +0x20 vol_sub_list(4),
    # +0x24 val_count(4), +0x28 val_list(4), ..., +0x48 name_len(2), +0x4a class_len(2), +0x4c name
    cb = off + 4
    flags = struct.unpack_from("<H", buf, cb + 0x02)[0]
    sub_cnt = struct.unpack_from("<I", buf, cb + 0x14)[0]
    sub_list = struct.unpack_from("<i", buf, cb + 0x1C)[0]
    val_cnt = struct.unpack_from("<I", buf, cb + 0x24)[0]
    val_list = struct.unpack_from("<i", buf, cb + 0x28)[0]
    name_len = struct.unpack_from("<H", buf, cb + 0x48)[0]
    raw_name = buf[cb + 0x4C:cb + 0x4C + name_len]
    name = raw_name.decode("ascii", "ignore") if (flags & 0x20) else raw_name.decode("utf-16le", "ignore")
    return {"off": rel_off, "name": name, "sub_cnt": sub_cnt, "sub_list": sub_list, "val_cnt": val_cnt, "val_list": val_list, "cell_sz": abs(sz)}


def iter_subkeys(buf: bytes, list_rel: int) -> list[int]:
    if list_rel <= 0 or HIVE_DATA_OFF + list_rel + 8 >= len(buf):
        return []
    cb = HIVE_DATA_OFF + list_rel + 4
    sig = buf[cb:cb + 2]
    cnt = struct.unpack_from("<H", buf, cb + 2)[0]
    out = []
    if sig in (b"lf", b"lh"):
        for i in range(cnt):
            out.append(struct.unpack_from("<i", buf, cb + 4 + i * 8)[0])
    elif sig == b"li":
        for i in range(cnt):
            out.append(struct.unpack_from("<i", buf, cb + 4 + i * 4)[0])
    elif sig == b"ri":
        for i in range(cnt):
            sub_rel = struct.unpack_from("<i", buf, cb + 4 + i * 4)[0]
            out.extend(iter_subkeys(buf, sub_rel))
    return out


def iter_values(buf: bytes, val_cnt: int, val_list_rel: int) -> list[tuple[int, str, int, int]]:
    if val_cnt == 0 or val_list_rel <= 0:
        return []
    vl_cb = HIVE_DATA_OFF + val_list_rel + 4
    res = []
    for i in range(val_cnt):
        vk_rel = struct.unpack_from("<i", buf, vl_cb + i * 4)[0]
        if vk_rel <= 0:
            continue
        cb = HIVE_DATA_OFF + vk_rel + 4
        if buf[cb:cb + 2] != b"vk":
            continue
        nlen = struct.unpack_from("<H", buf, cb + 0x02)[0]
        dlen, doff, dtype, flags = struct.unpack_from("<IIII", buf, cb + 0x04) if False else (
            struct.unpack_from("<I", buf, cb + 0x04)[0],
            struct.unpack_from("<I", buf, cb + 0x08)[0],
            struct.unpack_from("<I", buf, cb + 0x0C)[0],
            struct.unpack_from("<H", buf, cb + 0x10)[0],
        )
        vname = buf[cb + 0x14:cb + 0x14 + nlen].decode("ascii" if (flags & 1) else "utf-16le", "ignore")
        res.append((cb + 0x08, vname, dtype, dlen, doff))
    return res


def walk_and_patch_hive(buf: bytearray, steer_mode: int, apply: bool) -> dict:
    if buf[:4] != b"regf":
        raise RuntimeError("Invalid regf signature")
    root_rel = struct.unpack_from("<I", buf, 0x24)[0]
    root = read_nk(buf, root_rel)
    if not root:
        raise RuntimeError("Invalid root nk cell")

    stats = {"scanned": 0, "matched": 0, "patched": 0}

    def dfs(nk_rel: int, depth: int):
        nk = read_nk(buf, nk_rel)
        if not nk:
            return
        stats["scanned"] += 1
        lname = nk["name"].lower()
        if lname in TARGET_SUBKEYS and nk["val_cnt"] > 0:
            tval = steer_mode if lname == "2bfc24f9-5ea2-4801-8213-3dbae01aa39d" else 100
            for val_field_off, vname, dtype, dlen, cur_data in iter_values(buf, nk["val_cnt"], nk["val_list"]):
                if vname in ("ACSettingIndex", "DCSettingIndex") and dtype == 4 and (dlen & 0x80000000) and (dlen & 0x7FFFFFFF) == 4:
                    stats["matched"] += 1
                    if apply and cur_data != tval:
                        struct.pack_into("<I", buf, val_field_off, tval)
                        stats["patched"] += 1
        if depth < 8 and nk["sub_cnt"] > 0:
            for child_rel in iter_subkeys(buf, nk["sub_list"]):
                dfs(child_rel, depth + 1)

    dfs(root_rel, 0)
    if apply and stats["patched"] > 0:
        csum = calc_regf_checksum(bytes(buf))
        struct.pack_into("<I", buf, 0x1FC, csum)
        stats["checksum"] = csum
    return stats


def build_synthetic_test_hive() -> bytearray:
    # Build minimal valid regf + hbin containing root -> subkey 2bfc24f9-... -> AC/DCSettingIndex
    buf = bytearray(0x2000)
    buf[0:4] = b"regf"
    struct.pack_into("<I", buf, 0x04, 1)
    struct.pack_into("<I", buf, 0x08, 1)
    struct.pack_into("<I", buf, 0x24, 0x20)     # root cell rel offset inside hbin
    struct.pack_into("<I", buf, 0x28, 0x1000)   # data size
    struct.pack_into("<I", buf, 0x1FC, calc_regf_checksum(bytes(buf)))

    # hbin @ 0x1000
    buf[0x1000:0x1004] = b"hbin"
    struct.pack_into("<I", buf, 0x1008, 0x1000)

    def put_nk(rel: int, name: str, sub_cnt: int, sub_list: int, val_cnt: int, val_list: int) -> None:
        off = 0x1000 + rel
        struct.pack_into("<i", buf, off, -0x80)
        cb = off + 4
        buf[cb:cb + 2] = b"nk"
        struct.pack_into("<H", buf, cb + 0x02, 0x20)  # ASCII
        struct.pack_into("<I", buf, cb + 0x14, sub_cnt)
        struct.pack_into("<i", buf, cb + 0x1C, sub_list)
        struct.pack_into("<I", buf, cb + 0x24, val_cnt)
        struct.pack_into("<i", buf, cb + 0x28, val_list)
        struct.pack_into("<H", buf, cb + 0x48, len(name))
        buf[cb + 0x4C:cb + 0x4C + len(name)] = name.encode("ascii")

    # @0x20: root nk -> lf @0xA0 -> child nk @0xC0 -> vk list @0x140 -> vk AC @0x160, vk DC @0x1A0
    put_nk(0x20, "ROOT", 1, 0xA0, 0, -1)
    # lf @0xA0
    struct.pack_into("<i", buf, 0x10A0, -0x20)
    buf[0x10A4:0x10A6] = b"lf"
    struct.pack_into("<H", buf, 0x10A6, 1)
    struct.pack_into("<i", buf, 0x10A8, 0xC0)
    # child nk @0xC0
    put_nk(0xC0, "2bfc24f9-5ea2-4801-8213-3dbae01aa39d", 0, -1, 2, 0x140)
    # val list @0x140
    struct.pack_into("<i", buf, 0x1140, -0x10)
    struct.pack_into("<ii", buf, 0x1144, 0x160, 0x1A0)
    # vk cells @0x160 & @0x1A0 (inline DWORD = 3)
    for rel, nm in [(0x160, "ACSettingIndex"), (0x1A0, "DCSettingIndex")]:
        off = 0x1000 + rel
        struct.pack_into("<i", buf, off, -0x30)
        cb = off + 4
        buf[cb:cb + 2] = b"vk"
        struct.pack_into("<H", buf, cb + 0x02, len(nm))
        struct.pack_into("<I", buf, cb + 0x04, 0x80000004)  # inline 4B
        struct.pack_into("<I", buf, cb + 0x08, 3)           # current = 3
        struct.pack_into("<I", buf, cb + 0x0C, 4)           # REG_DWORD
        struct.pack_into("<H", buf, cb + 0x10, 1)           # ASCII name
        buf[cb + 0x14:cb + 0x14 + len(nm)] = nm.encode("ascii")
    return buf


def self_test() -> int:
    hive = build_synthetic_test_hive()
    st1 = walk_and_patch_hive(hive, steer_mode=4, apply=False)
    assert st1["matched"] == 2 and st1["patched"] == 0
    st2 = walk_and_patch_hive(hive, steer_mode=4, apply=True)
    assert st2["matched"] == 2 and st2["patched"] == 2
    assert struct.unpack_from("<I", hive, 0x1FC)[0] == calc_regf_checksum(bytes(hive))
    # Verify value was updated to 4 and idempotent second run patches 0
    st3 = walk_and_patch_hive(hive, steer_mode=4, apply=True)
    assert st3["matched"] == 2 and st3["patched"] == 0
    print(f"[HIVE SELF-TEST OK] scanned={st2['scanned']} matched={st2['matched']} patched={st2['patched']} csum=0x{st2['checksum']:08x}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/Patch offline Windows SYSTEM regf hive INTSTEERING values")
    ap.add_argument("--hive", type=pathlib.Path, default=None, help="Path to offline Windows/System32/config/SYSTEM")
    ap.add_argument("--mode", type=int, default=4, choices=range(0, 7), help="INTSTEERMODE value (4=Lock recommended, 0=Default)")
    ap.add_argument("--apply", action="store_true", help="Write patched DWORDs in-place and update regf checksum")
    ap.add_argument("--self-test", action="store_true", help="Run synthetic regf hive unit test")
    args = ap.parse_args()

    if args.self_test:
        return self_test()
    if args.hive is None:
        ap.error("--hive or --self-test required")

    buf = bytearray(args.hive.read_bytes())
    st = walk_and_patch_hive(buf, steer_mode=args.mode, apply=args.apply)
    if args.apply and st["patched"] > 0:
        args.hive.write_bytes(buf)
    print(f"[HIVE {'PATCHED' if args.apply else 'INSPECT'}] {args.hive}: {st}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
