#!/usr/bin/env python3
"""
build_smmc_8750_bin.py — Native SM8750P (sun / ZTE NP05J) Qualcomm AeoB SMMC.bin Builder & Verifier

Binary format (Observed from reference SC8380 SMMC.bin, 618 B, SHA-256 b5bf1ef5...):
  Header (12 B):
    <4s magic   = b"AeoB"  (0x426F6541 LE)
    <I  total   = total file length in bytes
    <I  roots   = number of top-level PKG(0x0003) DEVICE records
  Recursive TLV Nodes (4 B header + payload):
    <H  type:
        0x0000 = UINT64 integer (len=8, <Q)
        0x0001 = NUL-terminated ASCII string (len=len(s)+1)
        0x0003 = Nested package (len=sum of child encoded sizes)
    <H  length: byte length of payload (excluding 4 B TLV header)

AeoB Resource Action Codes (Observed in SC8380 SMMC.bin):
  1 = VOTE_ENABLE  / RESOURCE_ON  (F0 Active)
  2 = VOTE_DISABLE / RESOURCE_OFF (F1 Idle / Slumber)

Outputs:
  Generates native SM8750P SMMC.bin with 3 root DEVICE nodes:
    1. \\_SB.MMU0 (Comp 0: APPS_SMMU @ 0x15000000 — Phase B native dual-node)
    2. \\_SB.MMU1 (Comp 0: KGSL_SMMU @ 0x03DA0000 — Phase B native dual-node)
    3. \\_SB.SMMU (Comp 0: APPS_SMMU, Comp 1: KGSL_SMMU — Phase A drop-in on ACPI\\QCOM0FF9)
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
from typing import Any, List, Tuple

AEOB_MAGIC = b"AeoB"
TLV_INT = 0x0000
TLV_STR = 0x0001
TLV_PKG = 0x0003

ACTION_VOTE_ON = 1
ACTION_VOTE_OFF = 2


def enc_int(val: int) -> bytes:
    return struct.pack("<HHQ", TLV_INT, 8, val)


def enc_str(text: str) -> bytes:
    raw = text.encode("ascii") + b"\x00"
    return struct.pack("<HH", TLV_STR, len(raw)) + raw


def enc_pkg(children: List[bytes]) -> bytes:
    body = b"".join(children)
    if len(body) > 0xFFFF:
        raise ValueError(f"AeoB package payload too large: {len(body)} B")
    return struct.pack("<HH", TLV_PKG, len(body)) + body


def enc_resource(kind: str, name: str, action: int) -> bytes:
    """Encode CLOCK or FOOTSWITCH action node."""
    return enc_pkg([
        enc_str(kind),
        enc_pkg([
            enc_str(name),
            enc_int(action),
        ]),
    ])


def enc_fstate(fstate_idx: int, resources: List[Tuple[str, str, int]]) -> bytes:
    children = [enc_str("FSTATE"), enc_int(fstate_idx)]
    for kind, name, action in resources:
        children.append(enc_resource(kind, name, action))
    return enc_pkg(children)


def enc_component(comp_idx: int, fstates: List[Tuple[int, List[Tuple[str, str, int]]]]) -> bytes:
    children = [enc_str("COMPONENT"), enc_int(comp_idx)]
    for fidx, res_list in fstates:
        children.append(enc_fstate(fidx, res_list))
    return enc_pkg(children)


def enc_device(acpi_path: str, components: List[Tuple[int, List[Tuple[int, List[Tuple[str, str, int]]]]]]) -> bytes:
    children = [enc_str("DEVICE"), enc_str(acpi_path)]
    for cidx, fstates in components:
        children.append(enc_component(cidx, fstates))
    return enc_pkg(children)


def enc_aeob(devices: List[bytes]) -> bytes:
    body = b"".join(devices)
    total = 12 + len(body)
    return struct.pack("<4sII", AEOB_MAGIC, total, len(devices)) + body


def parse_aeob(buf: bytes) -> List[Any]:
    """Strict validating AeoB TLV parser."""
    if len(buf) < 12:
        raise ValueError("Truncated AeoB header")
    magic, total_sz, root_cnt = struct.unpack_from("<4sII", buf, 0)
    if magic != AEOB_MAGIC:
        raise ValueError(f"Bad magic: {magic!r}")
    if total_sz != len(buf):
        raise ValueError(f"Size mismatch: header={total_sz}, actual={len(buf)}")

    def _parse(off: int, limit: int) -> Tuple[Any, int]:
        if off + 4 > limit:
            raise ValueError(f"Truncated TLV header at 0x{off:x}")
        t, l = struct.unpack_from("<HH", buf, off)
        end = off + 4 + l
        if end > limit:
            raise ValueError(f"TLV payload overrun at 0x{off:x}: end={end} > {limit}")
        if t == TLV_INT:
            if l != 8:
                raise ValueError(f"Expected 8-byte INT at 0x{off:x}, got {l}")
            return struct.unpack_from("<Q", buf, off + 4)[0], end
        if t == TLV_STR:
            raw = buf[off + 4 : end]
            if not raw.endswith(b"\x00"):
                raise ValueError(f"Non-NUL-terminated STR at 0x{off:x}")
            return raw[:-1].decode("ascii"), end
        if t == TLV_PKG:
            items = []
            cur = off + 4
            while cur < end:
                item, cur = _parse(cur, end)
                items.append(item)
            if cur != end:
                raise ValueError(f"PKG alignment mismatch at 0x{off:x}")
            return items, end
        raise ValueError(f"Unknown TLV type 0x{t:04x} at 0x{off:x}")

    roots = []
    cur = 12
    while cur < len(buf):
        node, cur = _parse(cur, len(buf))
        roots.append(node)
    if len(roots) != root_cnt:
        raise ValueError(f"Root count mismatch: header={root_cnt}, parsed={len(roots)}")
    return roots


def reencode_tree(roots: List[Any]) -> bytes:
    """Re-encode a parsed AeoB tree back to bytes for exact round-trip testing."""
    def _enc(node: Any) -> bytes:
        if isinstance(node, int):
            return enc_int(node)
        if isinstance(node, str):
            return enc_str(node)
        if isinstance(node, list):
            return enc_pkg([_enc(c) for c in node])
        raise TypeError(type(node))
    return enc_aeob([_enc(r) for r in roots])


def build_sm8750_smmc(include_compat_smmu: bool = True) -> bytes:
    """
    Build native SM8750P (sun / ZTE NP05J) SMMC.bin.

    Observed SM8750P silicon clocks/GDSCs (ClockDxe.efi + vendor_boot_5.dts:20331-20334):
      - APPS_SMMU (0x15000000):
          CLOCK gcc_hlos1_vote_mmu_tcu_clk
          (No TCU GDSC hard-collapse in F1: pcie_qtb@16cd000 opts out of halting;
           matches SC8380 SMMC.bin safety model.)
      - KGSL_SMMU (0x03DA0000):
          FOOTSWITCH gpu_cc_cx_gdsc               (0x03D99080, refcounted with GPU0 in qcpep8750)
          CLOCK      gpu_cc_hlos1_vote_gpu_smmu_clk (vendor_boot_5.dts:20334 + ClockDxe.efi)
          CLOCK      gcc_hlos1_vote_gpu_smmu_clk    (ClockDxe.efi GCC->GPUCC bridge vote)
    """
    apps_fstates = [
        (0, [
            ("CLOCK", "gcc_hlos1_vote_mmu_tcu_clk", ACTION_VOTE_ON),
        ]),
        (1, [
            ("CLOCK", "gcc_hlos1_vote_mmu_tcu_clk", ACTION_VOTE_OFF),
        ]),
    ]

    # Strict power-on sequence (F0): Footswitch ON -> GPUCC SMMU vote ON -> GCC SMMU vote ON
    # Strict power-off sequence (F1): GCC SMMU vote OFF -> GPUCC SMMU vote OFF -> Footswitch OFF
    kgsl_fstates = [
        (0, [
            ("FOOTSWITCH", "gpu_cc_cx_gdsc", ACTION_VOTE_ON),
            ("CLOCK", "gpu_cc_hlos1_vote_gpu_smmu_clk", ACTION_VOTE_ON),
            ("CLOCK", "gcc_hlos1_vote_gpu_smmu_clk", ACTION_VOTE_ON),
        ]),
        (1, [
            ("CLOCK", "gcc_hlos1_vote_gpu_smmu_clk", ACTION_VOTE_OFF),
            ("CLOCK", "gpu_cc_hlos1_vote_gpu_smmu_clk", ACTION_VOTE_OFF),
            ("FOOTSWITCH", "gpu_cc_cx_gdsc", ACTION_VOTE_OFF),
        ]),
    ]

    devices = [
        # Phase B: Native Qualcomm dual-device ACPI topology (\_SB.MMU0 + \_SB.MMU1)
        enc_device("\\_SB.MMU0", [(0, apps_fstates)]),
        enc_device("\\_SB.MMU1", [(0, kgsl_fstates)]),
    ]
    if include_compat_smmu:
        # Phase A: Zero-UEFI-change drop-in on existing NP05J DSDT \_SB.SMMU (ACPI\QCOM0FF9)
        # Comp 0 = APPS_SMMU, Comp 1 = KGSL_SMMU
        devices.append(enc_device("\\_SB.SMMU", [(0, apps_fstates), (1, kgsl_fstates)]))

    return enc_aeob(devices)


def dump_tree(roots: List[Any], indent: int = 0) -> None:
    for node in roots:
        if isinstance(node, list):
            if node and isinstance(node[0], str) and node[0] in ("DEVICE", "COMPONENT", "FSTATE", "CLOCK", "FOOTSWITCH"):
                tag = node[0]
                if tag == "DEVICE":
                    print(f"{'  '*indent}DEVICE {node[1]}")
                    dump_tree(node[2:], indent + 1)
                elif tag == "COMPONENT":
                    print(f"{'  '*indent}COMPONENT {node[1]}")
                    dump_tree(node[2:], indent + 1)
                elif tag == "FSTATE":
                    print(f"{'  '*indent}FSTATE F{node[1]}")
                    dump_tree(node[2:], indent + 1)
                else:
                    res_name, action = node[1][0], node[1][1]
                    act_str = "VOTE_ON(1)" if action == 1 else ("VOTE_OFF(2)" if action == 2 else f"ACT({action})")
                    print(f"{'  '*indent}{tag:10s} {res_name} -> {act_str}")
            else:
                dump_tree(node, indent)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify native SM8750P AeoB SMMC.bin")
    ap.add_argument("-o", "--output", required=True, help="Output SMMC.bin path")
    ap.add_argument("--verify-ref", help="Optional reference SC8380 SMMC.bin for byte-exact round-trip test")
    ap.add_argument("--dual-only", action="store_true", help="Emit only \\_SB.MMU0 and \\_SB.MMU1 (omit \\_SB.SMMU)")
    args = ap.parse_args()

    if args.verify_ref:
        ref_raw = open(args.verify_ref, "rb").read()
        ref_tree = parse_aeob(ref_raw)
        ref_reenc = reencode_tree(ref_tree)
        if ref_reenc != ref_raw:
            print("ERROR: Reference AeoB round-trip mismatch!", file=sys.stderr)
            return 1
        print(f"[PASS] Reference AeoB round-trip 100% byte-exact ({len(ref_raw)} B, sha256={hashlib.sha256(ref_raw).hexdigest()})")

    blob = build_sm8750_smmc(include_compat_smmu=not args.dual_only)
    tree = parse_aeob(blob)
    if reencode_tree(tree) != blob:
        print("ERROR: Generated SM8750P SMMC.bin self-round-trip failed!", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "wb") as f:
        f.write(blob)

    sha = hashlib.sha256(blob).hexdigest()
    print(f"[PASS] Wrote {args.output} ({len(blob)} B, RootCount={len(tree)}, sha256={sha})")
    dump_tree(tree)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
