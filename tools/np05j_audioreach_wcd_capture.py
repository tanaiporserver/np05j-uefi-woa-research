#!/usr/bin/env python3
"""
np05j_audioreach_wcd_capture.py — Clean-room SM8750P (NP05J) AudioReach WCD9395 Capture
& Q6PRM GPR Packet Builder (derived from TB522FU-UEFI gen_a5_capture.py methodology,
retuned for NP05J dual-mic WCD9395 AMIC1+AMIC3 -> SWR2 -> TX_MACRO -> TX_CODEC_DMA_TX_3).

Features:
  - Emits exact 20-byte GPR v2 headers + payloads for:
      * Q6PRM (dst_port = 2, iid = 2): LPASS_HW_MACRO (1), LPASS_HW_DCODEC (2),
        TX_CORE_MCLK (0x30C), VA_CORE_MCLK (0x307) — request/release pairs.
      * AudioReach APM Graph OPEN/START/STOP/CLOSE for capture path:
        CODEC_DMA_TX (0x4009 / ep_idx=3 -> TX_CODEC_DMA_TX_3) -> SHMEM_ENDPOINT (0x4003).
  - Documents NP05J RPMh rail prerequisite order (read-only reference):
      S3G (1904 mV) -> L15B (1800 mV) -> BOB1 (3032 mV) via cmd_db @ 0x81C60000.
  - Supports --out-header <path.h> to emit a C header of static const packet arrays.
  - Supports --self-test to verify GPR header framing, opcodes, alignment, and round-trip.
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

# GPR v2 packet constants (AudioReach / Qualcomm SPF ABI)
GPR_PKT_VER = 0
GPR_SRC_PORT_APPS = 0x2001
GPR_SRC_DOMAIN_APPS = 0x01
GPR_DST_DOMAIN_ADSP = 0x02

# Q6PRM module/port constants
GPR_Q6PRM_DST_PORT = 0x0002
PRM_INSTANCE_ID = 0x00000002
PRM_CMD_REQUEST_HW_RSC = 0x0100100F
PRM_CMD_RELEASE_HW_RSC = 0x01001010

# Resource IDs (TB522FU / SM8750 SPF parity)
PRM_RSC_ID_LPASS_HW_MACRO = 1
PRM_RSC_ID_LPASS_HW_DCODEC = 2
PRM_CLOCK_ID_VA_CORE_MCLK = 0x307
PRM_CLOCK_ID_TX_CORE_MCLK = 0x30C
PRM_CLK_ATT_COUPLE_NO = 0
PRM_CLK_ROOT_PRG_DEFAULT = 0

# AudioReach APM graph opcodes
APM_INSTANCE_ID = 0x00000001
APM_CMD_GRAPH_OPEN = 0x01001000
APM_CMD_GRAPH_PREPARE = 0x01001001
APM_CMD_GRAPH_START = 0x01001002
APM_CMD_GRAPH_STOP = 0x01001003
APM_CMD_GRAPH_CLOSE = 0x01001004

# AudioReach module IDs (capture)
AR_MODULE_CODEC_DMA_TX = 0x07001023  # Endpoint family 0x4009 in container graph
AR_MODULE_WR_SH_MEM_EP = 0x07001001  # Shared memory capture endpoint 0x4003
AR_SG_ID_CAP_CODEC_DMA_TX3 = 0x4009
AR_SG_ID_CAP_SHMEM_EP = 0x4003
AR_CODEC_DMA_INTF_TX3 = 3  # TX_CODEC_DMA_TX_3 (NP05J WCD9395 AMIC1+AMIC3)

# NP05J SM8750P RPMh rail bring-up prerequisites (cmd_db @ 0x81C60000)
NP05J_RPMH_RAILS = (
    ("S3G", 1904),
    ("L15B", 1800),
    ("BOB1", 3032),
)


def pack_gpr_v2(
    opcode: int,
    payload: bytes,
    dst_port: int = GPR_Q6PRM_DST_PORT,
    src_port: int = GPR_SRC_PORT_APPS,
    dst_domain: int = GPR_DST_DOMAIN_ADSP,
    src_domain: int = GPR_SRC_DOMAIN_APPS,
    token: int = 1,
    client_data: int = 0,
) -> bytes:
    """Pack a 20-byte GPR v2 header + payload padded to 4-byte alignment."""
    pad = (-len(payload)) % 4
    body = payload + (b"\x00" * pad)
    header_size_words = 5  # 20 bytes / 4 (excludes 4B opcode per GPR v2)
    packet_size = 24 + len(body)
    header_field = (
        (GPR_PKT_VER & 0xF)
        | ((header_size_words & 0xF) << 4)
        | ((packet_size & 0xFFFFFF) << 8)
    )
    return struct.pack(
        "<IBBBBIII",
        header_field,
        dst_domain & 0xFF,
        src_domain & 0xFF,
        client_data & 0xFF,
        0,  # reserved
        dst_port,
        src_port,
        token,
    ) + struct.pack("<I", opcode) + body


def build_prm_hw_core_pkt(core_id: int, enable: bool, token: int) -> bytes:
    opcode = PRM_CMD_REQUEST_HW_RSC if enable else PRM_CMD_RELEASE_HW_RSC
    # payload_prm_hw_core_t: num_rsc=1, param_id=0x08001032, param_size=8, core_id, enable
    PARAM_ID_HW_CORE_CLK = 0x08001032
    payload = struct.pack(
        "<IIIIII",
        PRM_INSTANCE_ID,
        PARAM_ID_HW_CORE_CLK,
        8,
        0,  # error_code / reserved
        core_id,
        1 if enable else 0,
    )
    return pack_gpr_v2(opcode, payload, dst_port=GPR_Q6PRM_DST_PORT, token=token)


def build_prm_mclk_pkt(clock_id: int, freq_hz: int, enable: bool, token: int) -> bytes:
    opcode = PRM_CMD_REQUEST_HW_RSC if enable else PRM_CMD_RELEASE_HW_RSC
    PARAM_ID_RSC_AUDIO_HW_CLK = 0x0800102C
    if enable:
        inner = struct.pack(
            "<IIIII",
            1,  # num_clock_id
            clock_id,
            freq_hz,
            PRM_CLK_ATT_COUPLE_NO,
            PRM_CLK_ROOT_PRG_DEFAULT,
        )
    else:
        inner = struct.pack("<II", 1, clock_id)
    payload = struct.pack("<III", PRM_INSTANCE_ID, PARAM_ID_RSC_AUDIO_HW_CLK, len(inner)) + inner
    return pack_gpr_v2(opcode, payload, dst_port=GPR_Q6PRM_DST_PORT, token=token)


def build_capture_graph_packets(sample_rate: int = 48000, channels: int = 2, bits: int = 16) -> dict[str, bytes]:
    """Build AudioReach APM graph command sequence for WCD9395 TX_CODEC_DMA_TX_3 capture."""
    # Graph descriptor blob: SG 0x4009 (CODEC_DMA_TX3) -> SG 0x4003 (SHMEM_EP)
    graph_cfg = struct.pack(
        "<IIIIIIII",
        2,                          # num_subgraphs
        AR_SG_ID_CAP_CODEC_DMA_TX3, # sg[0]
        AR_MODULE_CODEC_DMA_TX,
        AR_CODEC_DMA_INTF_TX3,
        AR_SG_ID_CAP_SHMEM_EP,      # sg[1]
        AR_MODULE_WR_SH_MEM_EP,
        sample_rate,
        ((channels & 0xFFFF) << 16) | (bits & 0xFFFF),
    )
    sg_pair = struct.pack("<III", 2, AR_SG_ID_CAP_CODEC_DMA_TX3, AR_SG_ID_CAP_SHMEM_EP)
    return {
        "prm_req_hw_macro": build_prm_hw_core_pkt(PRM_RSC_ID_LPASS_HW_MACRO, True, 10),
        "prm_req_hw_dcodec": build_prm_hw_core_pkt(PRM_RSC_ID_LPASS_HW_DCODEC, True, 11),
        "prm_req_va_mclk": build_prm_mclk_pkt(PRM_CLOCK_ID_VA_CORE_MCLK, 19200000, True, 12),
        "prm_req_tx_mclk": build_prm_mclk_pkt(PRM_CLOCK_ID_TX_CORE_MCLK, 9600000, True, 13),
        "apm_graph_open": pack_gpr_v2(APM_CMD_GRAPH_OPEN, graph_cfg, dst_port=APM_INSTANCE_ID, token=20),
        "apm_graph_prepare": pack_gpr_v2(APM_CMD_GRAPH_PREPARE, sg_pair, dst_port=APM_INSTANCE_ID, token=21),
        "apm_graph_start": pack_gpr_v2(APM_CMD_GRAPH_START, sg_pair, dst_port=APM_INSTANCE_ID, token=22),
        "apm_graph_stop": pack_gpr_v2(APM_CMD_GRAPH_STOP, sg_pair, dst_port=APM_INSTANCE_ID, token=23),
        "apm_graph_close": pack_gpr_v2(APM_CMD_GRAPH_CLOSE, sg_pair, dst_port=APM_INSTANCE_ID, token=24),
        "prm_rel_tx_mclk": build_prm_mclk_pkt(PRM_CLOCK_ID_TX_CORE_MCLK, 0, False, 30),
        "prm_rel_va_mclk": build_prm_mclk_pkt(PRM_CLOCK_ID_VA_CORE_MCLK, 0, False, 31),
        "prm_rel_hw_dcodec": build_prm_hw_core_pkt(PRM_RSC_ID_LPASS_HW_DCODEC, False, 32),
        "prm_rel_hw_macro": build_prm_hw_core_pkt(PRM_RSC_ID_LPASS_HW_MACRO, False, 33),
    }


def parse_gpr_v2(pkt: bytes) -> dict[str, int | bytes]:
    if len(pkt) < 24:
        raise ValueError(f"GPR packet too short: {len(pkt)}")
    hdr, dst_dom, src_dom, cdata, rsv, dst_p, src_p, tok = struct.unpack_from("<IBBBBIII", pkt, 0)
    opcode = struct.unpack_from("<I", pkt, 20)[0]
    ver = hdr & 0xF
    hwords = (hdr >> 4) & 0xF
    pkt_sz = (hdr >> 8) & 0xFFFFFF
    if hwords != 5 or pkt_sz != len(pkt):
        raise ValueError(f"GPR framing mismatch: hwords={hwords}, pkt_sz={pkt_sz}, actual={len(pkt)}")
    return {
        "ver": ver,
        "dst_domain": dst_dom,
        "src_domain": src_dom,
        "dst_port": dst_p,
        "src_port": src_p,
        "token": tok,
        "opcode": opcode,
        "payload": pkt[24:],
    }


def emit_c_header(pkts: dict[str, bytes], out_path: Path) -> None:
    lines = [
        "/* Auto-generated by tools/np05j_audioreach_wcd_capture.py — DO NOT EDIT */",
        "#pragma once",
        "#include <stdint.h>",
        "",
        "/* NP05J SM8750P RPMh rail prerequisite order (cmd_db @ 0x81C60000): */",
    ]
    for rail, mv in NP05J_RPMH_RAILS:
        lines.append(f"/*   {rail}: {mv} mV */")
    lines.append("")
    lines.append("#define NP05J_AR_SG_CODEC_DMA_TX3  0x4009U")
    lines.append("#define NP05J_AR_SG_SHMEM_EP       0x4003U")
    lines.append("#define NP05J_Q6PRM_DST_PORT       2U")
    lines.append("#define NP05J_PRM_VA_CORE_MCLK_ID  0x307U")
    lines.append("#define NP05J_PRM_TX_CORE_MCLK_ID  0x30CU")
    lines.append("")
    for name, data in pkts.items():
        sym = f"g_np05j_{name}"
        lines.append(f"static const uint8_t {sym}[{len(data)}] = {{")
        for i in range(0, len(data), 12):
            chunk = ", ".join(f"0x{b:02X}" for b in data[i : i + 12])
            lines.append(f"    {chunk},")
        lines.append("};")
        lines.append("")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")


def run_self_test() -> int:
    pkts = build_capture_graph_packets(48000, 2, 16)
    assert len(pkts) == 13, f"Expected 13 packets, got {len(pkts)}"
    for name, raw in pkts.items():
        assert len(raw) % 4 == 0, f"{name}: not 4-byte aligned"
        parsed = parse_gpr_v2(raw)
        assert parsed["ver"] == 0, f"{name}: bad version"
        if name.startswith("prm_"):
            assert parsed["dst_port"] == 2, f"{name}: bad Q6PRM dst_port"
            want_op = PRM_CMD_REQUEST_HW_RSC if "_req_" in name else PRM_CMD_RELEASE_HW_RSC
            assert parsed["opcode"] == want_op, f"{name}: bad PRM opcode {parsed['opcode']:#x}"
        else:
            assert parsed["dst_port"] == 1, f"{name}: bad APM dst_port"
    # Confirm key IDs
    assert struct.unpack_from("<I", pkts["prm_req_tx_mclk"], 24 + 16)[0] == 0x30C
    assert struct.unpack_from("<I", pkts["prm_req_va_mclk"], 24 + 16)[0] == 0x307
    assert struct.unpack_from("<I", pkts["apm_graph_open"], 24 + 4)[0] == 0x4009
    assert struct.unpack_from("<I", pkts["apm_graph_open"], 24 + 16)[0] == 0x4003
    total_b = sum(len(v) for v in pkts.values())
    print(f"[PASS] np05j_audioreach_wcd_capture self-test ({len(pkts)} GPR v2 pkts, {total_b} B total)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="NP05J AudioReach WCD9395 Capture GPR Packet Builder")
    ap.add_argument("--self-test", action="store_true", help="Run round-trip framing verification")
    ap.add_argument("--out-header", type=Path, help="Write generated C header to path")
    ap.add_argument("--rate", type=int, default=48000)
    ap.add_argument("--channels", type=int, default=2)
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    pkts = build_capture_graph_packets(args.rate, args.channels, 16)
    if args.out_header:
        emit_c_header(pkts, args.out_header)
        print(f"[OK] Wrote {args.out_header} ({len(pkts)} packets)")
    else:
        for name, raw in pkts.items():
            print(f"{name:22s}: {len(raw):3d} B  op=0x{struct.unpack_from('<I', raw, 20)[0]:08X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
