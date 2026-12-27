#!/usr/bin/env python3
"""
extract_np05j_cam_tables.py — Build/Inspect 'NJCM' v1 sensor & DPHY blobs for Np05jCamRear / Np05jCamFront.

Reads stock NP05JSUPER vendor_a/lib64/camera/com.qti.sensor.*.so / *.bin or JSON register specs
and emits binary blobs loadable directly by Np05jCamRear.sys / Np05jCamFront.sys from:
    C:\\Windows\\System32\\drivers\\np05j_cam_rear.bin
    C:\\Windows\\System32\\drivers\\np05j_cam_front.bin

Usage:
    python3 tools/extract_np05j_cam_tables.py --self-test
    python3 tools/extract_np05j_cam_tables.py --scan /path/to/vendor_a/lib64/camera
    python3 tools/extract_np05j_cam_tables.py --json rear.json -o np05j_cam_rear.bin
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

NJCM_MAGIC = 0x4D434A4E  # 'NJCM' LE
NJCM_VERSION = 1
HDR_FMT = "<32I"
DPHY_FMT = "<4I"
REG_FMT = "<4H"

assert struct.calcsize(HDR_FMT) == 128
assert struct.calcsize(DPHY_FMT) == 16
assert struct.calcsize(REG_FMT) == 8


@dataclass
class SensorBlob:
    role: int = 0
    slave_addr7: int = 0x3C
    reg_addr_bytes: int = 2
    reg_data_bytes: int = 1
    expected_chip_id: int = 0
    chip_id_reg: int = 0x0000
    chip_id_bytes: int = 2
    raw_width: int = 1600
    raw_height: int = 1200
    raw_stride_bytes: int = 2000
    lanes: int = 4
    lane_assign: int = 0x3210
    data_type: int = 0x2B
    bayer_order: int = 0
    mclk_hz: int = 24000000
    settle_csi_rate_hz: int = 330000000
    default_rotation: int = 90
    ae_exp_reg_hi: int = 0
    ae_exp_reg_lo: int = 0
    ae_gain_reg: int = 0
    ae_exp_min: int = 0x20
    ae_exp_max: int = 0x4BF
    ae_gain_min: int = 0x10
    ae_gain_max: int = 0xF8
    dphy: list[tuple[int, int, int, int]] = field(default_factory=list)
    init: list[tuple[int, int, int, int]] = field(default_factory=list)
    stream_on: list[tuple[int, int, int, int]] = field(default_factory=list)
    stream_off: list[tuple[int, int, int, int]] = field(default_factory=list)


def encode_blob(b: SensorBlob) -> bytes:
    hdr = struct.pack(
        HDR_FMT,
        NJCM_MAGIC,
        NJCM_VERSION,
        b.role,
        b.slave_addr7,
        b.reg_addr_bytes,
        b.reg_data_bytes,
        b.expected_chip_id,
        b.chip_id_reg,
        b.chip_id_bytes,
        b.raw_width,
        b.raw_height,
        b.raw_stride_bytes,
        b.lanes,
        b.lane_assign,
        b.data_type,
        b.bayer_order,
        b.mclk_hz,
        b.settle_csi_rate_hz,
        b.default_rotation,
        len(b.dphy),
        len(b.init),
        len(b.stream_on),
        len(b.stream_off),
        b.ae_exp_reg_hi,
        b.ae_exp_reg_lo,
        b.ae_gain_reg,
        b.ae_exp_min,
        b.ae_exp_max,
        b.ae_gain_min,
        b.ae_gain_max,
        0,
        0,
    )
    parts = [hdr]
    for op in b.dphy:
        parts.append(struct.pack(DPHY_FMT, *op))
    for grp in (b.init, b.stream_on, b.stream_off):
        for op in grp:
            parts.append(struct.pack(REG_FMT, *op))
    return b"".join(parts)


def decode_blob(data: bytes) -> SensorBlob:
    if len(data) < 128:
        raise ValueError(f"Blob too small: {len(data)}")
    vals = struct.unpack_from(HDR_FMT, data, 0)
    if vals[0] != NJCM_MAGIC or vals[1] != NJCM_VERSION:
        raise ValueError(f"Bad magic/version: {vals[0]:#x} v{vals[1]}")
    (
        _magic, _ver, role, slave, addr_b, data_b, chip_id, chip_reg, chip_b,
        rw, rh, rstride, lanes, lane_assign, dt, bayer, mclk, settle_rate, rot,
        n_dphy, n_init, n_on, n_off,
        exp_hi, exp_lo, gain_r, exp_min, exp_max, gain_min, gain_max, _r0, _r1,
    ) = vals
    expect = 128 + n_dphy * 16 + (n_init + n_on + n_off) * 8
    if len(data) != expect:
        raise ValueError(f"Blob length mismatch: got {len(data)}, expected {expect}")
    off = 128
    dphy = [struct.unpack_from(DPHY_FMT, data, off + i * 16) for i in range(n_dphy)]
    off += n_dphy * 16
    init = [struct.unpack_from(REG_FMT, data, off + i * 8) for i in range(n_init)]
    off += n_init * 8
    stream_on = [struct.unpack_from(REG_FMT, data, off + i * 8) for i in range(n_on)]
    off += n_on * 8
    stream_off = [struct.unpack_from(REG_FMT, data, off + i * 8) for i in range(n_off)]
    return SensorBlob(
        role=role, slave_addr7=slave, reg_addr_bytes=addr_b, reg_data_bytes=data_b,
        expected_chip_id=chip_id, chip_id_reg=chip_reg, chip_id_bytes=chip_b,
        raw_width=rw, raw_height=rh, raw_stride_bytes=rstride, lanes=lanes,
        lane_assign=lane_assign, data_type=dt, bayer_order=bayer, mclk_hz=mclk,
        settle_csi_rate_hz=settle_rate, default_rotation=rot,
        ae_exp_reg_hi=exp_hi, ae_exp_reg_lo=exp_lo, ae_gain_reg=gain_r,
        ae_exp_min=exp_min, ae_exp_max=exp_max, ae_gain_min=gain_min, ae_gain_max=gain_max,
        dphy=dphy, init=init, stream_on=stream_on, stream_off=stream_off,
    )


def scan_camx_dir(cam_dir: Path) -> dict:
    """Scan vendor_a/lib64/camera for Qualcomm CamX sensor modules and sensor ID tokens."""
    if not cam_dir.exists():
        raise FileNotFoundError(f"Camera directory not found: {cam_dir}")
    sensor_sos = sorted(cam_dir.glob("*sensor*.so"))
    sensormod_bins = sorted(cam_dir.glob("*sensormodule*.bin"))
    tok_re = re.compile(rb"(?:ov\d{2,4}\w*|imx\d{3,4}\w*|s5k\w{3,10}|hi\d{3,4}\w*|gc\d{4}\w*|sc\d{3,4}\w*)", re.I)
    findings = []
    for p in sensor_sos + sensormod_bins:
        raw = p.read_bytes()
        tokens = sorted({m.decode("ascii", "ignore") for m in tok_re.findall(raw)})[:12]
        findings.append({"file": p.name, "size": len(raw), "tokens": tokens})
    return {"dir": str(cam_dir), "count": len(findings), "modules": findings}


def parse_json_spec(path: Path) -> SensorBlob:
    d = json.loads(path.read_text(encoding="utf-8"))
    def _ops(key: str) -> list[tuple[int, int, int, int]]:
        out = []
        for item in d.get(key, []):
            out.append((
                int(item["reg"], 0) if isinstance(item["reg"], str) else int(item["reg"]),
                int(item["val"], 0) if isinstance(item["val"], str) else int(item["val"]),
                int(item.get("delay_us", 0)),
                int(item.get("flags", 0)),
            ))
        return out
    dphy_ops = []
    for item in d.get("dphy", []):
        dphy_ops.append((
            int(item["off"], 0) if isinstance(item["off"], str) else int(item["off"]),
            int(item["val"], 0) if isinstance(item["val"], str) else int(item["val"]),
            int(item.get("delay_us", 0)),
            int(item.get("param", 0)),
        ))
    return SensorBlob(
        role=int(d.get("role", 0)),
        slave_addr7=int(str(d["slave_addr7"]), 0),
        reg_addr_bytes=int(d.get("reg_addr_bytes", 2)),
        reg_data_bytes=int(d.get("reg_data_bytes", 1)),
        expected_chip_id=int(str(d.get("expected_chip_id", 0)), 0),
        chip_id_reg=int(str(d.get("chip_id_reg", 0)), 0),
        chip_id_bytes=int(d.get("chip_id_bytes", 2)),
        raw_width=int(d.get("raw_width", 1600)),
        raw_height=int(d.get("raw_height", 1200)),
        raw_stride_bytes=int(d.get("raw_stride_bytes", 2000)),
        lanes=int(d.get("lanes", 4)),
        lane_assign=int(str(d.get("lane_assign", "0x3210")), 0),
        data_type=int(str(d.get("data_type", "0x2B")), 0),
        bayer_order=int(d.get("bayer_order", 0)),
        mclk_hz=int(d.get("mclk_hz", 24000000)),
        settle_csi_rate_hz=int(d.get("settle_csi_rate_hz", 330000000)),
        default_rotation=int(d.get("default_rotation", 90)),
        ae_exp_reg_hi=int(str(d.get("ae_exp_reg_hi", 0)), 0),
        ae_exp_reg_lo=int(str(d.get("ae_exp_reg_lo", 0)), 0),
        ae_gain_reg=int(str(d.get("ae_gain_reg", 0)), 0),
        ae_exp_min=int(str(d.get("ae_exp_min", 0x20)), 0),
        ae_exp_max=int(str(d.get("ae_exp_max", 0x4BF)), 0),
        ae_gain_min=int(str(d.get("ae_gain_min", 0x10)), 0),
        ae_gain_max=int(str(d.get("ae_gain_max", 0xF8)), 0),
        dphy=dphy_ops,
        init=_ops("init"),
        stream_on=_ops("stream_on"),
        stream_off=_ops("stream_off"),
    )


def self_test() -> int:
    sample = SensorBlob(
        role=0,
        slave_addr7=0x36,
        reg_addr_bytes=2,
        reg_data_bytes=1,
        expected_chip_id=0x5613,
        chip_id_reg=0x300A,
        chip_id_bytes=2,
        raw_width=1600,
        raw_height=1200,
        raw_stride_bytes=2000,
        lanes=4,
        lane_assign=0x3210,
        data_type=0x2B,
        bayer_order=1,
        default_rotation=90,
        dphy=[(0x0E94, 0x00, 0, 0), (0x0E08, 0x19, 0, 2)],
        init=[(0x0103, 0x01, 5000, 0), (0x0100, 0x00, 0, 0)],
        stream_on=[(0x0100, 0x01, 0, 0)],
        stream_off=[(0x0100, 0x00, 0, 0)],
    )
    raw = encode_blob(sample)
    assert len(raw) == 128 + 2 * 16 + 4 * 8
    dec = decode_blob(raw)
    assert dec == sample, f"Round-trip mismatch: {dec} != {sample}"
    with tempfile.TemporaryDirectory() as td:
        jp = Path(td) / "test.json"
        jp.write_text(json.dumps({
            "role": 1, "slave_addr7": "0x10", "expected_chip_id": "0x0846",
            "chip_id_reg": "0x0000", "default_rotation": 270,
            "dphy": [{"off": "0x0e08", "val": "0x19", "param": 2}],
            "init": [{"reg": "0x0100", "val": "0x00", "delay_us": 1000}],
            "stream_on": [{"reg": "0x0100", "val": "0x01"}],
            "stream_off": [{"reg": "0x0100", "val": "0x00"}],
        }), encoding="utf-8")
        jb = parse_json_spec(jp)
        jraw = encode_blob(jb)
        assert decode_blob(jraw).slave_addr7 == 0x10
        assert decode_blob(jraw).default_rotation == 270
    print(f"[PASS] extract_np05j_cam_tables self-test (NJCM v1 round-trip, {len(raw)} B)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--scan", type=Path, help="Scan vendor_a/lib64/camera for sensor modules")
    ap.add_argument("--json", type=Path, help="Compile JSON register spec into NJCM v1 blob")
    ap.add_argument("-o", "--output", type=Path, help="Output .bin path")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.scan:
        res = scan_camx_dir(args.scan)
        print(json.dumps(res, indent=2))
        return 0
    if args.json:
        if not args.output:
            ap.error("--output is required with --json")
        blob = parse_json_spec(args.json)
        data = encode_blob(blob)
        args.output.write_bytes(data)
        print(f"[OK] Wrote {args.output} ({len(data)} B, role={blob.role}, addr=0x{blob.slave_addr7:02x})")
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
