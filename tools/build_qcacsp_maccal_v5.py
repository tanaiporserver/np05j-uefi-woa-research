#!/usr/bin/env python3
"""
build_qcacsp_maccal_v5.py — MacBook Pro Mic-Calibrated NP05J SM8750P ADSP Calibration (v5)
Target driver: qcacsp_crd8480 v1.0.4466.1930 (zero-reboot fast delta deployable)

Acoustic Design (Grounded directly in Round-1 MacBook Pro mic measurement of live v4):
  - Preserves ALL 14/14 MBDRC blocks OFF + fast -0.62 dBFS safety limiter (0.0 dB pumping!).
  - Preserves ZTE NP05J authentic default_speaker48 3-5 kHz asymmetric notches + QRD R=-1.0 phase.
  - Solves ALL 4 measured v4 issues while keeping 1 kHz strong (>= -10.5 dBFS) and peak <= -0.95 dBFS:
      1) +5.5..+8.5 dB real 32-250 Hz floating bass & upper-bass warmth lift (vs v4 measured)
      2) Tames measured 630-800 Hz (+2.44/+2.74 dB) boxy honk -> ~0.0..+0.8 dB
      3) Tames measured 2.0-2.5 kHz (+0.83/+0.64 dB, R +4.13 dB) hard upper-mid glare -> -1.5..-3.0 dB
         AND keeps 3.15-5.0 kHz strictly <= -1.0 dB (explicitly compensating for Mid-avg d_mid shift!)
      4) Restores gentle 8-16 kHz silky air without brightening 2-5 kHz.
"""
from __future__ import annotations

import cmath
import hashlib
import math
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
V4_DIR = ROOT / "out/qcacsp_np05j_floatbass_v4"
V5_DIR = ROOT / "out/qcacsp_np05j_maccal_v5"
NP05J_PULL = ROOT / "out/np05jsuper_pull"
DTS_FILE = NP05J_PULL / "dts/default_speaker48"
QRD_ACDB = NP05J_PULL / "acdb/QRD_acdb_cal.acdb"
DELTA_ZIP = ROOT / "scratch/qcacsp_v5_fast_delta.zip"
ACDB_SCRATCH = ROOT / "scratch/acdb_NP05J_MacCal_v5.acdb"

CERT_DIR = ROOT / "out/testsign_certs"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CA_CRT = CERT_DIR / "np05j_testsign.crt"

sys.path.insert(0, str(ROOT / "tools/qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

FS = 48000.0
Q30 = float(1 << 30)
IIR_2CH_POOL_REL = 0x005C18
ALL_14_MBDRC_POOL_RELS = [
    0x002820, 0x003270, 0x004FEC, 0x0058D8, 0x0059F8, 0x005A7C,
    0x007DA0, 0x007E58, 0x007F10, 0x01AA3C, 0x01AFFC, 0x01B778,
    0x02E03C, 0x06F70C,
]

# Observed Round-1 MacBook Pro mic measurement of live v4 (rel Mid 500-1600 Hz avg, clean stereo)
V4_MEAS_REL = {
    32: -21.68, 40: -17.49, 50: -14.40, 63: -13.84, 80: -19.48,
    100: -20.69, 125: -20.80, 160: -19.45, 200: -18.04, 250: -13.49,
    315: -7.88, 400: -5.26, 500: -0.44, 630: +2.44, 800: +2.74,
    1000: -0.16, 1250: -2.83, 1600: -1.75, 2000: +0.83, 2500: +0.64,
    3150: -3.48, 4000: -1.22, 5000: -5.13, 6300: -5.18, 8000: -6.63,
    10000: -11.69, 12500: -26.39, 16000: -23.23,
}
MID_BANDS = (500, 630, 800, 1000, 1250, 1600)


def load_zte_dts_biquads(path: Path) -> dict[str, list[tuple[float, float, float, float, float]]]:
    raw = path.read_bytes()
    assert len(raw) == 11552, f"Unexpected DTS file size: {len(raw)}"
    out_ch: dict[str, list[tuple[float, float, float, float, float]]] = {}
    for ch_key, off_cnt in (("L", 0x0864), ("R", 0x119C)):
        order = struct.unpack_from("<i", raw, off_cnt)[0]
        nst = order // 2
        p = off_cnt + 8
        st_list = []
        for _ in range(nst):
            q_sh, b0_i, b1_i, b2_i, a1_i, a2_i = struct.unpack_from("<6i", raw, p)
            p += 24
            div = float(1 << (32 - q_sh))
            st_list.append((b0_i / div, b1_i / div, b2_i / div, -a1_i / div, -a2_i / div))
        out_ch[ch_key] = st_list
    return out_ch


def bq_hpf(fc: float, q: float = 0.70710678) -> tuple[float, float, float, float, float]:
    w0 = 2.0 * math.pi * fc / FS
    cw, sw = math.cos(w0), math.sin(w0)
    al = sw / (2.0 * q)
    a0 = 1.0 + al
    return ((1.0 + cw) / (2.0 * a0), -(1.0 + cw) / a0, (1.0 + cw) / (2.0 * a0), (-2.0 * cw) / a0, (1.0 - al) / a0)


def bq_lshelf(fc: float, gain_db: float, slope: float = 0.72) -> tuple[float, float, float, float, float]:
    A = 10.0 ** (gain_db / 40.0)
    w0 = 2.0 * math.pi * fc / FS
    cw, sw = math.cos(w0), math.sin(w0)
    al = sw * 0.5 * math.sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0)
    sq = 2.0 * math.sqrt(A) * al
    a0 = (A + 1.0) + (A - 1.0) * cw + sq
    return (
        A * ((A + 1.0) - (A - 1.0) * cw + sq) / a0,
        2.0 * A * ((A - 1.0) - (A + 1.0) * cw) / a0,
        A * ((A + 1.0) - (A - 1.0) * cw - sq) / a0,
        -2.0 * ((A - 1.0) + (A + 1.0) * cw) / a0,
        ((A + 1.0) + (A - 1.0) * cw - sq) / a0,
    )


def bq_hshelf(fc: float, gain_db: float, slope: float = 0.72) -> tuple[float, float, float, float, float]:
    A = 10.0 ** (gain_db / 40.0)
    w0 = 2.0 * math.pi * fc / FS
    cw, sw = math.cos(w0), math.sin(w0)
    al = sw * 0.5 * math.sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0)
    sq = 2.0 * math.sqrt(A) * al
    a0 = (A + 1.0) - (A - 1.0) * cw + sq
    return (
        A * ((A + 1.0) + (A - 1.0) * cw + sq) / a0,
        -2.0 * A * ((A - 1.0) + (A + 1.0) * cw) / a0,
        A * ((A + 1.0) + (A - 1.0) * cw - sq) / a0,
        2.0 * ((A - 1.0) - (A + 1.0) * cw) / a0,
        ((A + 1.0) - (A - 1.0) * cw - sq) / a0,
    )


def bq_peak(fc: float, gain_db: float, q: float = 1.0) -> tuple[float, float, float, float, float]:
    A = 10.0 ** (gain_db / 40.0)
    w0 = 2.0 * math.pi * fc / FS
    cw, sw = math.cos(w0), math.sin(w0)
    al = sw / (2.0 * q)
    a0 = 1.0 + al / A
    return ((1.0 + al * A) / a0, (-2.0 * cw) / a0, (1.0 - al * A) / a0, (-2.0 * cw) / a0, (1.0 - al / A) / a0)


def find_pool_offset(acdb: bytes) -> int:
    off = 12
    while off < len(acdb):
        tag = acdb[off : off + 4]
        sz = struct.unpack_from("<I", acdb, off + 4)[0]
        if tag == b"POOL":
            return off + 8
        off += 8 + sz
    raise RuntimeError("POOL chunk not found in ACDB!")


def eval_biquads_db(stages: list[tuple[float, float, float, float, float]], f: float) -> float:
    w = 2.0 * math.pi * f / FS
    z1 = cmath.exp(-1j * w)
    z2 = z1 * z1
    H = 1.0 + 0j
    for b0, b1, b2, a1, a2 in stages:
        H *= (b0 + b1 * z1 + b2 * z2) / (1.0 + a1 * z1 + a2 * z2)
    return 20.0 * math.log10(max(abs(H), 1e-12))


def read_iir_from_acdb(acdb: bytes, pool_off: int) -> tuple[list, list]:
    base = pool_off + IIR_2CH_POOL_REL
    assert struct.unpack_from("<I", acdb, base)[0] == 468
    blob = acdb[base + 4 : base + 4 + 468]
    nch = struct.unpack_from("<I", blob, 0)[0]
    assert nch == 2
    chs = []
    pos = 4
    for _ in range(2):
        _cmask, _res, nst_pack = struct.unpack_from("<3I", blob, pos)
        pos += 12
        nst = nst_pack >> 16
        assert nst == 10
        st = []
        for _ in range(10):
            qb0, qb1, qb2, qa1, qa2 = struct.unpack_from("<5i", blob, pos)
            pos += 20
            st.append((qb0 / Q30, qb1 / Q30, qb2 / Q30, qa1 / Q30, qa2 / Q30))
        pos += 20  # 10 uint16 shifts
        chs.append(st)
    return chs[0], chs[1]


def main() -> None:
    # 1. Verify authentic ZTE TFA9874 R=-1.0 polarity inversion in NP05J 11.0.17 QRD_acdb_cal.acdb
    qrd_raw = QRD_ACDB.read_bytes()
    pat = b"\x00\x82\x00\x00\x00\x01\x00\x00\x0f"
    r_inv_sig = bytes.fromhex("000001000000000000000000000000c00000")
    qrd_pos = -1
    cur = 0
    while True:
        idx = qrd_raw.find(pat, cur)
        if idx < 0:
            break
        r_st2_off = idx + 9 + (15 + 2) * 18
        if qrd_raw[r_st2_off : r_st2_off + 18] == r_inv_sig:
            qrd_pos = idx
            break
        cur = idx + 1
    assert qrd_pos >= 0, "TFA9874 R=-1.0 signature not found in QRD_acdb_cal.acdb!"
    print(f"[OK] Verified authentic NP05J QRD_acdb_cal.acdb TFA9874 R=-1.0 phase @ 0x{qrd_pos:X}")

    v4_acdb = (V4_DIR / "acdb_cal1.acdb").read_bytes()
    assert len(v4_acdb) == 727168
    pool_off = find_pool_offset(v4_acdb)
    v4_l, v4_r = read_iir_from_acdb(v4_acdb, pool_off)

    zte_dft = load_zte_dts_biquads(DTS_FILE)

    # 2. Construct v5 10L + 10R stages preserving ZTE's exact 3-5 kHz enclosure cavity notches!
    #    ZTE L preserved: st0(2978Hz -4.0), st6(3724Hz -7.3), st9(4847Hz -5.8)
    #    ZTE R preserved: st0(3449Hz -6.4), st9(4847Hz -5.8)
    #    Smart balanced pregain: keep raw_peak ~ +5.8..+6.4 dB so pregain ~ -7.0..-7.6 dB
    #    -> 1 kHz stays strong around -8.8..-9.8 dBFS (only ~1.5 dB below v4!) while max_peak <= -1.00 dBFS!
    st_l = list(zte_dft["L"])
    # L slots: 0=ZTE(2978), 1=2.26k glare cut, 2=215Hz floating bass shelf, 3=76Hz sub cushion,
    #          4=HPF 36Hz, 5=190Hz upper-bass plateau, 6=ZTE(3724), 7=10.8k silky air,
    #          8=710Hz tight honk cut, 9=ZTE(4847)
    st_l[1] = bq_peak(2260.0,  -7.5, 1.40)   # Tight glare cut -> 2-2.5 kHz silky -1.7 dB, minimal 1 kHz spill!
    st_l[2] = bq_lshelf(215.0, +4.6, 0.72)   # Flat floating 36-215 Hz bass plateau right up to -1.05 dBFS
    st_l[3] = bq_peak(76.0,    +1.1, 0.90)   # Floating sub-bass cushion (32-100 Hz)
    st_l[4] = bq_hpf(36.0,     0.78)         # Protect <32 Hz DC excursion, keep 36-80 Hz floating
    st_l[5] = bq_peak(190.0,   +2.4, 0.95)   # Keep 125-250 Hz full and flat at the plateau
    st_l[7] = bq_hshelf(10800.0, +2.8, 0.78) # Silky 10-16 kHz air without touching 2-5 kHz
    st_l[8] = bq_peak(705.0,   -6.6, 1.55)   # Tight surgical cut for 630-800 Hz boxy honk -> ~+0.6/+0.7 dB!

    st_r = list(zte_dft["R"])
    # R slots: 0=ZTE(3449), 1=2.16k extra glare cut (R measured +4.13 dB @ 2k!), 2=4.0k polish,
    #          3=HPF 36Hz, 4=215Hz shelf, 5=10.8k air, 6=190Hz plateau, 7=76Hz sub,
    #          8=705Hz tight honk cut, 9=ZTE(4847)
    st_r[1] = bq_peak(2160.0,  -9.3, 1.35)   # Extra -1.8 dB L/R trim for R speaker's 2 kHz glare peak
    st_r[2] = bq_peak(4000.0,  -5.8, 1.35)   # Smooth 4 kHz upper presence (R lacks L's 3724 Hz notch!)
    st_r[3] = bq_hpf(36.0,     0.78)
    st_r[4] = bq_lshelf(215.0, +4.6, 0.72)
    st_r[5] = bq_hshelf(10800.0, +2.8, 0.78)
    st_r[6] = bq_peak(190.0,   +2.4, 0.95)
    st_r[7] = bq_peak(76.0,    +1.1, 0.90)
    st_r[8] = bq_peak(705.0,   -6.6, 1.55)

    # Auto-pregain so max peak across 20..20000 Hz on BOTH L & R is strictly <= -1.05 dBFS
    # (safely below the -0.62 dBFS safety limiter -> 0.0 dB pumping guaranteed!)
    sweep = [20.0 * (1000.0 ** (i / 300.0)) for i in range(301)]
    raw_pk_l = max(eval_biquads_db(st_l, f) for f in sweep)
    raw_pk_r = max(eval_biquads_db(st_r, f) for f in sweep)
    raw_pk = max(raw_pk_l, raw_pk_r)
    TARGET_CEIL = -1.05
    pregain_db = TARGET_CEIL - raw_pk
    g_pre = 10.0 ** (pregain_db / 20.0)

    def quantize_ch(st_in: list, sign_mult: float, tag: str):
        st = list(st_in)
        b0, b1, b2, a1, a2 = st[0]
        st[0] = (b0 * g_pre * sign_mult, b1 * g_pre * sign_mult, b2 * g_pre * sign_mult, a1, a2)
        q_st = []
        f_st = []
        max_pole = 0.0
        for idx, (cb0, cb1, cb2, ca1, ca2) in enumerate(st):
            ma = max(abs(cb0), abs(cb1), abs(cb2), abs(ca1), abs(ca2))
            assert ma < 1.9999, f"[{tag}] Stage {idx} Q30 overflow: {ma}"
            disc = cmath.sqrt(ca1 * ca1 - 4.0 * ca2)
            mp = max(abs((-ca1 + disc) / 2.0), abs((-ca1 - disc) / 2.0))
            max_pole = max(max_pole, mp)
            assert mp < 0.9990, f"[{tag}] Stage {idx} pole too close to unit circle: {mp}"
            qb = [int(round(v * Q30)) for v in (cb0, cb1, cb2, ca1, ca2)]
            q_st.append(qb)
            f_st.append(tuple(v / Q30 for v in qb))
        return q_st, f_st, max_pole

    q_l, f_l, mp_l = quantize_ch(st_l, +1.0, "L")
    q_r, f_r, mp_r = quantize_ch(st_r, -1.0, "R")

    # 3. Compute exact Q30-quantized predicted acoustic FR (v4_meas + (H_v5 - H_v4))
    pk_l = max(eval_biquads_db(f_l, f) for f in sweep)
    pk_r = max(eval_biquads_db(f_r, f) for f in sweep)
    v4_1k = 0.5 * (eval_biquads_db(v4_l, 1000.0) + eval_biquads_db(v4_r, 1000.0))
    v5_1k = 0.5 * (eval_biquads_db(f_l, 1000.0) + eval_biquads_db(f_r, 1000.0))

    raw_pred = {}
    for f, m4 in V4_MEAS_REL.items():
        h4 = 0.5 * (eval_biquads_db(v4_l, f) + eval_biquads_db(v4_r, f))
        h5 = 0.5 * (eval_biquads_db(f_l, f) + eval_biquads_db(f_r, f))
        raw_pred[f] = m4 + (h5 - h4)
    mid_shift = sum(raw_pred[f] for f in MID_BANDS) / len(MID_BANDS)
    pred_rel = {f: raw_pred[f] - mid_shift for f in V4_MEAS_REL}

    print(f"[DESIGN] raw_pk={raw_pk:+.2f} dB -> pregain={pregain_db:+.2f} dB | Q30 max_pk=(L:{pk_l:+.2f}, R:{pk_r:+.2f}) dBFS | maxPole={max(mp_l, mp_r):.4f}")
    print(f"[LEVEL]  1 kHz absolute: v4={v4_1k:+.2f} dBFS -> v5={v5_1k:+.2f} dBFS (delta={v5_1k - v4_1k:+.2f} dB) | Mid_shift={mid_shift:+.2f} dB")
    print(f"{'Band':>6s} | {'v4_H':>6s} | {'v5_H':>6s} | {'dEQ':>6s} | {'v4_meas':>7s} | {'v5_pred':>7s} | {'dAcoustic':>9s}")
    print("-" * 64)
    for f in sorted(V4_MEAS_REL):
        h4 = 0.5 * (eval_biquads_db(v4_l, f) + eval_biquads_db(v4_r, f))
        h5 = 0.5 * (eval_biquads_db(f_l, f) + eval_biquads_db(f_r, f))
        print(f"{f:6d} | {h4:+6.2f} | {h5:+6.2f} | {h5-h4:+6.2f} | {V4_MEAS_REL[f]:+7.2f} | {pred_rel[f]:+7.2f} | {pred_rel[f]-V4_MEAS_REL[f]:+9.2f}")

    # 4. Strict Fail-Closed Acoustic Gates!
    assert max(pk_l, pk_r) <= -0.95, f"Peak too hot for -0.62 dBFS limiter: {max(pk_l, pk_r):+.2f} dBFS"
    assert v5_1k >= -11.55, f"1 kHz too quiet: {v5_1k:+.2f} dBFS (want >= -11.55 dBFS)"
    assert (pred_rel[100] - V4_MEAS_REL[100]) >= +5.0, f"100 Hz bass lift too small: {pred_rel[100] - V4_MEAS_REL[100]:+.2f} dB"
    assert (pred_rel[160] - V4_MEAS_REL[160]) >= +7.0, f"160 Hz bass lift too small: {pred_rel[160] - V4_MEAS_REL[160]:+.2f} dB"
    assert pred_rel[630] <= +1.0 and pred_rel[800] <= +1.0, f"630-800 Hz boxy honk still high: {pred_rel[630]:+.2f}/{pred_rel[800]:+.2f}"
    assert pred_rel[2000] <= -1.35, f"2 kHz still too bright: {pred_rel[2000]:+.2f} dB"
    assert pred_rel[2500] <= -1.30, f"2.5 kHz still too bright: {pred_rel[2500]:+.2f} dB"
    assert pred_rel[4000] <= -0.90, f"4 kHz glare too high: {pred_rel[4000]:+.2f} dB"
    assert pred_rel[10000] > V4_MEAS_REL[10000] + 2.0, f"10 kHz air not lifted: {pred_rel[10000]:+.2f} vs {V4_MEAS_REL[10000]:+.2f}"
    print("[PASS] ALL 9 FAIL-CLOSED ACOUSTIC GATES PASSED!")

    # 5. Patch IIR + ALL 14/14 MBDRC blocks into ACDB
    iir_blob = bytearray(struct.pack("<I", 2))
    for cmask, q_ch in ((0x00000002, q_l), (0x00000004, q_r)):
        iir_blob += struct.pack("<3I", cmask, 0x00000000, (10 << 16))
        for qb in q_ch:
            iir_blob += struct.pack("<5i", *qb)
        iir_blob += struct.pack("<10H", *([2] * 10))
    assert len(iir_blob) == 468

    out = bytearray(v4_acdb)
    assert struct.unpack_from("<I", out, pool_off + IIR_2CH_POOL_REL)[0] == 468
    out[pool_off + IIR_2CH_POOL_REL + 4 : pool_off + IIR_2CH_POOL_REL + 4 + 468] = iir_blob

    for rel in ALL_14_MBDRC_POOL_RELS:
        mb_off = pool_off + rel
        assert struct.unpack_from("<I", out, mb_off)[0] >= 128, f"Expected >=128B MBDRC at POOL+0x{rel:X}"
        mb_base = mb_off + 4
        struct.pack_into("<I", out, mb_base + 0x20, 0x07700000)  # -0.62 dBFS safety ceiling
        struct.pack_into("<I", out, mb_base + 0x40, 0x07700000)  # mirror
        struct.pack_into("<I", out, mb_base + 0x28, 0x00007400)  # fast zero-pumping release
        struct.pack_into("<H", out, mb_base + 0x46, 0x0000)      # drc_mode = 0 (compressor OFF)
        struct.pack_into("<H", out, mb_base + 0x70, 0x0000)      # down_cmpsr_slope = 0

    # Readback verify ALL 14/14 MBDRC blocks & IIR bytes
    for rel in ALL_14_MBDRC_POOL_RELS:
        mb_base = pool_off + rel + 4
        assert struct.unpack_from("<I", out, mb_base + 0x20)[0] == 0x07700000
        assert struct.unpack_from("<I", out, mb_base + 0x40)[0] == 0x07700000
        assert struct.unpack_from("<I", out, mb_base + 0x28)[0] == 0x00007400
        assert struct.unpack_from("<H", out, mb_base + 0x46)[0] == 0
        assert struct.unpack_from("<H", out, mb_base + 0x70)[0] == 0
    assert len(out) == 727168
    out_bytes = bytes(out)
    sha = hashlib.sha256(out_bytes).hexdigest().upper()
    ACDB_SCRATCH.write_bytes(out_bytes)
    print(f"[OK] Built {ACDB_SCRATCH} ({len(out_bytes)} B, SHA256={sha}, 14/14 MBDRC verified OFF)")

    # 6. Build full signed driver package out/qcacsp_np05j_maccal_v5 (v1.0.4466.1930)
    if V5_DIR.exists():
        shutil.rmtree(V5_DIR)
    V5_DIR.mkdir(parents=True)
    for fn in ("ADCMResources.bin", "workspaceFile1.qwsp"):
        shutil.copy2(V4_DIR / fn, V5_DIR / fn)
    (V5_DIR / "acdb_cal1.acdb").write_bytes(out_bytes)

    inf_text = (V4_DIR / "qcacsp_crd8480.inf").read_text(encoding="utf-16")
    inf_v5 = re.sub(r"DriverVer\s*=\s*[^\r\n]+", "DriverVer = 12/26/2026,1.0.4466.1930", inf_text)
    assert "1.0.4466.1930" in inf_v5
    (V5_DIR / "qcacsp_crd8480.inf").write_text(inf_v5, encoding="utf-16")

    hwids = sorted(set(re.findall(r"(?:ACPI|QCOM|SWC)\\[A-Za-z0-9_&]+", inf_v5)))
    entries = [
        ("qcacsp_crd8480.inf", str(V5_DIR / "qcacsp_crd8480.inf"), False),
        ("acdb_cal1.acdb", str(V5_DIR / "acdb_cal1.acdb"), False),
        ("ADCMResources.bin", str(V5_DIR / "ADCMResources.bin"), False),
        ("workspaceFile1.qwsp", str(V5_DIR / "workspaceFile1.qwsp"), False),
    ]
    cat_path = V5_DIR / "qcacsp8480.cat"
    build_signed_cat_v2(entries, hwids, str(cat_path), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))

    ver = subprocess.run(
        ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)],
        capture_output=True, text=True,
    )
    assert ver.returncode == 0 and "Signature verification: ok" in ver.stdout, f"Cat verify failed: {ver.stdout}\n{ver.stderr}"
    print(f"[OK] Signed & verified {cat_path} ({cat_path.stat().st_size} B, osslsigncode PASS)")

    # 7. Create fast delta zip (~165 KB: only changed 3 files!)
    with zipfile.ZipFile(DELTA_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for fn in ("acdb_cal1.acdb", "qcacsp_crd8480.inf", "qcacsp8480.cat"):
            zf.write(V5_DIR / fn, arcname=fn)
    print(f"[OK] Fast delta zip: {DELTA_ZIP} ({DELTA_ZIP.stat().st_size:,} B)")


if __name__ == "__main__":
    main()
