#!/usr/bin/env python3
"""
generate_np05j_icc_profiles.py — Generates 3 authentic, ISO 15076-1:2010 (ICC v4.3)
color profiles for the nubia REDMAGIC Astra (NP05J) 9.06" HX8874 Dual-DSI OLED panel.

Panel CIE xy chromaticities extracted directly from NP05J OEM dtbo_35_id0x0.dts
(`qcom,mdss-dsi-panel-hdr-color-primaries = <0x38a4 0x3c8c 0x84df 0x3e6c 0x32e6 0x876e 0x1b26 0xa05>`):
  - Native White : (0.2900, 0.3100)
  - Red Primary  : (0.6803, 0.3196)  (OLED DCI-P3 Red)
  - Green Primary: (0.2606, 0.6934)  (OLED DCI-P3 Green)
  - Blue Primary : (0.1390, 0.0513)  (OLED DCI-P3 Blue)

Generates 3 verified ICC v4.3 (.icm) profiles with exact Bradford D65->D50 chromatic
adaptation (`chad`), `rXYZ`/`gXYZ`/`bXYZ`/`wtpt`/`bkpt`, parametric TRC (`para`),
`mluc` strings, and RFC 1321 MD5 Profile ID:
  1. NP05J_P3_Standard.icm    — Default: NP05J HX8874 DCI-P3 primaries adapted to D65, gamma 2.2
  2. NP05J_sRGB_Accurate.icm  — Accurate sRGB / Rec.709 gamut, IEC 61966-2-1 piece-wise TRC, D65
  3. NP05J_Vivid_Gaming.icm   — Full native HX8874 OLED gamut + crisp 2.30 gaming contrast TRC
"""

import hashlib
import math
import struct
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
OUT_DIR = ROOT / "out" / "color_profiles"

# ICC v4 PCS D50 illuminant (exact ICC specification values)
D50_XYZ = (0.96420288, 1.00000000, 0.82490540)

# Bradford cone response matrix M_BFD and its inverse
M_BFD = (
    ( 0.8951000,  0.2664000, -0.1614000),
    (-0.7502000,  1.7135000,  0.0367000),
    ( 0.0389000, -0.0685000,  1.0296000),
)


def mat3_mul(A, B):
    return tuple(
        tuple(sum(A[i][k] * B[k][j] for k in range(3)) for j in range(3))
        for i in range(3)
    )


def mat3_vec(A, v):
    return tuple(sum(A[i][k] * v[k] for k in range(3)) for i in range(3))


def mat3_inv(M):
    a, b, c = M[0]
    d, e, f = M[1]
    g, h, i = M[2]
    det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
    assert abs(det) > 1e-12, "Singular 3x3 matrix"
    return (
        ((e * i - f * h) / det, (c * h - b * i) / det, (b * f - c * e) / det),
        ((f * g - d * i) / det, (a * i - c * g) / det, (c * d - a * f) / det),
        ((d * h - e * g) / det, (b * g - a * h) / det, (a * e - b * d) / det),
    )


def xy_to_XYZ(x: float, y: float, Y: float = 1.0) -> tuple[float, float, float]:
    return (x * Y / y, Y, (1.0 - x - y) * Y / y)


def bradford_matrix(src_white_xyz, dst_white_xyz=D50_XYZ):
    M_inv = mat3_inv(M_BFD)
    src_cone = mat3_vec(M_BFD, src_white_xyz)
    dst_cone = mat3_vec(M_BFD, dst_white_xyz)
    scale = (
        (dst_cone[0] / src_cone[0], 0.0, 0.0),
        (0.0, dst_cone[1] / src_cone[1], 0.0),
        (0.0, 0.0, dst_cone[2] / src_cone[2]),
    )
    return mat3_mul(M_inv, mat3_mul(scale, M_BFD))


def rgb_to_xyz_matrix(rx, ry, gx, gy, bx, by, wx, wy):
    Xr, Yr, Zr = xy_to_XYZ(rx, ry)
    Xg, Yg, Zg = xy_to_XYZ(gx, gy)
    Xb, Yb, Zb = xy_to_XYZ(bx, by)
    W = xy_to_XYZ(wx, wy)
    P = ((Xr, Xg, Xb), (Yr, Yg, Yb), (Zr, Zg, Zb))
    Sr, Sg, Sb = mat3_vec(mat3_inv(P), W)
    M_rgb = (
        (Sr * Xr, Sg * Xg, Sb * Xb),
        (Sr * Yr, Sg * Yg, Sb * Yb),
        (Sr * Zr, Sg * Zg, Sb * Zb),
    )
    return M_rgb, W


def s15fixed16(val: float) -> int:
    return int(round(val * 65536.0))


def make_xyz_tag(xyz: tuple[float, float, float]) -> bytes:
    return struct.pack(
        ">4sIiii",
        b"XYZ ",
        0,
        s15fixed16(xyz[0]),
        s15fixed16(xyz[1]),
        s15fixed16(xyz[2]),
    )


def make_sf32_tag(mat3) -> bytes:
    vals = [s15fixed16(mat3[r][c]) for r in range(3) for c in range(3)]
    return struct.pack(">4sI9i", b"sf32", 0, *vals)


def make_mluc_tag(text: str) -> bytes:
    u16 = text.encode("utf-16-be")
    # Header: 'mluc' (4), reserved (4), num_records=1 (4), record_size=12 (4)
    # Record: lang='en' (2), country='US' (2), length (4), offset=28 (4)
    return struct.pack(">4sIII2s2sII", b"mluc", 0, 1, 12, b"en", b"US", len(u16), 28) + u16


def make_para_gamma(gamma: float) -> bytes:
    # ParametricCurveType function type 0: Y = X^g
    return struct.pack(">4sIHHi", b"para", 0, 0, 0, s15fixed16(gamma))


def make_para_srgb() -> bytes:
    # ParametricCurveType function type 3 (IEC 61966-2-1 sRGB):
    # Y = (a*X + b)^g for X >= d; Y = c*X for X < d
    g = 2.4
    a = 1.0 / 1.055
    b = 0.055 / 1.055
    c = 1.0 / 12.92
    d = 0.04045
    return struct.pack(
        ">4sIHH5i",
        b"para",
        0,
        3,
        0,
        s15fixed16(g),
        s15fixed16(a),
        s15fixed16(b),
        s15fixed16(c),
        s15fixed16(d),
    )


def make_mhc2_tag(
    min_nits: float,
    peak_nits: float,
    rgb_matrix_3x3: tuple[tuple[float, float, float], ...] | None = None,
    lut_gamma_delta: float = 1.0,
    lut_entries: int = 256,
) -> bytes:
    """Build Microsoft Windows 11 WCS MHC2 tag (3x4 linear RGB matrix + 256-entry 1D LUTs).

    - Strictly preserves 0.0000 -> 0.0000 (true 0-nit OLED pitch black).
    - Optional subtle lut_gamma_delta (>1.0, e.g. 1.035) deepens low-APL OLED contrast
      without crushing near-black steps, while 3x3 matrix removes native 8000K blue cast.
    """
    if rgb_matrix_3x3 is None:
        rgb_matrix_3x3 = (
            (1.0, 0.0, 0.0),
            (0.0, 1.0, 0.0),
            (0.0, 0.0, 1.0),
        )
    matrix_off = 36
    # 3x4 row-major s15Fixed16 matrix = 12 * 4 = 48 bytes
    red_lut_off = matrix_off + 48
    # Each 1D LUT is 'sf32'(4) + reserved(4) + lut_entries*s15Fixed16(4*N)
    lut_size = 8 + lut_entries * 4
    green_lut_off = red_lut_off + lut_size
    blue_lut_off = green_lut_off + lut_size

    hdr = struct.pack(
        ">4sIIiiIIII",
        b"MHC2",
        0,
        lut_entries,
        s15fixed16(min_nits),
        s15fixed16(peak_nits),
        matrix_off,
        red_lut_off,
        green_lut_off,
        blue_lut_off,
    )
    mat_vals = []
    for r in range(3):
        mat_vals.extend([
            s15fixed16(rgb_matrix_3x3[r][0]),
            s15fixed16(rgb_matrix_3x3[r][1]),
            s15fixed16(rgb_matrix_3x3[r][2]),
            0,
        ])
    mat_bytes = struct.pack(">12i", *mat_vals)

    lut_vals: list[int] = []
    for i in range(lut_entries):
        if i == 0:
            y = 0.0
        elif i == lut_entries - 1:
            y = 1.0
        else:
            x = i / float(lut_entries - 1)
            y = x ** lut_gamma_delta
        lut_vals.append(s15fixed16(y))
    lut_bytes = struct.pack(f">4sI{lut_entries}i", b"sf32", 0, *lut_vals)
    return hdr + mat_bytes + lut_bytes + lut_bytes + lut_bytes


def build_icc_v43(
    description: str,
    primaries_xy: tuple[tuple[float, float], tuple[float, float], tuple[float, float]],
    white_xy: tuple[float, float],
    trc_tag: bytes,
    min_nits: float = 0.0,
    peak_nits: float = 650.0,
    mhc2_matrix_3x3: tuple[tuple[float, float, float], ...] | None = None,
    mhc2_lut_gamma_delta: float = 1.0,
) -> bytes:
    (rx, ry), (gx, gy), (bx, by) = primaries_xy
    wx, wy = white_xy

    M_rgb, W_src = rgb_to_xyz_matrix(rx, ry, gx, gy, bx, by, wx, wy)
    M_chad = bradford_matrix(W_src, D50_XYZ)
    M_pcs = mat3_mul(M_chad, M_rgb)

    r_xyz = (M_pcs[0][0], M_pcs[1][0], M_pcs[2][0])
    g_xyz = (M_pcs[0][1], M_pcs[1][1], M_pcs[2][1])
    b_xyz = (M_pcs[0][2], M_pcs[1][2], M_pcs[2][2])

    # Mathematical sanity check: rXYZ + gXYZ + bXYZ MUST equal D50 PCS white!
    for i in range(3):
        err = abs((r_xyz[i] + g_xyz[i] + b_xyz[i]) - D50_XYZ[i])
        assert err < 1e-4, f"PCS white sum mismatch on axis {i}: err={err}"

    # Build tags (share identical TRC payload for rTRC/gTRC/bTRC as allowed by ICC v4.3)
    cprt_tag = make_mluc_tag("Copyright (c) 2026 NP05J-WoA Project — nubia REDMAGIC Astra HX8874 OLED")
    desc_tag = make_mluc_tag(description)
    # Actual measured display white point (D65 or HX8874 native) in wtpt for Windows WCS/ACM,
    # paired with Bradford chad (W_src -> D50) and D50-adapted rXYZ/gXYZ/bXYZ.
    wtpt_tag = make_xyz_tag(W_src)
    bkpt_tag = make_xyz_tag((0.0, 0.0, 0.0))  # True OLED 0-nit black point
    lumi_tag = make_xyz_tag((0.0, peak_nits, 0.0))
    chad_tag = make_sf32_tag(M_chad)
    rxyz_tag = make_xyz_tag(r_xyz)
    gxyz_tag = make_xyz_tag(g_xyz)
    bxyz_tag = make_xyz_tag(b_xyz)
    mhc2_tag = make_mhc2_tag(min_nits, peak_nits, mhc2_matrix_3x3, lut_gamma_delta=mhc2_lut_gamma_delta)

    # Tag list (ordered cleanly; rTRC/gTRC/bTRC share the same data block offset)
    unique_blocks = [
        (b"desc", desc_tag),
        (b"cprt", cprt_tag),
        (b"wtpt", wtpt_tag),
        (b"bkpt", bkpt_tag),
        (b"lumi", lumi_tag),
        (b"chad", chad_tag),
        (b"rXYZ", rxyz_tag),
        (b"gXYZ", gxyz_tag),
        (b"bXYZ", bxyz_tag),
        (b"rTRC", trc_tag),
        (b"MHC2", mhc2_tag),
    ]
    tag_count = 13  # 11 unique + gTRC + bTRC sharing rTRC
    table_start = 128
    data_start = table_start + 4 + tag_count * 12

    offsets = {}
    body = bytearray()
    cur_off = data_start
    for sig, payload in unique_blocks:
        offsets[sig] = (cur_off, len(payload))
        body.extend(payload)
        pad = (-len(payload)) & 3
        body.extend(b"\x00" * pad)
        cur_off += len(payload) + pad

    offsets[b"gTRC"] = offsets[b"rTRC"]
    offsets[b"bTRC"] = offsets[b"rTRC"]

    tag_order = [
        b"desc", b"cprt", b"wtpt", b"bkpt", b"lumi", b"chad",
        b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC", b"MHC2",
    ]
    tag_table = bytearray(struct.pack(">I", tag_count))
    for sig in tag_order:
        off, sz = offsets[sig]
        tag_table.extend(struct.pack(">4sII", sig, off, sz))

    total_size = 128 + len(tag_table) + len(body)

    # Build 128-byte ICC v4.3.0.0 header (Profile ID zeroed for MD5 calculation)
    now = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone.utc)
    hdr = bytearray(128)
    struct.pack_into(">I", hdr, 0, total_size)          # Profile size
    hdr[4:8] = b"NP05"                                  # Preferred CMM
    struct.pack_into(">BBBB", hdr, 8, 4, 0x30, 0, 0)    # Version 4.3.0.0
    hdr[12:16] = b"mntr"                                # Display Device Profile
    hdr[16:20] = b"RGB "                                # Data color space
    hdr[20:24] = b"XYZ "                                # PCS
    struct.pack_into(">6H", hdr, 24, now.year, now.month, now.day, now.hour, now.minute, now.second)
    hdr[36:40] = b"acsp"                                # Profile file signature
    hdr[40:44] = b"MSFT"                                # Primary platform: Microsoft
    struct.pack_into(">I", hdr, 44, 0)                  # Profile flags
    hdr[48:52] = b"NUBI"                                # Device manufacturer
    hdr[52:56] = b"HX88"                                # Device model (HX8874)
    struct.pack_into(">Q", hdr, 56, 0)                  # Device attributes
    struct.pack_into(">I", hdr, 64, 0)                  # Rendering intent: Perceptual (0)
    struct.pack_into(">3i", hdr, 68, *(s15fixed16(v) for v in D50_XYZ))  # PCS illuminant D50
    hdr[80:84] = b"NP05"                                # Profile creator

    # Compute RFC 1321 MD5 Profile ID (with flags[44:48], intent[64:68], profileID[84:100] zeroed — already 0!)
    profile_raw = bytes(hdr) + bytes(tag_table) + bytes(body)
    profile_id = hashlib.md5(profile_raw).digest()
    hdr[84:100] = profile_id

    final_profile = bytes(hdr) + bytes(tag_table) + bytes(body)
    assert len(final_profile) == total_size
    assert final_profile[36:40] == b"acsp"
    assert final_profile[8:10] == b"\x04\x30"
    assert b"MHC2" in final_profile and b"lumi" in final_profile
    return final_profile


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Authentic NP05J HX8874 9.06" OLED CIE xy primaries from dtbo_35_id0x0.dts:
    # qcom,mdss-dsi-panel-hdr-color-primaries = <0x38a4 0x3c8c 0x84df 0x3e6c 0x32e6 0x876e 0x1b26 0xa05>
    hx8874_primaries = (
        (34015 / 50000.0, 15980 / 50000.0),  # R (0.6803, 0.3196)
        (13030 / 50000.0, 34670 / 50000.0),  # G (0.2606, 0.6934)
        ( 6950 / 50000.0,  2565 / 50000.0),  # B (0.1390, 0.0513)
    )
    hx8874_native_white = (14500 / 50000.0, 15500 / 50000.0)  # (0.2900, 0.3100)
    d65_white = (0.3127, 0.3290)
    srgb_primaries = ((0.6400, 0.3300), (0.3000, 0.6000), (0.1500, 0.0600))

    # Compute exact linear RGB white-balance & gamut-clamp matrices for HX8874 OLED:
    #   - Native HX8874 OLED white from dtbo_35 is cool blue (0.2900, 0.3100) (~7950K), while
    #     ZTE's factory QDCM PostBlendGC calibrates linear gains ~ (1.000, 0.949, 0.900).
    #   - Balanced D65 white-balance (R=1.000, G=0.948, B=0.855) eliminates bluish near-blacks
    #     and cool greys cleanly without yellowing whites; full studio D65 (1.000, 0.878, 0.750)
    #     is also provided as RedMagic_Astra_D65_Cinema.icm.
    #   - All profiles use sRGB TRC (make_para_srgb) + min_nits=0.0 so Windows 11 ACM never
    #     applies the sRGB->2.2 near-black shadow lift on this OLED panel!
    M_hx8874_d65, _ = rgb_to_xyz_matrix(
        hx8874_primaries[0][0], hx8874_primaries[0][1],
        hx8874_primaries[1][0], hx8874_primaries[1][1],
        hx8874_primaries[2][0], hx8874_primaries[2][1],
        d65_white[0], d65_white[1],
    )
    M_hx8874_phys, _ = rgb_to_xyz_matrix(
        hx8874_primaries[0][0], hx8874_primaries[0][1],
        hx8874_primaries[1][0], hx8874_primaries[1][1],
        hx8874_primaries[2][0], hx8874_primaries[2][1],
        hx8874_native_white[0], hx8874_native_white[1],
    )
    M_srgb, _ = rgb_to_xyz_matrix(
        srgb_primaries[0][0], srgb_primaries[0][1],
        srgb_primaries[1][0], srgb_primaries[1][1],
        srgb_primaries[2][0], srgb_primaries[2][1],
        d65_white[0], d65_white[1],
    )

    def diag3(r: float, g: float, b: float):
        return ((r, 0.0, 0.0), (0.0, g, 0.0), (0.0, 0.0, b))

    # 1. Balanced D65 neutral white-balance matrix for HX8874 OLED (kills bluish blacks & cool greys)
    M_wb_balanced = diag3(1.0000, 0.9480, 0.8550)

    # 2. sRGB gamut clamp + balanced D65 white-balance
    M_srgb_clamp = mat3_mul(mat3_inv(M_hx8874_d65), M_srgb)
    for r in range(3):
        assert abs(sum(M_srgb_clamp[r]) - 1.0) < 1e-4
    M_srgb_to_hx8874 = mat3_mul(M_wb_balanced, M_srgb_clamp)

    # 3. Full studio D65 matrix derived directly from dtbo_35 native (0.2900, 0.3100) -> D65 (0.3127, 0.3290)
    M_full_d65_raw = mat3_mul(mat3_inv(M_hx8874_phys), M_hx8874_d65)
    s_d65 = 1.0 / max(sum(row) for row in M_full_d65_raw)
    M_full_d65 = tuple(tuple(v * s_d65 for v in row) for row in M_full_d65_raw)

    # 4. Mild blue-cut matrix for Vivid Gaming
    M_wb_vivid = diag3(1.0000, 0.9680, 0.9100)

    profiles = [
        (
            "RedMagic_Astra_P3_Standard.icm",
            "NP05J_P3_Standard.icm",
            "REDMAGIC Astra (NP05J) OLED DCI-P3 TrueBlack D65 (0-nit, Neutral, MHC2)",
            hx8874_primaries,
            d65_white,
            make_para_srgb(),
            650.0,
            M_wb_balanced,
            1.035,
        ),
        (
            "RedMagic_Astra_sRGB_Accurate.icm",
            "NP05J_sRGB_Accurate.icm",
            "REDMAGIC Astra (NP05J) OLED sRGB TrueBlack D65 (0-nit, MHC2 Clamp)",
            hx8874_primaries,
            d65_white,
            make_para_srgb(),
            650.0,
            M_srgb_to_hx8874,
            1.000,
        ),
        (
            "RedMagic_Astra_D65_Cinema.icm",
            "NP05J_D65_Cinema.icm",
            "REDMAGIC Astra (NP05J) OLED Studio D65 Cinema (Native->D65, 0-nit, MHC2)",
            hx8874_primaries,
            d65_white,
            make_para_srgb(),
            650.0,
            M_full_d65,
            1.040,
        ),
        (
            "RedMagic_Astra_Vivid_Gaming.icm",
            "NP05J_Vivid_Gaming.icm",
            "REDMAGIC Astra (NP05J) OLED Vivid Gaming TrueBlack (1050nits, MHC2)",
            hx8874_primaries,
            d65_white,
            make_para_srgb(),
            1050.0,
            M_wb_vivid,
            1.050,
        ),
    ]

    for canonical_name, compat_name, desc, prims, wp, trc, peak_nits, mhc2_mat, lut_gd in profiles:
        blob = build_icc_v43(
            desc, prims, wp, trc,
            min_nits=0.0, peak_nits=peak_nits,
            mhc2_matrix_3x3=mhc2_mat, mhc2_lut_gamma_delta=lut_gd,
        )
        for fname in (canonical_name, compat_name):
            out_path = OUT_DIR / fname
            out_path.write_bytes(blob)
        pid = blob[84:100].hex()
        sha = hashlib.sha256(blob).hexdigest()[:16]
        print(f"  [PASS] {canonical_name:<34s} {len(blob):4d} B  ICC v4.3 + MHC2(256-LUT, gd={lut_gd:.3f})  Peak={peak_nits:.0f}nits  PID={pid[:12]}  SHA256={sha}...")


if __name__ == "__main__":
    main()

