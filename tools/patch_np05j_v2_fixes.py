#!/usr/bin/env python3
"""
patch_np05j_v2_fixes.py — Idempotent fail-closed v2.0.0 patch applicator for NP05J SM8750 staging.

Applies and cryptographically signs (CatalogVersion 2.0 + NP05J leaf cert):
  - 5 fail-closed ARM64 .sys binary patches:
      1. qcadsprpc8480.sys (0xA7B0 mov w8,#0) + qcadsprpc8480.inf ARPC\\RHM=0 + v10.5
      2. qcdxkm8480.sys (0x639458/0x6432DC/0x644234) + VFI 32.0.181.48 + qcdx8480/qcdxext_crd8480.inf .48
      3. qcRng8480.sys (0x2C58 tbz->0x2C68) + v20.2
      4. qcbcryptcipherkm8480.sys (0x35F64 add #0x3a lsl#12) + v20.2
      5. Qcfgbcl8480.sys (0x1B084 ldr +0x520) + v10.1
  - 7 INF + Catalog v2 fixes:
      6. qcSubsysThermalMgr8480.inf (WDF\\IdleInWorkingState=0, v10.1)
      7. qcbattminiclass8480.inf (WDF\\IdleInWorkingState=0, v10.2)
      8. qcbluetooth_swiftpair_ext8480.inf (SwiftPairEnabled=01, v30.1)
      9. ufnserialcomposite.inf (dedup AddService, AddReg order, remove !!INX_R!!, v10.3)
     10. qcwlancol8480.inf (remove stale '(default)' enum label, v40.17)
     11. QCListenSM8480.inf (add SUBSYS_NUBI8750 HWID, v10.3)
     12. Np05jAudioAmp.inf (sync v2.3.1.0, ExcludeFromSelect=*, remove tfa98xx.cnt collision)
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out" / "np05j_driver_staging"
GPU_BUILD = ROOT / "out" / "gpu_adreno830_build"
WIN_DRV = ROOT / "windows-drivers"
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


def run_cmd(cmd: list[str]) -> str:
    res = subprocess.run(cmd, check=True, text=True, capture_output=True)
    return res.stdout


def read_inf_raw(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw[:2] == b"\xff\xfe" or b"\x00" in raw[:128]:
        return raw.decode("utf-16"), "utf-16le-bom"
    return raw.decode("utf-8-sig"), "utf-8"


def write_inf_raw(path: Path, text: str, encoding_tag: str) -> None:
    norm = text.replace("\r\n", "\n")
    if encoding_tag == "utf-16le-bom":
        crlf = norm.replace("\n", "\r\n")
        path.write_bytes(b"\xff\xfe" + crlf.encode("utf-16-le"))
    else:
        path.write_bytes(norm.encode("utf-8"))


def bump_driver_ver(text: str, new_ver: str, date_str: str = "12/12/2026") -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    out = []
    found = False
    for line in lines:
        m = re.match(r"^(\s*DriverVer\s*=\s*)([^,\r\n]+,\s*)(\S+)(.*)$", line, re.IGNORECASE)
        if m:
            found = True
            out.append(f"{m.group(1)}{date_str},{new_ver}{m.group(4)}")
        else:
            out.append(line)
    assert found, f"DriverVer not found when trying to set {new_ver}"
    return "\n".join(out)


def extract_inf_hwids(text: str) -> list[str]:
    hwids = sorted(
        {
            h.lower()
            for h in re.findall(
                r"(?:ACPI|PCI|AUCD|GENI|QCOM|SWC|USB|USBFN|UMBUS|ROOT)\\[^\s,;\"'\]\r\n]+",
                text,
                re.IGNORECASE,
            )
        }
    )
    return hwids


def patch_and_sign_pe(
    pe_path: Path,
    patches: list[tuple[int, bytes | tuple[bytes, ...], bytes, str]],
    sign_desc: str,
    pre_checksum_hook=None,
) -> bool:
    """Fail-closed PE binary patcher + PE checksum fixer + NP05J Leaf re-signer."""
    orig_data = pe_path.read_bytes()
    for off, orig_spec, new_b, desc in patches:
        allowed_origs = orig_spec if isinstance(orig_spec, tuple) else (orig_spec,)
        cur = orig_data[off : off + len(new_b)]
        if cur != new_b and cur not in allowed_origs:
            raise RuntimeError(
                f"[{pe_path.name}] Fail-closed mismatch @ {off:#x} ({desc}): "
                f"got={cur.hex()} expected orig={[b.hex() for b in allowed_origs]} or new={new_b.hex()}"
            )

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        unsigned_p = td_p / f"{pe_path.stem}.unsigned{pe_path.suffix}"
        signed_p = td_p / f"{pe_path.stem}.signed{pe_path.suffix}"

        pe0 = pefile.PE(data=orig_data, fast_load=True)
        has_sig = (
            len(pe0.OPTIONAL_HEADER.DATA_DIRECTORY) > 4
            and pe0.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
        )
        pe0.close()

        if has_sig:
            run_cmd(["osslsigncode", "remove-signature", "-in", str(pe_path), "-out", str(unsigned_p)])
        else:
            unsigned_p.write_bytes(orig_data)

        buf = bytearray(unsigned_p.read_bytes())
        changed = False
        for off, orig_spec, new_b, desc in patches:
            allowed_origs = orig_spec if isinstance(orig_spec, tuple) else (orig_spec,)
            cur = bytes(buf[off : off + len(new_b)])
            if cur in allowed_origs:
                buf[off : off + len(new_b)] = new_b
                changed = True
                print(f"  [PATCH] {pe_path.name} @ {off:#08x}: {cur.hex()} -> {new_b.hex()} ({desc})")
            elif cur == new_b:
                print(f"  [KEEP ] {pe_path.name} @ {off:#08x}: already {new_b.hex()} ({desc})")
            else:
                raise RuntimeError(f"[{pe_path.name}] Post-strip mismatch @ {off:#x}: {cur.hex()}")

        if pre_checksum_hook is not None:
            hook_changed = pre_checksum_hook(buf)
            changed = changed or bool(hook_changed)

        pe = pefile.PE(data=bytes(buf), fast_load=False)
        cksum = pe.generate_checksum()
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)
        pe.close()
        unsigned_p.write_bytes(buf)

        pe_chk = pefile.PE(str(unsigned_p), fast_load=False)
        assert pe_chk.verify_checksum(), f"[{pe_path.name}] CheckSum verify failed!"
        pe_chk.close()

        run_cmd([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM), "-key", str(LEAF_KEY),
            "-h", "sha256", "-st", "1704067200",
            "-n", sign_desc,
            "-in", str(unsigned_p), "-out", str(signed_p),
        ])
        shutil.move(str(signed_p), str(pe_path))

    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(pe_path)])
    return changed


def rebuild_and_verify_cat(pkg_dir: Path, cat_filename: str, verify_pes: list[Path] | None = None) -> None:
    cat_path = pkg_dir / cat_filename
    inf_files = sorted(pkg_dir.glob("*.inf")) + sorted(pkg_dir.glob("*.INF"))
    assert len(inf_files) == 1, f"Expected 1 INF in {pkg_dir}, found {inf_files}"
    inf_p = inf_files[0]
    inf_text, _ = read_inf_raw(inf_p)
    hwids = extract_inf_hwids(inf_text)
    assert hwids, f"No HWIDs found in {inf_p}"

    entries: list[tuple[str, str, bool]] = []
    for f in sorted(pkg_dir.iterdir(), key=lambda x: x.name.lower()):
        if not f.is_file():
            continue
        suf = f.suffix.lower()
        if suf in (".cat", ".pdb"):
            continue
        entries.append((f.name, str(f), False))

    build_signed_cat_v2(
        entries,
        hwids,
        str(cat_path),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(CA_CRT),
    )
    assert flat_sha256(str(inf_p)) in cat_path.read_bytes(), f"{inf_p.name} digest missing in {cat_filename}!"

    if verify_pes is None:
        verify_pes = [pkg_dir / name for name, _, _ in entries if name.lower().endswith(".sys")]
    for pe_p in verify_pes:
        run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(pe_p)])
    print(f"  [CAT  ] {pkg_dir.name}/{cat_filename} ({len(entries)} files, {len(hwids)} HWIDs, verified)")


def main() -> None:
    print("=== NP05J SM8750 PatchBundle v2.0.0 Fail-Closed Staging Applicator ===")

    # ------------------------------------------------------------------
    # 1. qcadsprpc8480 (AS-001 + AS-002): 0xA7B0 mov w8,#0 + ARPC\RHM=0 + v10.5
    # ------------------------------------------------------------------
    print("\n[1/12] qcadsprpc8480 (AS-001 + AS-002)")
    rpc_dir = STG / "Stage4_SubsysPilAudioPower/qcadsprpc8480_WHQL"
    patch_and_sign_pe(
        rpc_dir / "qcadsprpc8480.sys",
        [(0xA7B0, bytes.fromhex("28008052"), bytes.fromhex("08008052"), "AS-001 disable hardcoded 0x84A00000 carving (mov w8, #0)")],
        "NP05J SM8750 EL1 qcadsprpc8480.sys v10.5",
    )
    rpc_inf_p = rpc_dir / "qcadsprpc8480.inf"
    txt, enc = read_inf_raw(rpc_inf_p)
    for key, old_hex in [
        ("RemoteHeapBaseAddress", "0x84D00000"),
        ("RemoteHeapSize", "0x600000"),
        ("DynamicLoadingBaseAddress", "0x84A00000"),
        ("DynamicLoadingSize", "0x300000"),
    ]:
        txt = re.sub(
            rf'(HKR,ARPC\\RHM,\s*"{key}",%REG_DWORD%,)(?:{re.escape(old_hex)}|0x0)\b',
            r"\g<1>0x0",
            txt,
            flags=re.IGNORECASE,
        )
    for key in ("RemoteHeapBaseAddress", "RemoteHeapSize", "DynamicLoadingBaseAddress", "DynamicLoadingSize"):
        assert re.search(rf'HKR,ARPC\\RHM,\s*"{key}",%REG_DWORD%,0x0\b', txt), f"Missing {key}=0x0 in qcadsprpc8480.inf"
    txt = bump_driver_ver(txt, "00685.13804.00010.00005")
    write_inf_raw(rpc_inf_p, txt, enc)
    rebuild_and_verify_cat(rpc_dir, "qcadsprpc8480.cat")

    # ------------------------------------------------------------------
    # 2. qcdx8480 + qcdxext_crd8480 v32.0.181.53 (5 safe KMD fixes + 9 [P8c] + symmetric [P8d] + [P8e] + commit-first [P8f] Modern Standby Dual-DSI OLED live-desktop wake fixes + ma_107 DCVS, NO [P9])
    # ------------------------------------------------------------------
    print("\n[2/12] qcdx8480 + qcdxext_crd8480 v32.0.181.53")
    qcdx_dir = STG / "Stage5_GpuAdreno830Full/qcdx8480"
    crd_dir = STG / "Stage5_GpuAdreno830Full/qcdxext_crd8480"

    def kmd_pre_checksum_hook(buf: bytearray) -> bool:
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        assert pe.FILE_HEADER.NumberOfSections == 12, f"DVRT broken: {pe.FILE_HEADER.NumberOfSections} sections"
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        assert lc.DynamicValueRelocTableSection == 12 and lc.DynamicValueRelocTableOffset == 0x30B0, (
            f"DVRT sec/off changed: ({lc.DynamicValueRelocTableSection}, {lc.DynamicValueRelocTableOffset:#x})"
        )
        # Keep 0x785110..0x785114 stock (NO [P9] black-screen patch)
        assert struct.unpack_from("<II", buf, pe.get_offset_from_rva(0x785110)) == (0x927CED28, 0xF9000288), (
            "qcdxkm8480.sys 0x785110..0x785114 must stay stock!"
        )
        pe.close()
        vfi_off = bytes(buf).find(struct.pack("<I", 0xFEEF04BD))
        assert vfi_off == 0x803A88, f"Unexpected VS_FIXEDFILEINFO offset: {vfi_off:#x}"
        fms, fls, pms, pls = struct.unpack_from("<IIII", buf, vfi_off + 8)
        assert fms == 0x00200000 and fls in (0x00B5002F, 0x00B50030, 0x00B50031, 0x00B50032, 0x00B50033, 0x00B50034, 0x00B50035), f"Unexpected FileVer: {fms:#x}:{fls:#x}"
        changed_vfi = fls != 0x00B50035 or pls != 0x00B50035
        struct.pack_into("<I", buf, vfi_off + 8 + 4, 0x00B50035)   # dwFileVersionLS = .181.53
        struct.pack_into("<I", buf, vfi_off + 8 + 12, 0x00B50035)  # dwProductVersionLS = .181.53
        return changed_vfi

    p8d_cave_v52 = bytes.fromhex(
        "5f070071"  # 0x1402c7ea0: cmp  w26, #1
        "e1010054"  # 0x1402c7ea4: b.ne #0x1402c7ee0
        "c86a75b8"  # 0x1402c7ea8: ldr  w8, [x22, x21]
        "a8010034"  # 0x1402c7eac: cbz  w8, #0x1402c7ee0
        "481800b0"  # 0x1402c7eb0: adrp x8, #0x1405d0000
        "087d45f9"  # 0x1402c7eb4: ldr  x8, [x8, #0xaf8]
        "480100b4"  # 0x1402c7eb8: cbz  x8, #0x1402c7ee0
        "090540f9"  # 0x1402c7ebc: ldr  x9, [x8, #8]
        "090100b4"  # 0x1402c7ec0: cbz  x9, #0x1402c7ee0
        "090d40f9"  # 0x1402c7ec4: ldr  x9, [x8, #0x18]
        "c90000b4"  # 0x1402c7ec8: cbz  x9, #0x1402c7ee0
        "e103192a"  # 0x1402c7ecc: mov  w1, w25
        "e0031a2a"  # 0x1402c7ed0: mov  w0, w26
        "c18ff997"  # 0x1402c7ed4: bl   #0x14012bdd8
        "7c90f917"  # 0x1402c7ed8: b    #0x14012c0c8 (v52 asymmetric: called 0x14012e780 + KeClearEvent on wake!)
        "1f2003d5"  # 0x1402c7edc: nop
        "59000034"  # 0x1402c7ee0: cbz  w25, #0x1402c7ee8
        "6290f917"  # 0x1402c7ee4: b    #0x14012c06c
        "3d90f917"  # 0x1402c7ee8: b    #0x14012bfdc
    )

    p8d_cave_bytes = bytes.fromhex(
        "5f070071"  # 0x1402c7ea0: cmp  w26, #1              (Primary OLED?)
        "e1010054"  # 0x1402c7ea4: b.ne #0x1402c7ee0         (External DP -> stock)
        "c86a75b8"  # 0x1402c7ea8: ldr  w8, [x22, x21]       (bModeSet)
        "a8010034"  # 0x1402c7eac: cbz  w8, #0x1402c7ee0     (Cold boot -> stock)
        "481800b0"  # 0x1402c7eb0: adrp x8, #0x1405d0000     (DSI handle table)
        "087d45f9"  # 0x1402c7eb4: ldr  x8, [x8, #0xaf8]     (disp 1 DSI ctx)
        "480100b4"  # 0x1402c7eb8: cbz  x8, #0x1402c7ee0
        "090540f9"  # 0x1402c7ebc: ldr  x9, [x8, #8]         (DSI controller handle)
        "090100b4"  # 0x1402c7ec0: cbz  x9, #0x1402c7ee0
        "090d40f9"  # 0x1402c7ec4: ldr  x9, [x8, #0x18]      (DSI PHY/panel handle)
        "c90000b4"  # 0x1402c7ec8: cbz  x9, #0x1402c7ee0
        "e103192a"  # 0x1402c7ecc: mov  w1, w25
        "e0031a2a"  # 0x1402c7ed0: mov  w0, w26
        "c18ff997"  # 0x1402c7ed4: bl   #0x14012bdd8         (ds_panelSetPower -> HX8874 DCS 0x28 / 0x29+0x51)
        "8690f917"  # 0x1402c7ed8: b    #0x14012c0f0         (100% symmetric: store bPowerState=w25, skip CTL wipe & KeClearEvent!)
        "1f2003d5"  # 0x1402c7edc: nop
        "59000034"  # 0x1402c7ee0: cbz  w25, #0x1402c7ee8    (stock fallback)
        "6290f917"  # 0x1402c7ee4: b    #0x14012c06c         (original cbnz target)
        "3d90f917"  # 0x1402c7ee8: b    #0x14012bfdc         (original fallthrough)
    )

    p8e_cave_bytes = bytes.fromhex(
        "1f070071"  # 0x1402c8c80: cmp  w24, #1              (Primary OLED?)
        "40000054"  # 0x1402c8c84: b.eq #0x1402c8c8c         (Yes -> symmetric wake power-on)
        "1467f617"  # 0x1402c8c88: b    #0x1400628d8         (External DP -> epilogue; +-128MiB B!)
        "030080d2"  # 0x1402c8c8c: mov  x3, #0
        "02008052"  # 0x1402c8c90: mov  w2, #0
        "21008052"  # 0x1402c8c94: mov  w1, #1               (Power ON)
        "e003182a"  # 0x1402c8c98: mov  w0, w24              (disp = 1)
        "9d8cf997"  # 0x1402c8c9c: bl   #0x14012bf10         (ds_displayChangePowerState(1,1,0,0) -> idempotent -> [P8d2] -> DCS 0x29+0x51!)
        "0e67f617"  # 0x1402c8ca0: b    #0x1400628d8         (QDI_DriverFStateChangeNotify epilogue)
    )

    p8f_cave_bytes = bytes.fromhex(
        "48008836"  # 0x1402c8cb0: tbz  w8, #0x11, #0x1402c8cb8 (DS_DISPLAY_DIRTYBIT_POWER clear?)
        "1a86f917"  # 0x1402c8cb4: b    #0x14012a51c            (dirty power set -> stock path)
        "690a40b9"  # 0x1402c8cb8: ldr  w9, [x19, #8]           (dispId)
        "3f050071"  # 0x1402c8cbc: cmp  w9, #1                  (Primary OLED?)
        "41010054"  # 0x1402c8cc0: b.ne #0x1402c8ce8            (External DP -> skip)
        "aa0e40b9"  # 0x1402c8cc4: ldr  w10, [x21, #0xc]        (bModeSet)
        "0a010034"  # 0x1402c8cc8: cbz  w10, #0x1402c8ce8       (Cold boot -> skip)
        "aab67ab9"  # 0x1402c8ccc: ldr  w10, [x21, #0x3ab4]     (bPowerState)
        "ca000035"  # 0x1402c8cd0: cbnz w10, #0x1402c8ce8       (Already ON -> skip, zero dup DCS!)
        "030080d2"  # 0x1402c8cd4: mov  x3, #0
        "02008052"  # 0x1402c8cd8: mov  w2, #0
        "21008052"  # 0x1402c8cdc: mov  w1, #1
        "20008052"  # 0x1402c8ce0: mov  w0, #1
        "8b8cf997"  # 0x1402c8ce4: bl   #0x14012bf10            (ds_displayChangePowerState(1,1,0,0) -> DCS 0x29+0x51 + bPowerState=1)
        "4d86f917"  # 0x1402c8ce8: b    #0x14012a61c            (resume ds_commitDisplayLevel)
    )

    patch_and_sign_pe(
        qcdx_dir / "qcdxkm8480.sys",
        [
            # Base v32.0.181.49 fixes (5 sites)
            (0x632F30, bytes.fromhex("585aff97"), bytes.fromhex("00008052"), "RVA 0x783330 skip GfxLibLoadSecureUcode on Slumber wake (mov w0,#0)"),
            (0x632F48, bytes.fromhex("05488052"), bytes.fromhex("0a000014"), "RVA 0x783348 skip GfxLibLoadSecureUcode error log spam (b #0x140783370)"),
            (0x639458, bytes.fromhex("f300f837"), bytes.fromhex("1f2003d5"), "RVA 0x789858 disablePreemptionTelemetry nop"),
            (0x6432DC, bytes.fromhex("04000014"), bytes.fromhex("06000014"), "RVA 0x7936DC CLX missing skip Code 43 b #0x1407936f4"),
            (0x644234, bytes.fromhex("f50b0232"), bytes.fromhex("15008052"), "RVA 0x794634 PCLX missing LMT mov w21,#0"),
            # [P8c1] DSIDriver_PowerStateNotification: skip DSI controller/PHY teardown on power-off
            (0x1B5074, bytes.fromhex("5f040071"), bytes.fromhex("00008052"), "[P8c1] RVA 0x1B6A74 DSIDriver_PowerStateNotification mov w0,#0"),
            (0x1B5078, bytes.fromhex("c1090054"), bytes.fromhex("4e000014"), "[P8c1] RVA 0x1B6A78 DSIDriver_PowerStateNotification b #0x1401b6bb0"),
            # [P8c2] DSIDriver_ULPS: return MDP_STATUS_OK without ULPS entry/exit
            (0x1B51D0, bytes.fromhex("7f2303d5"), bytes.fromhex("00008052"), "[P8c2] RVA 0x1B6BD0 DSIDriver_ULPS mov w0,#0"),
            (0x1B51D4, bytes.fromhex("fd7bbca9"), bytes.fromhex("c0035fd6"), "[P8c2] RVA 0x1B6BD4 DSIDriver_ULPS ret"),
            # [P8c3] QDI_DriverFStateChangeNotify (Primary Display): keep MDSS GDSC/clocks/DSI alive across F3/F1 while preserving DCS 0x28/0x29 & DISP_PAL_PowerStateNotify
            (0x060C24, bytes.fromhex("e003182a"), bytes.fromhex("ad000014"), "[P8c3] RVA 0x062624 Branch A OFF b #0x1400628d8 after DCS 0x28"),
            (0x060CAC, bytes.fromhex("20008052"), bytes.fromhex("0d000014"), "[P8c3] RVA 0x0626AC Branch A WAKE b #0x1400626e0 (keep DISP_PAL_PowerStateNotify)"),
            (0x060D20, bytes.fromhex("20008052"), bytes.fromhex("0e000014"), "[P8c3] RVA 0x062720 Branch B WAKE b #0x140062758 (keep DISP_PAL_PowerStateNotify)"),
            (0x060D84, bytes.fromhex("c81a3bb9"), bytes.fromhex("1f2003d5"), "[P8c3] RVA 0x062784 Branch B OFF nop [x22+0x3b18]|=4"),
            (0x060DA4, bytes.fromhex("e003182a"), bytes.fromhex("4d000014"), "[P8c3] RVA 0x0627A4 Branch B OFF b #0x1400628d8 after DCS 0x28"),
            # [P8d] ds_displayChangePowerState + HX8874 DCS cave: 100% symmetric DCS-only sleep/wake (preserves CTL_0/INTF/bModeSet & skips 0x14012e780/KeClearEvent)
            (0x12A5D8, bytes.fromhex("b9040035"), bytes.fromhex("b26f0614"), "[P8d1] RVA 0x12BFD8 ds_displayChangePowerState hook b #0x1402c7ea0"),
            (0x2C64A0, (bytes(len(p8d_cave_bytes)), p8d_cave_v52), p8d_cave_bytes, "[P8d2] RVA 0x2C7EA0..0x2C7EEC Symmetric Primary OLED DCS-only power transition cave (76B)"),
            (0x2C65A8, bytes.fromhex("5e4afb17"), bytes.fromhex("6d4afb17"), "[P8d3] RVA 0x2C7FA8 HX8874 DCS 0x28 cave clean return b #0x14019a95c"),
            # [P8e] Symmetric F3->F0 WAKE hook in QDI_DriverFStateChangeNotify -> ds_displayChangePowerState(1, 1, 0, 0) -> sends DCS 0x29 + DCS 0x51
            (0x060CF8, bytes.fromhex("78000014"), bytes.fromhex("62990914"), "[P8e1] RVA 0x0626F8 Branch A WAKE hook b #0x1402c8c80"),
            (0x060D64, bytes.fromhex("5d000014"), bytes.fromhex("47990914"), "[P8e2] RVA 0x062764 Branch B WAKE hook b #0x1402c8c80"),
            (0x2C7280, bytes(len(p8e_cave_bytes)), p8e_cave_bytes, "[P8e3] RVA 0x2C8C80..0x2C8CA4 fothk symmetric Primary OLED wake cave (36B)"),
            # [P8f] Commit-first / missed-FState wake guard in ds_commitDisplayLevel -> auto-wakes OLED if bModeSet==1 && bPowerState==0
            (0x128B18, bytes.fromhex("28088836"), bytes.fromhex("e6790614"), "[P8f1] RVA 0x12A518 ds_commitDisplayLevel hook b #0x1402c8cb0"),
            (0x2C72B0, bytes(len(p8f_cave_bytes)), p8f_cave_bytes, "[P8f2] RVA 0x2C8CB0..0x2C8CEC fothk commit-first Primary OLED wake guard cave (60B)"),
        ],
        "NP05J SM8750 EL1 qcdxkm8480.sys v32.0.181.53",
        pre_checksum_hook=kmd_pre_checksum_hook,
    )
    # Sync ma_107.bin REGR\GRAPHICS\DCVS defaults (342 MHz P6 / 3000 MB/s / 1.0 Hz DecreaseFilterBw)
    ma107_p = qcdx_dir / "qcdxkmbase8480_ma_107.bin"
    if ma107_p.is_file():
        mbuf = bytearray(ma107_p.read_bytes())
        mchanged = False
        for key, valid_olds, new_val in [
            (b"DecreaseFilterBw\x00", (6553, 65536), 65536),
            (b"GpuResetValue\x00", (900000000, 660000000, 220000000, 342000000), 342000000),
            (b"BusResetValue\x00", (10944, 10000, 3000), 3000),
        ]:
            koff = mbuf.find(key)
            assert koff != -1, f"Missing {key!r} in {ma107_p}"
            vhdr = koff + len(key)
            atype, alen = struct.unpack_from("<HH", mbuf, vhdr)
            assert atype == 0 and alen == 8, f"Unexpected type/len for {key!r}: {(atype, alen)}"
            cur = struct.unpack_from("<Q", mbuf, vhdr + 4)[0]
            assert cur in valid_olds, f"Unexpected {key!r} in ma_107.bin: {cur}"
            if cur != new_val:
                struct.pack_into("<Q", mbuf, vhdr + 4, new_val)
                mchanged = True
        if mchanged:
            ma107_p.write_bytes(bytes(mbuf))
            print("  [OK] Updated qcdxkmbase8480_ma_107.bin DCVS (GpuReset=342MHz, BusReset=3000MB/s, DecreaseFilterBw=65536)")
        else:
            print("  [OK] qcdxkmbase8480_ma_107.bin DCVS already at 342MHz / 3000MB/s / 65536")

    for ext_dir, inf_name, cat_name, pe_chk in [
        (qcdx_dir, "qcdx8480.inf", "qcdx8480.cat", [qcdx_dir / "qcdxkm8480.sys", qcdx_dir / "qcdx12arm64xum.dll", qcdx_dir / "qcdx11arm64xum.dll"]),
        (crd_dir, "qcdxext_crd8480.inf", "qcdxext_crd8480.cat", []),
    ]:
        inf_p = ext_dir / inf_name
        txt, enc = read_inf_raw(inf_p)
        txt = bump_driver_ver(txt, "32.0.181.53", date_str="12/15/2026")
        assert "32.0.181.53" in txt
        write_inf_raw(inf_p, txt, enc)
        rebuild_and_verify_cat(ext_dir, cat_name, verify_pes=pe_chk)

    # Sync back to out/gpu_adreno830_build mirrors if present
    if (GPU_BUILD / "qcdx8480").is_dir():
        for fn in ("qcdxkm8480.sys", "qcdxkmbase8480_ma_107.bin", "qcdx8480.inf", "qcdx8480.cat"):
            if (qcdx_dir / fn).is_file():
                shutil.copy2(qcdx_dir / fn, GPU_BUILD / "qcdx8480" / fn)
    if (GPU_BUILD / "qcdxext_crd8480").is_dir():
        for fn in ("qcdxext_crd8480.inf", "qcdxext_crd8480.cat"):
            shutil.copy2(crd_dir / fn, GPU_BUILD / "qcdxext_crd8480" / fn)

    # ------------------------------------------------------------------
    # 3. qcRng8480: bound DATA_AVAIL==0 poll retries (0x2C58)
    # ------------------------------------------------------------------
    print("\n[3/12] qcRng8480 v20.2")
    rng_dir = STG / "Stage2_CoreBusGpioUsbCThermal/qcRng8480"
    patch_and_sign_pe(
        rng_dir / "qcRng8480.sys",
        [(0x2C58, bytes.fromhex("28040036"), bytes.fromhex("88000036"), "RVA 0x3858 bounded DATA_AVAIL poll tbz w8,#0,#0x140003868")],
        "NP05J SM8750 EL1 qcRng8480.sys v20.2",
    )
    txt, enc = read_inf_raw(rng_dir / "qcRng8480.inf")
    write_inf_raw(rng_dir / "qcRng8480.inf", bump_driver_ver(txt, "00685.13804.00020.00002"), enc)
    rebuild_and_verify_cat(rng_dir, "qcRng8480.cat")

    # ------------------------------------------------------------------
    # 4. qcbcryptcipherkm8480: MmUnmapIoSpace offset fix (0x35F64)
    # ------------------------------------------------------------------
    print("\n[4/12] qcbcryptcipherkm8480 v20.2")
    cry_dir = STG / "Stage2_CoreBusGpioUsbCThermal/qcbcryptcipherkm8480"
    patch_and_sign_pe(
        cry_dir / "qcbcryptcipherkm8480.sys",
        [(0x35F64, bytes.fromhex("00a14391"), bytes.fromhex("00e94091"), "RVA 0x39b64 add x0, x8, #0x3a, lsl #12")],
        "NP05J SM8750 EL1 qcbcryptcipherkm8480.sys v20.2",
    )
    txt, enc = read_inf_raw(cry_dir / "qcbcryptcipherkm8480.inf")
    write_inf_raw(cry_dir / "qcbcryptcipherkm8480.inf", bump_driver_ver(txt, "00685.13804.00020.00002"), enc)
    rebuild_and_verify_cat(cry_dir, "qcBCryptCipherKM8480.cat")

    # ------------------------------------------------------------------
    # 5. Qcfgbcl8480 (PERF-01): WdfIoQueuePurgeSynchronously (+0x520)
    # ------------------------------------------------------------------
    print("\n[5/12] Qcfgbcl8480 v10.1 (PERF-01)")
    fgb_dir = STG / "Stage4_SubsysPilAudioPower/qcfgbcl8480_WHQL"
    patch_and_sign_pe(
        fgb_dir / "Qcfgbcl8480.sys",
        [(0x1B084, bytes.fromhex("087142f9"), bytes.fromhex("089142f9"), "RVA 0x1d084 WdfIoQueuePurgeSynchronously +0x520")],
        "NP05J SM8750 EL1 Qcfgbcl8480.sys v10.1",
    )
    txt, enc = read_inf_raw(fgb_dir / "qcfgbcl8480.inf")
    write_inf_raw(fgb_dir / "qcfgbcl8480.inf", bump_driver_ver(txt, "00685.13804.00010.00001"), enc)
    rebuild_and_verify_cat(fgb_dir, "qcfgbcl8480.cat")

    # ------------------------------------------------------------------
    # 6. qcSubsysThermalMgr8480 (PERF-04): WDF IdleInWorkingState=0 + v10.1
    # ------------------------------------------------------------------
    print("\n[6/12] qcSubsysThermalMgr8480 v10.1 (PERF-04)")
    tm_dir = STG / "Stage2_CoreBusGpioUsbCThermal/qcSubsysThermalMgr8480_WHQL"
    tm_inf = tm_dir / "qcSubsysThermalMgr8480.inf"
    txt, enc = read_inf_raw(tm_inf)
    if 'HKR,"WDF","IdleInWorkingState",%REG_DWORD%,0' not in txt:
        anchor = 'HKR,,Security,,"D:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;S-1-5-84-0-0-0-0-0)"'
        assert anchor in txt, f"Missing anchor in {tm_inf}"
        txt = txt.replace(anchor, anchor + '\nHKR,"WDF","IdleInWorkingState",%REG_DWORD%,0', 1)
    txt = bump_driver_ver(txt, "00685.13804.00010.00001")
    write_inf_raw(tm_inf, txt, enc)
    rebuild_and_verify_cat(tm_dir, "qcsubsysthermalmgr8480.cat")

    # ------------------------------------------------------------------
    # 7. qcbattminiclass8480 (PERF-05): WDF IdleInWorkingState=0 + v10.2
    # ------------------------------------------------------------------
    print("\n[7/12] qcbattminiclass8480 v10.2 (PERF-05)")
    bm_dir = STG / "Stage4_SubsysPilAudioPower/qcbattminiclass8480"
    bm_inf = bm_dir / "qcbattminiclass8480.inf"
    txt, enc = read_inf_raw(bm_inf)
    if 'HKR,"WDF","IdleInWorkingState",0x00010001,0' not in txt:
        anchor = 'HKR,,Security,,"D:P(A;;GA;;;AU)"  ; Allow generic-all users and appcontainers'
        assert anchor in txt, f"Missing anchor in {bm_inf}"
        txt = txt.replace(anchor, anchor + '\nHKR,"WDF","IdleInWorkingState",0x00010001,0', 1)
    txt = bump_driver_ver(txt, "685.13804.10.2")
    write_inf_raw(bm_inf, txt, enc)
    rebuild_and_verify_cat(bm_dir, "qcbattminiclass8480.cat")

    # ------------------------------------------------------------------
    # 8. qcbluetooth_swiftpair_ext8480 (CONN-INF-001): SwiftPairEnabled=01
    # ------------------------------------------------------------------
    print("\n[8/12] qcbluetooth_swiftpair_ext8480 v30.1 (CONN-INF-001)")
    sp_dir = STG / "Stage3_WlanBtPcie/qcbluetooth_swiftpair_ext8480_WHQL"
    sp_inf = sp_dir / "qcbluetooth_swiftpair_ext8480.inf"
    txt, enc = read_inf_raw(sp_inf)
    txt = re.sub(r"(HKR,,SwiftPairEnabled,0x00010001,\s*)00\b", r"\g<1>01", txt)
    assert re.search(r"HKR,,SwiftPairEnabled,0x00010001,\s*01\b", txt), "SwiftPairEnabled=01 missing"
    txt = bump_driver_ver(txt, "00685.13804.00030.00001")
    write_inf_raw(sp_inf, txt, enc)
    rebuild_and_verify_cat(sp_dir, "qcbluetooth_swiftpair_ext8480.cat", verify_pes=[])

    # ------------------------------------------------------------------
    # 9. ufnserialcomposite (CONN-INF-002)
    # ------------------------------------------------------------------
    print("\n[9/12] ufnserialcomposite v10.3 (CONN-INF-002)")
    ufn_dir = STG / "Stage2_CoreBusGpioUsbCThermal/ufnserialcomposite_WHQL"
    ufn_inf = ufn_dir / "ufnserialcomposite.inf"
    txt, enc = read_inf_raw(ufn_inf)
    dup_block = (
        "[UfnBus_Child_04_QDSS.Services]\n"
        "AddService = ufnserialclass, 0x00000002, ufnserialclass_Service_Inst\n"
        "AddService = ufnserialclass, 0x00000002, ufnserialclass_Service_Inst"
    )
    norm_txt = txt.replace("\r\n", "\n")
    norm_txt = norm_txt.replace(
        dup_block,
        "[UfnBus_Child_04_QDSS.Services]\nAddService = ufnserialclass, 0x00000002, ufnserialclass_Service_Inst",
    )
    bad_addreg = (
        "AddReg         = ufnserialclass_Service_Inst.AddReg\n\n"
        "HKR,Parameters,VerboseOn,%REG_DWORD%,1    ; WPP IFR verbose flag\n\n"
        "[ufnserialclass_Service_Inst.AddReg]"
    )
    fixed_addreg = (
        "AddReg         = ufnserialclass_Service_Inst.AddReg\n\n"
        "[ufnserialclass_Service_Inst.AddReg]\n"
        "HKR,Parameters,VerboseOn,%REG_DWORD%,1    ; WPP IFR verbose flag"
    )
    norm_txt = norm_txt.replace(bad_addreg, fixed_addreg)
    norm_txt = norm_txt.replace("!!INX_R!! ", "")
    assert "!!INX_R!!" not in norm_txt
    assert fixed_addreg in norm_txt
    norm_txt = bump_driver_ver(norm_txt, "00685.13804.00010.00003")
    write_inf_raw(ufn_inf, norm_txt, enc)
    rebuild_and_verify_cat(ufn_dir, "QCComposite.cat")

    # ------------------------------------------------------------------
    # 10. qcwlancol8480 (CONN-INF-003): remove stale (default) label
    # ------------------------------------------------------------------
    print("\n[10/12] qcwlancol8480 v40.17 (CONN-INF-003)")
    wl_dir = STG / "Stage3_WlanBtPcie/qcwlancol8480_Enable_WHQL"
    wl_inf = wl_dir / "qcwlancol8480.inf"
    txt, enc = read_inf_raw(wl_inf)
    txt = txt.replace('"13 - 11a/b/g/n/ac/ax (default)"', '"13 - 11a/b/g/n/ac/ax"')
    assert '"13 - 11a/b/g/n/ac/ax (default)"' not in txt and '"13 - 11a/b/g/n/ac/ax"' in txt
    txt = bump_driver_ver(txt, "00685.13804.00040.00017")
    write_inf_raw(wl_inf, txt, enc)
    rebuild_and_verify_cat(wl_dir, "qcwlancol8480.cat")

    # ------------------------------------------------------------------
    # 11. QCListenSM8480 (AS-003): add SUBSYS_NUBI8750
    # ------------------------------------------------------------------
    print("\n[11/12] QCListenSM8480 v10.3 (AS-003)")
    lsm_dir = STG / "Stage4_SubsysPilAudioPower/QCListenSM8480_4500_WHQL"
    lsm_inf = lsm_dir / "QCListenSM8480.inf"
    txt, enc = read_inf_raw(lsm_inf)
    nubi_line = "%QCLSM% = QCListenSoundModel, AUCD\\VEN_QCOM&DEV_0FCD&SUBSYS_NUBI8750"
    if nubi_line not in txt:
        anchor = "%QCLSM% = QCListenSoundModel, AUCD\\VEN_QCOM&DEV_0FCD&SUBSYS_CRD08480"
        assert anchor in txt, f"Missing anchor in {lsm_inf}"
        txt = txt.replace(anchor, nubi_line + "\n" + anchor, 1)
    assert nubi_line in txt
    txt = bump_driver_ver(txt, "00685.13804.00010.00003")
    write_inf_raw(lsm_inf, txt, enc)
    rebuild_and_verify_cat(lsm_dir, "qclistensm8480.cat", verify_pes=[])

    # ------------------------------------------------------------------
    # 12. Np05jAudioAmp (AS-004): sync latest v2.4.0.0 + delete tfa98xx.cnt collision
    # ------------------------------------------------------------------
    print("\n[12/12] Np05jAudioAmp (AS-004)")
    amp_stg = STG / "Stage4_SubsysPilAudioPower/Np05jAudioAmp"
    amp_src_inf = WIN_DRV / "Np05jAudioAmp/Np05jAudioAmp.inf"
    amp_src_sys = WIN_DRV / "Np05jAudioAmp/Np05jAudioAmp.sys"
    shutil.copy2(amp_src_inf, amp_stg / "Np05jAudioAmp.inf")
    if amp_src_sys.is_file():
        shutil.copy2(amp_src_sys, amp_stg / "Np05jAudioAmp.sys")
    tfa_cnt = amp_stg / "tfa98xx.cnt"
    if tfa_cnt.exists():
        tfa_cnt.unlink()
        print(f"  [DEL  ] Removed {tfa_cnt} (prevents DestinationDirs=12 collision with Np05jRgbLed)")
    amp_txt = (amp_stg / "Np05jAudioAmp.inf").read_text(encoding="utf-8")
    assert ("2.4.0.0" in amp_txt or "2.3.1.0" in amp_txt)
    assert "Firmware_Dir" not in amp_txt and "tfa98xx.cnt       =" not in amp_txt
    rebuild_and_verify_cat(amp_stg, "Np05jAudioAmp.cat")

    print("\n[PASS Step 6] All 5 binary .sys patches + 7 INF fixes + 13 Catalog v2 packages verified!")


if __name__ == "__main__":
    main()
