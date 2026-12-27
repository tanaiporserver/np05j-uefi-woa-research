#!/usr/bin/env python3
"""
Extract all UEFI Firmware File System (FFS) modules (.efi/.te) and RawFiles
(uefiplat.cfg, Panel_*.xml, SecParti.cfg, etc.) from a Qualcomm SM8750 uefi.img
(ELF wrapping a Firmware Volume with nested LZMA GUID-defined FV).

Produces:
  - <out>/raw_fv/         : decompressed firmware volumes
  - <out>/extracted_all/  : every FFS file with metadata JSON (guid, type, ui_name, path)
  - <out>/np05j_manifest.json : full inventory of NP05J XBL UEFI modules & RawFiles
"""

import argparse
import hashlib
import json
import lzma
import struct
import sys
import uuid
from pathlib import Path

EFI_FVH_SIGNATURE = b"_FVH"
LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
ZLIB_GUID = uuid.UUID("ce3233f5-2cd6-4d87-9152-4a238bb6d1c4")

# FFS File Types
FFS_TYPES = {
    0x01: "RAW",
    0x02: "FREEFORM",
    0x03: "SECURITY_CORE",
    0x04: "PEI_CORE",
    0x05: "DXE_CORE",
    0x06: "PEIM",
    0x07: "DRIVER",
    0x08: "COMBINED_PEIM_DRIVER",
    0x09: "APPLICATION",
    0x0A: "MM",
    0x0B: "FIRMWARE_VOLUME_IMAGE",
    0x0C: "COMBINED_MM_DXE",
    0x0D: "MM_CORE",
    0xF0: "FFS_PAD",
}

# Section Types
SEC_COMPRESSION = 0x01
SEC_GUID_DEFINED = 0x02
SEC_PE32 = 0x10
SEC_PIC = 0x11
SEC_TE = 0x12
SEC_DXE_DEPEX = 0x13
SEC_VERSION = 0x14
SEC_USER_INTERFACE = 0x15
SEC_FV_IMAGE = 0x17
SEC_FREEFORM_SUBTYPE_GUID = 0x18
SEC_RAW = 0x19
SEC_PEI_DEPEX = 0x1B


def read_guid(buf: bytes, off: int) -> uuid.UUID:
    return uuid.UUID(bytes_le=buf[off : off + 16])


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def parse_sections(buf: bytes, base_off: int, end_off: int, rec: dict, nested_fvs: list):
    pos = base_off
    while pos + 4 <= end_off:
        pos = align_up(pos, 4)
        if pos + 4 > end_off:
            break
        size24 = buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)
        sec_type = buf[pos + 3]
        if size24 == 0xFFFFFF:
            if pos + 8 > end_off:
                break
            sec_size = struct.unpack_from("<I", buf, pos + 4)[0]
            hdr_len = 8
        else:
            sec_size = size24
            hdr_len = 4
        if sec_size < hdr_len or pos + sec_size > end_off:
            break

        payload = buf[pos + hdr_len : pos + sec_size]

        if sec_type == SEC_USER_INTERFACE:
            ui = payload.decode("utf-16-le", errors="replace").rstrip("\x00")
            rec["ui_name"] = ui
        elif sec_type == SEC_PE32:
            rec["pe32"] = payload
        elif sec_type == SEC_TE:
            rec["te"] = payload
        elif sec_type == SEC_DXE_DEPEX:
            rec["dxe_depex"] = payload
        elif sec_type == SEC_PEI_DEPEX:
            rec["pei_depex"] = payload
        elif sec_type == SEC_RAW:
            rec["raw"] = payload
        elif sec_type == SEC_FV_IMAGE:
            nested_fvs.append(payload)
        elif sec_type == SEC_GUID_DEFINED and len(payload) >= 20:
            sec_guid = read_guid(payload, 0)
            data_off, attrs = struct.unpack_from("<HH", payload, 16)
            # data_off is relative to start of section header
            inner_start = data_off - hdr_len
            inner = payload[inner_start:]
            if sec_guid == LZMA_GUID:
                try:
                    decomp = lzma.decompress(inner)
                    parse_sections(decomp, 0, len(decomp), rec, nested_fvs)
                except Exception as e:
                    rec.setdefault("errors", []).append(f"LZMA decompress error: {e}")

        pos += sec_size


def parse_fv(fv_bytes: bytes, depth: int, results: list, fv_index: list):
    sig_off = fv_bytes.find(EFI_FVH_SIGNATURE)
    if sig_off < 0x28:
        return
    fv_start = sig_off - 0x28
    fv_len = struct.unpack_from("<Q", fv_bytes, fv_start + 0x20)[0]
    hdr_len = struct.unpack_from("<H", fv_bytes, fv_start + 0x30)[0]
    ext_hdr_off = struct.unpack_from("<H", fv_bytes, fv_start + 0x34)[0]

    fv_end = min(len(fv_bytes), fv_start + fv_len)
    if ext_hdr_off:
        ext_size = struct.unpack_from("<I", fv_bytes, fv_start + ext_hdr_off + 16)[0]
        pos = align_up(fv_start + ext_hdr_off + ext_size, 8)
    else:
        pos = align_up(fv_start + hdr_len, 8)

    fv_id = len(fv_index)
    fv_index.append({"fv_id": fv_id, "depth": depth, "size": fv_end - fv_start})

    nested_fvs = []
    while pos + 24 <= fv_end:
        pos = align_up(pos, 8)
        if pos + 24 > fv_end:
            break
        # Check empty flash (all 0xFF or all 0x00)
        hdr = fv_bytes[pos : pos + 24]
        if hdr == b"\xff" * 24 or hdr == b"\x00" * 24:
            break
        fguid = read_guid(fv_bytes, pos)
        ftype = fv_bytes[pos + 18]
        fattr = fv_bytes[pos + 19]
        fsize24 = fv_bytes[pos + 20] | (fv_bytes[pos + 21] << 8) | (fv_bytes[pos + 22] << 16)
        if fattr & 0x01:  # FFS_ATTRIB_LARGE_FILE
            fsize = struct.unpack_from("<Q", fv_bytes, pos + 24)[0]
            fhdr_len = 32
        else:
            fsize = fsize24
            fhdr_len = 24

        if fsize < fhdr_len or pos + fsize > fv_end:
            break

        if ftype != 0xF0:  # Skip PAD
            rec = {
                "fv_id": fv_id,
                "depth": depth,
                "guid": str(fguid).upper(),
                "type_id": ftype,
                "type": FFS_TYPES.get(ftype, f"UNKNOWN_{ftype:#x}"),
                "size": fsize,
                "ui_name": "",
            }
            if ftype == 0x01:  # RAW file has no sections
                rec["raw"] = fv_bytes[pos + fhdr_len : pos + fsize]
            else:
                parse_sections(fv_bytes, pos + fhdr_len, pos + fsize, rec, nested_fvs)
            results.append(rec)

        pos += fsize

    for nfv in nested_fvs:
        parse_fv(nfv, depth + 1, results, fv_index)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--uefi-img", default="/home/antigravity/np05j-woa/extracted/images/uefi.img")
    ap.add_argument("--out", default="/home/antigravity/np05j-woa/extracted/uefi_fv")
    args = ap.parse_args()

    data = Path(args.uefi_img).read_bytes()
    out_dir = Path(args.out)
    efi_dir = out_dir / "efi"
    raw_dir = out_dir / "raw"
    depex_dir = out_dir / "depex"
    for d in (efi_dir, raw_dir, depex_dir):
        d.mkdir(parents=True, exist_ok=True)

    results = []
    fv_index = []
    parse_fv(data, 0, results, fv_index)

    manifest = []
    for idx, r in enumerate(results):
        ui = r.get("ui_name") or f"{r['type']}_{r['guid']}"
        safe_ui = ui.replace("/", "_").replace("\\", "_").replace(" ", "_")
        entry = {
            "fv_id": r["fv_id"],
            "depth": r["depth"],
            "guid": r["guid"],
            "type": r["type"],
            "ui_name": ui,
            "files": {},
        }
        if "pe32" in r:
            p = efi_dir / f"{safe_ui}.efi"
            p.write_bytes(r["pe32"])
            entry["files"]["pe32"] = str(p)
            entry["sha256"] = hashlib.sha256(r["pe32"]).hexdigest()
            entry["pe32_size"] = len(r["pe32"])
        if "te" in r:
            p = efi_dir / f"{safe_ui}.te"
            p.write_bytes(r["te"])
            entry["files"]["te"] = str(p)
        if "dxe_depex" in r:
            p = depex_dir / f"{safe_ui}.depex"
            p.write_bytes(r["dxe_depex"])
            entry["files"]["dxe_depex"] = str(p)
        if "raw" in r:
            # Keep original filename if ui_name has an extension (e.g. uefiplat.cfg, Panel_*.xml)
            fname = safe_ui if "." in safe_ui else f"{safe_ui}.bin"
            p = raw_dir / fname
            p.write_bytes(r["raw"])
            entry["files"]["raw"] = str(p)
            entry["raw_size"] = len(r["raw"])
        manifest.append(entry)

    manifest_path = out_dir / "np05j_uefi_manifest.json"
    manifest_path.write_text(json.dumps({"fvs": fv_index, "modules": manifest}, indent=2))

    efi_cnt = sum(1 for m in manifest if "pe32" in m["files"])
    raw_cnt = sum(1 for m in manifest if "raw" in m["files"])
    print(f"[OK] Parsed {len(fv_index)} FV(s), {len(manifest)} FFS files ({efi_cnt} PE32 .efi, {raw_cnt} raw files)")
    print(f"[OK] Manifest written to {manifest_path}")

    print("\n=== Key RawFiles (Panel XML / uefiplat.cfg / cfg) ===")
    for m in manifest:
        if "raw" in m["files"]:
            print(f"  {m['guid']}  {m['ui_name']:<48} ({m.get('raw_size', 0)} B)")

    print("\n=== Key Qualcomm DXE Drivers Found in NP05J uefi.img ===")
    for m in manifest:
        if "pe32" in m["files"]:
            u = m["ui_name"]
            if any(k in u.lower() for k in ["display", "clock", "rsc", "feature", "spmi", "pmic", "tz", "scm", "ufs", "usb", "button", "charger", "cpr", "tlmm", "glink", "pil", "tsens", "env", "smem", "iommu", "fan", "nubia"]):
                print(f"  {m['guid']}  {u:<36} ({m['pe32_size']:>7d} B) depex={'yes' if 'dxe_depex' in m['files'] else 'no'}")


if __name__ == "__main__":
    main()
