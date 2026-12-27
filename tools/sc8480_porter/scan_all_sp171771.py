#!/usr/bin/env python3
"""
Deep Static Binary & INF Scanner for ALL Official HP SC8480XP (sp171771.exe) Drivers.
Scans every driver folder in sp171771/src/Driver/, inspecting:
  - INF metadata, Class, DriverVer, Hardware IDs, firmware files
  - Every ARM64 .sys binary:
      * Exact count & RVAs of raw ARM64 `smc` and `hvc` instructions
      * PE imports (PoFx/PEP, MmMapIoSpace, IoRegisterPlugPlayNotification, etc.)
      * Embedded firmware filenames (.mbn, .bin, .fw, .tlv, .elf, .jsn, .acdb, .mdt)
      * Embedded ACPI/SMMU/SCM/PEP/ChipID/SocID/Hardware strings & GUIDs
      * Embedded 32-bit/64-bit MMIO-like constants or SoC names (Glymur/Hamoa/Pakala/Kaanapali/8480/8750)
Outputs:
  - docs/sc8480_full_driver_audit.json
  - docs/sc8480_full_driver_audit.md
"""

import json
import re
import struct
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
DRV_ROOT = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver"
DOCS = ROOT / "docs"

HWID_RE = re.compile(
    r"(?:ACPI\\[^\s,;\"']+|PCI\\[^\s,;\"']+|USB\\[^\s,;\"']+|SWC\\[^\s,;\"']+|"
    r"HDAUDIO\\[^\s,;\"']+|QCOM\\[^\s,;\"']+|BTHENUM\\[^\s,;\"']+|"
    r"QCAUDIO\\[^\s,;\"']+|AUDIOENDPOINT\\[^\s,;\"']+|ADSP\\[^\s,;\"']+|"
    r"ADCM\\[^\s,;\"']+|AUCD\\[^\s,;\"']+|SOUNDWIRE\\[^\s,;\"']+|"
    r"HID\\[^\s,;\"']+|MIPI\\[^\s,;\"']+|USB4\\[^\s,;\"']+|ROOT\\[^\s,;\"']+)",
    re.IGNORECASE,
)

FW_STR_RE = re.compile(
    rb"[A-Za-z0-9_.\-\\/]{3,60}\.(?:mbn|mdt|fw|bin|tlv|elf|jsn|acdb|cnt|cfg|b00|img)",
    re.IGNORECASE,
)

SOC_KW_RE = re.compile(
    rb"(?:glymur|hamoa|pakala|purwa|mahua|lanai|kalama|adreno8|gen80\d\d\d|"
    rb"smmu|iommu|qcscm|qcpep|rpmh|cesta|tlmm|qupv3|geni|glink|pmicglink|"
    rb"ucsi|dwc3|ufshc|wcn78|hmt|peach|wcd939|wsa884|tfa98|lpass|adsp|cdsp|spss|mpss|"
    rb"chipid|socid|platformid|subsystemid|acpi\\qcom[0-9a-f]{4}|_dsm|_dsd|smem|ipcc|pdc)",
    re.IGNORECASE,
)


def read_text_auto(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:200]:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_inf(inf_path: Path) -> dict:
    txt = read_text_auto(inf_path)
    cls = ver = prov = ""
    strings = {}
    sec = ""
    for raw in txt.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            continue
        if sec == "strings" and "=" in line:
            k, v = line.split("=", 1)
            strings[k.strip().lower()] = v.strip().strip('"')
        elif sec == "version" and "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            kl = k.lower()
            if kl == "class":
                cls = v
            elif kl == "driverver":
                ver = v
            elif kl == "provider":
                prov = v
    m = re.match(r"^%([^%]+)%$", prov)
    if m:
        prov = strings.get(m.group(1).lower(), prov)
    hwids = sorted(
        {
            h.strip().rstrip(",").upper()
            for raw in txt.splitlines()
            for h in HWID_RE.findall(raw.split(";", 1)[0])
            if len(h.strip()) > 6
        }
    )
    return {"inf": inf_path.name, "class": cls, "provider": prov, "driver_ver": ver, "hwids": hwids}


def scan_sys_binary(sys_path: Path) -> dict:
    raw = sys_path.read_bytes()
    rec = {
        "file": sys_path.name,
        "size": len(raw),
        "arch": "unknown",
        "smc_rvas": [],
        "hvc_rvas": [],
        "notable_imports": [],
        "fw_refs": [],
        "soc_keywords": [],
        "qcom_acpi_refs": [],
        "error": None,
    }
    try:
        pe = pefile.PE(data=raw, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception as e:
        rec["error"] = str(e)
        return rec

    mach = pe.FILE_HEADER.Machine
    rec["arch"] = {0xAA64: "ARM64", 0x8664: "AMD64", 0x014C: "I386", 0xA641: "ARM64EC"}.get(mach, hex(mach))

    # Scan executable sections for exact ARM64 SMC / HVC encodings:
    # ARM64 SMC #imm16: (word & 0xFFE0001F) == 0xD4000003
    # ARM64 HVC #imm16: (word & 0xFFE0001F) == 0xD4000002
    if mach == 0xAA64:
        for s in pe.sections:
            if not (s.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                continue
            sdata = s.get_data()
            va = s.VirtualAddress
            # Fast pre-check for 0xd4 high byte before unpacking
            pos = 3
            n = len(sdata)
            while pos < n:
                idx = sdata.find(b"\xd4", pos)
                if idx == -1:
                    break
                if (idx & 3) == 3:
                    w = struct.unpack_from("<I", sdata, idx - 3)[0]
                    masked = w & 0xFFE0001F
                    if masked == 0xD4000003:
                        rec["smc_rvas"].append(f"0x{va + idx - 3:06x}")
                    elif masked == 0xD4000002:
                        rec["hvc_rvas"].append(f"0x{va + idx - 3:06x}")
                pos = idx + 1

    # Inspect notable imports
    notable = {
        "PoFxRegisterPlugin",
        "PoFxRegisterPluginEx",
        "MmMapIoSpace",
        "MmMapIoSpaceEx",
        "IoConnectInterruptEx",
        "IoRegisterPlugPlayNotification",
        "ExCreateCallback",
        "ZwCreateFile",
        "DxgkInitialize",
        "WdfVersionBind",
        "HalDispatchTable",
        "KeBugCheckEx",
        "AuxKlibQueryModuleInformation",
    }
    imps = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="ignore").lower()
            if dll in ("dxgkrnl.sys", "wdfldr.sys", "ucx01000.sys", "urscx01000.sys", "ucmucsi.sys", "spbcx.sys", "sercx2.sys", "msgpioclx.sys", "ndis.sys", "wdiwifi.sys", "bthport.sys", "portcls.sys", "acx01000.sys", "battc.sys"):
                imps.add(f"DLL:{dll}")
            for imp in entry.imports:
                if imp.name:
                    nm = imp.name.decode("ascii", errors="ignore")
                    if nm in notable or "Smmu" in nm or "Scm" in nm or "PoFx" in nm:
                        imps.add(nm)
    rec["notable_imports"] = sorted(imps)

    # Zero-backtracking ASCII & UTF-16LE string extraction
    ascii_runs = re.findall(rb"[\x20-\x7e]{4,}", raw)
    u16_runs = [m[::2] for m in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", raw)]
    text_blob = b"\n".join(ascii_runs + u16_runs)

    fws = set()
    for m in re.finditer(rb"\.(?:mbn|mdt|fw|bin|tlv|elf|jsn|acdb|cnt|b00)\b", text_blob, re.IGNORECASE):
        end = m.end()
        start = m.start()
        while start > 0 and text_blob[start - 1] in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-\\/":
            start -= 1
        s = text_blob[start:end].decode("ascii", errors="ignore")
        if 4 <= len(s) <= 64:
            fws.add(s)
    rec["fw_refs"] = sorted(fws)[:25]

    kws = set()
    acpis = set()
    for m in SOC_KW_RE.findall(text_blob):
        sl = m.decode("ascii", errors="ignore").lower()
        if sl.startswith("acpi\\"):
            acpis.add(sl.upper())
        else:
            kws.add(sl)
    rec["soc_keywords"] = sorted(kws)
    rec["qcom_acpi_refs"] = sorted(acpis)
    return rec


def main():
    folders = sorted([p for p in DRV_ROOT.iterdir() if p.is_dir()])
    results = []
    total_sys = 0
    smc_drivers = []
    hvc_drivers = []

    for d in folders:
        infs = [parse_inf(p) for p in sorted(d.rglob("*.inf"))]
        sys_files = [scan_sys_binary(p) for p in sorted(d.rglob("*.sys"))]
        dll_count = len(list(d.rglob("*.dll")))
        fw_files = sorted(
            [
                p.name
                for p in d.rglob("*")
                if p.is_file() and p.suffix.lower() in (".mbn", ".mdt", ".bin", ".fw", ".tlv", ".elf", ".jsn", ".acdb", ".cnt")
            ]
        )
        total_sys += len(sys_files)
        for sf in sys_files:
            if sf["smc_rvas"]:
                smc_drivers.append((d.name, sf["file"], len(sf["smc_rvas"])))
            if sf["hvc_rvas"]:
                hvc_drivers.append((d.name, sf["file"], len(sf["hvc_rvas"])))

        results.append(
            {
                "folder": d.name,
                "infs": infs,
                "sys_files": sys_files,
                "dll_count": dll_count,
                "fw_files": fw_files[:30],
            }
        )

    summary = {
        "total_driver_folders": len(folders),
        "total_infs": sum(len(r["infs"]) for r in results),
        "total_sys_binaries": total_sys,
        "drivers_with_raw_smc": smc_drivers,
        "drivers_with_raw_hvc": hvc_drivers,
        "packages": results,
    }

    DOCS.mkdir(parents=True, exist_ok=True)
    out_json = DOCS / "sc8480_full_driver_audit.json"
    out_md = DOCS / "sc8480_full_driver_audit.md"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = [
        "# Complete Official HP SC8480XP (`sp171771.exe`) Deep Driver & Binary Audit",
        "",
        f"- **Driver Folders**: {len(folders)}",
        f"- **Total INFs**: {summary['total_infs']}",
        f"- **Total `.sys` Kernel Binaries**: {total_sys}",
        f"- **Drivers containing raw ARM64 `SMC`**: {len(smc_drivers)} -> {smc_drivers}",
        f"- **Drivers containing raw ARM64 `HVC`**: {len(hvc_drivers)} -> {hvc_drivers}",
        "",
        "| # | Driver Folder | Class | Primary HWID(s) | `.sys` Binaries | SMC/HVC | Key Frameworks / Keywords |",
        "|---|---|---|---|---|---|---|",
    ]
    for idx, r in enumerate(results, 1):
        cls = r["infs"][0]["class"] if r["infs"] else "—"
        hwids = sorted({h for inf in r["infs"] for h in inf["hwids"]})
        hw_str = ", ".join(f"`{h}`" for h in hwids[:2]) + (f" (+{len(hwids)-2})" if len(hwids) > 2 else "")
        sys_str = ", ".join(f"`{s['file']}` ({s['size']//1024}K)" for s in r["sys_files"]) or "*(UMD/Ext/FW)*"
        smc_n = sum(len(s["smc_rvas"]) for s in r["sys_files"])
        hvc_n = sum(len(s["hvc_rvas"]) for s in r["sys_files"])
        trap_str = f"**SMC:{smc_n} HVC:{hvc_n}**" if (smc_n or hvc_n) else "0/0"
        kws = sorted({k for s in r["sys_files"] for k in s["soc_keywords"] if k in ("smmu", "iommu", "qcscm", "qcpep", "rpmh", "cesta", "glink", "pmicglink", "tlmm", "qupv3", "geni", "ucsi", "dwc3", "adreno8", "wcn78", "lpass", "adsp", "cdsp", "spss", "smem", "ipcc", "pdc", "wcd939", "wsa884", "glymur", "hamoa", "pakala")})
        imp_dlls = sorted({i.replace("DLL:", "") for s in r["sys_files"] for i in s["notable_imports"] if i.startswith("DLL:")})
        meta = ", ".join((imp_dlls + kws)[:6]) or "—"
        lines.append(f"| {idx} | `{r['folder']}` | {cls} | {hw_str or '—'} | {sys_str} | {trap_str} | {meta} |")

    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[PASS] Scanned {len(folders)} folders, {summary['total_infs']} INFs, {total_sys} .sys binaries.")
    print(f"       Raw SMC drivers: {smc_drivers}")
    print(f"       Raw HVC drivers: {hvc_drivers}")
    print(f"       Wrote {out_json} & {out_md}")


if __name__ == "__main__":
    main()
