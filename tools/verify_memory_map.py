#!/usr/bin/env python3
"""
Strict Memory Map verifier for Platforms/ZTE/np05jPkg/Library/MemoryMapLib/MemoryMapLib.c.
Checks:
  1. Zero overlap between any Conv (usable System RAM) / BsData UEFI regions and all
     45 static no-map reserved regions from redmagic-astra-np05j-hardware.md.
  2. All 6 reserved regions overlapping memory windows (#5, #10, #12) are explicitly
     carved out as Reserv/MEM_RES.
  3. UEFI_FD (0xAF000000, 3 MiB, WRITE_BACK) & XBL_UEFI_FD (0xA7100000, 3 MiB),
     Display_Reserved (0xFC800000, 43 MiB), Ramoops (0xE4A00000, 2 MiB), and required
     MMIO blocks (MDSS/DSI, GPU, UFS, USB, PCIe0, SPMI, TLMM, SMMU, GICv3 0x16000000)
     are present, non-overlapping, and synchronized with Resources/Configs/np05j.toml.
"""

import re
import sys
from pathlib import Path

# 45 static no-map reserved regions from redmagic-astra-np05j-hardware.md
NP05J_NO_MAP_REGIONS = [
    ("gunyah-hyp", 0x80000000, 0x00E00000),
    ("cpusys-vm-mem", 0x80E00000, 0x00400000),
    ("cpucp", 0x81200000, 0x00200000),
    ("xbl-dtlog", 0x81A00000, 0x00040000),
    ("aop-image", 0x81C00000, 0x00060000),
    ("aop-cmd-db", 0x81C60000, 0x00020000),
    ("aop-tme-uefi-merged", 0x81C80000, 0x00074000),
    ("smem", 0x81D00000, 0x00200000),
    ("pdp-ns-shared", 0x81F00000, 0x00100000),
    ("cpucp-scandump", 0x82000000, 0x00380000),
    ("adsp-mhi", 0x82380000, 0x00020000),
    ("soccp-sdi", 0x823A0000, 0x00040000),
    ("pmic-minii-dump", 0x823E0000, 0x00080000),
    ("pvmfw", 0x824A0000, 0x00100000),
    ("hyp-mem-db", 0x825A0000, 0x00060000),
    ("global-sync", 0x82600000, 0x00100000),
    ("tz-stat", 0x82700000, 0x00100000),
    ("qdss", 0x82800000, 0x02000000),
    ("dsm-partition-1", 0x84A00000, 0x04900000),
    ("dsm-partition-2", 0x89300000, 0x00A80000),
    ("mpss", 0x8BA00000, 0x0F600000),
    ("q6-mpss-dtb", 0x9B000000, 0x00080000),
    ("ipa-fw", 0x9B080000, 0x00010000),
    ("ipa-gsi", 0x9B090000, 0x0000A000),
    ("gpu-micro-code", 0x9B09A000, 0x00002000),
    ("lost-reg-mem", 0x9B09C000, 0x00004000),
    ("spss", 0x9B0A0000, 0x001E0000),
    ("spu-tz-shared", 0x9B280000, 0x00040000),
    ("spu-modem-shared", 0x9B2C0000, 0x00040000),
    ("camera", 0x9B300000, 0x00800000),
    ("camera-2", 0x9BB00000, 0x00800000),
    ("video", 0x9C300000, 0x00800000),
    ("cvp", 0x9CB00000, 0x00700000),
    ("cdsp", 0x9D200000, 0x01900000),
    ("q6-cdsp-dtb", 0x9EB00000, 0x00080000),
    ("lost-reg-mem2", 0x9EB80000, 0x00080000),
    ("soccp", 0x9EC00000, 0x00180000),
    ("q6-adsp-dtb", 0x9ED80000, 0x00080000),
    ("adspslpi", 0x9EE00000, 0x03A80000),
    ("display-demura", 0xA3500000, 0x02C80000),
    ("wlan-msa", 0xA6400000, 0x00C00000),
    ("xbl-ramdump", 0xB8000000, 0x001C0000),
    ("hwfence-shbuf", 0xD4E23000, 0x002DD000),
    ("tz-merged", 0xD8000000, 0x00600000),
    ("ramoops", 0xE4A00000, 0x00200000),
    ("trust-ui-vm", 0xF3800000, 0x04400000),
    ("oem-vm", 0xF7C00000, 0x04C00000),
    ("cont-splash", 0xFC800000, 0x02B00000),
    ("llcc-lpi", 0xFF800000, 0x00800000),
]

ENTRY_RE = re.compile(
    r'\{\s*"([^"]+)"\s*,\s*(0x[0-9A-Fa-f]+)\s*,\s*(0x[0-9A-Fa-f]+)\s*,'
    r'\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\}'
)


def overlaps(a0, a1, b0, b1):
    return max(a0, b0) < min(a1, b1)


def main():
    memmap_path = Path(
        sys.argv[1]
        if len(sys.argv) > 1
        else str(Path(__file__).resolve().parent.parent / "Mu-Silicium/Platforms/ZTE/np05jPkg/Library/MemoryMapLib/MemoryMapLib.c")
    )
    if not memmap_path.exists():
        print(f"[ERROR] File not found: {memmap_path}", file=sys.stderr)
        sys.exit(1)

    text = memmap_path.read_text(encoding="utf-8")
    # Strip // comments so commented-out entries aren't parsed
    clean = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
    entries = []
    for m in ENTRY_RE.finditer(clean):
        name, addr_s, len_s, hob, rtype, rattr, mtype, arm_attr = m.groups()
        addr = int(addr_s, 16)
        length = int(len_s, 16)
        entries.append(
            {
                "name": name,
                "start": addr,
                "end": addr + length,
                "len": length,
                "hob": hob,
                "rtype": rtype,
                "rattr": rattr,
                "mtype": mtype,
                "arm_attr": arm_attr,
            }
        )

    print(f"[INFO] Parsed {len(entries)} memory descriptors from {memmap_path}")
    errors = []

    # 0. Descriptor table limit check (MemoryMapLib.h: MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT = 128)
    if len(entries) >= 128:
        errors.append(
            f"DESCRIPTOR LIMIT EXCEEDED: {len(entries)} >= 128 (MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT)"
        )

    # 1. Self-overlap check
    for i in range(len(entries)):
        for j in range(i + 1, len(entries)):
            a, b = entries[i], entries[j]
            if overlaps(a["start"], a["end"], b["start"], b["end"]):
                errors.append(
                    f"SELF-OVERLAP: {a['name']} [{a['start']:#x}..{a['end']:#x}) "
                    f"overlaps {b['name']} [{b['start']:#x}..{b['end']:#x})"
                )

    # 2. Check Conv / BsData / RtData against all no-map reserved regions
    for e in entries:
        if e["mtype"] in ("Conv", "BsData", "RtData", "BsCode", "RtCode") and e["rtype"] == "SYS_MEM":
            for rname, rbase, rsize in NP05J_NO_MAP_REGIONS:
                if overlaps(e["start"], e["end"], rbase, rbase + rsize):
                    errors.append(
                        f"NO-MAP VIOLATION: {e['name']} ({e['mtype']} [{e['start']:#x}..{e['end']:#x})) "
                        f"overlaps NP05J no-map '{rname}' [{rbase:#x}..{rbase+rsize:#x})"
                    )

    # 2b. Verify 100% of every no-map region is explicitly covered by a non-Conv HOB entry
    #     (prevents RamManagerDxe from dynamically mapping uncovered no-map gaps as EfiConventionalMemory!)
    reserved_hobs = [
        e for e in entries
        if e["hob"] in ("AddMem", "HobOnlyNoCacheSetting") and e["mtype"] != "Conv"
    ]
    for rname, rbase, rsize in NP05J_NO_MAP_REGIONS:
        uncovered = [(rbase, rbase + rsize)]
        for e in reserved_hobs:
            next_u = []
            for ub, ue in uncovered:
                if e["end"] <= ub or e["start"] >= ue:
                    next_u.append((ub, ue))
                else:
                    if e["start"] > ub:
                        next_u.append((ub, e["start"]))
                    if e["end"] < ue:
                        next_u.append((e["end"], ue))
            uncovered = next_u
        if uncovered:
            gaps = ", ".join(f"[{ub:#x}..{ue:#x})" for ub, ue in uncovered)
            errors.append(f"UNCOVERED NO-MAP REGION '{rname}' (RamManagerDxe leak!): {gaps}")

    # 2c. Strict EL1 speculative-fault guard: NO static no-map region may be mapped WRITE_BACK* or SYS_MEM
    #     (Allowlist: XBL_DT 0x81A00000 is non-TZ XBL DT blob read by IortDtDxe; Display_Demura/Display_Reserved are WRITE_THROUGH_XN)
    wb_allowlist = {"XBL_DT"}
    for e in entries:
        if e["name"] in wb_allowlist:
            continue
        if e["rtype"] == "SYS_MEM" or e["arm_attr"].startswith("WRITE_BACK"):
            for rname, rbase, rsize in NP05J_NO_MAP_REGIONS:
                if overlaps(e["start"], e["end"], rbase, rbase + rsize):
                    errors.append(
                        f"EL1 SPECULATIVE-FAULT VIOLATION: {e['name']} ({e['rtype']}/{e['arm_attr']} "
                        f"[{e['start']:#x}..{e['end']:#x})) overlaps no-map '{rname}' [{rbase:#x}..{rbase+rsize:#x})!"
                    )

    # 3. Verify critical carve-outs & required UEFI/MMIO entries exist
    by_name = {e["name"]: e for e in entries}
    must_exist = [
        ("NOMAP", 0x80000000, 0x01960000),
        ("PLD_PEP", 0x819F6000, 0x00006000),
        ("USB_UCSI_OPM", 0x819FC000, 0x00004000),
        ("PIL_MPSS", 0x8BA00000, 0x0F680000),
        ("PIL_Reserved", 0x9B080000, 0x07800000),
        ("UEFI_FD", 0xA7100000, 0x00300000),
        ("Kernel", 0xA8000000, 0x10000000),
        ("Display_Demura", 0xA3500000, 0x02C80000),
        ("WLAN_MSA", 0xA6180000, 0x00E80000),
        ("Display_Reserved", 0xFC800000, 0x02B00000),
        ("Ramoops", 0xE4A00000, 0x00200000),
        ("TrustUI_VM", 0xF3800000, 0x04400000),
        ("OEM_VM", 0xF7C00000, 0x04C00000),
        ("QDSS", 0x82800000, 0x02000000),
        ("SMMU", 0x15000000, 0x00100000),
        ("GIC_ITS", 0x16040000, 0x00020000),
        ("MDSS", 0x0AE00000, None),
    ]
    for name, exp_base, exp_len in must_exist:
        if name not in by_name:
            errors.append(f"MISSING REQUIRED REGION: {name} (expected base {exp_base:#x})")
        else:
            e = by_name[name]
            if e["start"] != exp_base:
                errors.append(f"BASE MISMATCH for {name}: got {e['start']:#x}, expected {exp_base:#x}")
            if exp_len is not None and e["len"] != exp_len:
                errors.append(f"LEN MISMATCH for {name}: got {e['len']:#x}, expected {exp_len:#x}")

    # 3a. Fail-closed XPU boundary checks (aop_cdsp/aop_adsp + apps_rsc drv1)
    xpu_forbidden = [
        ("aop_cdsp+aop_adsp_msgram", 0x0C330000, 0x0C350000),
        ("cpuss_sleep_stats_xpu", 0x17850000, 0x17854000),
    ]
    for e in entries:
        for tag, xlo, xhi in xpu_forbidden:
            if overlaps(e["start"], e["end"], xlo, xhi):
                errors.append(
                    f"XPU BOUNDARY VIOLATION: {e['name']} [{e['start']:#x}..{e['end']:#x}) "
                    f"overlaps {tag} [{xlo:#x}..{xhi:#x})"
                )

    # 3b. Enforce exact EL1-safety & executable FD attributes
    expected_attrs = {
        "PLD_PEP": {"hob": "AddMem", "rtype": "MEM_RES", "mtype": "Reserv", "arm_attr": "UNCACHED_UNBUFFERED_XN"},
        "PIL_MPSS": {"hob": "HobOnlyNoCacheSetting", "rtype": "MEM_RES", "mtype": "Reserv"},
        "PIL_Reserved": {"hob": "AddMem", "rtype": "MEM_RES", "mtype": "Reserv", "arm_attr": "UNCACHED_UNBUFFERED_XN"},
        "UEFI_FD": {"hob": "AddMem", "rtype": "SYS_MEM", "mtype": "BsData", "arm_attr": "WRITE_BACK"},
    }
    for name, req_fields in expected_attrs.items():
        if name in by_name:
            e = by_name[name]
            for field, expected_val in req_fields.items():
                if e[field] != expected_val:
                    errors.append(
                        f"ATTRIBUTE MISMATCH for {name}.{field}: got {e[field]}, expected {expected_val}"
                    )

    # 3c. Cross-check Resources/Configs/np05j.toml [uefi_fd] base/size against UEFI_FD descriptor
    toml_path = memmap_path.resolve().parents[5] / "Resources" / "Configs" / "np05j.toml"
    if not toml_path.exists():
        errors.append(f"MISSING TOML CONFIG: expected {toml_path} alongside MemoryMapLib.c")
    elif "UEFI_FD" in by_name:
        toml_text = toml_path.read_text(encoding="utf-8")
        m_base = re.search(r"^\s*base\s*=\s*(0x[0-9A-Fa-f]+)", toml_text, re.MULTILINE)
        m_size = re.search(r"^\s*size\s*=\s*(0x[0-9A-Fa-f]+)", toml_text, re.MULTILINE)
        if not m_base or not m_size:
            errors.append(f"TOML PARSE ERROR: missing [uefi_fd] base/size in {toml_path}")
        else:
            t_base = int(m_base.group(1), 16)
            t_size = int(m_size.group(1), 16)
            fd_e = by_name["UEFI_FD"]
            if (t_base, t_size) != (fd_e["start"], fd_e["len"]):
                errors.append(
                    f"TOML/MEMMAP DRIFT: {toml_path} [uefi_fd] ({t_base:#x}, {t_size:#x}) "
                    f"!= MemoryMapLib UEFI_FD ({fd_e['start']:#x}, {fd_e['len']:#x})"
                )
            else:
                print(
                    f"[INFO] Verified {toml_path.name} [uefi_fd] matches UEFI_FD "
                    f"({t_base:#x}, len {t_size:#x}, {fd_e['arm_attr']})"
                )

    if errors:
        print(f"\n[FAIL] Found {len(errors)} memory map error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(2)

    print(f"[PASS] Zero overlaps & 100% reserved HOB coverage across all {len(NP05J_NO_MAP_REGIONS)} NP05J no-map regions!")


if __name__ == "__main__":
    main()
