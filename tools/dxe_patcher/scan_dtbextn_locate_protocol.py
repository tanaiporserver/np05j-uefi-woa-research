#!/usr/bin/env python3
"""
NP05J Phase 2 Preparation: LocateProtocol / BootServices GUID Scanner for the 19 DtbExtn Consumer DXEs.

Statically scans all 19 Qualcomm PakalaLAA consumer DXEs (plus EnvDxeEnhanced provider) under
Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/ using AArch64 Capstone disassembly + PE section parsing to:
  1. Resolve all EFI_BOOT_SERVICES protocol calls:
       - LocateProtocol                  (gBS + 0x140, Protocol GUID in x0)
       - LocateHandleBuffer              (gBS + 0x138, Protocol GUID in x1)
       - RegisterProtocolNotify          (gBS + 0x0B0, Protocol GUID in x0)
       - OpenProtocol                    (gBS + 0x118, Protocol GUID in x1)
       - InstallProtocolInterface        (gBS + 0x080, Protocol GUID in x1)
       - InstallMultipleProtocolInterfaces (gBS + 0x148, Protocol GUIDs in x1, x3, ...)
  2. Cross-reference every embedded known protocol GUID against each module's DXE_DEPEX (.depex).
  3. Identify implicit runtime protocol dependencies NOT covered by .depex (Phase 2 APRIORI removal blockers).
  4. Resolve provider DXEs across the entire NP05J binary + custom DXE set.

Read-only on binaries; writes optional JSON/Markdown reports to out/ or docs/.
"""

import argparse
import json
import os
import re
import struct
import sys
import uuid
from collections import defaultdict
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

REPO_ROOT = "/home/antigravity/np05j-woa"
MU_ROOT = os.path.join(REPO_ROOT, "Mu-Silicium")
BIN_DRIVERS = os.path.join(MU_ROOT, "Binaries/np05j/QcomPkg/Drivers")

DTB_EXTN_GUID = "0389b776-625f-11eb-83be-c741a913de34"

# The 19 DtbExtn consumer DXEs (+ EnvDxeEnhanced provider) verified in NP05J v5
PROVIDER_REL = "EnvDxe/EnvDxeEnhanced"
CONSUMER_RELS = [
    "MailboxDxe/MailboxDxe",
    "VcsDxe/VcsDxe",
    "ClockDxe/ClockDxe",
    "RNGDxe/RngDxe",
    "TLMMDxe/TLMMDxe",
    "QupDxe/QupDxe",
    "I2CDxe/I2CDxe",
    "PmicDxe/PmicDxeLa",
    "UFSDxe/UFSDxe",
    "TsensDxe/TsensDxe",
    "PILProxyDxe/PILProxyDxe",
    "PILDxe/PILDxe",
    "GLinkDxe/GLinkDxe",
    "SPIDxe/SPIDxe",
    "UsbfnDwc3Dxe/UsbfnDwc3Dxe",
    "UsbDeviceDxe/UsbDeviceDxe",
    "UsbConfigDxe/UsbConfigDxe",
    "ButtonsDxe/ButtonsDxe",
    "UCDxe/UCDxe",
]

# Known Qualcomm / EDK2 protocol GUIDs not always in Mu-Silicium .dec files
EXTRA_KNOWN_GUIDS = {
    "0389b776-625f-11eb-83be-c741a913de34": "gEfiDtbExtnProtocolGuid",
    "ae37b942-457f-4c91-a196-d9669fd347a3": "gEfiDalSysProtocolGuid",
    "1c34f691-d33d-4e14-b8f8-32c6c029e95b": "gEfiNpaProtocolGuid",
    "ad9aec18-7bf0-4809-9e96-3012309f3df7": "gEfiTLMMProtocolGuid",
    "fa5f306b-f47d-4ac4-a47d-882f8204ec30": "gQcomSPMIProtocolGuid",
    "52858ad7-8b16-4137-9c64-dfe04d942e80": "gEfiIpccProtocolGuid",
    "3c50e0f7-7d40-4a86-9067-11a2372bfc3d": "gEfiCmdDbProtocolGuid",
    "79d6c870-725e-489e-a0a1-27e7a5d0cb35": "gEfiDalTfProtocolGuid_or_QcomEnv",
    "4bc5c6d7-4ca4-8835-d1bc-d29cc2025d4a": "gQcomPmicGpioProtocolGuid",
    "9ba45b66-efa4-441c-a3e4-ed2224786be2": "gQcomPmicPwrOnProtocolGuid",
    "d900f851-922a-4922-bf5e-797d103e3bcd": "gEfiRpmhProtocolGuid",
    "e1d0b573-f29f-495d-9352-ca0dd42a0a74": "gEfiPwrUtilsProtocolGuid",
    "4684800a-2755-4edc-b443-7f8ceb3239d3": "gQcomPmicVersionProtocolGuid",
    "538dc481-4df2-4f9e-abcb-495f15c33726": "gQcomUsbConfigProtocolGuid",
    "e07df17e-e79e-4150-9378-50623a14994a": "gQcomUsbPwrCtrlProtocolGuid",
    "54b6d3b4-5d33-4f91-8600-6c41d5deb19a": "gEfiHalIommuProtocolGuid",
    "570800be-5485-4e42-986a-8a4fc4fdc8d4": "gQcomAcpiPlatformProtocolGuid",
    "3bfcf64d-00cd-41cb-bea5-a76c3a243ded": "gEfiGLINKProtocolGuid",
    "b27ae8b1-3e10-4d07-ab5c-eb9a6dc6fa8f": "gQcomI2cProtocolGuid",
    "7429eb07-f2e3-4a6b-aa96-c909cd956ef7": "gQcomPmicGlinkProtocolGuid",
    "77ed108d-8524-4b8b-9d2e-34987aecb9c1": "gQcomScmProtocolGuid",
    "c1bff82d-6c92-48fb-8355-c7fb4218a4ea": "gEfiSmp2pProtocolGuid",
    "81d1675c-86f6-48df-bd95-9a6e4f0925c3": "gEfiTsensProtocolGuid_or_Pmic",
    "241afae6-885f-4f6c-a7ea-c28eab79c3e5": "gEfiClockProtocolGuid",
    "b0760469-970c-487a-a4b5-28db7b45cef1": "gEfiChipInfoProtocolGuid",
    "157a5c45-21b2-43c5-ba7c-822fee5fe599": "gEfiPlatformInfoProtocolGuid",
    "f4e5c7d0-d239-47cb-aacd-7f66ef763238": "gEfiSMEMProtocolGuid",
    "eb97088e-cfdf-49c6-be4b-d906a5b20e86": "gEfiAcpiSdtProtocolGuid",
    "13a3f0f6-264a-3ef0-f2e0-dec512342f34": "gEfiPcdProtocolGuid",
    "26baccb1-6f42-11d4-bce7-0080c73c8881": "gEfiCpuArchProtocolGuid",
    "26baccb2-6f42-11d4-bce7-0080c73c8881": "gEfiMetronomeArchProtocolGuid",
    "26baccb3-6f42-11d4-bce7-0080c73c8881": "gEfiTimerArchProtocolGuid",
    "1e5668e2-8481-11d4-bcf1-0080c73c8881": "gEfiVariableArchProtocolGuid",
    "6441f818-6362-4e44-b570-7dba31dd2453": "gEfiVariableWriteArchProtocolGuid",
    "b7dfb4e1-052f-449f-87be-9818fc91b733": "gEfiRuntimeArchProtocolGuid",
    "27cfac87-46cc-11d4-9a38-0090273fc14d": "gEfiRealTimeClockArchProtocolGuid",
    "27cfac88-46cc-11d4-9a38-0090273fc14d": "gEfiResetArchProtocolGuid",
    "665e3ff5-46cc-11d4-9a38-0090273fc14d": "gEfiWatchdogTimerArchProtocolGuid",
    "665e3ff6-46cc-11d4-9a38-0090273fc14d": "gEfiBdsArchProtocolGuid",
    "a46423e3-4617-49f1-b9ff-d1bfa9115839": "gEfiSecurityArchProtocolGuid",
    "1da97072-bddc-4b30-99f1-72a0b56fff2a": "gEfiMonotonicCounterArchProtocolGuid",
    "09576e91-6d3f-11d2-8e39-00a0c969723b": "gEfiDevicePathProtocolGuid",
    "964e5b21-6459-11d2-8e39-00a0c969723b": "gEfiBlockIoProtocolGuid",
    "ce345171-ba0b-11d2-8e4f-00a0c969723b": "gEfiDiskIoProtocolGuid",
    "964e5b22-6459-11d2-8e39-00a0c969723b": "gEfiSimpleFileSystemProtocolGuid",
    "3152bca5-eade-433d-862e-c01cdc291f44": "gEfiRngProtocolGuid",
    "2707022d-8994-4a53-b01f-54d2b73cf34b": "gQcomPilProtocolGuid",
    "7007c677-1d17-420e-a759-88725be3be28": "gEfiShmBridgeProtocolGuid",
    "8e28c39b-b0d9-4400-8ef9-6eb0f0ebbb18": "gEfiUlogProtocolGuid",
    "90a49afd-422f-08ae-9611-e788d3804845": "gEfiInfoBlkHobGuid_or_EnvDxe",
}

# EFI_BOOT_SERVICES function table offsets (AArch64 / 64-bit UEFI Spec 2.10)
BS_OFFSETS = {
    0x080: ("InstallProtocolInterface", 1),        # (Handle*, Protocol*, InterfaceType, Interface*)
    0x0B0: ("RegisterProtocolNotify", 0),          # (Protocol*, Event, Registration**)
    0x0B8: ("LocateHandle", 1),                    # (SearchType, Protocol*, SearchKey, BufferSize*, Buffer*)
    0x118: ("OpenProtocol", 1),                    # (Handle, Protocol*, Interface**, ...)
    0x138: ("LocateHandleBuffer", 1),              # (SearchType, Protocol*, SearchKey, NoHandles*, Buffer**)
    0x140: ("LocateProtocol", 0),                  # (Protocol*, Registration, Interface**)
    0x148: ("InstallMultipleProtocolInterfaces", 1),  # (Handle*, Protocol1*, Interface1*, ...)
}


def load_dec_guids():
    guids = dict(EXTRA_KNOWN_GUIDS)
    pat = re.compile(
        r"([A-Za-z0-9_]+)\s*=\s*\{\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*\{\s*([^}]+)\}\s*\}"
    )
    for root, dirs, fns in os.walk(MU_ROOT):
        dirs[:] = [d for d in dirs if d not in ("Build", ".git", "__pycache__")]
        for fn in fns:
            if not fn.endswith(".dec"):
                continue
            try:
                txt = open(os.path.join(root, fn), errors="ignore").read()
            except OSError:
                continue
            for m in pat.finditer(txt):
                name = m.group(1)
                d1, d2, d3 = int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)
                bs = [int(x.strip(), 16) for x in m.group(5).split(",") if x.strip()]
                if len(bs) == 8:
                    g = str(uuid.UUID(fields=(d1, d2, d3, bs[0], bs[1], int.from_bytes(bytes(bs[2:]), "big"))))
                    if g not in guids:
                        guids[g] = name
    return guids


def parse_pe_sections(buf):
    if len(buf) < 0x100 or buf[:2] != b"MZ":
        return []
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    if buf[pe_off : pe_off + 4] != b"PE\x00\x00":
        return []
    nsec = struct.unpack_from("<H", buf, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    secs = []
    for i in range(nsec):
        s = buf[sec_off + i * 40 : sec_off + (i + 1) * 40]
        name = s[:8].rstrip(b"\x00").decode("ascii", "ignore")
        vsz, va, rsz, ra = struct.unpack_from("<IIII", s, 8)
        secs.append((name, va, vsz, ra, rsz))
    return secs


def rva_to_off(secs, rva):
    for _, va, vsz, ra, rsz in secs:
        if va <= rva < va + rsz:
            return ra + (rva - va)
    return None


def read_guid_at_rva(buf, secs, rva):
    fo = rva_to_off(secs, rva)
    if fo is None or fo + 16 > len(buf):
        return None
    raw = buf[fo : fo + 16]
    if raw == b"\x00" * 16 or raw == b"\xff" * 16:
        return None
    return str(uuid.UUID(bytes_le=raw))


def parse_depex_guids(dep_path):
    if not os.path.exists(dep_path):
        return []
    dep = open(dep_path, "rb").read()
    guids = []
    i = 0
    while i < len(dep):
        op = dep[i]
        i += 1
        if op in (0x00, 0x01, 0x02) and i + 16 <= len(dep):
            guids.append(str(uuid.UUID(bytes_le=dep[i : i + 16])))
            i += 16
    return guids


def resolve_inf_pe32(rel):
    inf_path = os.path.join(BIN_DRIVERS, rel + ".inf")
    d = os.path.dirname(inf_path)
    if os.path.exists(inf_path):
        txt = open(inf_path, errors="ignore").read()
        m = re.search(r"PE32\|([^|\r\n]+)", txt)
        if m:
            cand = os.path.join(d, m.group(1).strip())
            if os.path.exists(cand):
                return cand
    return os.path.join(BIN_DRIVERS, rel + ".efi")


def scan_pe_bootservices_calls(pe_path):
    """
    Scan .text for indirect BLR calls preceded by `ldr xR, [xBase, #<BS_OFFSET>]`
    and resolve the protocol GUID passed in x0 or x1 (via ADRP+ADD / ADRP+LDR / MOV).
    """
    buf = open(pe_path, "rb").read()
    secs = parse_pe_sections(buf)
    text_secs = [s for s in secs if s[0] == ".text"]
    if not text_secs:
        return [], buf
    _, tva, _, tra, trsz = text_secs[0]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(buf[tra : tra + trsz], tva))

    results = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "blr":
            continue
        call_reg = ins.op_str.strip()
        # Look back up to 8 instructions for `ldr <call_reg>, [..., #0x<bs_off>]`
        bs_off = None
        for back in range(1, 9):
            if idx - back < 0:
                break
            prev = insns[idx - back]
            if prev.mnemonic == "ldr" and prev.op_str.startswith(call_reg + ","):
                m = re.search(r"#0x([0-9a-fA-F]+)\]$", prev.op_str)
                if m:
                    off_val = int(m.group(1), 16)
                    if off_val in BS_OFFSETS:
                        bs_off = off_val
                break
            # Stop if call_reg overwritten by non-ldr
            if prev.op_str.startswith(call_reg + ","):
                break
        if bs_off is None:
            continue

        api_name, arg_idx = BS_OFFSETS[bs_off]
        target_reg = f"x{arg_idx}"

        # Track backwards up to 16 instructions to resolve target_reg -> RVA
        cur_reg = target_reg
        add_imm = 0
        resolved_rva = None
        unresolved_reason = None
        for back in range(1, 18):
            if idx - back < 0:
                break
            p = insns[idx - back]
            if p.mnemonic in ("bl", "blr", "ret", "b"):
                break
            ops = [x.strip() for x in p.op_str.split(",")]
            if not ops or ops[0] != cur_reg:
                continue
            if p.mnemonic == "mov" and len(ops) == 2 and ops[1].startswith("x"):
                cur_reg = ops[1]
            elif p.mnemonic == "add" and len(ops) == 3 and ops[2].startswith("#"):
                imm = int(ops[2][1:], 0)
                add_imm += imm
                cur_reg = ops[1]
            elif p.mnemonic == "adrp" and len(ops) == 2 and ops[1].startswith("#"):
                page = int(ops[1][1:], 0)
                resolved_rva = page + add_imm
                break
            elif p.mnemonic == "adr" and len(ops) == 2 and ops[1].startswith("#"):
                resolved_rva = int(ops[1][1:], 0) + add_imm
                break
            elif p.mnemonic == "ldr":
                # Possibly loading a pointer to GUID from a global variable (`ldr x0, [x8, #imm]` after adrp)
                unresolved_reason = f"indirect_ldr({p.op_str})"
                break
            else:
                unresolved_reason = f"{p.mnemonic}({p.op_str})"
                break

        guid_str = read_guid_at_rva(buf, secs, resolved_rva) if resolved_rva is not None else None
        results.append({
            "call_rva": f"0x{ins.address:x}",
            "api": api_name,
            "guid_rva": f"0x{resolved_rva:x}" if resolved_rva is not None else None,
            "guid": guid_str,
            "note": unresolved_reason,
        })
    return results, buf


def build_provider_map(all_guids):
    """Scan all NP05J binary DXEs to see which DXE installs which protocol GUID."""
    providers = defaultdict(set)
    for root, _, fns in os.walk(BIN_DRIVERS):
        for fn in fns:
            if not fn.endswith(".inf"):
                continue
            rel = os.path.relpath(os.path.join(root, fn[:-4]), BIN_DRIVERS)
            pe_path = resolve_inf_pe32(rel)
            if not os.path.exists(pe_path):
                continue
            calls, _ = scan_pe_bootservices_calls(pe_path)
            mod_name = os.path.basename(rel)
            for c in calls:
                if c["guid"] and c["api"] in ("InstallProtocolInterface", "InstallMultipleProtocolInterfaces"):
                    providers[c["guid"]].add(mod_name)
    # Also scan custom NP05J DXE sources for InstallProtocolInterface / InstallMultipleProtocolInterfaces
    custom_dir = os.path.join(MU_ROOT, "Platforms/ZTE/np05jPkg/Drivers")
    name_to_guid = {v: k for k, v in all_guids.items()}
    if os.path.isdir(custom_dir):
        for root, _, fns in os.walk(custom_dir):
            for fn in fns:
                if not fn.endswith(".c"):
                    continue
                txt = open(os.path.join(root, fn), errors="ignore").read()
                mod = os.path.basename(root)
                for m in re.finditer(r"Install(?:Multiple)?ProtocolInterface[s]?\s*\(([^;]{1,600})\);", txt, re.S):
                    for gm in re.findall(r"&(g[A-Za-z0-9_]+Guid)", m.group(1)):
                        if gm in name_to_guid:
                            providers[name_to_guid[gm]].add(mod)
    return {k: sorted(v) for k, v in providers.items()}


def main():
    ap = argparse.ArgumentParser(description="Scan LocateProtocol GUIDs of NP05J 19 DtbExtn consumer DXEs")
    ap.add_argument("--json-out", default=os.path.join(REPO_ROOT, "out/dtbextn_phase2_locate_protocol.json"))
    ap.add_argument("--md-out", default=os.path.join(REPO_ROOT, "docs/np05j_dtbextn_phase2_locate_protocol.md"))
    args = ap.parse_args()

    guid_names = load_dec_guids()
    providers = build_provider_map(guid_names)

    def gname(g):
        return guid_names.get(g, "UNKNOWN_GUID")

    report = []
    targets = [PROVIDER_REL] + CONSUMER_RELS
    for rel in targets:
        pe_path = resolve_inf_pe32(rel)
        dep_path = os.path.join(BIN_DRIVERS, rel + ".depex")
        dep_guids = set(parse_depex_guids(dep_path))
        calls, buf = scan_pe_bootservices_calls(pe_path)

        located = defaultdict(list)
        notified = defaultdict(list)
        installed = defaultdict(list)
        unresolved = []

        for c in calls:
            if c["guid"]:
                if c["api"] in ("LocateProtocol", "LocateHandleBuffer", "LocateHandle", "OpenProtocol"):
                    located[c["guid"]].append(f"{c['api']}@{c['call_rva']}")
                elif c["api"] == "RegisterProtocolNotify":
                    notified[c["guid"]].append(f"{c['api']}@{c['call_rva']}")
                elif c["api"] in ("InstallProtocolInterface", "InstallMultipleProtocolInterfaces"):
                    installed[c["guid"]].append(f"{c['api']}@{c['call_rva']}")
            else:
                unresolved.append(c)

        # Also check known GUIDs embedded in PE that weren't resolved via direct ADRP+ADD
        embedded_known = {}
        for g, nm in guid_names.items():
            raw = uuid.UUID(g).bytes_le
            if raw in buf:
                if g not in located and g not in notified and g not in installed:
                    embedded_known[g] = nm

        implicit_missing = sorted(g for g in located if g not in dep_guids)
        covered_in_depex = sorted(g for g in located if g in dep_guids)

        entry = {
            "module": rel,
            "pe_file": os.path.relpath(pe_path, REPO_ROOT),
            "role": "PROVIDER" if rel == PROVIDER_REL else "CONSUMER",
            "depex_guids": sorted(dep_guids),
            "located_covered": [
                {"guid": g, "name": gname(g), "sites": located[g], "providers": providers.get(g, [])}
                for g in covered_in_depex
            ],
            "located_missing_from_depex": [
                {"guid": g, "name": gname(g), "sites": located[g], "providers": providers.get(g, [])}
                for g in implicit_missing
            ],
            "register_notify": [
                {"guid": g, "name": gname(g), "sites": notified[g], "providers": providers.get(g, [])}
                for g in sorted(notified)
            ],
            "installed": [
                {"guid": g, "name": gname(g), "sites": installed[g]}
                for g in sorted(installed)
            ],
            "embedded_known_indirect": [
                {"guid": g, "name": nm, "in_depex": g in dep_guids, "providers": providers.get(g, [])}
                for g, nm in sorted(embedded_known.items())
            ],
            "unresolved_calls_count": len(unresolved),
        }
        report.append(entry)

    # Save JSON
    os.makedirs(os.path.dirname(args.json_out), exist_ok=True)
    with open(args.json_out, "w") as f:
        json.dump(report, f, indent=2)

    # Save Markdown summary
    os.makedirs(os.path.dirname(args.md_out), exist_ok=True)
    md = [
        "# NP05J Phase 2 Prep: LocateProtocol GUID Audit (19 DtbExtn Consumer DXEs)",
        "",
        "Generated by `tools/dxe_patcher/scan_dtbextn_locate_protocol.py` (static AArch64 Capstone scan of active PE32 binaries under `Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/`).",
        "",
        "| Module | Role | DEPEX GUIDs | Direct `LocateProtocol` Missing from `.depex` (Phase 2 Implicit Deps) | `RegisterProtocolNotify` | Installs |",
        "|---|---|---:|---|---|---|",
    ]
    for e in report:
        miss = ", ".join(
            f"`{x['name']}` ({x['guid'][:8]}, by {'/'.join(x['providers']) or '?'})"
            for x in e["located_missing_from_depex"]
        ) or "*(none)*"
        noti = ", ".join(f"`{x['name']}`" for x in e["register_notify"]) or "—"
        inst = ", ".join(f"`{x['name']}`" for x in e["installed"]) or "—"
        md.append(
            f"| `{os.path.basename(e['module'])}` | {e['role']} | {len(e['depex_guids'])} | {miss} | {noti} | {inst} |"
        )

    md.append("\n## Per-Module Implicit Dependency & Indirect GUID Details\n")
    for e in report:
        if e["role"] == "PROVIDER":
            continue
        md.append(f"### `{e['module']}` (`{e['pe_file']}`)")
        if e["located_missing_from_depex"]:
            md.append("- **Direct `LocateProtocol`/`OpenProtocol` NOT in `.depex`:**")
            for x in e["located_missing_from_depex"]:
                md.append(f"  - `{x['guid']}` (`{x['name']}`) — {', '.join(x['sites'])} — Provider: `{x['providers'] or ['?']}`")
        else:
            md.append("- **Direct `LocateProtocol` missing from `.depex`:** None")
        if e["located_covered"]:
            md.append("- **Already gated by `.depex`:** " + ", ".join(f"`{x['name']}`" for x in e["located_covered"]))
        indirect_not_depex = [x for x in e["embedded_known_indirect"] if not x["in_depex"] and x["providers"]]
        if indirect_not_depex:
            md.append("- **Embedded known protocol GUIDs (indirect/table/helper refs, not in `.depex`):**")
            for x in indirect_not_depex:
                md.append(f"  - `{x['guid']}` (`{x['name']}`) — Provider: `{x['providers']}`")
        md.append("")

    with open(args.md_out, "w") as f:
        f.write("\n".join(md) + "\n")

    # Console summary
    print(f"Scanned {len(report)} modules. JSON -> {args.json_out} | MD -> {args.md_out}\n")
    for e in report:
        m = os.path.basename(e["module"])
        miss = [f"{x['name']}({x['guid'][:8]}<-{'/'.join(x['providers']) or '?'})" for x in e["located_missing_from_depex"]]
        ind = [f"{x['name']}({x['guid'][:8]})" for x in e["embedded_known_indirect"] if not x["in_depex"] and x["providers"]]
        print(f"{m:18s} [{e['role'][:4]}] depex={len(e['depex_guids']):2d} | direct_missing({len(miss)}): {', '.join(miss[:5])}")
        if ind:
            print(f"{'':26s} | indirect_known({len(ind)}): {', '.join(ind[:6])}")


if __name__ == "__main__":
    main()
