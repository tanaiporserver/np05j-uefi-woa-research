---
name: np05j-binary-patch
description: Reverse-engineer and binary-patch Qualcomm/HP vendor ARM64 PE files (.sys/.dll/.efi) for SM8750 EL1 using fail-closed patchkit manifests, Capstone disassembly, and leaf re-signing. Use when a ported SC8480XP driver crashes, fails with Code 10/31/43/52, needs a chip-ID/MMIO/SID_POS fix, or when updating patch sites in qcsubsys8480, qcaucd8480, qcadsprpc8480, qcnspmcdm8480, qcpil8480, qcpmicglink8480, qcbluetooth8480, qcwlancol8480, qcdxkm8480, qciommu8480, or UEFI DXEs.
---

# NP05J Vendor Binary Patching

Root: `/home/antigravity/np05j-woa`. Pristine inputs live in `extracted/` — **never modify them**; clean backups live in `extracted/backups/`.

## Engines
| Target | Tool |
|---|---|
| Generic `.sys` (manifest-driven) | `tools/patchkit/np05j_patchkit.py` + `tools/patchkit/manifests/<name>.json` → `out/patchkit_built/` |
| Wi-Fi 7 WCN7861 Peach | `tools/patch_qcwlan_peach.py` |
| BT 5.4 Peach @ 3.2 Mbps | `tools/build_bt_v20.py`, `tools/patch_qcbluetooth_peach.py` |
| Audio LPASS / Subsys / TFA9874 | `tools/patch_audio_sm8750.py` |
| Sensors & NPU (`qcsubsys`/`qciommu`/`qcadsprpc`) | `tools/build_sensors_npu_v1.py` |
| GPU/VPU KMD `qcdxkm8480.sys` | `tools/patch_qcdx_187_v22.py` + `tools/vpu_c2_xlat_v17/` (baseline `32.0.187.123`), `tools/qcdx8480_analyzer/*` |
| `qciommu8480.sys` → `Np05jSmmuv2.sys` | `tools/qcdx8480_analyzer/patch_qciommu_smmuv2.py` |
| PMIC GLink / Subsys QMI | `tools/patch_qcpmicglink_adsp.py`, `tools/patch_qcsubsys_qmi_init.py` |
| UEFI DXEs | `tools/dxe_patcher/patch_np05j_dxes.py` |
| Bulk SC8480 port & scan tables | `tools/sc8480_porter/sys_patches_sm8750.json`, `tools/sc8480_porter/scan_all_sp171771.py`, `tools/sc8480_porter/deep_forensic_74sys.py` |

## Proven SM8750 Patch Patterns
- **WCN7861 Wi-Fi 7 (`qcwlancol8480.sys`)**: map `PCI\DEV_110E` → `QCC2072` (`0x1C6C4C`), Host Cap `0x1112` (`0x172250`), PLDR recovery → in-place SSR (`0x050578`), `.data` `L1ssControlVaule`/`ASPMValue`.
- **WCN7861 BT 5.4 (`qcbluetooth8480.sys`)**: Peach `Product_ID` `0x21 → 0x20` (`0x1E530 → 0x7AB40`), warm-FW `0x80AB` guard after FlowCtrl, 7-byte Peripheral-Core UART baud command `31 00 F1 FF 02 02 <BAUD>` (standard HCI `01 48 FC` is ignored by `BTFW.GANGES.2.0`).
- **Audio (`qcaucd8480.sys`)**: stub `EvaluateEMDisabledEpInfo` (`0xA4248 → mov w0, #0; ret`, removes SC8480 TCSR `0x01FDE054` read) and remap 7 LPASS macro MMIO bases in `cdc_AHBTransfer` (`0x2E14C..0x2E1F4`) from SC8480XP → SM8750 DTBO.
- **FastRPC SMMU `SID_POS`**: SC8480XP shifts ARID/SID `lsl #56`; **SM8750 uses `lsl #32`** (fixed in `qcadsprpc8480.sys`, located in `qcnspmcdm8480.sys` at `0x14004159c: orr x9, x0, x8, lsl #56`). Also verify `FastRPCCDSPAridBase` = `0x18030000` (not `0x17030000` in `qcadsprpc8480.inf`).
- **Live UEFI Subsys Handoff (`qcsubsys8480.sys` + `qcsubsys_ext_*`)**: remove `%GUID_DEVINTERFACE_PIL_TZ%` from `Interfaces`; `CheckAllPilImagesReady` returns `TRUE` for UEFI-preloaded `L"AD"` / `L"CD"` → `SKIP_RESTART` (`0x62`).
- **GPU/Display/Iris VPU 3.5 (`qcdxkm8480.sys`)**: Keep `VIDEO\EnableSystemCache = 0` (`DISPLAY/GRAPHICS/GPUHTW = 1`) in both INF and `qcdxkmbase8480_ma_107.bin`; use dynamic `xlat_caves["CAVE_*"]` in Unicorn tests; see [qcdx-vpu35-invariants.md](./references/qcdx-vpu35-invariants.md) for all Iris35 HFI Gen2 invariants (AV1/VP9/HEVC/H.264) and Zero-BSOD 2-hop MSBDA deployment.

## Workflow & Rules
1. **Diagnose first**: check bugcheck/minidump/WPP `.etl` (see `np05j-bsod-triage` and `np05j-dsp-live-debug`), inspect with `pefile` + `capstone` (ARM64) for exact RVA, file offset, section, and surrounding instructions; when full ARM64 C pseudocode or call-graph analysis is needed, activate `rea-ghidra-arm64` and use REA `open_binary(..., provider_id="ghidra")`.
2. **Apply fail-closed**:
   ```bash
   python3 tools/patchkit/np05j_patchkit.py --manifest qcsubsys8480.json
   python3 tools/patchkit/np05j_patchkit.py --verify-all
   ```
   Never shift sections or overwrite `.reloc`/DVRT/IAT/unwind `.pdata`; edit equal-length in-place or in verified zeroed `.text` slack. Recompute PE CheckSum and strip old signatures.
3. **Sign & verify**: leaf-sign (`-st 1704067200`), delete stale WHQL `.cat`, generate CatalogVersion 2.0 via `tools/qcdx8480_analyzer/build_cat_v2.py`, and verify with `osslsigncode verify -catalog`.
4. **Deploy `qcdx8480` safely**: never run live `DiInstallDevice`/`pnputil /install` while `QCDX` is active (`0xD1` BSOD) — always use the Zero-BSOD 2-hop MSBDA flow (`pre-hop` → reboot → `direct-msbda` → cold reboot).
5. Always show before/after Capstone disassembly and root cause evidence in reports.
