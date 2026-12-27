# qcdxkm8480.sys (SM8750P Adreno 830v2 + Iris VPU 3.5) Patch & Deploy Invariants

Verified baseline: `out/qcdx8480_prod_187_v22` (`32.0.187.123`, `tools/patch_qcdx_187_v22.py`, `tools/vpu_c2_xlat_v17/`).

## 1. Iris VPU 3.5 HFI Gen2 Translator (`vpu_c2_xlat`) Invariants
1. **AV1 `HFI_BUFFER_PARTIAL_DATA` (`eBufType==5`):** Under `OUTPUT2/OPB`, KMD computes `nPartialDataBufferSize` but omits `SET_BUF t=0x5`, triggering Iris35 FW `vDec_Start(3222): Start internal buffer not set 2f expected 3f` (`ERR 0x4000006` -> all-zero frames). Auto-allocate `max(UBWC_NV12, UBWC_TP10)` on `ALIGN128(w,h)` from `PixDpbPool` (`CB_1947`, flag `0x2000`) in a dedicated slab (`PartPixBlkStart/Count`) retained across IPSC/DRC.
2. **`HFI_PROP_LINEAR_STRIDE_SCANLINE` for `P010`:** Must pass **pixel stride** (`kStY >> 1`, e.g., `0x500` for 1280 px), NOT byte stride (`0xA00`), matching Linux `iris_hfi_gen2_command.c`. Byte stride causes 2x write overflow, half-luma output, and 15s TDR reset.
3. **`OpbSplitActive` + `PrivDpbActive` (`PixDpbPool CB_1947`):** Pre-queue `minOut+1` private UBWC DPBs from `PixDpbPool` for ALL codecs (including VP9 8b/10b) to prevent DPB starvation under lazy KMD allocation; TP10 UBWC width uses `roundup(rw, 192)`.
4. **`HFI_PROP_UBWC_STRIDE_SCANLINE` vs `PrivDpbActive`:** On `HFI_PORT_RAW`, `UBWC_STRIDE` describes the Windows D3D11 output surface (`HFI_BUFFER_RAW`), NOT private `HFI_BUFFER_DPB`. Never gate `s->DpbPlaneValid` behind `!s->PrivDpbActive` or non-OPB UBWC UV planes shift (corrupting H.264/HEVC chroma).
5. **HEVC `hHash` (`DXVA_PicParams_HEVC`) & `HEVC_VPS_REEMIT`:** Mask per-frame `CurrPic` (`+0x06`), slice RPS (`+0x13..+0x17`), and `dwCodingSettingPicturePropertyFlags` bits `16..18` (`+0x1E..+0x1F`: `IrapPicFlag/IdrPicFlag/IntraPicFlag`). Hashing them triggers `HEVC_VPS_REEMIT` on Frame 1 (`IDR -> P/B`), resetting Iris35 FW DPB and corrupting subsequent frames with stale pool data.
6. **AV1 Virtual 8-Slot DPB (`av1_pick_refresh_flags` Pass 3) & OPB Serialization:**
   - Use hybrid `hasFuture` eviction: when `hasFuture == 0` (sequential P-frames like `libaom`), protect `GOLDEN (vRefIdx[3]) / ALTREF (vRefIdx[6])` and prefer evicting past slots not in `vRefIdx[0..6]`; when `hasFuture == 1` (hierarchical B-pyramid like `SVT-AV1` / 10-bit), evict oldest past non-anchor (`most negative rel_dist`, protecting `refKeyMask / dxvaMap[0..1]`).
   - Serialize AV1 `OpbSplitActive` frames 1-in-flight on `HFI_PORT_RAW` (`Codec == AV1 && IsOpbSplit && QueueRaw && RawInFlightMask != 0`) so Iris35 multi-pipe VPP cannot return `RAW_DONE` out-of-order and swap adjacent textures.

## 2. DxKMD LLCC SystemCache Per-Engine Split
- Keep `DISPLAY\EnableSystemCache = 1`, `GRAPHICS\EnableSystemCache = 1`, `GRAPHICS\EnableSysCacheForGpuhtw = 1`, and **`VIDEO\EnableSystemCache = 0`** baked into BOTH `qcdx8480.inf` and `qcdxkmbase8480_ma_107.bin`, and assert all 4 values in deploy verification.

## 3. Build, Unicorn & Multi-Codec Verification Hygiene
- **Dynamic cave lookups:** Never hardcode `.xlat` tail cave RVAs in `patch_qcdx_*.py` Unicorn tests — always reference `xlat_caves["CAVE_*"]` so `.xlat` growth cannot cause `UC_ERR_FETCH_UNMAPPED`.
- **Helper separation:** Keep pool flag selectors (`XlatSelectCbFlag`, e.g. `0x2000`) strictly separate from size lookups (`XlatLookupMappedSize`).
- **Host-first + full silicon gate:** Verify AV1/HEVC translators locally on Linux (`ffmpeg`) before building KMD. On live hardware, verify **both Y (`MAE == 0.00`, `maxD == 0`) AND UV (`uv0` mean)** plus `PEP_VPU Rst DELTA == 0` and `ErrTrace DELTA == 0` across all 4 codecs (H.264, HEVC, VP9, AV1; 8-bit & 10-bit) including back-to-back cross-codec runs.

## 4. Zero-BSOD 2-Hop Auto-MCP Deployment
- **NEVER** run live `DiInstallDevice` or `pnputil /install` while `QCDX` is running (causes `0xD1` BSOD).
- Always use the 2-hop MSBDA flow (`pre-hop` -> `Services\QCDX\Start = 4` -> reboot into MSBDA `1 STOPPED` -> `direct-msbda` stage+bind -> cold reboot).
- When cloning `deploy_187_vXX_mcp.py`, update `expected_ver`, `ver_u64`, and `V14_INF_DEFAULTS` assertions (including `$scV -ne 0`).
