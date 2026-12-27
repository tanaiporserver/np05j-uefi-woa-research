# NP05J SM8750 Iris VPU35 Multi-Codec Hardware Video Decode & KMD Patch Hardening Design

Date: 2026-12-18
Target: nubia REDMAGIC Astra (`NP05J`, SM8750P EL1 under Gunyah), Windows 11 ARM64 (`26100`), `boot-np05j-s6-vpu-pilot-v5.img`, `qcpep8750 v6.12.2.0`, `qcdx8480 v32.0.181.96+`
Reference Driver: Qualcomm Linux `video-driver` commit `1875fc18` (`driver/variant/iris35/`, `msm_vidc_sun.c`)

## 1. Intent & Why

On `qcdx8480 v32.0.181.94`, H.264 (`Codec == 1`) hardware video decode works end-to-end on SM8750 Iris VPU35 (`vpu35_4v.mbn`) from 360p through 4K, but YouTube playback in Edge/Chrome renders a **solid green screen** because YouTube negotiates **AV1** (or **VP9** when AV1 is absent) while `v94` only translated H.264 — causing DXVA fences to complete on blank zero-filled NV12 buffers.

An initial all-at-once `v95` attempt added AV1, VP9, and HEVC into `tools/vpu_c2_xlat/vpu_c2_xlat.c`, but failed on boot with **Code 31 (`CM_PROB_FAILED_ADD`, `ProblemStatus = 0xC0000182`)** on `ACPI\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\0`. Parallel audits also uncovered:
- Multiple codec-specific P0 bugs in `v95` (wrong AV1 packet offsets, missing AV1 `eBufType == 5`, undersized VP9 `PERSIST`, `show_frame == 0` altref race, HEVC SPS RPS gap, AV1 stateless-tile vs stateful-OBU gap).
- **4 real binary patch bugs** and several orphaned caves in the underlying `qcdxkm8480.sys v78` base (notably a 3,904-byte buffer overlap between `BUF_1B0` and SyncBuffer `BUF_1C0`, a `.pdata`-violating `[P9z]` cave inside `VedCheckAndEnablePowerPlaneV2`, a re-entrant `VedDeInitVideoCore` reset bug, and stale `dwProductVersionLS`).

The goal is to:
1. Recover `qcdx8480` cleanly from Code 31 and fix the audited `qcdxkm8480.sys v78` patch bugs.
2. Bring up **real, pixel-verified hardware video decode** in controlled, verifiable phases: **Phase 1 (`v96`): H.264 + VP9 + KMD patch cleanup**, **Phase 2 (`v97`): HEVC**, **Phase 3 (`v98`): AV1**.

## 2. Scope & Goals

**Active Planning Scope (settled from user's phased choice):** Detailed implementation planning covers **Phase 1 (`v96`)** now. Phases 2 (`v97` HEVC) and 3 (`v98` AV1) remain the agreed multi-phase roadmap and will each receive a focused plan once the prior phase passes live hardware verification.

### Phase 1 (`v96`) Goals
- **GPU recovery & KMD patch hardening**:
  - `ACPI\VEN_QCOM&DEV_0F36` Status = `OK` (`CM_PROB_NONE`), `MINIDUMPS = 5` (0 new dumps), preserving `qcpep8750 v6.12.2.0` (Coordinated State 0 / PSCI C4) and GPU Tier 4 `deep` (`Slumber / ClkGate / CxGdsc`).
  - Fix all 4 verified `qcdxkm8480.sys v78` binary patch bugs (`[P9y]` `BUF_1B0`/`BUF_1C0` overlap, `[P9z]` `.pdata` mismatch, `[P9v-2]` re-entrant `VedDeInitVideoCore`, `VS_FIXEDFILEINFO` sync) and reclaim orphaned dead caves.
- **Full H.264 + VP9 HW Decode & YouTube Fix**:
  - Real pixel-verified VP9 hardware decode (8-bit Profile 0 and 10-bit Profile 2 UBWC, including invisible `show_frame == 0` altref frames) with zero H.264 regression (360p/720p/1080p/4K + 6-session recycle).
  - Mask unimplemented HEVC + AV1 HW profiles via KMD's native `HKLM\SOFTWARE\QCOM\Drivers\DxKMD\VIDEO\DisableVideoDecoder = 0x000010C0` (`REG_DWORD`) so YouTube on Edge automatically negotiates **VP9 HW Decode** (up to 4K60) with real decoded video (no green screen) immediately on reboot.
- **Deterministic on-device verification**:
  - Live tablet already has ARM64 Microsoft Store Video Extensions installed (`Microsoft.VP9VideoExtensions 1.2.48.0`, `HEVC`, `AV1`) + `msedge.exe`, enabling direct automated Media Foundation `SourceReader` + `DXGIDeviceManager` + D3D11 staging pixel MAE verification alongside live Edge YouTube playback.

### Roadmap (Phases 2 & 3 — Deferred to Subsequent Plans)
- **Phase 2 (`v97`) — Full HEVC HW Decode**: Transition translator to appended PE section #13 (`.xlat` at `0x14095A000`, non-paged RX), fix HEVC SPS bitwriter (`num_long_term_ref_pics_sps`, `pcm`, `scaling_list`) + buffer carving (`BIN` uncarved; `PERSIST 0xAE000` + `NON_COMV` + `LINE` from `s->PersistIova`), add inline-RPS slice-header rewriter, clear `DisableVideoDecoder` bits 6–7 (`0x10C0 -> 0x1000`).
- **Phase 3 (`v98`) — Full AV1 HW Decode**: Fix AV1 `DecodeFrame V2` offsets (`pl+0x39C..0x3A8`), wire `eBufType == 5` (`HFI_BUFFER_PARTIAL_DATA`) & `HFI_PROP_COMV_BUFFER_COUNT`, clamp `PROFILE = 0` (`MAIN`), fix `XlatSynthAv1SeqHdrObu`, probe/wrap raw DXVA tiles into `OBU_FRAME_HEADER + OBU_TILE_GROUP`, add Film Grain Split Mode (`OPB_ENABLE = 1` + `HFI_BUFFER_DPB`), clear `DisableVideoDecoder = 0`.

### Non-Goals & Anti-Goals
- **Non-Goals**: Hardware video encoding (`H.264/HEVC/AV1` MFTs), UEFI/ACPI changes, `qcpep8750` changes, DRM/PlayReady secure decode.
- **Anti-Goals**: Completing DXVA fences on blank/zero buffers (green screen), silent SW fallback claimed as HW decode, any H.264/GPU-deep/OLED/S0ix regression, BSOD/TDR 4101, or touching Android UFS Disks 1–5.

## 3. Hard Constraints & Safety Invariants

1. **Android UFS Safety**: Verify Disks 1–5 are `IsOffline=True, IsReadOnly=True` before every driver install.
2. **PE / Signing / Integrity**:
   - Automated fail-closed check: PE `dwFileVersionLS` == INF `DriverVer` (`32.0.181.96` -> `0x00B50060`), and `dwProductVersionLS` cleanly synced/restored.
   - Leaf-sign with `-st 1704067200`, dual-hash CatalogVersion 2.0, `osslsigncode verify -catalog` PASS on `qcdxkm8480.sys`, `qcdx11arm64xum.dll`, `qcdx12arm64xum.dll`.
   - Preserve `DVRT 12:0x30B0` and verify 0 overlap with DVRT, `.reloc`, IAT, and GuardCF `GFIDS`.
3. **Standalone ARM64 Kernel Code Audits (`vpu_c2_xlat.elf`)**:
   - **0 relocations**, **0 `x18`/`w18`**, **0 FP/SIMD**, stack frame `<= 1024 B`, and Phase 1 size strictly **`<= 0x2D78` (`11,640 B`)** inside live-proven `v94` cave `0x1400EF100..0x1400F1E78`.
4. **Deployment Hygiene (`push_qcdx_v96.py`)**:
   - Stop any active `Np05jVpuBoot` trace before deleting/re-arming, use versioned staging (`vpu96_*`) and `C:\Temp\vpu96_seq.etl`, and auto-match any existing `v94` or `v95` base in DriverStore.

## 4. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
|---|---|---|---|
| **1. Phased Codec Bring-up (VP9 → HEVC → AV1)** | Phase 1 (`v96`): Code 31 fix + `v78` KMD patch hardening + full H.264 & VP9 HW Decode + mask HEVC/AV1 via `DisableVideoDecoder=0x10C0`. Phase 2 (`v97`): HEVC. Phase 3 (`v98`): AV1. | Fastest path to real YouTube HW Decode (1 reboot) and isolates firmware debugging to one codec per release; HEVC/AV1 follow cleanly in Phases 2–3. | **Selected by user** |
| **2. All-in-One Big Bang (`v96`)** | Ship Code 31 fix + VP9 + HEVC inline-RPS + AV1 OBU synthesizer + Film Grain Split Mode all in `v96`. | No temporary codec masking, but ~25–30 KB of untested kernel bitstream synthesis makes firmware rejections hard to isolate. | Rejected |
| **3. Diagnostic Spike First (`v96-diag`)** | Ship Code 31 fix + `inputIova` hex-dump probe only, implement codecs in `v97`. | Zero assumptions up front, but adds an extra reboot without fixing YouTube playback. | Rejected |

## 5. Architecture & Technical Design (Phase 1 `v96`)

### 5.1 Root-Cause Elimination for `v95` Code 31 (`0xC0000182`)

Live diagnostics proved `DxKmDdiAddDevice` completed cleanly on `v95` (`AcpiParseIORTTable` OK, `BootCount 1->2`, `Np05jErrTrace+0x0c == 0`), and the ONLY two real deltas from working `v94` were:
1. `patch_qcdx_v95.py:302` left PE `VS_FIXEDFILEINFO` at `32.0.181.94` (`0x00B5005E`) while INF had `32.0.181.95`.
2. `vpu_c2_xlat.bin` grew from `0x2D78` (`11,640 B`, ending `0x1400F1E78`) to `0x4444` (`17,476 B`, ending `0x1400F3544`).

**Phase 1 call (our call):** Eliminate **both** deltas simultaneously:
- Enforce `PE dwFileVersionLS == INF DriverVer` (`0x00B50060` = `32.0.181.96`) with a fail-closed assertion.
- Gate HEVC/AV1 synthesizers behind `#define XLAT_ENABLE_HEVC 0` / `#define XLAT_ENABLE_AV1 0` and share `static const u32` IPSC/OPSC tables so `vpu_c2_xlat.bin` stays strictly **`<= 0x2D78` (`11,640 B`)** inside `0x1400EF100..0x1400F1E78` (100% live-proven on `v94`), deferring the PE section #13 `.xlat` (`0x14095A000`) transition to Phase 2 (`v97`).

### 5.2 Hardening & Bugfixes for Pre-Existing `qcdxkm8480.sys v78` Patches (User-Requested Audit)

Full 94-block disassembly audit of `v78` (`qcdxkm8480.sys`) verified DVRT/reloc/IAT/GFIDS/Np05jErrTrace are clean, and identified **4 real bugs + dead-code cleanup** to fix directly in `patch_qcdx_v96.py` (with fail-closed expected-word checks):

1. **`[FIX-KMD1 — HIGH]` Fix `[P9y]` `BUF_1B0` / `BUF_1C0` 3,904-Byte (`0xF40`) Overlap (`0x1407dc540`, `0x1407dc550`)**:
   - In `VedInitVideoCore`, `[P9y]` shifted SFR to `0xDF061000`, causing `BUF_1B0` (`SFR + 0x1000 = 0xDF062000..0xDF063000`) to overlap SyncBuffer `BUF_1C0` (`0xDF0620C0..0xDF0630C0`, where our `CODEC_CONFIG` slots also live!) by `0xF40` bytes whenever `[x21+0x1d0] != 0`.
   - **Fix**: Keep SFR at `0xDF061000` (preserving `XlatLogSfr`) and patch `0x1407dc540` (`add w9, w8, #1, lsl #12`) and `0x1407dc550` (`add x8, x8, #1, lsl #12`) to offset `+0x41000` (`#0x41, lsl #12`), placing `BUF_1B0` cleanly at `0xDF0A2000..0xDF0A3000` inside the unused 256 KB `BUF_1A0` region (skipped by `[P9h]`). Zero overlap!
2. **`[FIX-KMD2 — MEDIUM]` Relocate `[P9z]` Cave Out of `VedCheckAndEnablePowerPlaneV2`'s `.pdata` Frame (`0x1407d6f58`, `0x1402c7f40`)**:
   - Currently `0x1407d6f58` branches to `0x1407e9dc0..0x1407e9ddc` (inside `VedCheckAndEnablePowerPlaneV2`'s `.pdata` entry) and issues `bl #0x1407d3200`, corrupting stack unwinding, and sets `orr w26, w26, #2` unconditionally even if `w0 < 0`.
   - **Fix**: Reclaim the orphaned 188-byte v47 cave at `.text 0x1402c7f40..0x1402c7ffc` (zero out dead bytes, place the 9-insn `[P9z]` cave at `0x1402c7f40` with `tbnz w0, #31, 0x1407d6f5c` guard before `orr w26, w26, #2`), repoint `0x1407d6f58 -> b 0x1402c7f40`, and NOP-clean the old `0x1407e9dc0..0x1407e9ddc` words.
3. **`[FIX-KMD3 — MEDIUM]` Restore `nResetCount` Guard in `VedPreResetEngine` (`0x140077498`)**:
   - `[P9v-2]` NOP'd `0x140077498` (`cbnz w8, #0x1400776dc`), allowing nested resets (`nResetCount > 0`) to double-call `VedDeInitVideoCore(0x2001)` on a faulted VPU.
   - **Fix**: Restore original instruction `cbnz w8, #0x1400776dc` (`0x35001228`) at `0x140077498`.
4. **`[FIX-KMD4 — LOW]` Clean Dead Code & Sync `VS_FIXEDFILEINFO`**:
   - Sync both `dwFileVersionLS` (`0x00B50060`) and `dwProductVersionLS` (`0x00000001` or `0x00B50060`).
   - Clean dead `mov w21, #3` at `fothk 0x1402c8d58` -> `nop` and unreachable `fothk 0x1402c8f20..0x1402c8f2c` -> `0`.

### 5.3 Phase 1 (`v96`): Full H.264 + VP9 HW Decode in `qcdxkm8480.sys` & `vpu_c2_xlat.c`

1. **VP9 `HFI_BUFFER_PERSIST_VP9D` Sizing (`[P13]`: `0x880000 -> 0x8E0000`)**:
   - On SM8750 Iris35 (`hfi_buffer_iris35.h:752,829-837`), `HFI_BUFFER_PERSIST_VP9D` requires **`0x8D6F00` (8.84 MB)** (embedding `0x880000` COMV + prob tables + frame info + tile offsets + HDR10 hist), and VP9 uses NO `HFI_BUFFER_COMV` or `HFI_BUFFER_NON_COMV`.
   - Patch the 3 verified `VedHfi8XHTDecCalcIntbufSize` (`FUN_14080ab00`) instructions (0 DVRT/reloc/IAT/GFIDS overlap):
     - `0x14080b2f0` (`foff 0x6baef0`): `0x52a0111b` (`mov w27, #0x880000`) -> `0x52a011db` (`mov w27, #0x8e0000`)
     - `0x14080b47c` (`foff 0x6bb07c`): `0x52a01101` (`mov w1, #0x880000`) -> `0x52a011c1` (`mov w1, #0x8e0000`)
     - `0x14080b4ac` (`foff 0x6bb0ac`): `0x52a01104` (`mov w4, #0x880000`) -> `0x52a011c4` (`mov w4, #0x8e0000`)
   - **VP9 buffer mapping in `vpu_c2_xlat.c`**:
     - `HFI_BUFFER_PERSIST` (`HFI_PORT_NONE`) <- `s->BinIova`, `s->BinSize` (`0x8E0000`, 9.3 MB > `0x8D6F00`)
     - `HFI_BUFFER_BIN` (`HFI_PORT_BITSTREAM`) <- `s->Scratch1Iova`, `s->Scratch1Size` (**100% uncarved**)
     - `HFI_BUFFER_LINE` (`HFI_PORT_BITSTREAM`) <- `s->PersistIova`, `s->PersistSize` (`line_size + 0x27000`)
     - Send NO `COMV`, NO `NON_COMV`, NO `PARTIAL_DATA` for VP9.

2. **VP9 Bitstream, Properties & Pre-IPSC Configuration**:
   - Windows DXVA VP9 sends complete raw VP9 frames in `inputIova` (`pl + 0x12C..0x138`); skip `CODEC_CONFIG` for VP9 (matches `msm_vidc_sun.c`).
   - Pre-IPSC `HFI_PROP_BUFFER_FW_MIN_OUT_CNT = 9` for VP9 (`4` for AVC).
   - `HFI_PROP_PROFILE = 0` (Profile 0 / 8-bit) or `2` (Profile 2 / 10-bit); `HFI_PROP_LEVEL = 11` (`LEVEL_6_0`, matching `msm_vidc_sun.c` so 4K60 VP9 is never rejected).
   - Subscribe `sun_vdec_psc_vp9` (`RESOLUTION`, `CROP_OFFSETS`, `LUMA_CHROMA_BIT_DEPTH`, `FW_MIN_OUT_CNT`, `PROFILE`, `LEVEL`) + `HFI_PROP_NO_OUTPUT` on input + `HFI_PROP_PICTURE_TYPE` on output.

3. **Invisible / Altref Frames (`show_frame == 0`), Fence Sync, & DPB Pool**:
   - Upgrade 16-entry fence FIFO from boolean `FenceIsDecode` to `FenceWaitMode`: `0 = CTRL` (complete when head), `1 = WAIT_RAW` (shown frame: complete on `HFI_BUFFER_RAW` done with `data_size > 0` and not `NOSHOW`/`PSC_LAST`), `2 = WAIT_BS` (invisible `show_frame == 0` altref frame: store `FenceBsSeq[slot] = s->FrameSeq` and complete ONLY when `HFI_CMD_BUFFER` done arrives on `HFI_PORT_BITSTREAM` with matching `timestamp >= FenceBsSeq` or `HFI_PROP_NO_OUTPUT`).
   - Track 32-bit `RawInFlightMask` per session; queue `s->DpbIova[dpbIdx]` on `show_frame == 0` too (if not already in flight) so Xtensa has reference storage in combined UBWC mode (`OPB_ENABLE = 0`), clear bit on `RAW_DONE`, and re-queue zero-byte `HFI_BUF_FW_FLAG_PSC_LAST` (`0x20000000`) or `HFI_GEN2_PICTURE_NOSHOW` (`0x40`) RAW completions without popping `WAIT_RAW` fences.
   - **Per-session fence matching (our call for Edge concurrency):** On `CloseActiveFenceV2`, match the session whose `PendingDecodeFrames > 0` or matching `syncIova` rather than blindly assuming `ActiveSessIdx`, preventing Edge hover-preview + main-player collisions (~40 B).
   - **Mid-stream DRC (our call):** Defer full mid-stream `STOP(RAW)` DRC reconfig to Phase 2 (`v97` on `.xlat`) unless Edge VP9 testing triggers an in-session second `IPSC`.
   - **MSGQ drain cap hardening:** Raise `XlatOnRead` drain loop cap `64U -> 256U` so 4K60 VP9 (`BS_DONE` + `RAW_DONE`) never strands packets in `MSGQ`.

4. **Linear vs UBWC (`0x00011007`) Handling (our call for Phase 1)**:
   - Intercept `DXVA_CMD_SESSION_PROP_V2` (`0x00011007`, `plSize >= 0x2C`, `pl+0x08 = dxvaSessId`, `pl+0x20 == 0x1003`, `pl+0x24 == 2`, `pl+0x28 = fmtCode`: `0x0002` NV12 linear, `0x8002` NV12 UBWC, `0x4003` P010 linear, `0xC002` TP10 UBWC).
   - Record `s->DpbFmtCode`, select `HFI_COLOR_FMT_NV12_UBWC` (2) vs `HFI_COLOR_FMT_TP10_UBWC` (4), and log `C2XLAT FMT: c=%u f=0x%x` so we detect immediately if Edge/MF ever requests linear output. Phase 1 (`v96`) targets **UBWC-only** (keeping within `<= 0x2D78`); if any VP9 8-bit/10-bit client requests linear output, Split Mode (`OPB_ENABLE = 1` + `HFI_BUFFER_DPB`) will be pulled into `v97` on `.xlat`.

5. **Temporary Codec Mask (`DisableVideoDecoder = 0x000010C0`) — User Decision: Option A**:
   - Verified KMD path: `HKLM\SOFTWARE\QCOM\Drivers\DxKMD\VIDEO\DisableVideoDecoder` (`REG_DWORD = 0x000010C0`: bit 12 AV1 + bits 6–7 HEVC Main/Main10; leaves H.264 + VP9 8-bit & 10-bit enabled).
   - **Option A (approved by user)**: Set via live registry write in `push_qcdx_v96.py` (keep `qcdx8480.inf` untouched and do not sync Desktop `.7z` yet) for fastest `v96 -> v97 -> v98` iteration.

## 6. Verification Plan (Phase 1 `v96`)

1. **Build-time fail-closed gates (`patch_qcdx_v96.py`)**:
   - `len(vpu_c2_xlat.bin) <= 0x2D78`, `0` relocs, `0` `x18`, `0` FP/SIMD, frame `<= 1024 B`, `0` DVRT/reloc/IAT/GFIDS overlaps, `DVRT 12:0x30B0` intact, `PE Version == INF DriverVer == 32.0.181.96`, `osslsigncode verify -catalog` PASS.
2. **Post-reboot device health**:
   - `ACPI\VEN_QCOM&DEV_0F36` Status = `OK` (`32.0.181.96`), `MINIDUMPS = 5`, `TDR 4101 = 0`, `qcpep8750 v6.12.2.0` OK, GPU Tier 4 `deep` active.
3. **Automated & live decode verification**:
   - **H.264 regression**: `run_vpu84_decode.ps1`, `test_multires.ps1` (360p/720p/1080p MAE), `test_v92_stress.ps1` (6-session recycle + 4K).
   - **VP9 automated MAE**: Pre-encoded 720p & 1080p VP9 clips (both keyframe-only and inter+altref `show_frame == 0`, plus 10-bit P010 & 4K60 probe clips) decoded via C# MF `SourceReader` (using installed `Microsoft.VP9VideoExtensions`) + `DXGIDeviceManager` + D3D11 staging readback (MAE `<= 10.0`), plus `vpu96_seq.etl` audit (`C2XLAT FMT/IPSC/OPSC/RAW_DONE`, 0 `VFW_DBG` fatal/error).
   - **Live YouTube test**: User opens YouTube in Edge ("Stats for nerds" shows `vp09`, real video, zero green screen).
