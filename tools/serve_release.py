#!/usr/bin/env python3
"""
serve_release.py — Lightweight Range-capable HTTP Download Portal for NP05J SM8750 WoA Release Archives.
"""

import html
import mimetypes
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

ROOT = Path("/home/antigravity/np05j-woa/out/release")
BOOT_IMG = ROOT / "boot-np05j.img"
PORT = int(os.environ.get("PORT", "8750"))


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n:.2f} GB"


def load_sha256() -> dict[str, str]:
    sums: dict[str, str] = {}
    p = ROOT / "SHA256SUMS.txt"
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                sums[parts[1].lstrip("*")] = parts[0]
    return sums


def resolve_file(name: str) -> Path | None:
    clean = Path(unquote(name).lstrip("/")).name
    if not clean:
        return None
    if clean == "boot-np05j.img" and BOOT_IMG.is_file():
        return BOOT_IMG
    cand = (ROOT / clean).resolve()
    if cand.parent == ROOT.resolve() and cand.is_file():
        return cand
    return None


class ReleaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"[HTTP] {self.address_string()} - {fmt % args}", flush=True)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._serve_index()
            return
        fp = resolve_file(path)
        if fp is None:
            self.send_error(404, "File not found")
            return
        self._serve_file(fp, head_only=False)

    def do_HEAD(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            body = self._render_index().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return
        fp = resolve_file(path)
        if fp is None:
            self.send_error(404, "File not found")
            return
        self._serve_file(fp, head_only=True)

    def _render_index(self) -> str:
        sums = load_sha256()
        items = [
            (
                "NP05J_CPU_GPU_BT_3Mbps_Optimization_v2.8.zip",
                "LATEST ALL-IN-ONE PACK v2.8 — CPU DVFS + GPU IFPC/Slumber + Bluetooth UART 3.0/3.2 Mbps + UCSI + Audio Fix (Np05jStubPep v4.9.1.0 early PoFxRegisterPluginEx in DriverEntry + complete PPM + UAR1 0x0011E77C 48/51.2MHz BT RCG with M/N/D/DFSR telemetry | qcuart8480 v685.13804.30.3 + qcbluetooth8480 v685.13804.30.7 [3.0 Mbps default + Switch_BT_Baud.cmd] | Np05jHwDaemon v2.7 + np05jctl v2.8 [[CPU PPM ] + [BT UAR1 ] + [GPU PEP ]] | Optional AcxProxyAPO audio crash fix & rollback scripts)",
                ROOT / "NP05J_CPU_GPU_BT_3Mbps_Optimization_v2.8.zip",
                True,
            ),
            (
                "NP05J_CPU_GPU_Power_Optimization_v2.7.zip",
                "LATEST STANDALONE OPTIMIZATION PACK v2.7 — Full Oryon CPU DVFS + GPU IFPC/Slumber + UcmUcsi + Audio APO Fix (Np05jStubPep v4.9.0.0 calls PoFxRegisterPluginEx in DriverEntry BEFORE FxPPM enumerates CPU0..7 [fixes Kernel-Processor-Power ID=55 No Idle/Perf States stuck at 2746/3514 MHz] + completes PARK_SELECTION_V2/PARK_MASK/BOOT_VETOES/RESIDENCIES + 96B CPU PPM IOCTL | Np05jHwDaemon v2.7 direct powrprof.dll API enforcement across all 11 SUB_PROCESSOR settings [zero powercfg spawns] + one-shot UcmUcsi Code 43 recovery | np05jctl v2.7 live [CPU PPM ] readout | Optional Fix_Audio_Disable_Crashing_AcxProxyAPO.cmd)",
                ROOT / "NP05J_CPU_GPU_Power_Optimization_v2.7.zip",
                True,
            ),
            (
                "NP05J_GPU_Power_IFPC_Slumber_Fix_v2.6.zip",
                "LATEST STANDALONE HOTFIX — Adreno 830 ICG/IFPC/Slumber PEP + Cool Idle v2.6 (Np05jStubPep v4.7.0.0 GPU0 Comp #1 Slumber PEP Mode 0/1/2 + live 80B IOCTL telemetry + immediate SCMI thermal cap clamp + UAR1 BT fix | Np05jHwDaemon v2.6 fixes legacy IddDisplay ghost-monitor & Oryon Prime-core scheduling heat bugs [SCHEDPOLICY=4, SHORTSCHEDPOLICY=3 fixed ...654b GUID, CPMINCORES1=0] + volatile anti-cascade Event Log auto-rollback | np05jctl v2.6 5-tier gpu-power CLI safe|icg|ifpc|slumber|deep [default: ifpc = DisableICG=0, SleepMode=3, PEP=0, zero KMD binary patch needed] + online Restore_GPU_Safe.cmd & WinRE_Offline_GPU_Safe.cmd)",
                ROOT / "NP05J_GPU_Power_IFPC_Slumber_Fix_v2.6.zip",
                True,
            ),
            (
                "NP05J_GPU_Production_Policy_v2.5.zip",
                "STANDALONE HOTFIX — Adreno 830 Production GPU Policy (hardware clock gating ON for cooler idle, IFPC kept off for stability, Balance DCVS 120Hz/55%/832MHz, TdrDelay=5/TdrDdiDelay=10, Np05jHwDaemon v2.5 auto-rollback on TDR/BSOD/power-loss + np05jctl gpu tier safe|icg|stock; run Install_GPU_Production_Policy.cmd as Admin, Restore_GPU_Safe.cmd to undo)",
                ROOT / "NP05J_GPU_Production_Policy_v2.5.zip",
                True,
            ),
            (
                "NP05J_CoolIdle_SurfaceButtons_Fix_v2.5.zip",
                "STANDALONE HOTFIX — Cooler Idle + Surface-Style Buttons (Np05jButtonsHall v2.5: Power hold 1.5s = Slide to shut down, Power+VolUp = Screenshot, Power+VolDown = Ctrl+Alt+Del, tap = screen off/on | Np05jHwDaemon v2.4 SlideToShutDown launcher | SynapticsTcmSpi v3.2 screen-off doze | Np05jRgbLed v2.12 lights-off with screen + adaptive TFA watchdog | Np05jThermalPerf v4.3; run Install_CoolIdle_SurfaceButtons.cmd as Admin)",
                ROOT / "NP05J_CoolIdle_SurfaceButtons_Fix_v2.5.zip",
                True,
            ),
            (
                "NP05J_UcmUcsi_Stability_Fix_v685.13804.20.7.zip",
                "STANDALONE HOTFIX — UCM-UCSI Stability & Anti-Timeout Fix (qcpmicglink8480 v685.13804.20.7 disables S0 Idle D3 GLINK teardown, spinlock-protects UCSI_READ 0x11, retries UCSI_IOCTL_Write/Read + maps STATUS_IO_TIMEOUT cleanly without stale CCI, bumps SendData wait 900ms->2000ms + Np05jThermalPerf v4.3.0.0 10s poll/cached tag & WDF IdleInWorkingState=0; extract & run Install_UcmUcsi_Fix.cmd as Admin!)",
                ROOT / "NP05J_UcmUcsi_Stability_Fix_v685.13804.20.7.zip",
                True,
            ),
            (
                "NP05J_DisplayWake_PowerBtn_Fix_v32.0.181.42.zip",
                "STANDALONE HOTFIX — Display Wake & Power Button Fix (qcdx8480 v32.0.181.42 Seamless DSI Soft-Blank/Wake [DCS 0x28/0x29 + cached DBV 0x51, preserves SM8750 3nm Dual-DSI PHY/PLL] + Np05jButtonsHall v2.4.0.0 Display-State Power Toggle + Left Shift wake pulse + Miniport\\DISPLAY\\PreventPowerCollapse=1 + PBUTTONACTION=4 Turn off display; extract & run Install_DisplayWake_Fix.cmd as Admin!)",
                ROOT / "NP05J_DisplayWake_PowerBtn_Fix_v32.0.181.42.zip",
                True,
            ),
            (
                "NP05J-Drivers-All-Desktop.7z",
                "LATEST v2612.08-r32 All-in-One Desktop Driver Pack (UCM-UCSI Stable + Live Battery qcpmicglink8480 v685.13804.20.7 + WDF IdleInWorkingState=0 + Np05jThermalPerf v4.3 + Adreno 830 v32.0.181.42 Seamless DSI DisplayWake + Np05jButtonsHall v2.4 Display-State Power Toggle + PreventPowerCollapse=1 + PBUTTONACTION=4 + NP05J_Audio_Bringup_v1.28 integrated in tools/AudioBringup/ with 4 .acdb profiles + Native ACX + Dual WCD9395 Mics + np05j_smmu500 v5.9 / qciommu8480 v10.15 + np05jctl.exe)",
                ROOT / "NP05J-Drivers-All-Desktop.7z",
                True,
            ),
            (
                "NP05J_Battery_Fix_v20.6.zip",
                "STANDALONE HOTFIX — qcpmicglink8480.sys v685.13804.20.6 Live Battery Percentage Fix (bridges ADSP ChargerPD opcode 0x30 BATT_CAPACITY 0..10000 centi-% & fixes Rate µW->mW sign convention + forced qcpmicglink8480_v20_6.sys ImagePath deployment + bundled Root CA & Leaf certs; extract & run Install_Battery_Fix.cmd as Admin!)",
                ROOT / "NP05J_Battery_Fix_v20.6.zip",
                True,
            ),
            (
                "NP05J_Audio_Bringup_v1.28.zip",
                "STANDALONE BUNDLE — NP05J Audio Bringup v1.28 (Native Windows 11 ACX Audio Enhancements qcasd v5118.125.0.4 + CRD Ext v20.11 + Hexagon ADSP ACDB v1.0.4466.1816 + 4 .acdb EQ Profiles + Np05jRgbLed v2.11.0.0 TFA9874 + Dual WCD9395 Mics + WinRE offline recovery scripts)",
                ROOT / "NP05J_Audio_Bringup_v1.28.zip",
                True,
            ),
            (
                "boot-np05j-s5-pldpep.img",
                "LATEST Stage-5 Production UEFI Boot Image — RELEASE (4224 MHz LPDDR5X + 1066 MHz SHUB/LLCC + PLD-PEP Shared Mem + IORT kgsl_smmu + Optimized DXEs/Libs; test via fastboot boot)",
                ROOT / "boot-np05j-s5-pldpep.img",
                True,
            ),
            (
                "boot-np05j-s5-pldpep-debug.img",
                "LATEST Stage-5 UEFI Boot Image — DEBUG (On-Screen FrameBufferSerialPortLib Logs + 4224 MHz LPDDR5X + 1066 MHz SHUB/LLCC + PLD-PEP)",
                ROOT / "boot-np05j-s5-pldpep-debug.img",
                True,
            ),
            (
                "NP05J-Drivers-v2612.06-Desktop.7z",
                "PRODUCTION DUO-WOA DESKTOP DRIVER PACK (DriverUpdater .7z — Masterplan v2 Phases 0-7): OnlineUpdater.cmd + OfflineUpdater.cmd + DriverUpdater/{AMD64,ARM64} + 94 ported SC8480XP + 11 custom NP05J WDF/UMDF drivers (Path B Np05jDisplayCtrl + Np05jIddDisplay 165Hz HDR10 ARR + Np05jChargeBypass + Np05jSmmuv2 v5.0 + Np05jStubPep + Np05jThermalPerf + SynapticsTcmSpi + Buttons/Hall/RGB/Haptics/AudioAmp) + qcdx8480 v32.0.146.6 + native ARM64 np05jctl.exe & Np05jHwDaemon.exe + 3 ICC v4.3 profiles!",
                ROOT / "NP05J-Drivers-v2612.06-Desktop.7z",
                True,
            ),
            (
                "np05j-perf-hotfix.zip",
                "PRODUCTION HOTFIX v5.0 / GPU v32.0.146.6 + Path B OLED Display + Charge Bypass + Native Control Center (NO win.img re-flash needed!): Np05jStubPep + Np05jThermalPerf + SynapticsTcmSpi + Np05jButtonsHall (P0 PowerBtn/Lid fix) + Np05jRgbLed (VHF LampArray) + Np05jHaptics (VHF/4D/RAM) + Np05jAudioAmp (tfa98xx.cnt) + Np05jChargeBypass + Np05jDisplayCtrl + Np05jIddDisplay + Np05jSmmuv2 v5.0 + qciommu8480 v10.5 + QcPmicGlink8480 v20.1 + qcdx8480 v32.0.146.6 + np05jctl.exe + Np05jHwDaemon.exe. Extract & run Install-Perf-Hotfix.cmd as Admin!",
                ROOT / "np05j-perf-hotfix.zip",
                True,
            ),
            (
                "np05j-touch-hotfix.zip",
                "HOTFIX v3.1.0.0 — SynapticsTcmSpi Touch Fix (Fixes WdfDeviceCreate 0xC0000079 -> INF SDDL, Himax false-positive hijack, deterministic TLMM GPIO48..51 SPI4, TCM v2 BUSY/seq + MS Touchscreen HID + bundled certs & Read-Touch-Diag.ps1).",
                ROOT / "np05j-touch-hotfix.zip",
                False,
            ),
            (
                "boot-np05j-safe-debug.img",
                "ULTRA-SAFE Stage 0 Minimal First-Boot / Bisect UEFI Image — DEBUG (672B Gunyah-Safe Zero-Overwrite KEP [ZERO dc cvau, ZERO 0x28cce4 corrupt, ZERO-stack IRM] + NO GIC-ITS + NO MMIO QTMR + NO GPU0/PCI0/TREE/THRM/GIO0 — CPU0..7 + GICv3 + UFS0 + USB0 + PEP0 + GOP ONLY! Use this FIRST on existing win.img to reach Windows Desktop and apply NP05J-Drivers-v2612.06-Desktop.7z!).",
                ROOT / "boot-np05j-safe-debug.img",
                True,
            ),
            (
                "boot-np05j.img",
                "Safe Stage 4 UEFI Boot Image — RELEASE (672B Gunyah-Safe Zero-Overwrite KEP + TREE SMC disabled + Fail-Safe PCIe0 ECAM Blocker + GIC-ITS MADT 744B + MCFG 0x40000000 + KD-USB DBG2 0x0A600000 + Stage-4 IORT 152B + hardened fastboot oem smmu-probe/boot-adsp/boot-cdsp-dtb/boot-cdsp + 14/14 DXE Patches).",
                BOOT_IMG,
                True,
            ),
            (
                "boot-np05j-allstages.img",
                "ALL-IN-ONE Stage 1->6 Full UEFI Boot Image (RELEASE — Stage 6 S0ix + GIC-ITS + MCFG 0x40000000 + KD-USB DBG2 + IORT 488B kgsl_smmu ONLY + Path B DISP/IDD0 + LID0/TZC0/CHRG + Clean Zero-Cycle DSDT).",
                ROOT / "boot-np05j-allstages.img",
                True,
            ),
            (
                "boot-np05j-allstages-debug.img",
                "ALL-IN-ONE Stage 1->6 Full UEFI Boot Image (DEBUG w/ On-Screen FrameBufferSerialPortLib Logs + fastboot oem smmu-probe/boot-cdsp + GIC-ITS + MCFG 0x40000000 + KD-USB DBG2).",
                ROOT / "boot-np05j-allstages-debug.img",
                True,
            ),
            (
                "boot-np05j-gpu.img",
                "RECOMMENDED Stage 1->5 Production UEFI Boot Image (PAIR WITH NP05J-Drivers-v2612.06-Desktop.7z or np05j-perf-hotfix.zip!: Adreno 830 v2 + Path B OLED Display NUBI0505/NUBI0506 + ChargeBypass NUBI0507 + LID0/TZC0 + 2x DDR/SHUB + Dynamic _CPC v3 + GIC-ITS + MCFG 0x40000000 + KD-USB DBG2 + IORT 488B kgsl_smmu ONLY + fastboot oem smmu-probe/boot-cdsp!).",
                ROOT / "boot-np05j-gpu.img",
                True,
            ),
            (
                "boot-np05j-gpu-debug.img",
                "Stage 1->5 Production UEFI Boot Image — DEBUG (On-Screen FrameBufferSerialPortLib Logs + Adreno 830 v2 + Path B OLED Display NUBI0505/NUBI0506 + ChargeBypass NUBI0507 + LID0/TZC0 + 2x DDR/SHUB + Dynamic _CPC v3 + GIC-ITS + MCFG 0x40000000 + KD-USB DBG2 + IORT 488B kgsl_smmu ONLY + fastboot oem smmu-probe/boot-cdsp!).",
                ROOT / "boot-np05j-gpu-debug.img",
                True,
            ),
            (
                "win.img.zst",
                "Zstd-Compressed Fastboot 4Kn win.img (~2.4x Smaller Download — decompress with 'zstd -d win.img.zst' before 'fastboot flash win win.img'). Apply NP05J-Drivers-v2612.06-Desktop.7z or np05j-perf-hotfix.zip on top for Masterplan v2 updates.",
                ROOT / "win.img.zst",
                True,
            ),
            (
                "win.img",
                "Fastboot-Ready 4Kn NTFS Windows 11 Pro ARM64 (26100.4349) Sparse Image.",
                ROOT / "win.img",
                False,
            ),
            (
                "esp.img",
                "Fastboot-Ready 4Kn FAT32 EFI System Partition (Windows 11 24H2 ARM64 bootmgfw.efi/BOOTAA64.EFI + GUID-independent 'locate' BCD + hypervisorlaunchtype off + testsigning on + nointegritychecks on).",
                ROOT / "esp.img",
                False,
            ),
            (
                "np05j-gpu-adreno830-pack.zip",
                "Adreno 830 v2 GPU (qcdx8480 v32.0.146.6) + Path B OLED Display Stack (Np05jDisplayCtrl + Np05jIddDisplay 165Hz HDR10 ARR) + Np05jSmmuv2 v5.0 + HX8874 DPPS + 3 ICC v4.3 Profiles.",
                ROOT / "np05j-gpu-adreno830-pack.zip",
                True,
            ),
            (
                "np05j-drivers-control-pack.zip",
                "Complete SM8750 EL1 Production Drivers & Control Center Pack (94 Ported SC8480XP + 11 Custom NP05J WDF/UMDF + np05jctl.exe + Np05jHwDaemon.exe, ALL Leaf-signed Cat v2).",
                ROOT / "np05j-drivers-control-pack.zip",
                True,
            ),
            (
                "boot-np05j-debug.img",
                "Safe Stage 4 UEFI Boot Image — DEBUG (On-Screen FrameBufferSerialPortLib Logs + fastboot oem smmu-probe/boot-cdsp + GIC-ITS + MCFG 0x40000000 + KD-USB DBG2).",
                ROOT / "boot-np05j-debug.img",
                False,
            ),
            (
                "np05j-sm8750-woa-complete.zip",
                "Complete All-in-One Bundle — All 5 UEFI Images + Full 6-Stage SM8750 Production Driver Tree (94 Ported + 11 Custom WDF/UMDF + 2 Native ARM64 EXEs, Cat v2 + patchkit_lock.json) + 3 ICC v4.3 Profiles + Custom WDF/UMDF C/C++ Source + Mu-Silicium NP05J/ACPI/Patched DXEs + Certs + Tools + Docs.",
                ROOT / "np05j-sm8750-woa-complete.zip",
                True,
            ),
            (
                "np05j-sm8750-woa-uefi-tools-docs.zip",
                "Lightweight UEFI + Tools + Docs Bundle — All 5 UEFI Images + Patched Stock DXEs (14/14) + Fixed ACPI Stages 1-6 & 7 .aslc Tables + Custom WDF/UMDF/EXE Source + patchkit_lock.json + ICC v4.3 Profiles + Scripts + Certs + Docs.",
                ROOT / "np05j-sm8750-woa-uefi-tools-docs.zip",
                True,
            ),
            (
                "np05j_dism_build.log",
                "Full Real Microsoft WinPE ARM64 Build Verification Log (bcdboot + bcdedit + 3 offline hives + Oryon Power Profiles + legacy purge + DISM /Add-Driver 109 INFs + /Get-Drivers + Np05jSmmuv2.sys & ICC v4.3 audit).",
                ROOT / "np05j_dism_build.log",
                False,
            ),
            (
                "SHA256SUMS.txt",
                "SHA-256 Checksum Manifest for all release files.",
                ROOT / "SHA256SUMS.txt",
                False,
            ),
        ]
        cards = []
        for fname, desc, fp, primary in items:
            if not fp.is_file():
                continue
            sz = human_size(fp.stat().st_size)
            sha = sums.get(fname, "")
            sha_html = f'<div class="sha">SHA-256: <code>{html.escape(sha)}</code></div>' if sha else ""
            btn_cls = "btn primary" if primary else "btn"
            cards.append(
                f"""
                <div class="card{' featured' if primary else ''}">
                  <div class="meta">
                    <div class="title">{html.escape(fname)}</div>
                    <div class="size">{html.escape(sz)}</div>
                  </div>
                  <p class="desc">{html.escape(desc)}</p>
                  {sha_html}
                  <a class="{btn_cls}" href="/{html.escape(fname)}" download="{html.escape(fname)}">Download {html.escape(fname)}</a>
                </div>
                """
            )
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>NP05J SM8750 WoA Full-Patch Release Downloads</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 32px 20px; }}
  .wrap {{ max-width: 860px; margin: 0 auto; }}
  h1 {{ font-size: 24px; margin: 0 0 8px; color: #58a6ff; }}
  .sub {{ color: #8b949e; margin: 0 0 24px; font-size: 14px; }}
  .badge {{ display: inline-block; background: #1f6feb22; border: 1px solid #388bfd66; color: #79c0ff; padding: 4px 12px; border-radius: 999px; font-size: 12px; margin-bottom: 14px; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }}
  .card.featured {{ border-color: #388bfd; background: #161b22; box-shadow: 0 0 0 1px #388bfd44; }}
  .meta {{ display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; }}
  .title {{ font-weight: 600; font-size: 16px; color: #f0f6fc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .size {{ font-size: 13px; color: #3fb950; font-weight: 600; }}
  .desc {{ margin: 8px 0 12px; color: #b1bac4; font-size: 14px; line-height: 1.5; }}
  .sha {{ font-size: 12px; color: #8b949e; margin-bottom: 14px; word-break: break-all; }}
  code {{ background: #0d1117; padding: 2px 6px; border-radius: 4px; color: #d2a8ff; }}
  .btn {{ display: inline-block; padding: 9px 16px; border-radius: 8px; text-decoration: none; font-weight: 600; font-size: 14px; background: #21262d; color: #f0f6fc; border: 1px solid #363b42; }}
  .btn:hover {{ background: #30363d; }}
  .btn.primary {{ background: #238636; border-color: #2ea043; color: #fff; }}
  .btn.primary:hover {{ background: #2ea043; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="badge">SM8750 / SM8750P (NP05J EL1) &bull; 14/14 Gates PASS &bull; Hexagon DSP+NPU &bull; Wi-Fi 7 &bull; HDR10/DPPS/ICC &bull; Oryon Power &bull; Native Tablet Mode &bull; 100+8 Cat v2</div>
    <h1>nubia REDMAGIC Astra (NP05J) — SM8750 Production Full-Patch WoA</h1>
    <p class="sub">Adreno 830 v2 D3D12 + Dual-DSI 165Hz HDR10/10-bpc &bull; Hexagon ADSP/CDSP/NPU &bull; Wi-Fi 7 WCN7861 &bull; USB-C PD 56W+ &bull; 4Kn Fastboot Win11 ARM64</p>
    {''.join(cards)}
  </div>
</body>
</html>"""

    def _serve_index(self):
        body = self._render_index().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, fp: Path, head_only: bool):
        size = fp.stat().st_size
        ctype = mimetypes.guess_type(fp.name)[0] or "application/octet-stream"
        start, end = 0, size - 1
        status = 200
        rng = self.headers.get("Range")
        if rng:
            m = re.match(r"bytes=(\d*)-(\d*)", rng.strip())
            if m:
                s_str, e_str = m.groups()
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else size - 1
                elif e_str:
                    start = max(0, size - int(e_str))
                    end = size - 1
                if start >= size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    return
                end = min(end, size - 1)
                status = 206

        length = end - start + 1
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Disposition", f'attachment; filename="{fp.name}"')
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if head_only:
            return

        with fp.open("rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except BrokenPipeError:
                    break
                remaining -= len(chunk)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), ReleaseHandler)
    print(f"[READY] NP05J Release Download Portal listening on http://localhost:{PORT}", flush=True)
    srv.serve_forever()
