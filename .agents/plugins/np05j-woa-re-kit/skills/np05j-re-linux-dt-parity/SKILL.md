---
name: np05j-re-linux-dt-parity
description: Correlate stock RedMagicOS 11.0.17 Linux kernel modules (.ko from vendor_boot.img) and silicon DTS/DTBO (vendor_boot_5.dts, dtbo_35, NFDT_LIVE) against Mu-Silicium DSDT.asl, MemoryMapLib, and Windows WDF drivers on NP05J SM8750P.
---

# Linux `.ko` & Device Tree -> ACPI / Windows Driver Parity (NP05J)

Use this skill when porting hardware behavior from RedMagicOS 11.0.17 (`vendor_boot.img`, `dtbo_35`, `vendor_boot_5.dts`) to Mu-Silicium ACPI (`DSDT.asl`, `IORT`, `APIC`, `PPTT`) and custom Windows 11 ARM64 WDF drivers (`Np05j*`, `SynapticsTcmSpi`).

## Workflow

1. **Always Use Real Silicon DTS/DTBO as Ground Truth:**
   - Never assume SC8480XP or generic QCOM DTS values match NP05J. Verify against live `NFDT_LIVE_*.dtb` (from ramdump) or `vendor_boot_5.dts` + `dtbo_35`.
2. **Fast Cross-Lookup (`< 1s`):**
   - Call `np05j-re-mcp:dtbo_acpi_lookup(query)` or `np05j-re-mcp:arm64_gic_irq_map(irq)` (or `python3 scripts/ko_dtbo_correlate.py <query> <dts_or_dsdt_paths...>`) to compare MMIO base, GIC SPI (`GSIV = SPI + 32`), `dma-coherent` (`_CCA`), GPIO pins, and regulators across DTS and DSDT simultaneously.
3. **Pure-Python CPIO (`newc`) `.ko` Extraction & Disassembly:**
   - All 311 OEM boot modules on NP05J reside inside `vendor_boot.img` LZ4 CPIO ramdisk (no `vendor_dlkm.img` in rescue pack). Extract read-only into `scratch/` and inspect key ZTE tuning modules (`zte_tpd.ko`, `soc_fan.ko`, `leds-qcom-lpg.ko`, `haptic_86938.ko`, `zte_led.ko`, `qti_battery_charger.ko`, `ah1898_hall.ko`, `zte_pump.ko`, `fmtag.ko`, `nb7vpq904m.ko`, `dwc3-msm.ko`).
4. **Apply DT -> ACPI Translation Rules (see [dt-to-acpi-translation.md](./references/dt-to-acpi-translation.md)):**
   - `interrupts = <0x00 SPI flags>` -> ACPI Extended Interrupt `GSIV = SPI + 32` (`flags=0x04` -> Level ActiveHigh).
   - `dma-coherent;` present -> `_CCA = One` (`UFS0`, `URS0`); absent -> `_CCA = Zero` (`I2C3`, `I2C4`, `I2C8`).
   - Verify `pinctrl-sun.ko` `sun_pdc_map[]` when translating TLMM GPIO wakeup pins to PDC GSIVs (e.g. `GPIO 162 -> PDC 109 -> SPI 620 -> GSIV 652 / 0x28C`).
