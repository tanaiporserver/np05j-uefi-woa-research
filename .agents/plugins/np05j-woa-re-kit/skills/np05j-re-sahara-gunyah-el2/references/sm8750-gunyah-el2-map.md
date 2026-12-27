# NP05J SM8750P Gunyah EL2, Sahara Manifest & vGIC Forensics Map

## 1. Key Physical Memory Landmarks (Verified Live Ramdumps)
- `0x80000000..0x80200000`: Gunyah EL2 `HYP_CORE` (`VBAR_EL2 = 0x80002000`, `HVC64` table `0x80003840`)
- `0x80200000..0x80240000`: `HYP_DATA`
- `0x80240000..0x80800000`: `HYP_VCPU_VGIC` (VCPUs, EL2 stacks, `vic_t`, `spi_sources[]`)
- `0x80280000..0x802C0000`: `HYP_LOG` (ring log of core boots & EL2 asserts)
- `0x80800000..0x80D80000`: `GUNYAH_RM` (`rmlog 0x8087a000`, live RM DTBO `0x8088e080`)
- `0x819F5000..0x819F6000`: `FDT_MAILBOX` (`GRMH @ +0xF00`, `HYPM @ +0xF80`, `NFDT @ +0xFC0`)
- `0x825A0000..0x82600000`: `Hyp_Mem_DB` + `mpd_region @ 0x825C0000 (+128 KiB)`
- `0x82600000..0x82700000`: `Global_SYNC` (`HYP_ASSIGN SMC64 0x42000c16` -> `{HLOS:RW, CDSP:RW}`)
- `0xA7100000..0xA7400000`: MU-UEFI FD (`FD_BASE`, `FD_SIZE = 0x300000`)
- `0xFC800000..0xFD800000`: GOP Framebuffer (`1920x1504` BGRA)
- `0x880000000`: Windows `ntoskrnl.exe` PA (High DDR)
- `0x8AF300000..0x8C0000000`: `HYP_HIGH_CARVEOUT` (EL2 L3 PTEs `0x8B12C0000..`, `HYP AC Heap 0x8B32E0000+2M`)

## 2. Gunyah EL2 `vgic_gicd_set_irouter` Bug (`deliver.c:1976`)
- **`vgic_gicd_set_irouter` (`0x8006b4c0`)**:
  - When Windows HAL (`HalpGicSetLineState` @ `ntoskrnl+0x4b2d9c`: `str x13, [x12, w8, uxtw]`) writes `GICD_IROUTER<n>` (`0x16006000 + INTID*8`) while SPI `<n>` is `ENABLED` (bit 3), `PENDING` (`0x1c0`), `IS_HW=1` (bit 11), and unlisted (`bit 0 == 0`):
  - `0x8006b70c: mov x3, xzr` passes `source = NULL` to `0x80065010` (`vgic_sync_one_irq`) BEFORE calling `vgic_find_source` (`0x8006b724`).
  - `0x80065298` clears `0xa02` (including `IS_HW`) in `*dstate` via `cas`, passes pre-clear `IS_HW=1` and `source=NULL` into `0x80066070` (`vgic_list_irq`), which hits `0x80066158: cbz x27, 0x80066264` -> `assert_failed` (`0x800cdac4`) -> `bl 0x80003d70` (`TZ_SECURE_WDOG_TRIGGER_ID`).
- **Observed Crashing INTIDs on NP05J:**
  - `INTID 115` (`0x73`, `SPI 83`, `GICD_IROUTER 0x16006398`): `GPU0` `MDP_REGS` VSYNC
  - `INTID 499` (`0x1F3`, `SPI 467`, `GICD_IROUTER 0x16006f98`): `I2C3` `qupv3_hub_i2c3 @ 0x0098C000` (`TFA0` + `RGB0`)
- **Mitigation:** Lock `INTSTEERMODE = 4`, `CPMINCORES = 100%` (offline hive + `Np05jIntSteerBoot.exe`), and quiesce/mask `INTID 115` & `INTID 499` (plus `GICD_ICENABLER`/`ICPENDR`) in UEFI before `ExitBootServices()`.

## 3. Reserved Gunyah & VMID `0x2d` Resources (Never Collide)
- **VMID `0x2d` MMIO:** `0x00407000` (4 KiB), `0x00824000` (16 KiB), `0x00A24000` (16 KiB)
- **Reserved SPIs (GIC SPI, add +32 for INTID):** `279` (`gpi_dma1`), `316` (`apps_smmu`), `612` (`reserved_dev_irq`), `625` (`VMID 0x2d PDC`), `960`/`961` (`Gunyah RM TX/RX`, INTID `992`/`993`), `962` (`qcom,scm-v1.1`, INTID `994`).
- **Usable Cores (`rm_env.usable_cores = 0x33f`):** indices `0..5, 8, 9` (`MPIDR 0x000..0x500`, `0x10000..0x10100`; indices `6, 7` absent).
