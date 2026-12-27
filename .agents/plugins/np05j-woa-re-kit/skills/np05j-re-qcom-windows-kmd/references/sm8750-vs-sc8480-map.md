# SM8750P (NP05J Pakala) vs SC8480XP Driver Compatibility Map

## Verified Silicon & EL1-under-Gunyah Delta Table

| Subsystem / Driver | SC8480XP / Stock Assumption | SM8750P (NP05J) Observed Reality | Required Mitigation |
| :--- | :--- | :--- | :--- |
| **`qcpep8750.sys`** (`cpuss-sleep-stats`) | Allows `[0x17840000..0x17854000)`, reads `0x17850000` | `[0x17848000..0x17851000)` & `[0x17852000..0x179D5000)` are TZ XPU-locked (`0x80000001`) and unmapped in `hyp.img` -> **WHEA `0x124` (`Param1=0x11` SEA)** | Allowlist ONLY `[0x17851000..0x17852000)` inside `[0x17800000..0x17A00000)`; skip `0x17850000` probe |
| **`qcpep8750.sys` AMU** | `EnableAmuFeedback=1`, `MRS AMEVCNTR00_EL0` | Gunyah EL2 traps unpermitted AMU EL0/EL1 reads (`ESR_EL2=0x623af405`) | Default `EnableAmuFeedback=0` in offline/online updaters and gate on `Np05jCpuPerfInfo` |
| **`np05j_smmu500.sys`** | Single SMMU or stripped `.pdata` | `kgsl_smmu @ 0x03DA0000` (`virt_enabled=0`, IORT `NSgCfgIrpt=706`) vs `apps_smmu @ 0x15000000` (exclude from IORT; Stage-2 via `SMC64 0x42000c16`) | Maintain split SMMU + QTB clamp + linker flag `/SECTION:.pdata,RP` |
| **`qcdxkm8480.sys`** | `PreventPowerCollapse=0` / stock panel XML | Stub PEP does not rebuild `disp_cc_mdss_gdsc` on wake; Himax HX8874 9.06" OLED DSC cmd panel uses `PCFG` XML (`0x45`-stride descriptor table) | Keep `PreventPowerCollapse=1`; verify `DSIDynamicRefreshRates` / `DSIModeSwitchCommand` against `DSDT` `PCFG` |
| **`qcwlancol8480.sys`** | PCI `0x1112`, BMPS/QPower/LPL=1, `MloMode=1`, `RejectLegacySecBeAp=2` | WCN7861 Peach PCI `0x110e`, no `cnss2` AOSS QMP voter at Windows EL1 -> 5 GHz drops | Keep PCI `0x110e` + EL1 guards (`PCIEPolicy=1`, `ForceMHIHostReset=1`, `S0IdleEnable=0`), disable BMPS/QPower/LPL/MLO/DFS roam, set `RejectLegacySecBeAp=0`, `bmiss*=24` |
| **`BOS0`/`TAG0` (`I2C8`)** | Direct GENI MMIO `0x009A0048` fallback | `gcc_qupv3_i2c_s8_clk` (`CBCR 0x001070E4`) disabled in `xbl_config`; unclocked access -> `GEM_NOC` bus error | Use ResourceHub SPB primary; gate fallback on `HAL_clk_IsClockOn` (`(cbcr>>28)&0xF in (0,2)`) for `0x113000`, `0x113004`, `0x1070E4` |
| **`AUDP` (`QCOM1044`)** | Extension INF only (`qc_cpu_audio_processing_ext_ep8480.inf`) | Unknown Device without Base INF | Install DCH Null Base INF (`Class=System`, `Include=machine.inf`, `Needs=NO_DRV`) |
| **`SynapticsTcmSpi.sys`** | Polling 2 ms, `KeQueryInterruptTime`, 1-stage jitter | 240 Hz `DC 0xE6=2`, `custom_touch_format` (`8+6*N` B), ZTE 2-stage deadband (`3px <=100ms`, `1px >100ms`), `EnableWakeGestureInSleep=0` | Use `KeQueryInterruptTimePrecise`, LUT CRC-16, predictive wake, `NoDoze=1` only when screen ON |
