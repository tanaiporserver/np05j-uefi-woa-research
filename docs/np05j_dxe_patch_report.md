# NP05J Stock Qualcomm DXE Binary Patch Report (`REDMAGICOS10.5.14_NP05J_EU`)

All 16 patched DXE drivers are derived directly from NP05J's authentic `uefi.img` (no cross-device binaries borrowed, and **zero `SimpleFbDxe`** — native patched `DisplayDxe` drives the Dual-DSI `himax,hx8874-9p06` 2400×1504 panel).

## TzDxeLA (`CF6DFC66-14AB-4E13-84DB-9C02912D1404`)
- **Reason**: Prevent re-creating already-loaded TZ applets on EL1 (gTzAppletLoaded = TRUE)
- **Original SHA256**: `cff4cdcb726a42df70385d776eb374dcc2016abad3cb5a2589a02e6e6a289abc`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0f5b0` | gTzAppletLoaded (.data) 0 -> 1 | `0x00000000` | `0x00000001` |

- **Patched SHA256**: `caaa25157d9d25d758b0461cc1edbb0dd673933e2503895177069904089c838c` (PE CheckSum=`0x00015042` ✅)

## PmicDxeLa (`5776232E-082D-4B75-9A0E-FE1D13F7A5D9`)
- **Reason**: Prevent EL1 crash in PMIC Minimal/PeripheralDisable/Coincell/pm_oem_init (SID 7 0x4F44 QBG XPU abort @ 0x0C7C7008) while keeping SPMI/PM8550 GPIO+PWM working for Np05jFanInitDxe
- **Original SHA256**: `fea5a225f4c4baabe9025fcaf5bbcc59c0c404bfbb1f85e7c203ce26ec2d8e88`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x04138` | Skip pm_minimal_init (bl #0x1370c) -> nop | `bl #0x1370c` (`0x94003d75`) | `nop ` (`0xd503201f`) |
| `0x04140` | Skip pm_peripheral_disable (bl #0x12078) -> nop | `bl #0x12078` (`0x940037ce`) | `nop ` (`0xd503201f`) |
| `0x13294` | Stub pm_oem_init (BOOT Error Code from SDAM / QBG SID7 0x4F44 XPU crash) -> mov w0, wzr | `stp x29, x30, [sp, #-0x20]!` (`0xa9be7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x13298` | Stub pm_oem_init -> ret | `str x19, [sp, #0x10]` (`0xf9000bf3`) | `ret ` (`0xd65f03c0`) |
| `0x1e148` | Skip pm_coincell_enable (bl #0x95c8) -> mov w0, wzr | `bl #0x95c8` (`0x97ffad20`) | `mov w0, wzr` (`0x2a1f03e0`) |

- **Patched SHA256**: `238e97c56acc531d06845ffd0d433cfbed464bac3d7757039c9021d2895ddf84` (PE CheckSum=`0x0003e09d` ✅)

## UFSDxe (`0D35CD8E-97EA-4F9A-96AF-0F0D89F76567`)
- **Reason**: Replace UFS Sleep SCSI command with Wakeup + bypass cached sleep state + add .extra UFS Link Wakeup trampoline (preserving ABL Gear 5 link)
- **Original SHA256**: `94cc336b528ab2b4891a8209fb9be550ac53267d636720c4b0e682ccfb33638b`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0a998` | Replace bl ufs_sleep (#0xbfa4) -> mov w1, #1 | `bl #0xbfa4` (`0x94000583`) | `mov w1, #1` (`0x52800021`) |
| `0x0a99c` | Replace cbnz w0 -> bl ufs_wakeup (#0xc0d0) | `cbnz w0, #0xa94c` (`0x35fffd80`) | `bl #0xc0d0` (`0x940005cd`) |
| `0x106e8` | Bypass sleep flag check (ldrb w8, [x0, #0x4a1]) -> mov w8, wzr | `ldrb w8, [x0, #0x4a1]` (`0x39528408`) | `mov w8, wzr` (`0x2a1f03e8`) |
| `0x1191c` | Redirect link init call -> b .extra trampoline (#0x25000) | `bl #0x11284` (`0x97fffe5a`) | `b #0x25000` (`0x14004db9`) |

- **Patched SHA256**: `24ac6cea0f2abffd7ed86aa3215419fb81de4ca525241aa6cee42e9940b7bc86` (PE CheckSum=`0x00034abc` ✅)

## ClockDxe (`4DB5DEA6-5302-4D1A-8A82-677A683B0D29`)
- **Reason**: Keep MDSS/Display and UFS clocks alive during UEFI boot (remove Clock_InitCESTA call in loop)
- **Original SHA256**: `8731da8713ff20c23bb6c6fda28199a503b204db646e1710d62b8e9fc87f34ab`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0c0a8` | Skip Clock_InitCESTA (bl #0xbd58) -> mov w0, wzr | `bl #0xbd58` (`0x97ffff2c`) | `mov w0, wzr` (`0x2a1f03e0`) |

- **Patched SHA256**: `08e140a0bc779293f330291fbbe6a5c059490c6dde0d19dbd3c6d71b5c96064a` (PE CheckSum=`0x000485f6` ✅)

## SPMIDxe (`2A7B4BEF-80CD-49E1-B473-374BA4D673FC`)
- **Reason**: Prevent EL1 Stage-2 crash in SpmiPic_Init (paired with PmicDxeLa patch)
- **Original SHA256**: `43c059862ed1046c676f81624cbf68c22eb9e033229962a64a67ff6ba9403445`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x02da8` | SpmiPic_Init() -> mov w0, wzr | `stp x29, x30, [sp, #-0x30]!` (`0xa9bd7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x02dac` | SpmiPic_Init() -> ret | `stp x22, x21, [sp, #0x10]` (`0xa90157f6`) | `ret ` (`0xd65f03c0`) |

- **Patched SHA256**: `91a389f82674c8b98969f948c97443d38c4562bee42152cf53b984e264ed0c6d` (PE CheckSum=`0x00017bf2` ✅)

## RscDxe (`EA888DF7-D431-44AF-844C-7B29390F2758`)
- **Reason**: Prevent RscDxe from resetting Camera & Display clocks or failing InitRsc(cam/sde) -> EFI_LOAD_ERROR while keeping InitRsc(pcie) CESTA intact
- **Original SHA256**: `55e12b6be0d04a19541bdffd63df52155375184ba93358d49a5ad5bd0e0ad7b7`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x015a4` | Skip InitRsc("cam") blr x8 -> nop (cam clocks skipped) | `blr x8` (`0xd63f0100`) | `nop ` (`0xd503201f`) |
| `0x015d4` | Skip InitRsc("sde") blr x8 -> mov w0, wzr (disp clocks skipped; return EFI_SUCCESS instead of EFI_LOAD_ERROR) | `blr x8` (`0xd63f0100`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x01750` | Skip rsc_cam_clock_init check 1 -> mov w0, wzr | `bl #0x3208` (`0x940006ae`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x01818` | Skip rsc_disp_clock_init check -> mov w0, wzr | `bl #0x324c` (`0x9400068d`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x01964` | Skip rsc_cam_clock_init check 2 -> mov w0, wzr | `bl #0x3208` (`0x94000629`) | `mov w0, wzr` (`0x2a1f03e0`) |

- **Patched SHA256**: `775083acafdaffa5c1b15c0218f3b611dae5b0e8945d13d4310a5d19fec779c7` (PE CheckSum=`0x00018f4f` ✅)

## FeatureEnablerDxe (`1C04F529-0612-4319-9315-B2E75C16810A`)
- **Reason**: Prevent FeatureEnablerDxe from re-initializing Display clocks
- **Original SHA256**: `7d20bc27e27c7603a8b96af5b2f6da38eea6ffba64bd800e1bc843714b87b209`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0178c` | DisplayFeatureEnablerInit() -> mov w0, wzr | `sub sp, sp, #0x30` (`0xd100c3ff`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x01790` | DisplayFeatureEnablerInit() -> ret | `stp x29, x30, [sp, #0x10]` (`0xa9017bfd`) | `ret ` (`0xd65f03c0`) |

- **Patched SHA256**: `e8e716b99a375148725c8fc43e4db42a37c168b1c12ebb9419e08d40630cf7c9` (PE CheckSum=`0x00014152` ✅)

## DisplayDxe (`4138022F-06C7-4F79-9C94-7E33B511A4E7`)
- **Reason**: Native Dual-DSI Himax HX8874 DisplayDxe (replaces SimpleFbDxe): preserve ABL MDP SMMU domains, keep Dual-DSI clocks/PHY alive, bypass panel reset/DSI close/MDPTerm/continuous-splash teardown on ExitBootServices (real-hardware verified)
- **Original SHA256**: `17f08b601f4356fa91c35326f0fc0cbab2eef423e61ee5fe45ff5eff580b3984`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x05038` | HW1: DisplayDxe init skip DSI teardown 1 (bl #0x7e50) -> mov w0, wzr | `bl #0x7e50` (`0x94000b86`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x05050` | HW2: DisplayDxe init skip DSI teardown 2 (bl #0x51c4) -> mov w0, wzr | `bl #0x51c4` (`0x9400005d`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x05444` | HW3: DisplayDxe skip panel power-down call (bl #0x54a4) -> nop | `bl #0x54a4` (`0x94000018`) | `nop ` (`0xd503201f`) |
| `0x07104` | P1: DSIDriver_Close() prologue -> mov w0, wzr | `sub sp, sp, #0x60` (`0xd10183ff`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x07108` | P1: DSIDriver_Close() prologue -> ret | `stp x29, x30, [sp, #0x10]` (`0xa9017bfd`) | `ret ` (`0xd65f03c0`) |
| `0x07fc0` | P2a: MDPPLATFORM_CONFIG_RESETPANEL site 1 -> nop | `bl #0x4560` (`0x97fff168`) | `nop ` (`0xd503201f`) |
| `0x07fc4` | P2a: skip RESETPANEL error path -> b #0x7fd8 | `cbz w0, #0x7fd8` (`0x340000a0`) | `b #0x7fd8` (`0x14000005`) |
| `0x083c8` | P2b: MDPPLATFORM_CONFIG_RESETPANEL site 2 -> nop | `bl #0x4560` (`0x97fff066`) | `nop ` (`0xd503201f`) |
| `0x083cc` | P2b: skip RESETPANEL error path -> b #0x83e0 | `cbz w0, #0x83e0` (`0x340000a0`) | `b #0x83e0` (`0x14000005`) |
| `0x08708` | P3a: DSIDriver_SetMode clock config -> mov w0, wzr | `bl #0xa678` (`0x940007dc`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x090e4` | P4a: DSIDriver_Init HAL_DSI_PhyInit -> nop | `bl #0xcd0c` (`0x94000f0a`) | `nop ` (`0xd503201f`) |
| `0x090ec` | P3b: DSIDriver_Init DSI clock reconfig/disable -> nop | `bl #0xa988` (`0x94000627`) | `nop ` (`0xd503201f`) |
| `0x09118` | P4b: DSIDriver_Init HAL_DSI_PhyConfig -> nop | `bl #0xcca0` (`0x94000ee2`) | `nop ` (`0xd503201f`) |
| `0x0912c` | P4c: DSIDriver_Init post-init reset -> nop | `bl #0xad18` (`0x940006fb`) | `nop ` (`0xd503201f`) |
| `0x134b0` | HW4: MDPInit skip splash reset call (bl #0x2f068) -> mov w0, wzr | `bl #0x2f068` (`0x94006eee`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x13528` | P5: MDPInit SetupMMUSIDs (preserve ABL MDP SMMU 0x800/801/804) -> mov w0, wzr | `bl #0x1ad78` (`0x94001e14`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x145ec` | HW5: MDPSetProperty bypass status branch (b.ne #0x14618) -> nop | `b.ne #0x14618` (`0x54000161`) | `nop ` (`0xd503201f`) |
| `0x14d78` | HW6: MDPTerm pre-cleanup call (bl #0x4560) -> mov w0, wzr | `bl #0x4560` (`0x97ffbdfa`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x14db8` | P6: MDPTerm() prologue (keep Dual-DSI ON across ExitBootServices) -> mov w0, wzr | `stp x29, x30, [sp, #-0x30]!` (`0xa9bd7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x14dbc` | P6: MDPTerm() prologue -> ret | `stp x22, x21, [sp, #0x10]` (`0xa90157f6`) | `ret ` (`0xd65f03c0`) |
| `0x15234` | HW7: MDPPanelDeInit() prologue -> mov w0, wzr | `stp x29, x30, [sp, #-0x60]!` (`0xa9ba7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x15238` | HW7: MDPPanelDeInit() prologue -> ret | `str x27, [sp, #0x10]` (`0xf9000bfb`) | `ret ` (`0xd65f03c0`) |
| `0x2151c` | HW8: MDPPanel query return active Dual-DSI status (bl #0x7e50) -> mov w0, #3 | `bl #0x7e50` (`0x97ff9a4d`) | `mov w0, #3` (`0x52800060`) |
| `0x29b94` | HW9: Skip DSI/MDP teardown block -> b #0x29e64 | `ldr w9, [x8, #0x2e8]` (`0xb942e909`) | `b #0x29e64` (`0x140000b4`) |
| `0x49bd8` | HW10: DisplayDxe continuous-splash/init flag (.data) 0 -> 2 | `0x00000000` | `0x00000002` |

- **Patched SHA256**: `669c9b585b4c447f6047c1cc457a166c46fcf81f303c2c908aab24835c701e99` (PE CheckSum=`0x00062284` ✅)

## ButtonsDxe (`5BD181DB-0487-4F1A-AE73-820E165611B3`)
- **Reason**: Map Qualcomm Power Button SCAN_SUSPEND (0x102) to CHAR_CARRIAGE_RETURN (0x0D / Enter)
- **Original SHA256**: `1c78be91509264804cea8cfd5d24281fced43b64850207d00bf2207766c1adb8`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x036b8` | mov w8, #0x102 -> mov w8, #0xd | `mov w8, #0x102` (`0x52802048`) | `mov w8, #0xd` (`0x528001a8`) |
| `0x036bc` | b #0x3614 (ScanCode) -> b #0x3670 (UnicodeChar) | `b #0x3614` (`0x17ffffd6`) | `b #0x3670` (`0x17ffffed`) |

- **Patched SHA256**: `3d92bc47e47d5ea223784403c8b2f3f7abd3b10de03606bf75f1dc7facbac6ac` (PE CheckSum=`0x0000bed0` ✅)

## IPCCDxe (`42031F68-1F0B-429B-93F1-0EB0CF89DDBF`)
- **Reason**: Prevent IPCCDxe from calling XBL EFI_KERNEL_PROTOCOL->Interrupt->UnmaskInterrupt (0x2bf4/0x2c1c) which unmasks level-triggered IPCC SPI 229 (INTID 261 / 0x105) in GICD without registering an ArmGicV3Dxe handler; preserves IPCC_Attach, IPCC_RegisterInterrupt, and MMIO IPCC_Trigger while GLinkDxe polls cleanly
- **Original SHA256**: `6be57b73c370e6a701574084b73c33df0c75ae272c726b9ee9f42713b7fe3044`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x02bac` | IPCCOS_RegisterInterrupt() -> mov w0, wzr (IPCC_EOK=0) | `cbz x0, #0x2c08` (`0xb40002e0`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x02bb0` | IPCCOS_RegisterInterrupt() -> ret | `stp x29, x30, [sp, #-0x20]!` (`0xa9be7bfd`) | `ret ` (`0xd65f03c0`) |
| `0x02c10` | IPCCOS_ToggleInterrupt() -> mov w0, wzr (IPCC_EOK=0) | `stp x29, x30, [sp, #-0x10]!` (`0xa9bf7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x02c14` | IPCCOS_ToggleInterrupt() -> ret | `mov x29, sp` (`0x910003fd`) | `ret ` (`0xd65f03c0`) |

- **Patched SHA256**: `f7b79e2382325414f437a5e751ec696501d62a7562cd3105c58f516e3a89875c` (PE CheckSum=`0x00009e5c` ✅)

## QcomChargerDxeLA (`4BCE7F36-428E-4393-99E3-7E0844404DBA`)
- **Reason**: Remove crashing PMIC charger protocol calls in ChargerLibTarget_Init and stub ChargerLibTarget_InitializeCharging + real-HW crash site 0x0C224
- **Original SHA256**: `18e83c13db301411421df17cef39aee748d0a260a7760bb165f1cb91d07cfa8d`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x09b34` | ChargerLibTarget_Init protocol call 1 (blr x8) -> mov w0, wzr (EFI_SUCCESS) | `blr x8` (`0xd63f0100`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x09b58` | ChargerLibTarget_Init protocol call 2 (blr x8) -> mov w0, wzr (EFI_SUCCESS) | `blr x8` (`0xd63f0100`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x09b7c` | ChargerLibTarget_Init protocol call 3 (blr x8) -> mov w0, wzr (EFI_SUCCESS) | `blr x8` (`0xd63f0100`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x0c0a8` | ChargerLibTarget_InitializeCharging() -> mov w0, wzr | `sub sp, sp, #0x30` (`0xd100c3ff`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x0c0ac` | ChargerLibTarget_InitializeCharging() -> ret | `stp x29, x30, [sp, #0x10]` (`0xa9017bfd`) | `ret ` (`0xd65f03c0`) |
| `0x0c224` | Stub QcomCharger real-HW SPMI/PMIC crash routine (0x0C224) -> mov w0, wzr | `stp x29, x30, [sp, #-0x20]!` (`0xa9be7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x0c228` | Stub QcomCharger real-HW SPMI/PMIC crash routine (0x0C228) -> ret | `stp x20, x19, [sp, #0x10]` (`0xa9014ff4`) | `ret ` (`0xd65f03c0`) |

- **Patched SHA256**: `fb26aa4465c3c6199fefce002fc12dbc70474833460003392de8f49e49afbf8d` (PE CheckSum=`0x00023e7b` ✅)

## UsbPwrCtrlDxe (`11FAED4C-B21F-4D88-8E48-C4C28A1E50DF`)
- **Reason**: Change Port 0 Charger Detection from HW_PMSCHG (2) to HW_PMUCSI (6) to prevent PMIC charger crash
- **Original SHA256**: `f37220ef4b45c9262a22582c332add9fa7f9327cab8da1b83b73687dd37f30cf`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0819c` | Port 0 Charger Detection (.data): HW_PMSCHG (2) -> HW_PMUCSI (6) | `0x00000002` | `0x00000006` |

- **Patched SHA256**: `32d529fe0f7f1ced7d32a1bf0a5717a1bc5cbef280696864b6d45829b1b7c218` (PE CheckSum=`0x000182b3` ✅)

## UsbMsdDxe (`5AF77F10-90DF-4E7E-8325-A17EC09D5443`)
- **Reason**: Report UFS LUNs as Non-Removable fixed drives in USB Mass Storage mode
- **Original SHA256**: `a62248d9e449db36d93030d5cb3483844f7d51edcfcf9911d81830a238e31226`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0403c` | SCSI INQUIRY RMB bit: mov w8, #0x80 -> mov w8, #0 | `mov w8, #0x80` (`0x52801008`) | `mov w8, wzr` (`0x2a1f03e8`) |

- **Patched SHA256**: `177a25b9c38d92a7112919f28691f08afeaefb67ec9da5007f3b8519f62233f8` (PE CheckSum=`0x0001e84c` ✅)

## UsbConfigDxe (`CD823A4D-7DEC-4531-AE5D-4134FA4127B8`)
- **Reason**: Skip USB EnterLPM (0x4B58) & IOMMU Detach (0x4BB0) in ExitBootServices so USB 3.x Host PHYs & clocks persist into Windows usbxhci.sys/usbhub3.sys without Code 43
- **Original SHA256**: `0f368f399d568f73cc60ad8914154baea940b94809d6b42f97d44448addb3253`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x04b58` | ExitBootServices skip UsbCoreIfc->EnterLPM: cbnz w8, #0x4b70 -> b #0x4b70 | `cbnz w8, #0x4b70` (`0x350000c8`) | `b #0x4b70` (`0x14000006`) |
| `0x04bb0` | ExitBootServices skip IOMMU detach: cbz w8, #0x4bd4 -> b #0x4bd4 | `cbz w8, #0x4bd4` (`0x34000128`) | `b #0x4bd4` (`0x14000009`) |

- **Patched SHA256**: `0c0443dc42d61347ddb4f11bf345aaf2636a6d26a67380fd67c237f2e60ff365` (PE CheckSum=`0x0001b3a9` ✅)

## PILDxe (`1D317734-4083-47C6-83EA-E3A42F2A6BFF`)
- **Reason**: Redirect Microsoft Basic Data GUID (EBD0A0A2) PIL partition lookup to modem_a/modem_b so PILDxe never collides with Windows NTFS partition when loading FULL_ADSP/FULL_CDSP, and bypass RetailImages whitelist at 0x1978 (b #0x19d4) before 0x19a8 jump so FULL_CDSP_DTB/FULL_CDSP can boot from UEFI regardless of gRetailImageCount
- **Original SHA256**: `01a8776785e9d282c5b1355f9a3fbb92bbc3a347d952927e138b176fb60e7d6e`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x01978` | Bypass RetailImages whitelist check unconditionally (adrp x8, #0x16000 -> b #0x19d4) for FULL_CDSP_DTB/FULL_CDSP | `adrp x8, #0x16000` (`0xb00000a8`) | `b #0x19d4` (`0x14000017`) |
| `0x01d20` | Hook PIL cfg parser -> bl #0x15118 (modem_a/modem_b PartiGuid sanitizer) | `add x20, x0, #0x174` (`0x9105d014`) | `bl #0x15118` (`0x94004cfe`) |
| `0x04bd4` | Hook ProcessPilImageExt -> bl #0x15100 (modem_a/modem_b PartiGuid sanitizer) | `mov x0, xzr` (`0xaa1f03e0`) | `bl #0x15100` (`0x9400414b`) |

- **Patched SHA256**: `af408edfb7e5430675b31a6d5aba32a2a64b1997577532e64b3bdc6e754b49a3` (PE CheckSum=`0x0002867c` ✅)

## PILProxyDxe (`8CF9C920-D5E6-4DAC-BEF9-6E6A4EEC7ADD`)
- **Reason**: Disable blind 3000ms timer PILProxyUnvote (0x154C) and ExitBootServices/unvote callback PILProxyUnvote (0x15A4) (bl #0x252c -> mov w0, wzr) so ADSP/CDSP vdd_lpi_mx, vdd_lpi_cx, and LPASS_PROC->EBI1 ICB votes persist across ExitBootServices into Windows (fixes QCOMBATTMGR timeout & QMI Sensors 0 RX stall) while keeping 0x1568..0x1580 cleanup and 0x16C8 intact
- **Original SHA256**: `72cb33889ea117483a68425a4f4834df4993795087416ef759aaac8ce6a16c23`

| Offset | Description | Original | Patched |
|---|---|---|---|
| `0x0154c` | PILProxyUnvoteCb skip blind 3000ms PILProxyUnvote (bl #0x252c) -> mov w0, wzr | `bl #0x252c` (`0x940003f8`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x015a4` | PILProxyDxe ExitBootServices/unvote callback skip PILProxyUnvote (bl #0x252c) -> mov w0, wzr | `bl #0x252c` (`0x940003e2`) | `mov w0, wzr` (`0x2a1f03e0`) |

- **Patched SHA256**: `8db4f9a0d5efdc2e380d37dba0f77685e0b33c4ed8521e8e1fc46cb064a8acdf` (PE CheckSum=`0x0000e138` ✅)

