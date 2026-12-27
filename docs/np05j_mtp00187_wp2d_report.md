# NP05J WP-2D: MTP8750 (`BOOT.MXF.2.5.1-00187-PAKALA-1`) DXE Port Report

Fail-closed port of `ClockDxe`, `PmicDxeLa`, and `UFSDxe` from `MTP8750 Android 15 firmware/images/uefi_a.img` (`60bbb559ea51b01f...`) with all NP05J EL1 safety patches relocated and Capstone-verified.

## ClockDxe (MTP8750 `00187`)
- Input: `ClockDxe_00187.efi` (`278,528 B`, SHA-256 `9e5368067fa5a10774ede0d85a1f168be1ac02b88a653d21f7b3fcc46b4ef409`)

| RVA | Description | Original | Patched |
|---|---|---|---|
| `0x0c9a4` | Skip boot-loop Clock_InitCESTAInstance (0xC5C4) -> mov w0, wzr | `bl #0xc5c4` (`0x97ffff08`) | `mov w0, wzr` (`0x2a1f03e0`) |

- Output: `Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/ClockDxe/ClockDxe.patched.efi` (`278,528 B`, CheckSum `0x00044ef6`, SHA-256 `3c2617790d93aadb32ae9fef66505528dcff3a11e44734467e68374bd1a5dc79`)

## PmicDxeLa (MTP8750 `00187`)
- Input: `PmicDxe_00187.efi` (`241,664 B`, SHA-256 `269ff21258714e8f90ce50784cd4c340372fc3c24295fbb50d02474da0f19934`)

| RVA | Description | Original | Patched |
|---|---|---|---|
| `0x04158` | Skip pm_minimal_init (0x139A0) -> nop | `bl #0x139a0` (`0x94003e12`) | `nop` (`0xd503201f`) |
| `0x04160` | Skip pm_peripheral_disable (0x121A0) -> nop | `bl #0x121a0` (`0x94003810`) | `nop` (`0xd503201f`) |
| `0x134d0` | Stub pm_oem_init (SID7 0x4F44 QBG XPU abort) -> mov w0, wzr | `stp x29, x30, [sp, #-0x20]!` (`0xa9be7bfd`) | `mov w0, wzr` (`0x2a1f03e0`) |
| `0x134d4` | Stub pm_oem_init -> ret | `str x19, [sp, #0x10]` (`0xf9000bf3`) | `ret` (`0xd65f03c0`) |
| `0x1e928` | Skip pm_coincell_enable (0x9648) -> mov w0, wzr | `bl #0x9648` (`0x97ffab48`) | `mov w0, wzr` (`0x2a1f03e0`) |

- Output: `Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/PmicDxe/PmicDxeLa.patched.efi` (`241,664 B`, CheckSum `0x00049ed5`, SHA-256 `26c9539a15d550f9b5d16d21b9534ca5cf543b35a6968ba842df8c8d2b8e8d69`)

## UFSDxe (MTP8750 `00187`)
- Input: `UFSDxe_00187.efi` (`155,648 B`, SHA-256 `d8825b4fa81a3cc3131187ebedc1911167f3223afeffdf0aff694240f04ce30c`)

| RVA | Description | Original | Patched |
|---|---|---|---|
| `0x0aa58` | Replace bl ufs_sleep (0xC064) -> mov w1, #1 | `bl #0xc064` (`0x94000583`) | `mov w1, #1` (`0x52800021`) |
| `0x0aa5c` | Replace cbnz w0 -> bl ufs_wakeup (0xC190) | `cbnz w0, #0xaa0c` (`0x35fffd80`) | `bl #0xc190` (`0x940005cd`) |
| `0x107a8` | Bypass cached sleep flag [x0, #0x4a9] -> mov w8, wzr | `ldrb w8, [x0, #0x4a9]` (`0x3952a408`) | `mov w8, wzr` (`0x2a1f03e8`) |
| `0x119dc` | Redirect link init -> b .extra trampoline (0x26000) | `bl #0x11344` (`0x97fffe5a`) | `b #0x26000` (`0x14005189`) |

`.extra` trampoline @ `0x26000`:
```asm
0x26000: bl       #0x10790
0x26004: cbnz     w0, #0x26014
0x26008: mov      x0, x19
0x2600c: bl       #0x11344
0x26010: b        #0x119e0
0x26014: mov      x1, x0
0x26018: mov      x0, x19
0x2601c: bl       #0xee54
0x26020: mov      x0, x1
0x26024: ret      
```

- Output: `Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/UFSDxe/UFSDxe.patched.efi` (`159,744 B`, CheckSum `0x0002ac8c`, SHA-256 `0e7a78072a4efbbdb9473740ed84a23b198f3642992b31d87fd6c9bf74221831`)

