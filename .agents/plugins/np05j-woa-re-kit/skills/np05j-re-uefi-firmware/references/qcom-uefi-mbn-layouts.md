# Qualcomm SM8750P UEFI, BootShim & Split MBN Reference

## 1. BootShim v3 Binary Layout (`0x400` Bytes Prefix)
- `+0x00`: `adr x1, _Payload` (`+0x400`)
- `+0x04`: `b _Start`
- `+0x08`: `FD_BASE` (`0x00000000A7100000`)
- `+0x10`: `FD_SIZE` (`0x0000000000300000`)
- `+0x38`: `"ARMd"` (`41 52 4D 64`)
- Shared Mailbox (`0x819F5F00..0x819F5FFF`, 4 KiB uncached `FDT_MAILBOX @ 0x819F5000`):
  - `0x819F5F00` (`128 B`): `GRMH` (`NP05J_GUNYAH_EL2_HANDOFF`, persists post-EBS)
  - `0x819F5F80` (`40 B`): `HYPM` (`NP05J_HYP_TELEMETRY`, XOR32 at `+0x24`, scrubbed at EBS)
  - `0x819F5FC0` (`32 B`): `NFDT` (`NP05J_FDT_HANDOFF_HEADER`, redirected by `GunyahRmDxe` v3 to `EfiReservedMemoryType`)
- Forbidden under Gunyah EL2 `HCR_EL2.TPU`: `dc cvau, xN` (`(insn & 0xFFFFFFE0) == 0xD50B7B20`), `ic ialluis` (`0xD508711F`).

## 2. Split MBN v6/v7 (`.mdt` + `.b00..bXX`) Structure
- `.mdt` = ELF32/ELF64 Header + Program Header Table (`e_phnum` entries) + Hash Segment (`p_flags` hash segment type `0x02200000`).
- `.b00` = ELF Header + PHDRs; `.b01` = Hash/Signature segment; `.b02..bNN` = loadable segments matching PHDR index `i` (`p_filesz > 0`).
- `PT_LOAD = 1`, `PT_DYNAMIC = 2`, `PT_NOTE = 4`.
- AArch64 Hardening Opcode Signatures:
  - `PACIASP` = `0xD503233F`, `PACIBSP` = `0xD503237F`, `AUTIASP` = `0xD50323BF`, `RETAA` = `0xD65F0BFF`, `RETAB` = `0xD65F0FFF`
  - `BTI c/j/jc` = `0xD503245F`, `0xD503249F`, `0xD50324DF`
  - `SB` (Speculation Barrier) = `0xD50330FF`

## 3. Stock NP05J Key Firmware Findings
- `devcfg.img` (`i2chub_perms`): `0x8b (SE2)`, `0x8c (SE3)`, `0x8d (SE4)`, `0x91 (SE8 @ 0x009A0000)` are all `VMID_HLOS (3)`, protocol=I2C, mode=FIFO.
- `xbl_config.img` (`FDT1`): disables `TOP_QUP_0_SE_8` (`gcc_qupv3_i2c_s8_clk`) -> requires `Np05jI2c8InitDxe` Pre-EBS enable.
- `hyp.img` (`TABLE @ 0x0d5cb0`, entry `0x0ddc90`): maps `[0x17851000..0x17852000)` RW only; `[0x17850000..0x17851000)` is unmapped & TZ XPU-locked.
- `ResetSystemRuntimeDxe`: `PSCI_SYSTEM_RESET = 0x84000009`, `MPM_POWER_STATE_HOLD = 0x01264000` (must be mapped `EFI_MEMORY_UC | EFI_MEMORY_RUNTIME` with `ConvertPointer`).
