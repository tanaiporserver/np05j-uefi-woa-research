/*
 * DSDT.asl - nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala")
 * EL1 Gunyah Hypervisor Staged Bring-Up DSDT for Windows 11 26H2 ARM64 (Rubidium)
 *
 * Build stages (controlled via -DNP05J_ACPI_STAGE=1..6):
 *   Stage 1 (Default): Minimal Safe Boot — 8x Oryon CPUs (no _LPI/_CST),
 *                      UFS 4.0 (0x01D84000 len 0x1C000, GSIV 297, _CCA=0, no ICE crypto),
 *                      USB 3.x DWC3 Host (0x0A600000, GSIV 165, _CCA=0),
 *                      GENI Debug UART0 (0x00A9C000, GSIV 611),
 *                      Stub PEP (QCOM0F17 -> Np05jStubPep + SMEM 0x81D00000),
 *                      Explicitly disabled EL2-trapped nodes (_STA=0).
 *   Stage 2: +TLMM GPIO (0x0F000000, GSIV 240), QUPv3 SPI4 (0x00A90000, GSIV 389)
 *            & Synaptics TCM Touch (GPIO161/162), Thermal/Fan/EPSS node (NUBI0501),
 *            USB-C UCSI/URS/NB7VPQ904M/WCD939x.
 *   Stage 3: +PCIe0 Root Complex (WCN7861 Wi-Fi 7, ECAM 0x40100000, INTA..D 181..184)
 *            & Bluetooth HSUART14 (0x00898000, GSIV 493, QCOM0F6B).
 *   Stage 4: +QUPv3 I2C3 (0x0098C000, GSIV 499) & Dual TFA9874 Smart Amps (0x34/0x35),
 *            IPCC (0x00406000, GSIV 261), RPEN, GLink/PMIC-GLink/Battery/ADSP Subsys & FastRPC.
 *   Stage 5: +Adreno 830v2 GPU Path A Render-Only (QCOM0F36, KGSL 0x03D00000,
 *            RSCC 0x03D50000, CX_MISC 0x03D9E000, GSIV 332 & 112, Chip ID 0x44050001).
 *   Stage 6: +Full Ported SC8480XP->SM8750 Subsystem Suite (IPC Router,
 *            QUPv3 GPI0/GPI1, SPMI/PMIC/ADC, TRNG, QCE Crypto,
 *            Patched PIL0/PDSR, SOCCP, SPSS, EVA CVP, Hexagon NPU CDSP/MCDM,
 *            Opt-In EL1 SCM0/IOMMU, SPU, TrEE, Sensors, Diagnostics, WDOG;
 *            LLCC/qcsyscache & PPX0/qcppx hard-excluded for EL1 safety).
 *
 * All MMIO addresses and GIC SPIs (GSIV = SPI + 32) verified from NP05J vendor_boot_3.dts
 * and dtbo_35_id0x0.dts (REDMAGICOS10.5.14_NP05J_EU).
 */

#ifndef NP05J_ACPI_STAGE
#define NP05J_ACPI_STAGE 1
#endif
#ifndef NP05J_VPU_PILOT
#define NP05J_VPU_PILOT 0
#endif

DefinitionBlock ("DSDT.aml", "DSDT", 2, "QCOM  ", "NP05J875", 0x00008750)
{
    Scope (\_SB)
    {
        /* =====================================================================
         * Qualcomm SM8750 Platform Globals (patched dynamically at boot by
         * PakalaPkg AcpiTableUpdateLib from live SMEM Item 137 & ChipInfoDxe).
         * MUST remain within the first 0x1000 bytes of DSDT.aml so qcdxkm8480.sys
         * GetChipInfo (0x14010c5f0 -> scan "SOSI" + ldur x22, [x20, #5]) maps
         * SMEM SocInfo and resolves Adreno 830 FamilyId = 0xA8!
         * ===================================================================== */
        Name (SOID, 0xFFFFFFFF)
        Name (SIDV, 0xFFFFFFFF)
        Name (SVMJ, 0xFFFF)
        Name (SVMI, 0xFFFF)
        Name (SDFE, 0xFFFF)
        Name (SIDM, 0xFFFF)
        Name (SIDS, "SM8750_00000000")
        Name (SOSN, 0xAAAAAAAABBBBBBBB)
        Name (PLST, 0xFFFFFFFF)
        Name (SOSI, 0xDEADBEEFFFFFFFFF)
        Name (BTEN, 0x42544F4E) /* 'BTON'=ON by default for WCN7861 Peach BT; 'BTOF' (0x42544F46)=OFF via fastboot oem bt-disable */
        Name (PUS4, 0x8000000000000000)
        Name (DDRC, 0xFFFFFFFF)
        Name (DPBM, 0xFFFFFFFF)
        Name (PEPI, Zero) /* Unlocked to One by PEP0._DSM(8d5ca34c-..., Fn 1) -> enables 3-level _LPI (C4/CL5/DRIPS) */

        /* =====================================================================
         * Shared Macros: PEPI-Gated 3-Level ACPI _LPI (SYSM -> CLU0/1 -> CPU0..7)
         *                + Bit-Exact USB-C Port _UPC / _PLD for UCSI <-> URS Pairing
         * Early boot (PEPI==0): pure EL1 WFI only (0xFFFFFFFF, zero PSCI traps).
         * Post-PEP (PEPI==1):   unlocks SM8750P C4 (0x04), CL5 (0x01000000|0x50|0x04=0x01000054),
         *                       platform.SS1 (0x02000000|0x0100|...), & platform.DRIPS (0x02000000|0xC300|0x50|0x04=0x0200C354).
         * ===================================================================== */
#define NP05J_LPI_DISABLED_METHOD(LevelIdVal, StateName)                \
                If (\_SB.PEPI == Zero)                                  \
                {                                                       \
                    Return (Package (0x04)                              \
                    {                                                   \
                        Zero,                                           \
                        LevelIdVal,                                     \
                        One,                                            \
                        Package (0x0A)                                  \
                        {                                               \
                            Zero,                                       \
                            Zero,                                       \
                            Zero, /* Flags=0: Disabled until PEPI==1 */ \
                            Zero,                                       \
                            Zero,                                       \
                            Zero,                                       \
                            Zero,                                       \
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) }, \
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) }, \
                            StateName                                   \
                        }                                               \
                    })                                                  \
                }

#define NP05J_CPU_LPI_PKG_WFI                                           \
                Package (0x0A)                                          \
                {                                                       \
                    One,                                                \
                    One,                                                \
                    One,                                                \
                    Zero,                                               \
                    Zero,                                               \
                    Zero,                                               \
                    ResourceTemplate ()                                 \
                    {                                                   \
                        Register (FFixedHW,                             \
                            0x20,                                       \
                            0x00,                                       \
                            0x00000000FFFFFFFF,                         \
                            0x03,                                       \
                            )                                           \
                    },                                                  \
                    ResourceTemplate ()                                 \
                    {                                                   \
                        Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) \
                    },                                                  \
                    ResourceTemplate ()                                 \
                    {                                                   \
                        Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) \
                    },                                                  \
                    "NCC.C1"                                            \
                }

#define NP05J_CPU_LPI_METHOD(C4MinRes, C4WakeLat, C4Name)               \
            Method (_LPI, 0, Serialized)                                \
            {                                                           \
                If (\_SB.PEPI == Zero)                                  \
                {                                                       \
                    Return (Package (0x04)                              \
                    {                                                   \
                        Zero,                                           \
                        Zero,                                           \
                        One,                                            \
                        NP05J_CPU_LPI_PKG_WFI                           \
                    })                                                  \
                }                                                       \
                Return (Package (0x05)                                  \
                {                                                       \
                    Zero,                                               \
                    Zero,                                               \
                    0x02,                                               \
                    NP05J_CPU_LPI_PKG_WFI,                              \
                    Package (0x0A)                                      \
                    {                                                   \
                        C4MinRes,                                       \
                        C4WakeLat,                                      \
                        One,                                            \
                        Zero,                                           \
                        Zero,                                           \
                        One, /* EnabledParentState=1: CLU0/1 state #1 (CL5) */ \
                        ResourceTemplate ()                             \
                        {                                               \
                            Register (FFixedHW,                         \
                                0x20,                                   \
                                0x00,                                   \
                                0x0000000000000004,                     \
                                0x03,                                   \
                                )                                       \
                        },                                              \
                        ResourceTemplate ()                             \
                        {                                               \
                            Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) \
                        },                                              \
                        ResourceTemplate ()                             \
                        {                                               \
                            Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) \
                        },                                              \
                        C4Name                                          \
                    }                                                   \
                })                                                      \
            }

#define NP05J_USBC_UPC                                                  \
            Name (_UPC, Package (0x04)                                  \
            {                                                           \
                One,                                                    \
                0x09,                                                   \
                Zero,                                                   \
                Zero                                                    \
            })

#define NP05J_USBC_PLD                                                  \
            Name (_PLD, Package (0x01)                                  \
            {                                                           \
                ToPLD (                                                 \
                    PLD_Revision           = 0x2,                       \
                    PLD_IgnoreColor        = 0x1,                       \
                    PLD_UserVisible        = 0x1,                       \
                    PLD_Panel              = "BOTTOM",                  \
                    PLD_VerticalPosition   = "CENTER",                  \
                    PLD_HorizontalPosition = "CENTER",                  \
                    PLD_Shape              = "OVAL",                    \
                    PLD_GroupToken         = 0x0,                       \
                    PLD_GroupPosition      = 0x1)                       \
            })

        /* Platform-Wide _OSC (UUID 0811b06e-4a27-44f9-8d60-3cbbc22e7b48):
         * KEP v5 mask (0x12FF when \_SB.CPCD exists, else 0x029F):
         * bit 7 (Processor Aggregator / Core Parking) ENABLED now that KEP v5
         * pre-masks GICD_ICENABLER + waits RWP in HalpGic3SetLineState before
         * GICD_IROUTER writes (prevents Gunyah EL2 vgic_list_irq deliver.c:1976).
         * Bit 8 (OS-Initiated _LPI) and bit 14 (CPPC Flexible Address Space) stay
         * cleared so qcpep8750 owns C4 Retention cleanly. */
        Method (_OSC, 4, Serialized)
        {
            CreateDWordField (Arg3, 0x00, STS0)
            CreateDWordField (Arg3, 0x04, CAP0)
            If (Arg0 == ToUUID ("0811b06e-4a27-44f9-8d60-3cbbc22e7b48"))
            {
                If (ToInteger (Arg1) != One)
                {
                    STS0 |= 0x08
                }
                Local0 = CAP0
                If (CondRefOf (\_SB.CPCD))
                {
                    CAP0 &= 0x000013FF /* +Bit 8: OS-Initiated _LPI (pre-EBS PSCI_SET_SUSPEND_MODE(OSI=1)) */
                }
                Else
                {
                    CAP0 &= 0x0000039F /* +Bit 8: OS-Initiated _LPI */
                }
                If (CAP0 != Local0)
                {
                    STS0 |= 0x10
                }
                Return (Arg3)
            }
            STS0 |= 0x04
            Return (Arg3)
        }

        /* =====================================================================
         * STAGE 1: 3-Level PEPI-Gated _LPI Tree (\_SB.SYSM -> CLU0/CLU1 -> CPU0..7)
         *   - Root SYSM (_UID=0x00200000, LevelId=0x02000000):
         *       #1 platform.SS1 (0x0100) + #2 platform.DRIPS (0xC300 -> composes 0x0200C354)
         *   - CLU0 (_UID=0x10, Perf CPU0..5, LevelId=0x01000000):
         *       #1 CLU0.CL5 (0x50 -> composes 0x01000054, EnabledParentState=2 -> SYSM #2 DRIPS)
         *   - CLU1 (_UID=0x11, Prime CPU6..7, LevelId=0x01000000):
         *       #1 CLU1.CL5 (0x50 -> composes 0x01000054, EnabledParentState=2 -> SYSM #2 DRIPS)
         *   - CPU0..7 (LevelId=0): NCC.C1 (WFI) always + CLU0/1.C4 (0x04, EnabledParentState=1) when PEPI==1.
         * ===================================================================== */
        Device (SYSM)
        {
            Name (_HID, "ACPI0010")
            Name (_UID, 0x00200000)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Method (_LPI, 0, Serialized)
            {
                NP05J_LPI_DISABLED_METHOD (0x02000000, "platform.DIS")
                Return (Package (0x05)
                {
                    Zero,
                    0x02000000,
                    0x02,
                    Package (0x0A)
                    {
                        7500,
                        100,
                        One,
                        Zero,
                        Zero,
                        Zero,
                        0x0100,
                        ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                        ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                        "platform.SS1"
                    },
                    Package (0x0A)
                    {
                        9000,
                        5000,
                        One,
                        0x20,
                        Zero,
                        Zero,
                        0xC300,
                        ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                        ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                        "platform.DRIPS"
                    }
                })
            }

            Device (CLU0)
            {
                Name (_HID, "ACPI0010")
                Name (_UID, 0x10)
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
                Method (_LPI, 0, Serialized)
                {
                    NP05J_LPI_DISABLED_METHOD (0x01000000, "CLU0.DIS")
                    Return (Package (0x04)
                    {
                        Zero,
                        0x01000000,
                        One,
                        Package (0x0A)
                        {
                            0x23B8,
                            0x1025,
                            One,
                            Zero,
                            Zero,
                            0x02, /* EnabledParentState=2: SYSM #1 SS1 + #2 DRIPS */
                            0x50,
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                            "CLU0.CL5"
                        }
                    })
                }

                Device (CPU0)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x00)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
                Device (CPU1)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x01)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
                Device (CPU2)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x02)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
                Device (CPU3)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x03)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
                Device (CPU4)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x04)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
                Device (CPU5)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x05)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x0230, 0x00DE, "CLU0.C4")
                }
            }
            Device (CLU1)
            {
                Name (_HID, "ACPI0010")
                Name (_UID, 0x11)
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
                Method (_LPI, 0, Serialized)
                {
                    NP05J_LPI_DISABLED_METHOD (0x01000000, "CLU1.DIS")
                    Return (Package (0x04)
                    {
                        Zero,
                        0x01000000,
                        One,
                        Package (0x0A)
                        {
                            0x23B8,
                            0x1025,
                            One,
                            Zero,
                            Zero,
                            0x02, /* EnabledParentState=2: SYSM #1 SS1 + #2 DRIPS */
                            0x50,
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                            ResourceTemplate () { Register (SystemMemory, 0x00, 0x00, 0x0000000000000000, ,) },
                            "CLU1.CL5"
                        }
                    })
                }

                Device (CPU6)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x06)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x02AE, 0x012E, "CLU1.C4")
                }
                Device (CPU7)
                {
                    Name (_HID, "ACPI0007")
                    Name (_UID, 0x07)
                    Method (_STA, 0, NotSerialized) { Return (0x0F) }
                    NP05J_CPU_LPI_METHOD (0x02AE, 0x012E, "CLU1.C4")
                }
            }
        }

#if NP05J_ACPI_STAGE >= 1
        /* =====================================================================
         * STAGE 1: Native ACPI ThermalZones across all 47 SM8750 TSENS0..3 sensors
         *          TZC0 = TSENS0+TSENS1 MAX_TEMP (+0xE8) w/ TSENS0 TSDC fallback
         *          TZC1 = TSENS2+TSENS3 MAX_TEMP (+0xE8) w/ TSENS2 TSDC fallback
         * Exposes live hottest SM8750 die temperature in decikelvins!
         * ===================================================================== */
        Method (TSDC, 1, NotSerialized)
        {
            If ((Arg0 & 0x00200000) == Zero) { Return (Zero) }
            Local0 = (Arg0 & 0x0FFF)
            If (Local0 & 0x0800)
            {
                Local3 = (0x1000 - Local0)
                If (Local3 >= 2732) { Return (Zero) }
                Local1 = (2732 - Local3)
            }
            Else
            {
                Local1 = (2732 + Local0)
            }
            If ((Local1 < 2332) || (Local1 > 4132)) { Return (Zero) }
            Return (Local1)
        }
        /* Decode TSENSn_MAX_TEMP (+0xE8): BIT16 (0x00010000) valid per Pakala HALhwioTsens.h */
        Method (TSMX, 1, NotSerialized)
        {
            If ((Arg0 & 0x00010000) == Zero) { Return (Zero) }
            Local0 = (Arg0 & 0x0FFF)
            If (Local0 & 0x0800)
            {
                Local3 = (0x1000 - Local0)
                If (Local3 >= 2732) { Return (Zero) }
                Local1 = (2732 - Local3)
            }
            Else
            {
                Local1 = (2732 + Local0)
            }
            If ((Local1 < 2332) || (Local1 > 4132)) { Return (Zero) }
            Return (Local1)
        }
        ThermalZone (TZC0)
        {
            OperationRegion (TS0R, SystemMemory, 0x0C2280A0, 0x34)
            Field (TS0R, DWordAcc, NoLock, Preserve)
            {
                T0S0, 32, T0S1, 32, T0S2, 32, T0S3, 32,
                T0S4, 32, T0S5, 32, T0S6, 32, T0S7, 32,
                T0S8, 32, T0S9, 32, T0SA, 32, T0SB, 32,
                T0SC, 32
            }
            OperationRegion (TM0R, SystemMemory, 0x0C2280E8, 0x04)
            Field (TM0R, DWordAcc, NoLock, Preserve)
            {
                T0MX, 32
            }
            OperationRegion (TM1R, SystemMemory, 0x0C2290E8, 0x04)
            Field (TM1R, DWordAcc, NoLock, Preserve)
            {
                T1MX, 32
            }
            Method (_TMP, 0, NotSerialized)
            {
                Local0 = \_SB.TSMX (T0MX)
                Local1 = \_SB.TSMX (T1MX)
                If (Local1 > Local0) { Local0 = Local1 }
                If (Local0 == Zero)
                {
                    Local1 = \_SB.TSDC (T0S1)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S2)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S3)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S4)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S5)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S6)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S7)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S8)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0S9)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0SA)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0SB)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T0SC)
                    If (Local1 > Local0) { Local0 = Local1 }
                    If (Local0 == Zero) { Local0 = \_SB.TSDC (T0S0) }
                }
                If (Local0 == Zero) { Return (3132) }
                Return (Local0)
            }
            Method (_CRT, 0, NotSerialized) { Return (3832) } // 110 C critical (graceful shutdown before ~115 C HW cutoff)
            Method (_HOT, 0, NotSerialized) { Return (3782) } // 105 C hot
            Method (_PSV, 0, NotSerialized) { Return (3582) } //  85 C passive throttling
            Name (_PSL, Package (0x08)
            {
                \_SB.SYSM.CLU0.CPU0,
                \_SB.SYSM.CLU0.CPU1,
                \_SB.SYSM.CLU0.CPU2,
                \_SB.SYSM.CLU0.CPU3,
                \_SB.SYSM.CLU0.CPU4,
                \_SB.SYSM.CLU0.CPU5,
                \_SB.SYSM.CLU1.CPU6,
                \_SB.SYSM.CLU1.CPU7
            })
            Method (_TC1, 0, NotSerialized) { Return (0x02) }
            Method (_TC2, 0, NotSerialized) { Return (0x05) }
            Method (_TSP, 0, NotSerialized) { Return (0x1E) } // 3.0 s passive sampling
            Method (_TZP, 0, NotSerialized) { Return (100) }  // 10.0 s polling (halves S0ix wakes, prevents boot-temp freeze)
        }
        ThermalZone (TZC1)
        {
            OperationRegion (TS2R, SystemMemory, 0x0C22A0A0, 0x14)
            Field (TS2R, DWordAcc, NoLock, Preserve)
            {
                T2S0, 32, T2S1, 32, T2S2, 32, T2S3, 32, T2S4, 32
            }
            OperationRegion (TM2R, SystemMemory, 0x0C22A0E8, 0x04)
            Field (TM2R, DWordAcc, NoLock, Preserve)
            {
                T2MX, 32
            }
            OperationRegion (TM3R, SystemMemory, 0x0C22B0E8, 0x04)
            Field (TM3R, DWordAcc, NoLock, Preserve)
            {
                T3MX, 32
            }
            Method (_TMP, 0, NotSerialized)
            {
                Local0 = \_SB.TSMX (T2MX)
                Local1 = \_SB.TSMX (T3MX)
                If (Local1 > Local0) { Local0 = Local1 }
                If (Local0 == Zero)
                {
                    Local1 = \_SB.TSDC (T2S1)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T2S2)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T2S3)
                    If (Local1 > Local0) { Local0 = Local1 }
                    Local1 = \_SB.TSDC (T2S4)
                    If (Local1 > Local0) { Local0 = Local1 }
                    If (Local0 == Zero) { Local0 = \_SB.TSDC (T2S0) }
                }
                If (Local0 == Zero) { Return (3132) }
                Return (Local0)
            }
            Method (_CRT, 0, NotSerialized) { Return (3832) } // 110 C critical (graceful shutdown before ~115 C HW cutoff)
            Method (_HOT, 0, NotSerialized) { Return (3782) } // 105 C hot
            Method (_PSV, 0, NotSerialized) { Return (3612) } //  88 C passive throttling
            Name (_PSL, Package (0x08)
            {
                \_SB.SYSM.CLU0.CPU0,
                \_SB.SYSM.CLU0.CPU1,
                \_SB.SYSM.CLU0.CPU2,
                \_SB.SYSM.CLU0.CPU3,
                \_SB.SYSM.CLU0.CPU4,
                \_SB.SYSM.CLU0.CPU5,
                \_SB.SYSM.CLU1.CPU6,
                \_SB.SYSM.CLU1.CPU7
            })
            Method (_TC1, 0, NotSerialized) { Return (0x02) }
            Method (_TC2, 0, NotSerialized) { Return (0x05) }
            Method (_TSP, 0, NotSerialized) { Return (0x1E) } // 3.0 s passive sampling
            Method (_TZP, 0, NotSerialized) { Return (100) }  // 10.0 s polling (halves S0ix wakes, prevents boot-temp freeze)
        }

        /* =====================================================================
         * STAGE 1: Native ACPI Lid Switch (Dual Hall Smart Cover GPIO65/GPIO66)
         * Active-low magnets: 0 = Closed, 1 = Open.
         * ===================================================================== */
        Device (LID0)
        {
            Name (_HID, EisaId ("PNP0C0D"))
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            OperationRegion (HL0R, SystemMemory, 0x0F141004, 0x04)
            Field (HL0R, DWordAcc, NoLock, Preserve) { H65I, 32 }
            OperationRegion (HL1R, SystemMemory, 0x0F142004, 0x04)
            Field (HL1R, DWordAcc, NoLock, Preserve) { H66I, 32 }
            Method (_LID, 0, NotSerialized)
            {
                If (((H65I & One) == Zero) || ((H66I & One) == Zero))
                {
                    Return (Zero) // Smart cover closed
                }
                Return (One)      // Smart cover open
            }
        }
#endif

        /* =====================================================================
         * STAGE 1: Minimal Stub PEP (binds custom WDF Np05jStubPep.sys)
         * ZERO RPMh / PDC / AOP MMIO exposed -> prevents EL2 Stage-2 fault.
         * ===================================================================== */
        Device (PEP0)
        {
            Name (_HID, "QCOM0F17")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#if NP05J_ACPI_STAGE == 5 && NP05J_OLED_STANDBY
            /* Microsoft Modern Standby firmware notifications, revision 0.
             * PEP0 keeps its QCOM0F17 function driver. No GPU MMIO or DCS
             * here: the native miniport owns both halves of the OLED.
             * PHAS bits: displays off, sleep, software idle, wake intent.
             * Software idle is not a hardware residency measurement. */
            Name (_CID, EisaId ("PNP0D80"))
#if NP05J_COORD_S0IX
            /* NP05J vendor_boot_5.dts ram@c3f0000. Only this read-only
             * resource belongs to the PEP. No CPUSS, QMP or rail registers. */
            Name (_CRS, ResourceTemplate () {
                Memory32Fixed (ReadOnly, 0x0C3F0000, 0x00000400)
            })
#endif
            Name (PHAS, Zero)
#endif
            Method (_DSM, 4, Serialized)
            {
                /* Qualcomm PEP0 _LPI unlock UUID (matches SC8480XP CRD DSDT L2947-L2952) */
                If (Arg0 == ToUUID ("8d5ca34c-ae83-4a2a-9dd1-a74ffead548b"))
                {
                    If (Arg2 == Zero) { Return (Buffer () { 0x03 }) }
                    If (Arg2 == One)  { \_SB.PEPI = One; Return (Zero) }
                    Return (Zero)
                }
#if NP05J_ACPI_STAGE == 5 && NP05J_OLED_STANDBY
                If ((Arg0 != ToUUID ("11e00d56-ce64-47ce-837b-1f898f9aa461")) ||
                    (Arg1 != Zero))
                {
                    Return (Buffer () { 0x00 })
                }
                If (Arg2 == Zero) { Return (Buffer () { 0xF9, 0x03 }) }
                Local0 = PHAS
                If (Arg2 == 0x03) {
                    If (PHAS == Zero) { PHAS = One }
                } ElseIf (Arg2 == 0x04) {
                    PHAS = Zero
                } ElseIf (Arg2 == 0x07) {
                    If (PHAS == One) { PHAS = 0x03 }
                } ElseIf (Arg2 == 0x08) {
                    PHAS &= 0x09
                } ElseIf (Arg2 == 0x09) {
                    If (PHAS != Zero) { PHAS = 0x09 }
                } ElseIf (Arg2 == 0x05) {
                    /* Avoid waking a worker at every activator transition. */
                    If (PHAS == 0x03) { PHAS = 0x07 }
                    Return (Zero)
                } ElseIf (Arg2 == 0x06) {
                    PHAS &= 0x0B
                    Return (Zero)
                } Else {
                    Return (Buffer () { 0x00 })
                }
                If (PHAS != Local0) {
                    Notify (\_SB.PEP0, (0x80 + Arg2))
                }
                Return (Zero)
#else
                Return (Buffer () { 0x00 })
#endif
            }
        }

        /* =====================================================================
         * STAGE 1: UFS 4.0 Host Controller (Inbox Windows storufs.sys)
         * NP05J DTB: ufshc@1d84000, ufs_mem 0x3000 + vendor/TX lane reg +0x3744
         *            (0x01D87744) + ICE window -> 0x0001C000 (0x01D84000..0x01D9FFFF),
         *            GIC_SPI 0x109 -> GSIV 297, _CCA=1 (SM8750 ufs@1d84000 dma-coherent).
         * CRITICAL: storufs.sys (ACPI\QCOM24A5, FeatureFlags=0x40000000) writes
         *           Base + 0x3744 in UfsQualcommPostLinkStartup after DME_LINKSTARTUP!
         *           Mapping only 0x3000 causes PAGE_FAULT_IN_NONPAGED_AREA (0x50)
         *           in storport.sys! 0x0001C000 matches Kailua/peridot/b5q/q2q while
         *           storufs.sys never touches ICE (0x01D88000) without CryptoSupport=1.
         * ===================================================================== */
        Device (UFS0)
        {
            Name (_HID, "QCOM24A5")
            Name (_UID, 0x00)
            Name (_CCA, One)
            Name (_S0W, Zero) // Keep UFS0 in D0 on EL1 S0ix (prevents Gear5/UFS drop)
            Name (EMUL, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x01D84000, 0x0001C000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    297
                }
            })
            /* Dummy _PS0/_PS3: ABL/Patched UFSDxe already left Gear 5 active */
            Method (_PS0, 0, NotSerialized) { Return (Zero) }
            Method (_PS3, 0, NotSerialized) { Return (Zero) }

            Device (DEV0)
            {
                Method (_ADR, 0, NotSerialized) { Return (0x08) }
                Method (_RMV, 0, NotSerialized) { Return (Zero) }
            }
        }

        /* =====================================================================
         * STAGE 1+: USB 3.1/3.2 Dual-Role DWC3 Controller (Auto Role Switch!)
         * NP05J DTB: ssusb@a600000, reg <0x0a600000 0x100000>, GIC_SPI 0x85 -> GSIV 165
         * Binds 100% Windows Inbox urssynopsys.sys (PNP0CA1) + preinstalled Qualcomm
         * URS Extension qcursext.inf (QCOMFFE1 -> RoleSwitchMode = 6 [UCM External]),
         * paired via bit-exact _PLD/_UPC to Inbox UcmUcsiAcpiClient (Device UCSI):
         *   - Child USB0 (_ADR=0): Host / xHCI (Inbox usbxhci.sys)
         *   - Child UFN0 (_ADR=1): Device / Function (Inbox ufxsynopsys.sys)
         * ZERO SC8480XP QcXhciFilter8480 / QcUsbFnSsFilter8480 MMIO BSOD risk!
         * ===================================================================== */
        Device (URS0)
        {
            Name (_HID, "PNP0CA1")
            Name (_CID, "QCOMFFE1")
            Name (_UID, Zero)
            Name (_CCA, One)
            Name (_S0W, Zero) // Keep URS0 parent in D0 on EL1 (prevents D3Cold PHY drop)
            Name (_DSD, Package ()
            {
                ToUUID ("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
                Package ()
                {
                    Package () { "RoleSwitchMode", 0x06 } /* UCM External (matches qcursext.inf) */
                }
            })
            OperationRegion (QSCR, SystemMemory, 0x0A6F8808, 0x2C)
            Field (QSCR, DWordAcc, NoLock, Preserve)
            {
                GCFG, 32,          /* 0x0A6F8808 QSCRATCH_GENERAL_CFG (BIT0 PIPE_UTMI_CLK_SEL, BIT3 PIPE3_PHYSTATUS_SW, BIT8 PIPE_UTMI_CLK_DIS) */
                Offset (0x08),
                HSPC, 32,          /* 0x0A6F8810 QSCRATCH_HS_PHY_CTRL (BIT20 UTMI_OTG_VBUS_VALID, BIT28 SW_SESSVLD_SEL) */
                Offset (0x28),
                SSPC, 32           /* 0x0A6F8830 QSCRATCH_SS_PHY_CTRL (BIT24 LANE0_PWR_PRESENT) */
            }
            OperationRegion (D3CR, SystemMemory, 0x0A60C104, 0x0604)
            Field (D3CR, DWordAcc, NoLock, Preserve)
            {
                GSB1, 32,          /* 0x0A60C104 DWC3_GSBUSCFG1 */
                Offset (0x08),
                GRXT, 32,          /* 0x0A60C10C DWC3_GRXTHRCFG */
                GCTL, 32,          /* 0x0A60C110 DWC3_GCTL */
                Offset (0x18),
                GUC1, 32,          /* 0x0A60C11C DWC3_GUCTL1 */
                Offset (0xFC),
                U2PC, 32,          /* 0x0A60C200 DWC3_GUSB2PHYCFG0 */
                Offset (0x1BC),
                U3PP, 32,          /* 0x0A60C2C0 DWC3_GUSB3PIPECTL0 */
                Offset (0x508),
                GUC3, 32,          /* 0x0A60C60C DWC3_GUCTL3 */
                Offset (0x5FC),
                DCFG, 32,          /* 0x0A60C700 DWC3_DCFG */
                DCTL, 32           /* 0x0A60C704 DWC3_DCTL */
            }
            OperationRegion (D3LU, SystemMemory, 0x0A60D010, 0x18)
            Field (D3LU, DWordAcc, NoLock, Preserve)
            {
                LU3L, 32,          /* 0x0A60D010 DWC31_LINK_LU3LFPSRXTIM */
                Offset (0x14),
                LLUC, 32           /* 0x0A60D024 DWC3_LLUCTL (BIT10 FORCE_GEN1) */
            }
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0A600000, 0x00100000)
            })

            Device (USB0)
            {
                Name (_ADR, Zero)
                Name (_S0W, Zero) // Keep USB0 in D0 on EL1 (prevents D3cold PHY drop)
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
                Method (_PS0, 0, NotSerialized)
                {
                    /* Clear Device-mode QSCRATCH overrides & enforce Gen 2 + U1/U2-off for Host xHCI */
                    HSPC &= 0xEFEFFFFF /* Clear SW_SESSVLD_SEL (BIT28) | UTMI_OTG_VBUS_VALID (BIT20) */
                    SSPC &= 0xFEFFFFFF /* Clear LANE0_PWR_PRESENT (BIT24) */
                    LLUC &= 0xFFFFFBFF /* Clear DWC3_LLUCTL.FORCE_GEN1 (BIT10) for 10 Gbps SSP */
                    DCTL &= 0xFFFFE1FF /* Clear U1/U2 enable bits [12:9] */
                    Return (Zero)
                }
                Method (_PS3, 0, NotSerialized) { Return (Zero) }
                Name (_CRS, ResourceTemplate ()
                {
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                    {
                        0x000000A5 // GSIV 165 (SM8750 ssusb@a600000 DWC3 core IRQ)
                    }
                })
                Method (_DSM, 4, Serialized)
                {
                    Switch (ToBuffer (Arg0))
                    {
                        Case (ToUUID ("ce2ee385-00e6-48cb-9f05-2edb927c4899"))
                        {
                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If (ToInteger (Arg1) == Zero)
                                    {
                                        Return (Buffer (One) { 0x1F })
                                    }
                                    Return (Buffer (One) { 0x01 })
                                }
                                Case (One)
                                {
                                    /* Post-reset Host xHCI programming for SM8750 DWC3 (USB 3.2 Gen 2 + M31 eUSB2).
                                     * Gate QSCRATCH PIPE3 clock switch on real QMP PCS_STATUS1.BIT6 == 0 (guarded by
                                     * GCC_USB30_PRIM_MASTER_CBCR & GCC_USB3_PRIM_PHY_COM_AUX_CBCR CLK_OFF == 0) so
                                     * unclocked QMP MMIO never faults and USB 2.0 never collapses if QMP is unlocked. */
                                    If (\_SB.PMGL.QMPL () == One)
                                    {
                                        GCFG &= 0xFFFFFEF6
                                    }
                                    Else
                                    {
                                        GCFG = ((GCFG & 0xFFFFFEFF) | 0x00000009)
                                    }
                                    HSPC &= 0xEFEFFFFF
                                    SSPC &= 0xFEFFFFFF
                                    GCTL = ((GCTL & 0xFFFFCFFF) | 0x00001005) /* PRTCAPDIR=1 (Host) | DSBLCLKGTNG | U2EXIT_LFPS */
                                    U2PC &= 0xFFFFFEBF                         /* Clear SUSPHY (BIT6) | ENBLSLPM (BIT8) */
                                    U3PP = ((U3PP & 0xFFF9FFFF) | 0x0A000400) /* Clear SUSPHY/DEPOCHANGE; set BIT10|BIT25|BIT27 */
                                    GUC1 = ((GUC1 & 0xFF1FFFFF) | 0x81600400) /* BIT31|BIT24|IP_GAP_ADD_ON=3|BIT10 RESUME_OPMODE_HS_HOST */
                                    GUC3 |= 0x00010000                         /* BIT16 USB20_RETRY_DISABLE (STAR 9001346572) */
                                    GSB1 |= 0x00001E00                         /* GSBUSCFG1 Host burst/pipelined xfers */
                                    GRXT |= 0x04630000                         /* GRXTHRCFG Host RX threshold */
                                    LU3L = ((LU3L & 0xFF00FF00) | 0x00060005) /* LU3LFPSRXTIM GEN1=5, GEN2=6 */
                                    LLUC &= 0xFFFFFBFF                         /* Clear FORCE_GEN1 (BIT10) */
                                    DCTL &= 0xFFFFE1FF                         /* Clear U1/U2 enable bits [12:9] */
                                    Return (Zero)
                                }
                                Case (0x02) { Return (Zero) }
                                Case (0x03) { Return (Zero) }
                                Case (0x04) { Return (0x02) }
                                Default     { Return (Buffer (One) { 0x00 }) }
                            }
                        }
                        Default { Return (Buffer (One) { 0x00 }) }
                    }
                }

                Device (RHUB)
                {
                    Name (_ADR, Zero)
                    Device (PRT1)
                    {
                        Name (_ADR, One)
                        NP05J_USBC_UPC
                        NP05J_USBC_PLD
                    }
                    Device (PRT2)
                    {
                        Name (_ADR, 0x02)
                        NP05J_USBC_UPC
                        NP05J_USBC_PLD
                        Method (_DSM, 4, Serialized)
                        {
                            Switch (ToBuffer (Arg0))
                            {
                                Case (ToUUID ("ce2ee385-00e6-48cb-9f05-2edb927c4899"))
                                {
                                    Switch (ToInteger (Arg2))
                                    {
                                        Case (Zero)
                                        {
                                            If (ToInteger (Arg1) == Zero)
                                            {
                                                Return (Buffer (One) { 0x21 }) /* Functions 0 and 5 */
                                            }
                                            Return (Buffer (One) { 0x01 })
                                        }
                                        Case (0x05) { Return (One) } /* Disable U1/U2 LPM transitions on USB3 port */
                                        Default     { Return (Buffer (One) { 0x00 }) }
                                    }
                                }
                                Default { Return (Buffer (One) { 0x00 }) }
                            }
                        }
                    }
                }
            }

            Device (UFN0)
            {
                Name (_ADR, One)
                Name (_S0W, Zero) // Keep UFN0 in D0 on EL1
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
                Method (_PS0, 0, NotSerialized)
                {
                    /* Assert SM8750 QSCRATCH Device VBUS + SS Lane0 Power Present (fixes old 0x00900000 BIT23 bug).
                     * QMP PCS_STATUS1 read is clock-gated via \_SB.PMGL.QMPL() (GCC CBCR CLK_OFF == 0). */
                    If (\_SB.PMGL.QMPL () == One)
                    {
                        GCFG &= 0xFFFFFEF6 /* QMP locked: use real QMP PIPE3 clock */
                    }
                    Else
                    {
                        GCFG = ((GCFG & 0xFFFFFEFF) | 0x00000009) /* QMP not locked: keep USB 2.0 alive */
                    }
                    HSPC = ((HSPC & 0xFF7FFFFF) | 0x10100000) /* Clear stale BIT23; set SW_SESSVLD_SEL (BIT28) | UTMI_OTG_VBUS_VALID (BIT20) */
                    SSPC |= 0x01000000 /* LANE0_PWR_PRESENT (BIT24) for USB 3.2 Gen 2 SS RX detect */
                    /* Pre-program DWC3 Device Mode for USB 3.2 Gen 2 (10 Gbps SSP) & disable U1/U2 quirks */
                    GCTL = ((GCTL & 0xFFFFCFFF) | 0x00002005) /* PRTCAPDIR=2 (Device) | DSBLCLKGTNG | U2EXIT_LFPS */
                    U2PC &= 0xFFFFFEBF                         /* Clear SUSPHY (BIT6) | ENBLSLPM (BIT8) */
                    U3PP = ((U3PP & 0xFFF9FFFF) | 0x02000000) /* Clear SUSPHY/DEPOCHANGE; set U1U2EXITFAIL_TO_RECOV (BIT25) */
                    DCFG = ((DCFG & 0xFFFFFFF8) | 0x00000005) /* DEVSPD=5 (SuperSpeedPlus 10 Gbps Gen 2) */
                    LLUC &= 0xFFFFFBFF                         /* Clear DWC3_LLUCTL.FORCE_GEN1 (BIT10) */
                    DCTL &= 0xFFFFE1FF                         /* Clear U1/U2 enable bits [12:9] */
                    Return (Zero)
                }
                Method (_PS3, 0, NotSerialized)
                {
                    /* Release QSCRATCH Device VBUS/SS overrides on unplug or role switch back to Host */
                    HSPC &= 0xEFEFFFFF
                    SSPC &= 0xFEFFFFFF
                    Return (Zero)
                }
                NP05J_USBC_UPC
                NP05J_USBC_PLD
                Name (_CRS, ResourceTemplate ()
                {
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                    {
                        0x000000A5 // GSIV 165 (Shared DWC3 core IRQ)
                    }
                })
                Method (_DSM, 4, Serialized)
                {
                    Switch (ToBuffer (Arg0))
                    {
                        Case (ToUUID ("fe56cfeb-49d5-4378-a8a2-2978dbe54ad2"))
                        {
                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If (ToInteger (Arg1) == Zero)
                                    {
                                        Return (Buffer (One) { 0x03 })
                                    }
                                    Return (Buffer (One) { 0x01 })
                                }
                                Case (One) { Return (0x20) }
                                Default    { Return (Buffer (One) { 0x00 }) }
                            }
                        }
                        Case (ToUUID ("18de299f-9476-4fc9-b43b-8aeb713ed751"))
                        {
                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If (ToInteger (Arg1) == Zero)
                                    {
                                        Return (Buffer (One) { 0x03 })
                                    }
                                    Return (Buffer (One) { 0x01 })
                                }
                                Case (One) { Return (0x39) }
                                Default    { Return (Buffer (One) { 0x00 }) }
                            }
                        }
                        Default { Return (Buffer (One) { 0x00 }) }
                    }
                }
            }
        }

        /* =====================================================================
         * STAGE 1: QUPv3 GENI Debug UART (serial0 = qcom,qup_uart@a9c000)
         * NP05J DTB: 0x00A9C000 len 0x4000, GIC_SPI 0x243 -> GSIV 611
         * Live-verified SC8480XP HID from sp171771 qcuart8480.inf: ACPI\QCOM0F16
         * ===================================================================== */
        Device (UAR0)
        {
            Name (_HID, "QCOM0F16")
            Name (_UID, 0x01)
            /* Disabled: unused internal PCB debug UART (QUP1 SE7 @ 0x00A9C000);
             * avoids unclocked QUPv3 SE7 ARM64 SEA (WHEA 0x124) without qcpep. */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A9C000, 0x00004000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    611
                }
            })
        }

        /* =====================================================================
         * STAGE 1-5: Explicitly Disabled EL2-Trapped / Unused Subsystems (_STA=0)
         * In Stage 6 (opt-in full SM8750 bring-up), SMMU/SCM0/CDSP are promoted
         * to active opt-in nodes below; MPSS remains permanently disabled (Wi-Fi tablet).
         * ===================================================================== */
#if NP05J_ACPI_STAGE < 5
        Device (SMMU)
        {
            Name (_HID, "QCOM0FF9")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }
        Device (CDSP)
        {
            Name (_HID, "QCOM0FF0")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }
#endif
#if NP05J_ACPI_STAGE < 6
        Device (SCM0)
        {
            Name (_HID, "QCOM1001")
            Name (_UID, 0x00)
#if NP05J_VPU_PILOT
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
#endif
        Device (MPSS)
        {
            Name (_HID, "QCOM0F5D")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }

#if NP05J_ACPI_STAGE == 1
        /* =====================================================================
         * STAGE 1: Direct Touch Digitizer (Synaptics TCM v2 / Himax fallback)
         * Paired with Np05jTouchInitDxe (powers L4B 1.8V + L14B 3.2V via RPMh,
         * enables QUP1_SE4 clocks, configures GPIO48..51 SPI4 mux & pulses RST).
         * Drives QUPv3_1 SE4 GENI SPI4 (0x00A90000) in FIFO mode + direct TLMM
         * GPIO161 (Reset) / GPIO162 (IRQ) at 0x0F1A1000 — ZERO qcpep/qcspi/qcgpio
         * dependency so Stage 1 stays 100% crash-free on EL1!
         * ===================================================================== */
        Device (TP00)
        {
            Name (_HID, "SYNA8874")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A90000, 0x00004000) // QUPv3_1 SE4 GENI SPI4
                Memory32Fixed (ReadWrite, 0x0F1A1000, 0x00002000) // TLMM GPIO161 (Reset) + GPIO162 (IRQ)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    389                                           // GIC_SPI 0x165 + 32 (GENI SPI4)
                }
            })
        }

        /* =====================================================================
         * STAGE 1: Active Cooling Fan (PM8550@1 LPG Ch3 + GPIO9 via SPMI v7),
         *          Fan TACH (TLMM GPIO183), TSENS0..3 Die Temp & EPSS 3-Domain DVFS
         * Binds custom WDF Np05jThermalPerf.sys (ZERO qcpep/qcspmi dependency).
         * ===================================================================== */
        Device (THRM)
        {
            Name (_HID, "NUBI0501")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                /* NOTE: SM8750 (Sun/Pakala) uses arm,scmi mailbox for CPUfreq (NO legacy MMIO
                 * EPSS at SM8650 0x17D91000..0x17D93000 — accessing 0x17D91000 causes an
                 * immediate ARM64 Synchronous External Abort WHEA_UNCORRECTABLE_ERROR 0x124!).
                 * Np05jThermalPerf.sys cleanly skips NULL EpssBase[]. */
                Memory32Fixed (ReadWrite, 0x0C228000, 0x00004000) // TSENS0..3 (verified NP05J DTB)
                Memory32Fixed (ReadWrite, 0x0F1B7000, 0x00001000) // TLMM GPIO183 Fan TACH
                Memory32Fixed (ReadWrite, 0x0C402000, 0x00001000) // SPMI v7 Core APID Map
                Memory32Fixed (ReadWrite, 0x0C42D000, 0x00002000) // SPMI v7 Cnfg EE0 Owner Table
                Memory32Fixed (ReadWrite, 0x0C440000, 0x00008000) // SPMI v7 Observer EE0 (Reads)
                Memory32Fixed (ReadWrite, 0x0C500000, 0x00400000) // SPMI v7 Channels (EE0-guarded Writes)
#if NP05J_ACPI_STAGE <= 5
                Memory32Fixed (ReadWrite, 0x0C4C0000, 0x00010000) // SPMI v7 Intr EE0 (OWNER0_ACC_STATUS, live-verified 0 WHEA)
                Interrupt (ResourceConsumer, Level, ActiveHigh, ExclusiveAndWake, ,, ) { 778 } // PDC pin 1 -> GIC SPI 746 (SPMI EE0 periph_irq)
#endif
            })
        }

        /* =====================================================================
         * STAGE 1: REDMAGIC Astra RGB LED Controller (Awinic AW22xxx @ 0x6A)
         *          + Dual Smart Audio Amps (NXP TFA98xx @ 0x34 / 0x35)
         * Binds custom WDF Np05jRgbLed.sys over direct GENI I2C Hub SE3 (0x0098C000).
         * ===================================================================== */
        Device (RGB0)
        {
            Name (_HID, "NUBI0502")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0098C000, 0x00004000) // QUPv3 I2C Hub SE3
                Memory32Fixed (ReadWrite, 0x0F1AD000, 0x00002000) // TLMM GPIO173 (RST) + GPIO174 (IRQ)
            })
        }

        /* =====================================================================
         * STAGE 1: Dual X-Axis Linear Haptics (Awinic AW86938 Left @ 0x5A, Right @ 0x5B)
         * Binds custom WDF Np05jHaptics.sys over direct GENI I2C Hub SE4 (0x00990000).
         * ===================================================================== */
        Device (HAP0)
        {
            Name (_HID, "NUBI0503")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00990000, 0x00004000) // QUPv3 I2C Hub SE4
                Memory32Fixed (ReadWrite, 0x0F1B2000, 0x00001000) // TLMM GPIO178 (Right RST)
                Memory32Fixed (ReadWrite, 0x0F1B6000, 0x00001000) // TLMM GPIO182 (Left RST)
            })
        }

        /* =====================================================================
         * STAGE 1: REDMAGIC Game Space Slide Switch (GPIO198/199),
         *          Dual Hall Magnetic Cover Sensors (GPIO65/66) & PMIC Hardware Keys
         * Binds custom WDF+VHF HID Np05jButtonsHall.sys.
         * ===================================================================== */
        Device (BTN0)
        {
            Name (_HID, "NUBI0504")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0F1C6000, 0x00002000) // TLMM GPIO198 + GPIO199 (Game Switch)
                Memory32Fixed (ReadWrite, 0x0F141000, 0x00002000) // TLMM GPIO65 + GPIO66 (Dual Hall)
            })
        }
#endif

#if NP05J_ACPI_STAGE >= 1
        /* =====================================================================
         * STAGE 1+: ADSP ChargerPD / USB-C PD 56W+ & Real Windows Battery Chain
         *           IPCC -> RPEN -> GLink -> Patched PMIC GLink (lpass/ADSP) -> Batt
         * ZERO SPMI/PMIC controller (0x0C400000 XPU) and ZERO SC8480 UCS0 (0x00FD5000).
         * Binary-verified against qcipcc8480.sys (_DSM 2-arg v2.0 / 1 proto / local ID 8)
         * and patched qcpmicglink8480.sys (soccp -> lpass / PMIC_RTR_ADSP_APPS + GEPT=3).
         * ===================================================================== */
        Device (IPCC)
        {
            Name (_HID, "QCOM1046")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00406000, 0x00001000) // qcom,ipcc@406000
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    261                                           // GIC_SPI 0xE5 + 32
                }
            })
            Method (_DSM, 2, NotSerialized)
            {
                If (ToInteger (Arg0) == Zero)
                {
                    Return (0x00020000) // IPCC v2.0
                }
                If (ToInteger (Arg0) == One)
                {
                    Return (0x00000001) // 1 protocol (MPROC)
                }
                If (ToInteger (Arg0) == 0x02)
                {
                    Return (0x00000008) // Local Client ID = 8 (APSS HLOS)
                }
                If (ToInteger (Arg0) == 0x03)
                {
                    /* Protocol 0 (MPROC): 32 signals, 8 clients.
                     * CRITICAL (binary-verified qcipcc8480.sys @ 0x140006684 -> 0x140006254):
                     * For IPCC v2.0, driver computes Protocol.BaseVA = MappedBaseVA + (PhysIdx << 12),
                     * where PhysIdx is the index of LocalClientId (8 = APSS) in Clients[].
                     * Placing APSS (0x08) at Client[0] gives PhysIdx=0 -> BaseVA + 0 = 0x00406000 exact!
                     * For HW_VERSION < 0x30000 (SM8750 v2.x), IPCCTx_Trigger (0x140004cbc) writes raw VirtClientId.
                     * Clients 0x37 (OOBNS) and 0x38 (OOBSS) are required by qcglink8480.inf SMP2P_interrupts\3..4
                     * (missing them caused qcglink8480.sys PrepareHardware -> C000000D STATUS_INVALID_PARAMETER!). */
                    Return (Package (0x0F)
                    {
                        0x00000000, // ProtocolId = MPROC (0)
                        0x00000020, // NumSignals = 32
                        0x00000008, // NumClients = 8
                        0x00000000, // BaseOffset = 0 (already 0x00406000 in _CRS)
                        0x00000008, // Client[0] = APSS (LocalClientId=8 -> PhysIdx=0 -> 0x00406000!)
                        0x00000000, // Client[1] = AOP
                        0x00000002, // Client[2] = MPSS
                        0x00000003, // Client[3] = LPASS / ADSP (ChargerPD!)
                        0x00000006, // Client[4] = CDSP
                        0x0000002E, // Client[5] = SOCCP
                        0x00000037, // Client[6] = OOBNS (qcglink8480 SMP2P_interrupts\4)
                        0x00000038, // Client[7] = OOBSS (qcglink8480 SMP2P_interrupts\3)
                        0x00000000, // IrqIdx = 0 (GSIV 261)
                        0x00000000, // bClearOnRecv = 0
                        0x00000000  // Flags = 0
                    })
                }
                Return (Zero)
            }
        }
        Device (RPEN)
        {
            Name (_HID, "QCOM1000")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (GLNK)
        {
            Name (_DEP, Package (0x03)
            {
                \_SB.IPCC,
                \_SB.RPEN,
                \_SB.PEP0
            })
            Name (_HID, "QCOM0F84")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (ABD)
        {
            Name (_DEP, Package (0x01)
            {
                \_SB.PEP0
            })
            Name (_HID, "QCOM1045")
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            OperationRegion (ROP1, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)
            {
                If (Arg0 == 0x09)
                {
                    AVBL = Arg1
                }
            }
        }
        Device (I2C5)
        {
            Name (_HID, "QCOM0F10")
            Name (_UID, 0x05)
            Name (_CCA, Zero)
            Name (_STR, Unicode ("QUP_1_SE_5"))
#if NP05J_ACPI_STAGE >= 5
            Name (_DEP, Package (0x02) { \_SB.PEP0, \_SB.GPI1 })
            Method (_STA, 0, NotSerialized) { Return (GPST ()) }
#else
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            /* QUP1_SE5 (0x00A94000) is TZ-locked GSI mode (GENI_IF_DISABLE_RO[0]=1, shared APSS+ADSP);
             * qci2c8480.sys requires GPI1. Return 0 in Stages 1-4 to prevent Code 10;
             * Np05jUsbCTypeCDxe handles UEFI NB7VPQ904M redriver init. */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A94000, 0x00004000) // QUPv3_1 SE5 (NB7VPQ904M Redriver)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    390                                           // GIC_SPI 0x166 + 32
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07) { Zero, 0x4B00, 0x0064, 0x07, 0x1A, 0x0A, 0x0B },
                Package (0x07) { Zero, 0x4B00, 0x0190, 0x02, 0x18, 0x05, 0x0C },
                Package (0x07) { Zero, 0x4B00, 0x03E8, One,  0x12, 0x03, 0x09 },
                Package (0x07) { Zero, Zero,   Zero,   Zero, Zero, Zero, Zero }
            })
            OperationRegion (ROP0, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)
            {
                If (Arg0 == 0x09)
                {
                    AVBL = Arg1
                }
            }
            Device (RDRV)
            {
                Name (_HID, "ONNN0904")
                Name (_UID, Zero)
                /* Disabled: controlled directly via PMGL.UPAN GenericSerialBus I2cSerialBusV2 (0x1C)
                 * + Np05jUsbCTypeCDxe UEFI init (avoids Unknown device bang in Device Manager). */
                Method (_STA, 0, NotSerialized) { Return (Zero) }
                Name (_CRS, ResourceTemplate ()
                {
                    I2cSerialBusV2 (0x001C, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C5", 0x00, ResourceConsumer, , Exclusive, )
                })
            }
        }
        Device (PMGL)
        {
            Name (_DEP, Package (0x02)
            {
                \_SB.GLNK,
                \_SB.ABD
            })
            Name (_HID, "QCOM0F8E")
            Name (_UID, 0x00)
            Name (LKUP, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Method (GEPT, 0, NotSerialized)
            {
                Return (0x03)
            }

            /* ABD GenericSerialBus Channels (binary-verified qcpmicglink8480.sys @ 0x14000a06c):
             *   Addr 0x0003: 48-byte UCSI OPM <-> ADSP ChargerPD mailbox
             *   Addr 0x0004: 64-byte OEM GLink mailbox */
            Field (\_SB.ABD.ROP1, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x0003, ControllerInitiated, 0x00000000,
                        AddressingMode7Bit, "\\_SB.ABD", 0x00, ResourceConsumer, , Exclusive, )
                ),
                AccessAs (BufferAcc, AttribRawBytes (0x30)),
                UCSI, 384
            }
            Field (\_SB.ABD.ROP1, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x0004, ControllerInitiated, 0x00000000,
                        AddressingMode7Bit, "\\_SB.ABD", 0x00, ResourceConsumer, , Exclusive, )
                ),
                AccessAs (BufferAcc, AttribRawBytes (0x40)),
                GOEM, 512
            }

            /* Direct NP05J Dual-Orientation USB 3.1 SuperSpeed Hardware Control for UPAN:
             *   1) TLMM GPIO 61 (usb_phy_ps): 0x0F13D004 (BIT1 = CC2 Flipped)
             *   2) QMP USB3+DP Combo PHY:     0x088E8000 (POWER_DOWN=+0x08, TYPEC_CTRL=+0x10:
             *                                             0x02=CC1 Normal, 0x03=CC2 Flipped)
             *   3) QMP USB3 PCS SW_RESET (+0x00) & START_CTRL (+0x44 = 0x03): 0x088E9E00..0x088E9E47
             *   4) NB7VPQ904M Redriver (0x1C on I2C5, dtbo lane-channel-swap; verified from nb7vpq904m.ko):
             *        CC1 Normal  -> Ch A+B active (USB3=0x3B, DP2L+USB3=0xF1)
             *        CC2 Flipped -> Ch C+D active (USB3=0xCB, DP2L+USB3=0xF3) */
            Name (LORI, Zero)
            Name (LDPA, Zero)
            Name (LDPM, Zero)
            Name (UPNC, Zero)
            Name (LPBF, Buffer (0x10) { Zero })
            Method (UPDG, 0, Serialized)
            {
                Local0 = Package (0x05) { Zero, Zero, Zero, Zero, Buffer (0x10) { Zero } }
                Local0 [Zero] = UPNC
                Local0 [One]  = LORI
                Local0 [0x02] = LDPA
                Local0 [0x03] = LDPM
                Local0 [0x04] = LPBF
                Return (Local0)
            }
            OperationRegion (GP61, SystemMemory, 0x0F13D004, 0x04)
            Field (GP61, DWordAcc, NoLock, Preserve)
            {
                G61O, 32
            }
            OperationRegion (QMP0, SystemMemory, 0x088E8000, 0x20)
            Field (QMP0, DWordAcc, NoLock, Preserve)
            {
                QMOD, 32,
                QRST, 32,
                QPWD, 32,
                Offset (0x10),
                QTCC, 32,
                Offset (0x1C),
                QOVR, 32
            }
            /* Hardware clock fail-safe for QMP USB3+DP Combo PHY (0x088E8000..0x088E9E47):
             * SM8750 GCC_CLK_CTL_REG (0x00110000, non-XPU; ClockDxe.efi + gcc-sun.c):
             *   - 0x00139018: GCC_USB30_PRIM_MASTER_CBCR     (BIT31 CLK_OFF == 0)
             *   - 0x00139068: GCC_USB3_PRIM_PHY_COM_AUX_CBCR (BIT31 CLK_OFF == 0)
             * Nested If guards prevent eager AML LAnd evaluation from reading unclocked QMP MMIO. */
            OperationRegion (U3CB, SystemMemory, 0x00139018, 0x54)
            Field (U3CB, DWordAcc, NoLock, Preserve)
            {
                UMST, 32,          /* 0x00139018 GCC_USB30_PRIM_MASTER_CBCR */
                Offset (0x50),
                UCAX, 32           /* 0x00139068 GCC_USB3_PRIM_PHY_COM_AUX_CBCR */
            }
            OperationRegion (QMP1, SystemMemory, 0x088E9E00, 0x48)
            Field (QMP1, DWordAcc, NoLock, Preserve)
            {
                PSRS, 32,
                Offset (0x14),
                PSTS, 32,
                Offset (0x44),
                QSTR, 32
            }
            Method (QMPL, 0, NotSerialized)
            {
                If ((UMST & 0x80000000) == Zero)
                {
                    If ((UCAX & 0x80000000) == Zero)
                    {
                        If ((PSTS & 0x40) == Zero)
                        {
                            Return (One)
                        }
                    }
                }
                Return (Zero)
            }
#if NP05J_ACPI_STAGE >= 5
            Field (\_SB.I2C5.ROP0, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x001C, ControllerInitiated, 400000,
                        AddressingMode7Bit, "\\_SB.I2C5", 0x00, ResourceConsumer, , Exclusive, )
                ),
                AccessAs (BufferAcc, AttribRawBytes (0x02)),
                NB7G, 16
            }

            /* NB7VPQ904M Per-Channel EQ / Output Compression / Flat Gain / Loss Match (0x1C on I2C5)
             * Exact dtbo_35_id0x0.dts:3058-3061 & nb7vpq904m.c:218-262 tuning (NP05J lane-channel-swap=1):
             *   Arg0 = 0: USB3-only (Ch 0..3 = USB)
             *   Arg0 = 1: DP2L+USB3 (Arg1==0 CC1: Ch 0,1=USB, Ch 2,3=DP | Arg1==1 CC2: Ch 0,1=DP, Ch 2,3=USB)
             *   Arg0 = 2: DP4L      (Ch 0..3 = DP) */
            Method (NB7T, 2, Serialized)
            {
                If ((Arg0 == 0x02) || ((Arg0 == One) && (Arg1 == One)))
                {
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x01, 0x0A }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x02, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x18, 0x00 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x19, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x03, 0x0E }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x04, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1A, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1B, 0x03 }
                }
                Else
                {
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x01, 0x08 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x02, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x18, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x19, 0x01 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x03, 0x08 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x04, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1A, 0x01 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1B, 0x03 }
                }
                If ((Arg0 == 0x02) || ((Arg0 == One) && (Arg1 == Zero)))
                {
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x05, 0x0E }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x06, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1C, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1D, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x07, 0x0A }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x08, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1E, 0x00 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1F, 0x03 }
                }
                Else
                {
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x05, 0x08 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x06, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1C, 0x01 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1D, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x07, 0x08 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x08, 0x06 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1E, 0x03 }
                    NB7G = Buffer (0x04) { 0x00, 0x02, 0x1F, 0x01 }
                }
            }
#endif

            Name (UBUF, Buffer (0x32){})
            CreateField (UBUF, Zero,   0x08, BSTA)
            CreateField (UBUF, 0x08,   0x08, BSIZ)
            CreateField (UBUF, 0x10,   0x10, BVER)
            CreateField (UBUF, 0x30,   0x20, BCCI)
            CreateField (UBUF, 0x50,   0x40, BCTL)
            CreateField (UBUF, 0x90,   0x80, BMGI)
            CreateField (UBUF, 0x0110, 0x80, BMGO)

            Method (USBN, 1, Serialized)
            {
                If (\_SB.ABD.AVBL == One)
                {
                    UBUF = UCSI
                    \_SB.UCSI.VERS = BVER
                    \_SB.UCSI.MSGI = BMGI
                    \_SB.UCSI.CCI  = BCCI
                }
                Notify (\_SB.UCSI, Arg0)
                Return (Zero)
            }

            Name (PBUF, Buffer (0x10){})
            CreateByteField (PBUF, 0x00, BPID)
            CreateField (PBUF, 0x08, 0x02, BORI)
            CreateField (PBUF, 0x0D, 0x03, PVER)
            CreateField (PBUF, 0x10, 0x04, BMUX)
            CreateField (PBUF, 0x15, 0x03, PRST)
            CreateWordField (PBUF, 0x04, BVID)
            CreateWordField (PBUF, 0x06, BSID)
            CreateByteField (PBUF, 0x08, BSSD)

            /* Pin Assignment / CC Orientation Notification from ADSP ChargerPD via qcpmicglink8480:
             * Binary-verified V2 bitfield @ qcpmicglink8480.sys 0x1400027fc (ubfx w7, w8, #8, #2):
             *   Local0 = (BORI & 0x03): 0 = Unplugged, 1 = CC1 Normal, 2 = CC2 Flipped
             * CRITICAL (v39): NEVER pulse PSRS=1 / QRST=1 here without replaying all 166 SM8750 QMP
             * SERDES/TX/RX/PCS init pairs (wiping QMP kills Port 2 USB 3.2 and breaks PIPE3 clock!).
             * Update TLMM GPIO61 + QMP TYPEC_CTRL cleanly; Np05jUsbFnFilter v2.0 performs full 166-pair
             * QMP re-init safely whenever CC orientation changes or PCS_STATUS1.BIT6 != 0.
             * CRITICAL: ALWAYS emit Notify (\_SB.PMGL, 0xF0) PAN ACK so ADSP clears pan_ack_pending[0]! */
            Method (UPAN, 1, Serialized)
            {
                PBUF = Arg0
                UPNC++
                If (ObjectType (Arg0) == 0x03)
                {
                    If (SizeOf (Arg0) >= 0x10)
                    {
                        LPBF = Arg0
                    }
                }
                If (BPID == Zero)
                {
                    Local0 = (ToInteger (BORI) & 0x03)
#if NP05J_ACPI_STAGE >= 5
                    Local2 = (BSSD & 0x3F)
                    Local6 = (ToInteger (BMUX) & 0x0F)
                    Local3 = Zero
                    Local4 = Zero
                    /* SM8750 ADSP qcadsp8480.mbn (0x6011c5b0..0x6011c888) & qcpmicglink8480.sys (0x1400027e8):
                     *   BVID (+4..+5) = Partner USB-IF Vendor ID; BSID (+6..+7) = Alt-Mode SVID (0xFF01=DP)
                     *   BMUX (+2[3:0]): 2 = 4-Lane DP (Pin A/C/E), 3 = 2-Lane DP + USB3 (Pin B/D/F)
                     * ACPI 6.6 §19.6.70: BPID/BSID/BSSD use Integer fields (CreateByteField/CreateWordField)
                     * and BMUX/BORI use ToInteger() so LEqual/LGreaterEqual never compare 1B/2B Buffer vs 8B Buffer. */
                    If ((BSID == 0xFF01) && ((Local6 >= 0x02) || (Local2 != Zero)))
                    {
                        Local3 = One
                        If ((Local2 == One) || (Local2 == 0x03) || (Local2 == 0x05) || ((Local2 == Zero) && (Local6 == 0x02)))
                        {
                            Local4 = One /* 4-Lane DP (Pin A / C / E, or BMUX=2 fallback) */
                        }
                    }
#endif
                    If (Local0 == 0x02)
                    {
                        /* CC2 Flipped -> GPIO61=High, QMP TYPEC_CTRL=0x03, NB7VPQ904M=0xCB/0xF3/0xF5 */
                        G61O = 0x02
                        If ((UMST & 0x80000000) == Zero)
                        {
                            If ((UCAX & 0x80000000) == Zero)
                            {
                                QPWD = One
                                QTCC = 0x03
                            }
                        }
                        LORI = 0x02
#if NP05J_ACPI_STAGE >= 5
                        If (Local3 == One)
                        {
                            \_SB.I2CS.WCDP (0x02) // WCD939x SBU -> DP AUX CC2 Flipped
                        }
                        Else
                        {
                            \_SB.I2CS.WCDP (Zero) // WCD939x SBU -> Disconnect DP AUX
                        }
                        If (\_SB.I2C5.AVBL == One)
                        {
                            If (Local3 == One)
                            {
                                /* DP Alt-Mode CC2 Flipped (nb7vpq904m.ko): per-channel DP EQ + AUX=Flipped (0x09=0x01),
                                 * 4L DP (Local4==1 -> 0xF5) or 2L DP + USB3 (0xF3) */
                                If (Local4 == One)
                                {
                                    NB7T (0x02, One)
                                    Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0xF5 }
                                }
                                Else
                                {
                                    NB7T (One, One)
                                    Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0xF3 }
                                }
                                NB7G = Buffer (0x04) { 0x00, 0x02, 0x09, 0x01 }
                            }
                            Else
                            {
                                /* USB3-only CC2 Flipped (nb7vpq904m.ko -> USB EQ + AUX=Off, Ch C+D = 0xCB) */
                                NB7T (Zero, One)
                                NB7G = Buffer (0x04) { 0x00, 0x02, 0x09, 0x02 }
                                Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0xCB }
                            }
                            NB7G = Local1
                        }
                        If (LEqual (\_SB.DPST (), 0x0F))
                        {
                            /* pmic_glink_altmode.c:233-236,302-329: BSSD[6]=HPD_STATE, BSSD[7]=HPD_IRQ */
                            If ((Local3 == One) && ((BSSD & 0x40) != Zero))
                            {
                                If (Local4 == One) { Local5 = 0x94 } Else { Local5 = 0x96 }
                                If ((LDPA == Zero) || ((BSSD & 0x80) != Zero) || (LDPM != Local5))
                                {
                                    LDPA = One
                                    LDPM = Local5
                                    If (Local4 == One)
                                    {
                                        Notify (\_SB.GPU0, 0x94) // DP0 HPD IN: CC2 Flipped, 4-Lane (Pin C)
                                    }
                                    Else
                                    {
                                        Notify (\_SB.GPU0, 0x96) // DP0 HPD IN: CC2 Flipped, 2-Lane+USB3 (Pin D)
                                    }
                                }
                            }
                            ElseIf (LDPA == One)
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (\_SB.GPU0, 0x91) // DP0 HPD OUT (HPD_STATE=0 or USB3-only)
                            }
                        }
#endif
                    }
                    ElseIf (Local0 == One)
                    {
                        /* CC1 Normal -> GPIO61=Low, QMP TYPEC_CTRL=0x02, NB7VPQ904M=0x3B/0xF1/0xF5 */
                        G61O = Zero
                        If ((UMST & 0x80000000) == Zero)
                        {
                            If ((UCAX & 0x80000000) == Zero)
                            {
                                QPWD = One
                                QTCC = 0x02
                            }
                        }
                        LORI = One
#if NP05J_ACPI_STAGE >= 5
                        If (Local3 == One)
                        {
                            \_SB.I2CS.WCDP (One)  // WCD939x SBU -> DP AUX CC1 Normal
                        }
                        Else
                        {
                            \_SB.I2CS.WCDP (Zero) // WCD939x SBU -> Disconnect DP AUX
                        }
                        If (\_SB.I2C5.AVBL == One)
                        {
                            If (Local3 == One)
                            {
                                /* DP Alt-Mode CC1 Normal (nb7vpq904m.ko): per-channel DP EQ + AUX=Normal (0x09=0x00),
                                 * 4L DP (Local4==1 -> 0xF5) or 2L DP + USB3 (0xF1) */
                                If (Local4 == One)
                                {
                                    NB7T (0x02, Zero)
                                    Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0xF5 }
                                }
                                Else
                                {
                                    NB7T (One, Zero)
                                    Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0xF1 }
                                }
                                NB7G = Buffer (0x04) { 0x00, 0x02, 0x09, 0x00 }
                            }
                            Else
                            {
                                /* USB3-only CC1 Normal (nb7vpq904m.ko -> USB EQ + AUX=Off, Ch A+B = 0x3B) */
                                NB7T (Zero, Zero)
                                NB7G = Buffer (0x04) { 0x00, 0x02, 0x09, 0x02 }
                                Local1 = Buffer (0x04) { 0x00, 0x02, 0x00, 0x3B }
                            }
                            NB7G = Local1
                        }
                        If (LEqual (\_SB.DPST (), 0x0F))
                        {
                            /* pmic_glink_altmode.c:233-236,302-329: BSSD[6]=HPD_STATE, BSSD[7]=HPD_IRQ */
                            If ((Local3 == One) && ((BSSD & 0x40) != Zero))
                            {
                                If (Local4 == One) { Local5 = 0x90 } Else { Local5 = 0x95 }
                                If ((LDPA == Zero) || ((BSSD & 0x80) != Zero) || (LDPM != Local5))
                                {
                                    LDPA = One
                                    LDPM = Local5
                                    If (Local4 == One)
                                    {
                                        Notify (\_SB.GPU0, 0x90) // DP0 HPD IN: CC1 Normal, 4-Lane (Pin C)
                                    }
                                    Else
                                    {
                                        Notify (\_SB.GPU0, 0x95) // DP0 HPD IN: CC1 Normal, 2-Lane+USB3 (Pin D)
                                    }
                                }
                            }
                            ElseIf (LDPA == One)
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (\_SB.GPU0, 0x91) // DP0 HPD OUT (HPD_STATE=0 or USB3-only)
                            }
                        }
#endif
                    }
                    Else
                    {
                        LORI = Zero
#if NP05J_ACPI_STAGE >= 5
                        \_SB.I2CS.WCDP (Zero) // WCD939x SBU -> Disconnect DP AUX
                        If (\_SB.I2C5.AVBL == One)
                        {
                            NB7G = Buffer (0x04) { 0x00, 0x02, 0x09, 0x02 }
                            NB7G = Buffer (0x04) { 0x00, 0x02, 0x00, 0x00 }
                        }
                        If (LEqual (\_SB.DPST (), 0x0F))
                        {
                            If (LDPA == One)
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (\_SB.GPU0, 0x91) // DP0 HPD OUT (cable unplugged)
                            }
                        }
#endif
                    }
                }
                Notify (\_SB.PMGL, 0xF0) // Mandatory PAN ACK -> ADSP ChargerPD clears pan_ack_pending[0]
                Return (Zero)
            }

            Method (LKST, 1, NotSerialized)
            {
                If ((Arg0 > Zero) && (LKUP == Zero))
                {
                    \_SB.UCSI.CCI  = Zero
                    \_SB.UCSI.MSGI = Buffer (0x10){}
                }
                LKUP = Arg0
                Notify (\_SB.UCSI, One) // Device Check (1): bring UCSI online immediately once GLink is live
                Return (Zero)
            }

            Method (OEMN, 1, NotSerialized)
            {
                Return (Zero)
            }
        }
        /* REDMAGIC Charge Separation (Bypass Charging) & 80% Charge Limit Controller */
        Device (CHRG)
        {
            Name (_HID, "NUBI0507")
            Name (_UID, Zero)
            Name (_DEP, Package (0x01) { \_SB.PMGL })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (UCSI)
        {
            /* Windows 11 Inbox UcmUcsiAcpiClient.sys (ZERO SC8480XP qcusbcucsi8480 / 0x00FD5000!):
             * Bridges UCM-UCSI <-> PMGL.UCSI (ABD 0x0003) <-> ADSP ChargerPD and drives
             * URS0 Auto Role Switch (Host <-> Function) via matching _PLD / _UPC. */
            Name (_HID, "USBC000")
            Name (_CID, EisaId ("PNP0CA0"))
            Name (_UID, Zero)
            Name (_DDN, "USB Type-C")
            Name (_DEP, Package (0x02)
            {
                \_SB.ABD,
                \_SB.PMGL
            })
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x819FC000, 0x00000030) // Reserved RAM inside RSRV0
            })
            OperationRegion (USBC, SystemMemory, 0x819FC000, 0x30)
            Field (USBC, ByteAcc, NoLock, Preserve)
            {
                VERS, 16,
                RESV, 16,
                CCI,  32,
                CTRL, 64,
                MSGI, 128,
                MSGO, 128
            }
            Method (_INI, 0, NotSerialized)
            {
                VERS = 0x0110
            }
            Method (_STA, 0, NotSerialized)
            {
                If (\_SB.PMGL.LKUP > Zero)
                {
                    Return (0x0F)
                }
                Return (Zero)
            }

            Name (BUFF, Buffer (0x32){})
            CreateField (BUFF, Zero,   0x08, BSTA)
            CreateField (BUFF, 0x08,   0x08, BSIZ)
            CreateField (BUFF, 0x10,   0x10, BVER)
            CreateField (BUFF, 0x30,   0x20, BCCI)
            CreateField (BUFF, 0x50,   0x40, BCTL)
            CreateField (BUFF, 0x90,   0x80, BMGI)
            CreateField (BUFF, 0x0110, 0x80, BMGO)

            Method (OPMW, 0, Serialized)
            {
                If (\_SB.ABD.AVBL == One)
                {
                    BSTA = Zero
                    BSIZ = 0x30
                    BCTL = CTRL
                    BMGO = MSGO
                    \_SB.PMGL.UCSI = BUFF
                }
                Return (Zero)
            }
            Method (OPMR, 0, Serialized)
            {
                If (\_SB.ABD.AVBL == One)
                {
                    BUFF = \_SB.PMGL.UCSI
                    VERS = BVER
                    MSGI = BMGI
                    CCI  = BCCI // Write CCI last so UcmUcsiAcpiClient sees complete MSGI
                }
                Return (Zero)
            }
            Method (_DSM, 4, Serialized)
            {
                If (Arg0 == ToUUID ("6f8398c2-7ca4-11e4-ad36-631042b5008f"))
                {
                    Switch (ToInteger (Arg2))
                    {
                        /* UCSI 1.1 (0x30-byte mailbox matching _CRS/USBC/PMGL.UCSI/VERS=0x0110)
                         * Bitmask 0x1F = Fn0..Fn4 (advertises Fn4 Disable Data Role Correction). */
                        Case (Zero) { Return (Buffer (One) { 0x1F }) }
                        Case (One)  { Return (OPMW ()) }
                        Case (0x02) { Return (OPMR ()) }
                        Case (0x03) { Return (Zero) }
                        Case (0x04) { Return (One) }
                        Default     { Return (Buffer (One) { 0x00 }) }
                    }
                }
                Return (Buffer (One) { 0x00 })
            }

            Device (UCN0)
            {
                Name (_ADR, Zero)
                NP05J_USBC_UPC
                NP05J_USBC_PLD
            }
        }
        Device (BATT)
        {
            Name (_DEP, Package (0x01)
            {
                \_SB.PMGL
            })
            Name (_HID, "QCOM0F2A")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }

        /* =====================================================================
         * LAYER 2 NATIVE WINDOWS 11 TABLET MODE: ACPI0011 Generic Buttons Array
         * Binds Windows 11 inbox Hidinterrupt.sys (NOT legacy PNP0C40).
         * Portable Device Control TLC (Usage Page 0x01, Usage 0x0D):
         *   - 0xCA: Rotation Lock / Orientation Slider
         *   - 0xCD: System Dock Mode Indicator
         *   - 0xCC: Convertible Slate Mode Indicator (0 = Tablet, 1 = Laptop)
         * ===================================================================== */
        Device (BTNS)
        {
            Name (_HID, "ACPI0011")
            Name (_UID, 0x00)
            /* Disabled: zero GpioInt _CRS resources causes Hidinterrupt.sys Code 10;
             * Np05jButtonsHall (NUBI0504) provides full Native Tablet Mode VHF HID
             * (0xCC Slate, 0xCD Dock, 0xCA Rotation, Power/Vol/GameSwitch). */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
            Method (_DSM, 4, Serialized)
            {
                If (Arg0 == ToUUID ("fa6bd625-9ce8-470d-a2c7-b3ca36c4282e"))
                {
                    If (Arg2 == Zero)
                    {
                        Return (Buffer (One) { 0x03 })
                    }
                    If (Arg2 == One)
                    {
                        Return (Package (0x04)
                        {
                            Package (0x05) { Zero, One, Zero, 0x01, 0x0D },
                            Package (0x05) { One, Zero, Zero, 0x01, 0xCA },
                            Package (0x05) { One, Zero, One,  0x01, 0xCD },
                            Package (0x05) { One, Zero, 0x02, 0x01, 0xCC }
                        })
                    }
                }
                Return (Buffer (One) { 0x00 })
            }
        }
#endif

#if NP05J_ACPI_STAGE >= 2
        /* =====================================================================
         * STAGE 2: TLMM GPIO Controller (NP05J xbl_cfg_1.dts: pinctrl@f100000,
         *          210 pins [0xD2] = 4 GPIOClx banks [(210>>6)+1], GSIV 240 x4;
         *          TZ-reserved GPIOs: 40,41,42,43,74 — never referenced by _CRS)
         * CRITICAL EL1 HARDENING (verified by qcgpio.sys ARM64 disassembly):
         *   - Without _DSM, qcgpio.sys @ 0x2a74 calls KeBugCheckEx(0x14E, 1, 0, 0, 0)!
         *   - PDCV = 1 causes qcgpio.sys @ 0x9430 to SKIP MmMapIoSpaceEx(GICB)!
         *   - CIPR has 1 inert sentinel {0xFF, 0xFFFF, 0} so WdfMemoryCreate(48)
         *     returns STATUS_SUCCESS while matching ZERO real GPIO pins 0..209 ->
         *     ZERO EL2 PDC MMIO accesses (paired with SupportLegacyPDC=0 in INF).
         * ===================================================================== */
        Device (GIO0)
        {
            Name (_HID, "QCOM0F0C")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0F100000, 0x00102000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, ) { 240 }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, ) { 240 }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, ) { 240 }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, ) { 240 }
            })

            Name (GPIV, Zero)
            Name (GPIC, 0xD2)    // SM8750 NP05J TLMM: 210 pins (0..209)
            Name (GPIW, 0x1000)  // 4 KiB stride per TLMM pin
            /* SM8750 (pinctrl-sun.c:35-44, pinctrl-msm.c:1836):
             *   TLMM_GPIO_INTR_CFG shifted INTR_TARGET_PROC from [7:5] (0xE0, 5) on SC8480XP/SM8550
             *   to [10:8] (0x0700, 8) with KPSS/APPS=3 (0x0300); bit 6=wakeup_present, bit 7=wakeup_enable.
             *   Legacy 0xE0,0x05 left [10:8] stuck at 0x7 (unrouted) so GSIV 240 never fired. */
            Name (GPIB, Package (0x26)
            {
                Zero, 0x04, 0x08, 0x0C, 0x03, Zero, 0x3C, 0x02,
                0x01C0, 0x06, 0x0200, 0x09, 0x0400, 0x0A, 0x0800, 0x0B,
                0x1000, 0x0C, 0x2000, 0x0D, One, Zero, 0x02, One,
                One, Zero, 0x02, One, 0x0C, 0x02, 0x10, 0x04,
                0x0700, 0x08, 0x0080, 0x07, One, Zero
            })
            Name (GICB, 0x16000000)
            Name (GICS, 0x00290000)
            Name (GIC0, 0x0100)
            Name (GIC1, 0x0180)
            Name (GIC2, 0x0280)
            Name (GIC3, 0x0380)
            Name (PDCE, 0x0B220010)
            Name (PDCC, 0x0B220110)
            Name (PDCM, 0x4330)
            Name (PDCV, One)
            Name (CIPR, Package (0x01)
            {
                /* Inert sentinel (GPIO 0xFFFF >= GPIC 0xD2): satisfies WdfMemoryCreate(48)
                 * without mapping any real GPIO pin to Gunyah EL2-locked PDC registers. */
                Package (0x03) { 0xFF, 0xFFFF, 0x0000 }
            })

            Method (_DSM, 4, NotSerialized)
            {
                If (Arg0 == ToUUID ("4f248f40-d5e2-499f-834c-27758ea1cd3f"))
                {
                    If (ToInteger (Arg2) == Zero)
                    {
                        Return (Buffer (One) { 0x01 })
                    }
                    Return (Buffer (One) { 0x00 })
                }
                ElseIf (Arg0 == ToUUID ("98b9b2a4-1663-4a5f-82f2-c6c99a394726"))
                {
                    Local0 = ToInteger (Arg2)
                    If (Local0 == Zero)
                    {
                        If (ToInteger (Arg1) == Zero)
                        {
                            Return (Buffer (One) { 0x1F }) // Functions 0..4 (incl. GPIB)
                        }
                        Return (Buffer (One) { 0x00 })
                    }
                    ElseIf (Local0 == One)  { Return (GPIV) }
                    ElseIf (Local0 == 0x02) { Return (GPIC) }
                    ElseIf (Local0 == 0x03) { Return (GPIW) }
                    ElseIf (Local0 == 0x04) { Return (GPIB) }
                    Return (Buffer (One) { 0x00 })
                }
                ElseIf (Arg0 == ToUUID ("921b0fd4-567c-43a0-bb14-2648f7b2a18c"))
                {
                    Local0 = ToInteger (Arg2)
                    If (Local0 == Zero)
                    {
                        If (ToInteger (Arg1) == Zero)
                        {
                            Return (Buffer (0x02) { 0xFF, 0x0F }) // Functions 0..11 (PDCV..GIC3)
                        }
                        Return (Buffer (One) { 0x00 })
                    }
                    ElseIf (Local0 == One)  { Return (PDCV) }
                    ElseIf (Local0 == 0x02) { Return (CIPR) }
                    ElseIf (Local0 == 0x03) { Return (PDCE) }
                    ElseIf (Local0 == 0x04) { Return (PDCC) }
                    ElseIf (Local0 == 0x05) { Return (PDCM) }
                    ElseIf (Local0 == 0x06) { Return (GICB) }
                    ElseIf (Local0 == 0x07) { Return (GICS) }
                    ElseIf (Local0 == 0x08) { Return (GIC0) }
                    ElseIf (Local0 == 0x09) { Return (GIC1) }
                    ElseIf (Local0 == 0x0A) { Return (GIC2) }
                    ElseIf (Local0 == 0x0B) { Return (GIC3) }
                    Return (Buffer (One) { 0x00 })
                }
                Return (Buffer (One) { 0x00 })
            }
        }

        /* =====================================================================
         * STAGE 2: QUPv3 SPI4 (disabled placeholder) + Direct Synaptics TCM Touch
         * Note: qcspi8480.sys requires qcpep (PEPDdiInterface) + ACPI FNOC,
         * so SPI4 stays _STA=0 and TP00 owns QUPv3_1 SE4 (0x00A90000) directly!
         * ===================================================================== */
        Device (SPI4)
        {
            Name (_HID, "QCOM0F0E")
            Name (_UID, 0x04)
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }

        Device (TP00)
        {
            Name (_HID, "SYNA8874")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.GIO0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A90000, 0x00004000) // QUPv3_1 SE4 GENI SPI4
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    389                                           // GIC_SPI 0x165 + 32 (GENI SPI4)
                }
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 162 }
            })
        }

        /* =====================================================================
         * STAGE 2-5: NP05J Thermal, EPSS DVFS & Active Cooling Fan Control
         * Binds custom WDF Np05jThermalPerf.sys (keeps EE0-guarded SPMI v7 Fan PWM
         * MMIOs in Stages 2-5 where stock SPMI @ 0x0C400000 is disabled!).
         * ===================================================================== */
        Device (THRM)
        {
            Name (_HID, "NUBI0501")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                /* SM8750 has no MMIO EPSS at 0x17D91000..0x17D93000 (SM8650-only); omitted to prevent WHEA 0x124 SEA. */
                Memory32Fixed (ReadWrite, 0x0C228000, 0x00004000) // TSENS0..3 (verified NP05J DTB)
#if NP05J_ACPI_STAGE < 6
                Memory32Fixed (ReadWrite, 0x0C402000, 0x00001000) // SPMI v7 Core APID Map
                Memory32Fixed (ReadWrite, 0x0C42D000, 0x00002000) // SPMI v7 Cnfg EE0 Owner Table
                Memory32Fixed (ReadWrite, 0x0C440000, 0x00008000) // SPMI v7 Observer EE0 (Reads)
                Memory32Fixed (ReadWrite, 0x0C500000, 0x00400000) // SPMI v7 Channels (EE0-guarded Fan PWM Writes)
                Memory32Fixed (ReadWrite, 0x0C4C0000, 0x00010000) // SPMI v7 Intr EE0 (OWNER0_ACC_STATUS, live-verified 0 WHEA)
                Interrupt (ResourceConsumer, Level, ActiveHigh, ExclusiveAndWake, ,, ) { 778 } // PDC pin 1 -> GIC SPI 746 (SPMI EE0 periph_irq)
#endif
            })
        }

#if NP05J_ACPI_STAGE < 4
        /* Active in Stages 2-3 (before I2C3/SPB is exposed in Stage 4+): drives
         * AW22xxx RGB (0x6A) + Fan Ring LED over direct GENI I2C Hub SE3 (0x0098C000)
         * before SPB I2cSerialBusV2 handoff in Stage 4+. */
        Device (RGB0)
        {
            Name (_HID, "NUBI0502")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0098C000, 0x00004000) // QUPv3 I2C Hub SE3
            })
        }
        Device (HAP0)
        {
            Name (_HID, "NUBI0503")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.GIO0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00990000, 0x00004000) // QUPv3 I2C Hub SE4
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 171 }
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 177 }
            })
        }
#endif

        Device (BTN0)
        {
            Name (_HID, "NUBI0504")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.GIO0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 65 }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 66 }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullNone, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 198 }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullNone, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 199 }
            })
        }
        /* =====================================================================
         * STAGE 2: WCD939x USB-SS SBU/AUX Switch Bus (I2C QUPv3_1 SE3 @ 0x00A8C000)
         * (Note: URS0, UCSI, ABD, PMGL, and I2C5 [NB7VPQ904M] are active from Stage 1+!)
         * ===================================================================== */
        Device (I2CS)
        {
            Name (_HID, "QCOM0F10")
            Name (_UID, 0x0C)
            Name (_CCA, Zero)
            Name (_STR, Unicode ("QUP_1_SE_3"))
#if NP05J_ACPI_STAGE >= 5
            Name (_DEP, Package (0x02) { \_SB.PEP0, \_SB.GPI1 })
            Method (_STA, 0, NotSerialized) { Return (GPST ()) }
#else
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            /* QUP1_SE3 (0x00A8C000) requires GPI1; Np05jUsbCTypeCDxe initializes
             * WCD939x USB-SS SBU switch in UEFI. Return 0 in Stages 1-4 to prevent Code 10. */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A8C000, 0x00004000) // QUPv3_1 SE3
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    388                                           // GIC_SPI 0x164 + 32
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07) { Zero, 0x4B00, 0x0064, 0x07, 0x1A, 0x0A, 0x0B },
                Package (0x07) { Zero, 0x4B00, 0x0190, 0x02, 0x18, 0x05, 0x0C },
                Package (0x07) { Zero, 0x4B00, 0x03E8, One,  0x12, 0x03, 0x09 },
                Package (0x07) { Zero, Zero,   Zero,   Zero, Zero, Zero, Zero }
            })
            OperationRegion (ROP0, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)
            {
                If (Arg0 == 0x09)
                {
                    AVBL = Arg1
                }
            }
            Field (ROP0, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x000E, ControllerInitiated, 400000,
                        AddressingMode7Bit, "\\_SB.I2CS", 0x00, ResourceConsumer, , Exclusive, )
                ),
                AccessAs (BufferAcc, AttribRawBytes (0x02)),
                WCDG, 16
            }

            /* WCD939x USB-SS SBU / DP-AUX Switch (0x0E on I2CS; wcd939x-i2c.c:910-923,1178-1183,1379-1384,1798-1802):
             *   Arg0 = 0: Disconnect DP AUX (USB-only; preserves DEVICE_EN|DNL|DPR=0x98 & DN1/DP1=0x14)
             *   Arg0 = 1: Connect DP AUX CC1 Normal  (MG1=AUXP, MG2=AUXM -> SELECT0=0x54, ENABLE=0xF8)
             *   Arg0 = 2: Connect DP AUX CC2 Flipped (MG2=AUXP, MG1=AUXM -> SELECT0=0x94, ENABLE=0xF8) */
            Method (WCDP, 1, Serialized)
            {
                If (AVBL == One)
                {
                    If (Arg0 == Zero)
                    {
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x00, 0x04 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x04, 0x14 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x03, 0x98 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x00, 0x00 }
                    }
                    Else
                    {
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x00, 0x00 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x25, 0x0C }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x29, 0x0C }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x80, 0xE0 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x81, 0xC1 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x82, 0xE0 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x00, 0x04 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x03, 0x98 }
                        If (Arg0 == One)
                        {
                            WCDG = Buffer (0x04) { 0x00, 0x02, 0x04, 0x54 }
                        }
                        Else
                        {
                            WCDG = Buffer (0x04) { 0x00, 0x02, 0x04, 0x94 }
                        }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x03, 0xF8 }
                        WCDG = Buffer (0x04) { 0x00, 0x02, 0x00, 0x00 }
                    }
                }
            }
            Device (SBUX)
            {
                Name (_HID, "QCOM9395")
                Name (_UID, 0x00)
                /* Disabled: no standalone Windows driver for QCOM9395 (avoids Unknown device bang);
                 * Np05jUsbCTypeCDxe initializes WCD939x USB-SS SBU switch in UEFI. */
                Method (_STA, 0, NotSerialized) { Return (Zero) }
                Name (_CRS, ResourceTemplate ()
                {
                    I2cSerialBusV2 (0x000E, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2CS", 0x00, ResourceConsumer, , Exclusive, )
                })
            }
        }
#endif

#if NP05J_ACPI_STAGE >= 3
        /* =====================================================================
         * STAGE 3: PCIe0 Root Complex (WCN7861 Wi-Fi 7)
         * NP05J DTB: pcie@1c00000, ECAM=0x40000000..0x401FFFFF (MCFG), MEM32=0x40300000..0x43FFFFFF
         *            INTA..D = GIC_SPI 0x95..0x98 -> GSIV 181..184, _CCA=1
         * Paired with Np05jPcie0Dxe (powers 6 rails + BT_EN + 16 clocks + iATU CFG_SHIFT_MODE).
         * ===================================================================== */
        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A08"))
            Name (_CID, EisaId ("PNP0A03"))
            Name (_UID, 0x00)
            Name (_SEG, 0x00)
            Name (_BBN, 0x00)
            Name (_CCA, 0x01)
            Name (_S0W, Zero) // Keep PCI0 Root Complex in D0 on EL1 S0ix (protects WCN7861 link)
            /* Hardware L0 fail-safe: check GCC_PCIE_0_CFG_AHB_CBCR (0x0016B038) CLK_OFF==0
             * BEFORE reading PARF_PM_STTS (0x01C00024) so an unclocked PCIe0 never faults! */
            OperationRegion (PCBC, SystemMemory, 0x0016B038, 0x04)
            Field (PCBC, DWordAcc, NoLock, Preserve)
            {
                CAHB, 32
            }
            OperationRegion (PRMS, SystemMemory, 0x01C00024, 0x04)
            Field (PRMS, DWordAcc, NoLock, Preserve)
            {
                PMST, 32
            }
            Method (_STA, 0, NotSerialized)
            {
                If (((CAHB & 0x80000000) == Zero))
                {
                    If (((PMST & 0x40000000) != Zero))
                    {
                        Return (0x0F)
                    }
                }
                Return (Zero)
            }
            Name (_CRS, ResourceTemplate ()
            {
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0x0000, 0x0000, 0x0001, 0x0000, 0x0002)
                DWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x00000000, 0x40400000, 0x43FFFFFF, 0x00000000, 0x03C00000,
                    ,, , AddressRangeMemory, TypeStatic)
            })
            Name (_PRT, Package (0x04)
            {
                Package (0x04) { 0x0000FFFF, 0x00, Zero, 181 },
                Package (0x04) { 0x0000FFFF, 0x01, Zero, 182 },
                Package (0x04) { 0x0000FFFF, 0x02, Zero, 183 },
                Package (0x04) { 0x0000FFFF, 0x03, Zero, 184 }
            })
            Method (_OSC, 4, Serialized)
            {
                CreateDWordField (Arg3, 0x00, CDW1)
                CreateDWordField (Arg3, 0x08, CDW3)
                If (Arg0 == ToUUID ("33db4d5b-1ff7-401c-9657-7441c03dd766"))
                {
                    If (ToInteger (Arg1) != One)
                    {
                        CDW1 |= 0x08
                    }
                    Local0 = CDW3
                    /* Keep RP00 (0:0.0) in Express Compatibility Mode (CDW3 = 0) so the bridge never
                     * demands Hotplug/PME/AER interrupts, while endpoint WCN7861 (1:0.0) uses MADT
                     * Type 0x0D GIC MSI Frame (0x16010000, SPI 832..863) when ITS=0 (or opt-in ITS via IORT). */
                    CDW3 = Zero
                    If (CDW3 != Local0)
                    {
                        CDW1 |= 0x10
                    }
                    Return (Arg3)
                }
                CDW1 |= 0x04
                Return (Arg3)
            }
            Method (_DSM, 4, Serialized)
            {
                If (Arg0 == ToUUID ("e5c937d0-3553-4d7a-9117-ea4d19c3434d"))
                {
                    Switch (ToInteger (Arg2))
                    {
                        Case (Zero) { Return (Buffer (One) { 0x21 }) } // Functions 0 & 5
                        Case (0x05) { Return (One) }                   // OS may ignore/reallocate boot config
                        Default     { Return (Buffer (One) { 0x00 }) }
                    }
                }
                Return (Buffer (One) { 0x00 })
            }

            /* PCIe0 Root Port (0:0.0) -> WCN7861 "Peach" Wi-Fi 7 Endpoint (1:0.0, 17CB:110E) */
            Device (RP00)
            {
                Name (_ADR, Zero)
                Name (_PRT, Package (0x04)
                {
                    Package (0x04) { 0x0000FFFF, 0x00, Zero, 181 },
                    Package (0x04) { 0x0000FFFF, 0x01, Zero, 182 },
                    Package (0x04) { 0x0000FFFF, 0x02, Zero, 183 },
                    Package (0x04) { 0x0000FFFF, 0x03, Zero, 184 }
                })
                Device (WLAN)
                {
                    Name (_ADR, Zero)
                    Method (_S0W, 0, NotSerialized) { Return (Zero) } /* Keep WCN7861 in D0 (no D3Cold drop) */
                }
            }
        }

        /* Tier 1A: WLAN Subsystem Thermal Manager (QCOM0FC7, _CID QCOMFFDF -> qcSubsysThermalMgr8480.sys) */
        Device (WLTM)
        {
            Name (_HID, "QCOM0FC7")
            Name (_CID, "QCOMFFDF")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE == 5
            Name (_DEP, Package (0x03)
            {
                \_SB.PCI0,
                \_SB.SYST,
                \_SB.IPCC
            })
            Method (_STA, 0, NotSerialized)
            {
                If (LEqual (\_SB.PCI0._STA (), 0x0F))
                {
                    Return (\_SB.CDST ())
                }
                Return (Zero)
            }
#elif NP05J_ACPI_STAGE >= 6
            Name (_DEP, Package (0x03)
            {
                \_SB.PCI0,
                \_SB.SYST,
                \_SB.IPCC
            })
            Method (_STA, 0, NotSerialized)
            {
                Return (\_SB.PCI0._STA ())
            }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }

        /* =====================================================================
         * STAGE 3: Bluetooth HSUART14 (WCN7861 BT -> NP05J clnbtfw20/clnbtnv20)
         * NP05J DTB: qcom,qup_uart@898000, GIC_SPI 0x1CD -> GSIV 493
         * Gated OFF (_STA=0) in Stages 1-5: bisect (s3-uar1only) proved UAR1
         * (0x00898000 / RCG 0x0010E77C) hangs EL1 Windows boot; enabled Stage 6.
         * ===================================================================== */
        Device (UAR1)
        {
            Name (_HID, "QCOM0F16")
            Name (_UID, 0x0E)
            Name (_STR, Unicode ("QUP_2_SE_6_4W"))
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized)
            {
                If (LEqual (\_SB.BTEN, 0x42544F4E))
                {
                    Return (0x0F)
                }
                Return (Zero)
            }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00898000, 0x00004000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    493
                }
            })
        }

        Device (BTH0)
        {
            Name (_HID, "QCOM0F6B")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.UAR1 })
            Method (_STA, 0, NotSerialized)
            {
                If (LEqual (\_SB.BTEN, 0x42544F4E))
                {
                    Return (0x0F)
                }
                Return (Zero)
            }
            Name (_CRS, ResourceTemplate ()
            {
                UartSerialBus (115200, DataBitsEight, StopBitsOne,
                    0xC0, LittleEndian, ParityTypeNone, FlowControlHardware,
                    0x0010, 0x0010, "\\_SB.UAR1", 0x00, ResourceConsumer, )
            })
        }
#endif

#if NP05J_ACPI_STAGE >= 4
        /* =====================================================================
         * STAGE 4+: QUPv3 I2C Hub SE3 + Unified Dual TFA9874 (TFA0) + AW22xxx RGB (RGB0)
         * (In Stages 2-3, raw RGB0 owns 0x0098C000 directly; in Stage 4+, qci2c8480
         *  drives FIFO-only I2C3 and Np05jAudioAmp/Np05jRgbLed consume SPB I2C.)
         * ===================================================================== */
        Device (I2C3)
        {
            Name (_HID, "QCOM0F10")
            Name (_UID, 0x03)
            Name (_CCA, Zero)
            Name (_STR, Unicode ("I2C_HUB_SE_3"))
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0098C000, 0x00004000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    499
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07) { Zero, 0x4B00, 0x0064, 0x07, 0x1A, 0x0A, 0x0B },
                Package (0x07) { Zero, 0x4B00, 0x0190, 0x02, 0x18, 0x05, 0x0C },
                Package (0x07) { Zero, 0x4B00, 0x03E8, One,  0x12, 0x03, 0x09 },
                Package (0x07) { Zero, Zero,   Zero,   Zero, Zero, Zero, Zero }
            })

            Device (TFA0)
            {
                Name (_HID, "NXP9874")
                Name (_UID, 0x00)
                Name (_CCA, Zero)
                Name (_DEP, Package (0x01) { \_SB.I2C3 })
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
                Name (_CRS, ResourceTemplate ()
                {
                    I2cSerialBusV2 (0x0034, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C3", 0x00, ResourceConsumer, , Exclusive, )
                    I2cSerialBusV2 (0x0035, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C3", 0x00, ResourceConsumer, , Exclusive, )
                })
            }
        }

        Device (RGB0)
        {
            Name (_HID, "NUBI0502")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.I2C3 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                I2cSerialBusV2 (0x006A, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C3", 0x00, ResourceConsumer, , Exclusive, )
            })
        }

        /* Wave 2 SPB Hub I2C4 (qupv3_hub_i2c4 @ 0x00990000, GSIV 500): Dual AW86938 LRAs (0x5A/0x5B @ 1 MHz) */
        Device (I2C4)
        {
            Name (_HID, "QCOM0F10")
            Name (_UID, 0x04)
            Name (_CCA, Zero)
            Name (_STR, Unicode ("I2C_HUB_SE_4"))
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00990000, 0x00004000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    500
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07) { Zero, 0x4B00, 0x0064, 0x07, 0x1A, 0x0A, 0x0B },
                Package (0x07) { Zero, 0x4B00, 0x0190, 0x02, 0x18, 0x05, 0x0C },
                Package (0x07) { Zero, 0x4B00, 0x03E8, One,  0x12, 0x03, 0x09 },
                Package (0x07) { Zero, Zero,   Zero,   Zero, Zero, Zero, Zero }
            })
        }

        Device (HAP0)
        {
            Name (_HID, "NUBI0503")
            Name (_UID, 0x00)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x02) { \_SB.I2C4, \_SB.GIO0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                I2cSerialBusV2 (0x005A, ControllerInitiated, 1000000, AddressingMode7Bit, "\\_SB.I2C4", 0x00, ResourceConsumer, , Exclusive, )
                I2cSerialBusV2 (0x005B, ControllerInitiated, 1000000, AddressingMode7Bit, "\\_SB.I2C4", 0x00, ResourceConsumer, , Exclusive, )
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 171 }
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 177 }
            })
        }

        /* Wave 2 SPB Hub I2C8 (qupv3_hub_i2c8 @ 0x009A0000, GSIV 504): BOS1921 (0x44) + FMTag (0x57) */
        Device (I2C8)
        {
            Name (_HID, "QCOM0F10")
            Name (_UID, 0x08)
            Name (_CCA, Zero)
            Name (_STR, Unicode ("I2C_HUB_SE_8"))
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x009A0000, 0x00004000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    504
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07) { Zero, 0x4B00, 0x0064, 0x07, 0x1A, 0x0A, 0x0B },
                Package (0x07) { Zero, 0x4B00, 0x0190, 0x02, 0x18, 0x05, 0x0C },
                Package (0x07) { Zero, 0x4B00, 0x03E8, One,  0x12, 0x03, 0x09 },
                Package (0x07) { Zero, Zero,   Zero,   Zero, Zero, Zero, Zero }
            })

            /* Stage 4+ I2C8 children backed by custom Np05jMicroPump.sys (BOS0) & Np05jFmTag.sys (TAG0) */
            Device (BOS0)
            {
                Name (_HID, "NUBI0508")
                Name (_CID, "BOS1921")
                Name (_UID, 0x00)
                Name (_DEP, Package (0x02) { \_SB.I2C8, \_SB.GIO0 })
#if NP05J_ACPI_STAGE >= 4
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
                Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
                Name (_CRS, ResourceTemplate ()
                {
                    I2cSerialBusV2 (0x0044, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C8", 0x00, ResourceConsumer, , Exclusive, )
                    GpioIo (Exclusive, PullUp, 0x0000, 0x0000, IoRestrictionOutputOnly, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 60 }
                    GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 57 }
                })
            }

            Device (TAG0)
            {
                Name (_HID, "NUBI0509")
                Name (_CID, "FMTAG57")
                Name (_UID, 0x00)
                Name (_DEP, Package (0x02) { \_SB.I2C8, \_SB.GIO0 })
#if NP05J_ACPI_STAGE >= 4
                Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
                Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
                Name (_CRS, ResourceTemplate ()
                {
                    I2cSerialBusV2 (0x0057, ControllerInitiated, 400000, AddressingMode7Bit, "\\_SB.I2C8", 0x00, ResourceConsumer, , Exclusive, )
                    GpioIo (Exclusive, PullNone, 0x0000, 0x0000, IoRestrictionOutputOnly, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 81 }
                    GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000, "\\_SB.GIO0", 0x00, ResourceConsumer, , ) { 108 }
                })
            }
        }

        /* =====================================================================
         * STAGE 4+: Aligned ADSP Live-Attach Chain (IPCR + PIL0 + TREE -> ADSS -> ADSP -> ADRD)
         * Keeps PIL0, IPCR, and TREE in the same stage as ADSS so live handoff never stalls!
         * ===================================================================== */
        Device (IPCR)
        {
            Name (_HID, "QCOM0F0D")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.GLNK,
                \_SB.PEP0
            })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (PIL0)
        {
            Name (_HID, "QCOM0FFB")
            Name (_SUB, "NUBI8750")
            Name (_HRV, One)
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x03) { \_SB.PEP0, \_SB.SCM0, \_SB.TREE })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            /* EL1 Stages 1-5: SCM0 is disabled so qcpil8480.sys fails Code 31 (0xC0000001)
             * and blocks GPU0/ADSS/CDSS via _DEP. Gate PIL0 off in Stages 1-5 (opt-in Stage 6 / VPU Pilot). */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        Device (TREE)
        {
            Name (_HID, "QCOM103E")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x02) { \_SB.PEP0, \_SB.SCM0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            /* EL1 Safety: unpatched QcTrEE8480.sys 20.1 (+0x293fc) maps 0xDEADBEEF when _CRS is empty -> BSOD 0x124 SEA.
             * Stages 1-5 keep TREE disabled; VPU Pilot / Stage 6 enables TREE with patched QcTrEE8480 20.2. */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        Device (ADSS)
        {
            Name (_HID, "QCOM0F1B")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6
            Name (_DEP, Package (0x06)
            {
                \_SB.IPCC,
                \_SB.RPEN,
                \_SB.GLNK,
                \_SB.PEP0,
                \_SB.PIL0,
                \_SB.IPCR
            })
#else
            Name (_DEP, Package (0x05)
            {
                \_SB.IPCC,
                \_SB.RPEN,
                \_SB.GLNK,
                \_SB.PEP0,
                \_SB.IPCR
            })
#endif
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (ADSP)
        {
            Name (_HID, "QCOM0F5C")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Name (_DEP, Package (0x04)
            {
                \_SB.ADSS,
                \_SB.IPCR,
                \_SB.GLNK,
                \_SB.PEP0
            })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (ADRD)
        {
            Name (_HID, "QCOM0F82")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.ADSP })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (TFTP)
        {
            Name (_HID, "QCOM0FFE")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.IPCR,
                \_SB.ADSS
            })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
#endif

#if NP05J_ACPI_STAGE >= 5
        /* =====================================================================
         * STAGE 5: Full Hardware Adreno 830 v2 GPU (qcdx8480 D3D12 FL_12_0) +
         *          Path B Full-Parity OLED Display (DISP [NUBI0505] + IDD0 [NUBI0506])
         * Paired with Np05jGpuPrepDxe, kgsl_smmu-only IORT (0x03DA0000),
         * Np05jSmmuv2.sys v5.0 Export Driver, and full SM8750 patched qcdx8480.
         * Exact 1:1 _CRS <-> Method (RESI) mapping (NO USB4 / NO VIDEO2 0x15200000):
         *   0: MDP_REGS        0x0AE00000 (2 MB)    | 1: VSYNC_INTERRUPT 0x73 (Shared)
         *   2: GFX_REGS        0x03D00000 (640 KB)  | 3: GFX_IRQ         0x14C
         *   4: GMU_TO_HOST_IRQ 0x150                | 5: GFX_LPAC_IRQ    0x14D
         *   6: GPU_PDC_REGS    0x0B290000 (64 KB)   | 7: VIDEO_REGS      0x0AA00000 (1 MB)
         *   8: VIDC_IRQ        0xCE
         * ===================================================================== */
        Device (SMMU)
        {
            Name (_HID, "QCOM0FF9")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }

        /* Dynamic UEFI GPU0 CX gating (BytePrefix 0x0F -> 0x00 keeps AML length invariant).
         * Defaults ON if unpatched; Np05jAcpiPlatformDxe sets 0x00 when OS-boot CX prep fails. */
        Name (GUOK, 0x0F)

        Device (GPU0)
        {
            Name (_HID, "QCOM0F36")
            Name (_SUB, "NUBI8750")
            Name (_HRV, 0x00A8)
            Name (_UID, 0x00)
            Name (_CCA, One)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x04)
            {
                \_SB.SMMU,
                \_SB.PEP0,
                \_SB.PIL0,
                \_SB.LLC0
            })
#else
            Name (_DEP, Package (0x03)
            {
                \_SB.SMMU,
                \_SB.PEP0,
                \_SB.LLC0
            })
#endif
            Method (_STA, 0, NotSerialized)
            {
                If (LEqual (GUOK, 0x0F)) { Return (0x0F) }
                Return (Zero)
            }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0AE00000, 0x00200000) // [0] MDP_REGS (2 MB)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000073                                    // [1] VSYNC_INTERRUPT (Exclusive to GPU0; DISP stripped)
                }
                Memory32Fixed (ReadWrite, 0x03D00000, 0x000A0000) // [2] GFX_REGS (640 KB: KGSL/RSCC/GMU/GPU_CC/CX_MISC; ends cleanly before kgsl_smmu 0x03DA0000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000014C                                    // [3] GFX_IRQ (SPI 300 -> GSIV 332)
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000150                                    // [4] GMU_TO_HOST_IRQ (HFI SPI 304 -> GSIV 336)
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000151                                    // [5] GMU_IRQ1 / GFX_LPAC_IRQ (GMU SPI 305 -> GSIV 337; fixed from bogus 333)
                }
                Memory32Fixed (ReadWrite, 0x0B290000, 0x00010000) // [6] GPU_PDC_REGS (64 KB)
                Memory32Fixed (ReadWrite, 0x0AA00000, 0x00100000) // [7] VIDEO_REGS (1 MB exact Pakala IRIS_IRIS RTL)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000000CE                                    // [8] VIDC_IRQ
                }
            })
            Method (RESI, 0, NotSerialized)
            {
                Return (Package (0x0B)
                {
                    0x03,
                    Zero,
                    Package (0x03) { "RESOURCE", "MDP_REGS",        "DISPLAY"  },
                    Package (0x03) { "RESOURCE", "VSYNC_INTERRUPT", "DISPLAY"  },
                    Package (0x03) { "RESOURCE", "GFX_REGS",        "GRAPHICS" },
                    Package (0x03) { "RESOURCE", "GFX_IRQ",         "GRAPHICS" },
                    Package (0x03) { "RESOURCE", "GMU_TO_HOST_IRQ", "GRAPHICS" },
                    Package (0x03) { "RESOURCE", "GFX_LPAC_IRQ",    "GRAPHICS" },
                    Package (0x03) { "RESOURCE", "GPU_PDC_REGS",    "GRAPHICS" },
                    Package (0x03) { "RESOURCE", "VIDEO_REGS",      "VIDEO"    },
                    Package (0x03) { "RESOURCE", "VIDC_IRQ",        "VIDEO"    }
                })
            }
            /* Native HX8874 9.06in 2400x1504 DSC CMD OLED Panel XML for qcdxkm8480 QDI.
             * Qualcomm qcdxkm8480.sys evaluates _ROM (when bit 16 set) or ROM_ (fallback)
             * with 3 args (Offset, Length, PanelId) in 0x1000 chunks -> Buffer.
             * Always Serialized across all stages because it creates local Named objects PCFG/RBUF. */
            Method (_ROM, 3, Serialized)
            {
                Name (PCFG, Buffer (0x1C0D)
                {
                    0x3C, 0x3F, 0x78, 0x6D, 0x6C, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3D, 0x22, 0x31,
                    0x2E, 0x30, 0x22, 0x20, 0x65, 0x6E, 0x63, 0x6F, 0x64, 0x69, 0x6E, 0x67, 0x3D, 0x22, 0x75, 0x74,
                    0x66, 0x2D, 0x38, 0x22, 0x3F, 0x3E, 0x0A, 0x3C, 0x50, 0x61, 0x6E, 0x65, 0x6C, 0x4E, 0x61, 0x6D,
                    0x65, 0x3E, 0x48, 0x58, 0x38, 0x38, 0x37, 0x34, 0x20, 0x54, 0x4D, 0x3C, 0x2F, 0x50, 0x61, 0x6E,
                    0x65, 0x6C, 0x4E, 0x61, 0x6D, 0x65, 0x3E, 0x0A, 0x3C, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x20, 0x69,
                    0x64, 0x3D, 0x22, 0x45, 0x44, 0x49, 0x44, 0x20, 0x43, 0x6F, 0x6E, 0x66, 0x69, 0x67, 0x75, 0x72,
                    0x61, 0x74, 0x69, 0x6F, 0x6E, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61,
                    0x63, 0x74, 0x75, 0x72, 0x65, 0x49, 0x44, 0x3E, 0x30, 0x78, 0x33, 0x41, 0x32, 0x32, 0x3C, 0x2F,
                    0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x49, 0x44, 0x3E, 0x0A, 0x20,
                    0x3C, 0x50, 0x72, 0x6F, 0x64, 0x75, 0x63, 0x74, 0x43, 0x6F, 0x64, 0x65, 0x3E, 0x30, 0x78, 0x30,
                    0x35, 0x30, 0x31, 0x3C, 0x2F, 0x50, 0x72, 0x6F, 0x64, 0x75, 0x63, 0x74, 0x43, 0x6F, 0x64, 0x65,
                    0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x65, 0x72, 0x69, 0x61, 0x6C, 0x4E, 0x75, 0x6D, 0x62, 0x65, 0x72,
                    0x3E, 0x30, 0x78, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x3C, 0x2F, 0x53, 0x65, 0x72, 0x69, 0x61,
                    0x6C, 0x4E, 0x75, 0x6D, 0x62, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C, 0x57, 0x65, 0x65, 0x6B, 0x6F,
                    0x66, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x3E, 0x30, 0x78, 0x30,
                    0x31, 0x3C, 0x2F, 0x57, 0x65, 0x65, 0x6B, 0x6F, 0x66, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63,
                    0x74, 0x75, 0x72, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x59, 0x65, 0x61, 0x72, 0x6F, 0x66, 0x4D, 0x61,
                    0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x3E, 0x30, 0x78, 0x32, 0x33, 0x3C, 0x2F,
                    0x59, 0x65, 0x61, 0x72, 0x6F, 0x66, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72,
                    0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x45, 0x44, 0x49, 0x44, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E,
                    0x3E, 0x31, 0x3C, 0x2F, 0x45, 0x44, 0x49, 0x44, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E,
                    0x0A, 0x20, 0x3C, 0x45, 0x44, 0x49, 0x44, 0x52, 0x65, 0x76, 0x69, 0x73, 0x69, 0x6F, 0x6E, 0x3E,
                    0x34, 0x3C, 0x2F, 0x45, 0x44, 0x49, 0x44, 0x52, 0x65, 0x76, 0x69, 0x73, 0x69, 0x6F, 0x6E, 0x3E,
                    0x0A, 0x20, 0x3C, 0x56, 0x69, 0x64, 0x65, 0x6F, 0x49, 0x6E, 0x70, 0x75, 0x74, 0x44, 0x65, 0x66,
                    0x69, 0x6E, 0x69, 0x74, 0x69, 0x6F, 0x6E, 0x3E, 0x30, 0x78, 0x42, 0x35, 0x3C, 0x2F, 0x56, 0x69,
                    0x64, 0x65, 0x6F, 0x49, 0x6E, 0x70, 0x75, 0x74, 0x44, 0x65, 0x66, 0x69, 0x6E, 0x69, 0x74, 0x69,
                    0x6F, 0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,
                    0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x34, 0x3C,
                    0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65,
                    0x6E, 0x53, 0x69, 0x7A, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61,
                    0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x43,
                    0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E,
                    0x53, 0x69, 0x7A, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x54,
                    0x72, 0x61, 0x6E, 0x73, 0x66, 0x65, 0x72, 0x43, 0x68, 0x61, 0x72, 0x61, 0x63, 0x74, 0x65, 0x72,
                    0x69, 0x73, 0x74, 0x69, 0x63, 0x73, 0x3E, 0x30, 0x78, 0x37, 0x38, 0x3C, 0x2F, 0x44, 0x69, 0x73,
                    0x70, 0x6C, 0x61, 0x79, 0x54, 0x72, 0x61, 0x6E, 0x73, 0x66, 0x65, 0x72, 0x43, 0x68, 0x61, 0x72,
                    0x61, 0x63, 0x74, 0x65, 0x72, 0x69, 0x73, 0x74, 0x69, 0x63, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x46,
                    0x65, 0x61, 0x74, 0x75, 0x72, 0x65, 0x53, 0x75, 0x70, 0x70, 0x6F, 0x72, 0x74, 0x3E, 0x30, 0x78,
                    0x30, 0x32, 0x3C, 0x2F, 0x46, 0x65, 0x61, 0x74, 0x75, 0x72, 0x65, 0x53, 0x75, 0x70, 0x70, 0x6F,
                    0x72, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x52, 0x65, 0x64, 0x2E, 0x47, 0x72, 0x65, 0x65, 0x6E, 0x42,
                    0x69, 0x74, 0x73, 0x3E, 0x30, 0x78, 0x37, 0x45, 0x3C, 0x2F, 0x52, 0x65, 0x64, 0x2E, 0x47, 0x72,
                    0x65, 0x65, 0x6E, 0x42, 0x69, 0x74, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6C, 0x75, 0x65, 0x2E,
                    0x57, 0x68, 0x69, 0x74, 0x65, 0x42, 0x69, 0x74, 0x73, 0x3E, 0x30, 0x78, 0x39, 0x31, 0x3C, 0x2F,
                    0x42, 0x6C, 0x75, 0x65, 0x2E, 0x57, 0x68, 0x69, 0x74, 0x65, 0x42, 0x69, 0x74, 0x73, 0x3E, 0x0A,
                    0x20, 0x3C, 0x52, 0x65, 0x64, 0x58, 0x3E, 0x30, 0x78, 0x41, 0x45, 0x3C, 0x2F, 0x52, 0x65, 0x64,
                    0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x52, 0x65, 0x64, 0x59, 0x3E, 0x30, 0x78, 0x35, 0x31, 0x3C, 0x2F,
                    0x52, 0x65, 0x64, 0x59, 0x3E, 0x0A, 0x20, 0x3C, 0x47, 0x72, 0x65, 0x65, 0x6E, 0x58, 0x3E, 0x30,
                    0x78, 0x34, 0x32, 0x3C, 0x2F, 0x47, 0x72, 0x65, 0x65, 0x6E, 0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x47,
                    0x72, 0x65, 0x65, 0x6E, 0x59, 0x3E, 0x30, 0x78, 0x42, 0x31, 0x3C, 0x2F, 0x47, 0x72, 0x65, 0x65,
                    0x6E, 0x59, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6C, 0x75, 0x65, 0x58, 0x3E, 0x30, 0x78, 0x32, 0x33,
                    0x3C, 0x2F, 0x42, 0x6C, 0x75, 0x65, 0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6C, 0x75, 0x65, 0x59,
                    0x3E, 0x30, 0x78, 0x30, 0x44, 0x3C, 0x2F, 0x42, 0x6C, 0x75, 0x65, 0x59, 0x3E, 0x0A, 0x20, 0x3C,
                    0x57, 0x68, 0x69, 0x74, 0x65, 0x58, 0x3E, 0x30, 0x78, 0x35, 0x30, 0x3C, 0x2F, 0x57, 0x68, 0x69,
                    0x74, 0x65, 0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x57, 0x68, 0x69, 0x74, 0x65, 0x59, 0x3E, 0x30, 0x78,
                    0x35, 0x34, 0x3C, 0x2F, 0x57, 0x68, 0x69, 0x74, 0x65, 0x59, 0x3E, 0x0A, 0x20, 0x3C, 0x45, 0x73,
                    0x74, 0x61, 0x62, 0x6C, 0x69, 0x73, 0x68, 0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73,
                    0x49, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C, 0x2F, 0x45, 0x73, 0x74, 0x61, 0x62, 0x6C, 0x69, 0x73,
                    0x68, 0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x49, 0x3E, 0x0A, 0x20, 0x3C, 0x45,
                    0x73, 0x74, 0x61, 0x62, 0x6C, 0x69, 0x73, 0x68, 0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,
                    0x73, 0x49, 0x49, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C, 0x2F, 0x45, 0x73, 0x74, 0x61, 0x62, 0x6C,
                    0x69, 0x73, 0x68, 0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x49, 0x49, 0x3E, 0x0A,
                    0x20, 0x3C, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x73, 0x54, 0x69,
                    0x6D, 0x69, 0x6E, 0x67, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C, 0x2F, 0x4D, 0x61, 0x6E, 0x75, 0x66,
                    0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x73, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20,
                    0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73,
                    0x31, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69,
                    0x6D, 0x69, 0x6E, 0x67, 0x73, 0x32, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64,
                    0x61, 0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x33, 0x2F, 0x3E, 0x0A, 0x20, 0x3C,
                    0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x34,
                    0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69, 0x6D,
                    0x69, 0x6E, 0x67, 0x73, 0x35, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61,
                    0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x36, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53,
                    0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x37, 0x2F,
                    0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x6C, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,
                    0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x2F, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72,
                    0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22,
                    0x44, 0x65, 0x74, 0x61, 0x69, 0x6C, 0x65, 0x64, 0x20, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x22,
                    0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x63,
                    0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E, 0x30, 0x78, 0x43, 0x33, 0x3C,
                    0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65,
                    0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69,
                    0x63, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E,
                    0x30, 0x78, 0x37, 0x42, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x63,
                    0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,
                    0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C,
                    0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E, 0x30, 0x78, 0x30,
                    0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x56, 0x65, 0x72,
                    0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D,
                    0x4D, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72, 0x6F,
                    0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65, 0x20, 0x54, 0x69,
                    0x6D, 0x69, 0x6E, 0x67, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E,
                    0x74, 0x61, 0x6C, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65, 0x3E, 0x32, 0x34, 0x30, 0x30, 0x3C, 0x2F,
                    0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65,
                    0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x46, 0x72,
                    0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x31, 0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72,
                    0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63,
                    0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x42,
                    0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x31, 0x32, 0x3C, 0x2F, 0x48, 0x6F, 0x72,
                    0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68,
                    0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79,
                    0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E, 0x38, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A,
                    0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E, 0x0A,
                    0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63,
                    0x53, 0x6B, 0x65, 0x77, 0x3E, 0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74,
                    0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x53, 0x6B, 0x65, 0x77, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,
                    0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x4C, 0x65, 0x66, 0x74, 0x42, 0x6F, 0x72, 0x64,
                    0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,
                    0x4C, 0x65, 0x66, 0x74, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,
                    0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x52, 0x69, 0x67, 0x68, 0x74, 0x42, 0x6F, 0x72,
                    0x64, 0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61,
                    0x6C, 0x52, 0x69, 0x67, 0x68, 0x74, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C,
                    0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65, 0x3E, 0x31,
                    0x35, 0x30, 0x34, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x41, 0x63, 0x74,
                    0x69, 0x76, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x46,
                    0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x35, 0x36, 0x3C, 0x2F, 0x56, 0x65,
                    0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68,
                    0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x42, 0x61, 0x63, 0x6B,
                    0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x38, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61,
                    0x6C, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65,
                    0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E,
                    0x38, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x50,
                    0x75, 0x6C, 0x73, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C,
                    0x54, 0x6F, 0x70, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x56, 0x65, 0x72,
                    0x74, 0x69, 0x63, 0x61, 0x6C, 0x54, 0x6F, 0x70, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A,
                    0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x42, 0x6F, 0x74, 0x74, 0x6F, 0x6D,
                    0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63,
                    0x61, 0x6C, 0x42, 0x6F, 0x74, 0x74, 0x6F, 0x6D, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A,
                    0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65, 0x72, 0x74, 0x44, 0x61, 0x74, 0x61, 0x50, 0x6F, 0x6C, 0x61,
                    0x72, 0x69, 0x74, 0x79, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x49, 0x6E, 0x76, 0x65,
                    0x72, 0x74, 0x44, 0x61, 0x74, 0x61, 0x50, 0x6F, 0x6C, 0x61, 0x72, 0x69, 0x74, 0x79, 0x3E, 0x0A,
                    0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65, 0x72, 0x74, 0x56, 0x73, 0x79, 0x6E, 0x63, 0x50, 0x6F, 0x6C,
                    0x61, 0x69, 0x72, 0x74, 0x79, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x49, 0x6E, 0x76,
                    0x65, 0x72, 0x74, 0x56, 0x73, 0x79, 0x6E, 0x63, 0x50, 0x6F, 0x6C, 0x61, 0x69, 0x72, 0x74, 0x79,
                    0x3E, 0x0A, 0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65, 0x72, 0x74, 0x48, 0x73, 0x79, 0x6E, 0x63, 0x50,
                    0x6F, 0x6C, 0x61, 0x72, 0x69, 0x74, 0x79, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x49,
                    0x6E, 0x76, 0x65, 0x72, 0x74, 0x48, 0x73, 0x79, 0x6E, 0x63, 0x50, 0x6F, 0x6C, 0x61, 0x72, 0x69,
                    0x74, 0x79, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x43, 0x6F, 0x6C, 0x6F,
                    0x72, 0x3E, 0x30, 0x78, 0x30, 0x3C, 0x2F, 0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x43, 0x6F, 0x6C,
                    0x6F, 0x72, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72,
                    0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x20,
                    0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x49, 0x6E,
                    0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x39, 0x3C, 0x2F, 0x49,
                    0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x20, 0x3C,
                    0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F,
                    0x72, 0x6D, 0x61, 0x74, 0x3E, 0x33, 0x3C, 0x2F, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,
                    0x65, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x3E, 0x0A, 0x20, 0x3C,
                    0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x57, 0x69, 0x64, 0x65, 0x47, 0x61, 0x6D,
                    0x75, 0x74, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61,
                    0x63, 0x65, 0x57, 0x69, 0x64, 0x65, 0x47, 0x61, 0x6D, 0x75, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x49,
                    0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x44, 0x69, 0x74, 0x68, 0x65, 0x72, 0x69, 0x6E,
                    0x67, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x30, 0x3C, 0x2F, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61,
                    0x63, 0x65, 0x44, 0x69, 0x74, 0x68, 0x65, 0x72, 0x69, 0x6E, 0x67, 0x54, 0x79, 0x70, 0x65, 0x3E,
                    0x0A, 0x20, 0x3C, 0x50, 0x69, 0x78, 0x65, 0x6C, 0x41, 0x6C, 0x69, 0x67, 0x6E, 0x6D, 0x65, 0x6E,
                    0x74, 0x3E, 0x31, 0x3C, 0x2F, 0x50, 0x69, 0x78, 0x65, 0x6C, 0x41, 0x6C, 0x69, 0x67, 0x6E, 0x6D,
                    0x65, 0x6E, 0x74, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47,
                    0x72, 0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22, 0x44, 0x53, 0x49, 0x20, 0x49, 0x6E, 0x74,
                    0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x68,
                    0x61, 0x6E, 0x6E, 0x65, 0x6C, 0x49, 0x64, 0x3E, 0x32, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x68,
                    0x61, 0x6E, 0x6E, 0x65, 0x6C, 0x49, 0x64, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x56, 0x69,
                    0x72, 0x74, 0x75, 0x61, 0x6C, 0x49, 0x64, 0x3E, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x56, 0x69,
                    0x72, 0x74, 0x75, 0x61, 0x6C, 0x49, 0x64, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x6F,
                    0x6C, 0x6F, 0x72, 0x46, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x3E, 0x33, 0x36, 0x3C, 0x2F, 0x44, 0x53,
                    0x49, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x3E, 0x0A, 0x20, 0x3C,
                    0x44, 0x53, 0x49, 0x54, 0x72, 0x61, 0x66, 0x66, 0x69, 0x63, 0x4D, 0x6F, 0x64, 0x65, 0x3E, 0x31,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x72, 0x61, 0x66, 0x66, 0x69, 0x63, 0x4D, 0x6F, 0x64, 0x65,
                    0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x4C, 0x61, 0x6E, 0x65, 0x73, 0x3E, 0x34, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x4C, 0x61, 0x6E, 0x65, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x52,
                    0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x3E, 0x30, 0x78, 0x41, 0x35, 0x30,
                    0x30, 0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52,
                    0x61, 0x74, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x4D, 0x69, 0x6E, 0x53, 0x75, 0x70,
                    0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61, 0x74,
                    0x65, 0x3E, 0x30, 0x78, 0x33, 0x43, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x4D,
                    0x69, 0x6E, 0x53, 0x75, 0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x52, 0x65, 0x66, 0x72, 0x65,
                    0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x49, 0x6E, 0x6A,
                    0x65, 0x63, 0x74, 0x44, 0x69, 0x73, 0x63, 0x72, 0x65, 0x74, 0x65, 0x4D, 0x6F, 0x64, 0x65, 0x73,
                    0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x49, 0x6E, 0x6A, 0x65, 0x63, 0x74,
                    0x44, 0x69, 0x73, 0x63, 0x72, 0x65, 0x74, 0x65, 0x4D, 0x6F, 0x64, 0x65, 0x73, 0x3E, 0x0A, 0x20,
                    0x3C, 0x44, 0x53, 0x49, 0x41, 0x56, 0x52, 0x53, 0x75, 0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64,
                    0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x41, 0x56, 0x52, 0x53, 0x75,
                    0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79,
                    0x6E, 0x61, 0x6D, 0x69, 0x63, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65,
                    0x73, 0x3E, 0x30, 0x78, 0x33, 0x43, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x35, 0x41, 0x30,
                    0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x37, 0x38, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x39,
                    0x30, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x41, 0x35, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73,
                    0x68, 0x52, 0x61, 0x74, 0x65, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,
                    0x61, 0x6D, 0x69, 0x63, 0x42, 0x6C, 0x61, 0x6E, 0x6B, 0x69, 0x6E, 0x67, 0x52, 0x65, 0x66, 0x72,
                    0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x30, 0x78, 0x33, 0x43,
                    0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x35, 0x41, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78,
                    0x37, 0x38, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x39, 0x30, 0x30, 0x30, 0x30, 0x30, 0x20,
                    0x30, 0x78, 0x41, 0x35, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,
                    0x61, 0x6D, 0x69, 0x63, 0x42, 0x6C, 0x61, 0x6E, 0x6B, 0x69, 0x6E, 0x67, 0x52, 0x65, 0x66, 0x72,
                    0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44,
                    0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50,
                    0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x33, 0x31, 0x32, 0x20, 0x31, 0x35, 0x32,
                    0x20, 0x37, 0x32, 0x20, 0x33, 0x32, 0x20, 0x31, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,
                    0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68,
                    0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D,
                    0x69, 0x63, 0x48, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74,
                    0x3E, 0x33, 0x32, 0x30, 0x20, 0x31, 0x32, 0x20, 0x38, 0x30, 0x20, 0x34, 0x30, 0x20, 0x31, 0x32,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x42, 0x61, 0x63,
                    0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,
                    0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C,
                    0x73, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x38, 0x20, 0x31, 0x36, 0x30, 0x20, 0x38, 0x20, 0x38,
                    0x20, 0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x53,
                    0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C,
                    0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x56, 0x46, 0x72, 0x6F, 0x6E, 0x74,
                    0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x35, 0x36, 0x20, 0x35, 0x36, 0x20,
                    0x35, 0x36, 0x20, 0x35, 0x36, 0x20, 0x35, 0x36, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,
                    0x61, 0x6D, 0x69, 0x63, 0x56, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C,
                    0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69,
                    0x63, 0x56, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74, 0x3E,
                    0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,
                    0x6E, 0x61, 0x6D, 0x69, 0x63, 0x56, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C,
                    0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69,
                    0x63, 0x56, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E,
                    0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,
                    0x6E, 0x61, 0x6D, 0x69, 0x63, 0x56, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x4C,
                    0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x50, 0x6F,
                    0x77, 0x65, 0x72, 0x53, 0x61, 0x76, 0x69, 0x6E, 0x67, 0x4D, 0x69, 0x6E, 0x52, 0x65, 0x66, 0x72,
                    0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x3E, 0x30, 0x78, 0x33, 0x43, 0x30, 0x30, 0x30, 0x30,
                    0x3C, 0x2F, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x50, 0x6F, 0x77, 0x65, 0x72, 0x53, 0x61,
                    0x76, 0x69, 0x6E, 0x67, 0x4D, 0x69, 0x6E, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61,
                    0x74, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x53, 0x77, 0x61, 0x70,
                    0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C,
                    0x2F, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x53, 0x77, 0x61, 0x70, 0x49, 0x6E, 0x74, 0x65, 0x72,
                    0x66, 0x61, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x55, 0x73,
                    0x69, 0x6E, 0x67, 0x54, 0x72, 0x69, 0x67, 0x67, 0x65, 0x72, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x55, 0x73, 0x69, 0x6E, 0x67, 0x54, 0x72, 0x69,
                    0x67, 0x67, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x6C, 0x6F, 0x63, 0x6B,
                    0x48, 0x53, 0x46, 0x6F, 0x72, 0x63, 0x65, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x3E, 0x30,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x6C, 0x6F, 0x63, 0x6B, 0x48, 0x53, 0x46, 0x6F, 0x72, 0x63,
                    0x65, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,
                    0x45, 0x76, 0x53, 0x79, 0x6E, 0x63, 0x53, 0x74, 0x61, 0x72, 0x74, 0x50, 0x6F, 0x73, 0x3E, 0x31,
                    0x35, 0x30, 0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x45, 0x76, 0x53, 0x79, 0x6E, 0x63, 0x53,
                    0x74, 0x61, 0x72, 0x74, 0x50, 0x6F, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x45,
                    0x76, 0x53, 0x79, 0x6E, 0x63, 0x49, 0x6E, 0x69, 0x74, 0x56, 0x61, 0x6C, 0x3E, 0x31, 0x35, 0x30,
                    0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x45, 0x76, 0x53, 0x79, 0x6E, 0x63, 0x49, 0x6E, 0x69,
                    0x74, 0x56, 0x61, 0x6C, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x4C, 0x50, 0x31, 0x31, 0x41,
                    0x74, 0x49, 0x6E, 0x69, 0x74, 0x3E, 0x31, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x4C, 0x50, 0x31, 0x31,
                    0x41, 0x74, 0x49, 0x6E, 0x69, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43,
                    0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49,
                    0x44, 0x53, 0x43, 0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,
                    0x44, 0x53, 0x43, 0x4D, 0x61, 0x6A, 0x6F, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E,
                    0x31, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x4D, 0x61, 0x6A, 0x6F, 0x72, 0x56, 0x65,
                    0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x4D,
                    0x69, 0x6E, 0x6F, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x31, 0x3C, 0x2F, 0x44,
                    0x53, 0x49, 0x44, 0x53, 0x43, 0x4D, 0x69, 0x6E, 0x6F, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F,
                    0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x63, 0x72, 0x56, 0x65,
                    0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53,
                    0x63, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,
                    0x44, 0x53, 0x43, 0x50, 0x72, 0x6F, 0x66, 0x69, 0x6C, 0x65, 0x49, 0x44, 0x3E, 0x38, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x50, 0x72, 0x6F, 0x66, 0x69, 0x6C, 0x65, 0x49, 0x44, 0x3E,
                    0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x57, 0x69,
                    0x64, 0x74, 0x68, 0x3E, 0x31, 0x32, 0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43,
                    0x53, 0x6C, 0x69, 0x63, 0x65, 0x57, 0x69, 0x64, 0x74, 0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,
                    0x49, 0x44, 0x53, 0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x48, 0x65, 0x69, 0x67, 0x68, 0x74, 0x3E,
                    0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x48, 0x65,
                    0x69, 0x67, 0x68, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C,
                    0x69, 0x63, 0x65, 0x50, 0x65, 0x72, 0x50, 0x61, 0x63, 0x6B, 0x65, 0x74, 0x3E, 0x31, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x50, 0x65, 0x72, 0x50, 0x61,
                    0x63, 0x6B, 0x65, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x6F, 0x6E, 0x74, 0x72,
                    0x6F, 0x6C, 0x6C, 0x65, 0x72, 0x4D, 0x61, 0x70, 0x70, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20, 0x20,
                    0x30, 0x30, 0x20, 0x30, 0x31, 0x0A, 0x20, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x6F, 0x6E, 0x74,
                    0x72, 0x6F, 0x6C, 0x6C, 0x65, 0x72, 0x4D, 0x61, 0x70, 0x70, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20,
                    0x3C, 0x44, 0x53, 0x49, 0x42, 0x69, 0x74, 0x43, 0x6C, 0x6F, 0x63, 0x6B, 0x46, 0x72, 0x65, 0x71,
                    0x75, 0x65, 0x6E, 0x63, 0x79, 0x3E, 0x36, 0x38, 0x32, 0x36, 0x38, 0x33, 0x34, 0x38, 0x38, 0x3C,
                    0x2F, 0x44, 0x53, 0x49, 0x42, 0x69, 0x74, 0x43, 0x6C, 0x6F, 0x63, 0x6B, 0x46, 0x72, 0x65, 0x71,
                    0x75, 0x65, 0x6E, 0x63, 0x79, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64,
                    0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,
                    0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,
                    0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B,
                    0x5A, 0x65, 0x72, 0x6F, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x38, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72, 0x6F,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72,
                    0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69,
                    0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65, 0x4F, 0x76,
                    0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,
                    0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65, 0x56, 0x61, 0x6C,
                    0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65, 0x56, 0x61, 0x6C, 0x75,
                    0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,
                    0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54,
                    0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,
                    0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,
                    0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x54, 0x72,
                    0x61, 0x69, 0x6C, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F, 0x44,
                    0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x48, 0x53, 0x45, 0x78, 0x69, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,
                    0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,
                    0x48, 0x53, 0x45, 0x78, 0x69, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,
                    0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x45, 0x78, 0x69,
                    0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x35, 0x3C, 0x2F, 0x44, 0x53, 0x49,
                    0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x45, 0x78, 0x69, 0x74, 0x56, 0x61, 0x6C, 0x75,
                    0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53,
                    0x5A, 0x65, 0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75,
                    0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x5A, 0x65,
                    0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,
                    0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x5A, 0x65, 0x72, 0x6F, 0x56, 0x61, 0x6C,
                    0x75, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x48, 0x53, 0x5A, 0x65, 0x72, 0x6F, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,
                    0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65, 0x70,
                    0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65,
                    0x70, 0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C,
                    0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65, 0x70, 0x61,
                    0x72, 0x65, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F, 0x44, 0x53,
                    0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64,
                    0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,
                    0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,
                    0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x54,
                    0x72, 0x61, 0x69, 0x6C, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F,
                    0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69, 0x6C,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x48, 0x53, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72,
                    0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,
                    0x69, 0x6E, 0x67, 0x48, 0x53, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72,
                    0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,
                    0x67, 0x48, 0x53, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E,
                    0x30, 0x78, 0x30, 0x37, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48,
                    0x53, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,
                    0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x6F, 0x4F, 0x76,
                    0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49,
                    0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69,
                    0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,
                    0x41, 0x47, 0x6F, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x32, 0x3C, 0x2F, 0x44,
                    0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x6F, 0x56, 0x61, 0x6C, 0x75,
                    0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41,
                    0x47, 0x65, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65,
                    0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x65, 0x74,
                    0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,
                    0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x65, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E,
                    0x30, 0x78, 0x30, 0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,
                    0x41, 0x47, 0x65, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,
                    0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x53, 0x75, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72,
                    0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69,
                    0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x53, 0x75, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69,
                    0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,
                    0x41, 0x53, 0x75, 0x72, 0x65, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C,
                    0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x53, 0x75, 0x72, 0x65,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,
                    0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,
                    0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,
                    0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,
                    0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72,
                    0x65, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x35, 0x3C, 0x2F, 0x44, 0x53, 0x49,
                    0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x56, 0x61, 0x6C, 0x75,
                    0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,
                    0x4B, 0x50, 0x6F, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72,
                    0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B,
                    0x50, 0x6F, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C,
                    0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x6F, 0x73, 0x74,
                    0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x42, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54,
                    0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x6F, 0x73, 0x74, 0x56, 0x61, 0x6C, 0x75,
                    0x65, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x44, 0x53, 0x49,
                    0x49, 0x6E, 0x69, 0x74, 0x53, 0x65, 0x71, 0x75, 0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x46,
                    0x44, 0x20, 0x30, 0x33, 0x0A, 0x20, 0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x39, 0x30, 0x20, 0x30,
                    0x30, 0x20, 0x38, 0x31, 0x20, 0x45, 0x37, 0x20, 0x30, 0x33, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,
                    0x20, 0x30, 0x30, 0x20, 0x30, 0x41, 0x20, 0x31, 0x31, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20,
                    0x41, 0x42, 0x20, 0x33, 0x30, 0x20, 0x38, 0x30, 0x20, 0x30, 0x35, 0x20, 0x45, 0x30, 0x20, 0x30,
                    0x39, 0x20, 0x36, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x34, 0x20, 0x30, 0x34, 0x20, 0x42, 0x30,
                    0x20, 0x30, 0x34, 0x20, 0x42, 0x30, 0x20, 0x30, 0x32, 0x20, 0x30, 0x30, 0x20, 0x30, 0x33, 0x20,
                    0x35, 0x38, 0x20, 0x30, 0x30, 0x20, 0x32, 0x30, 0x20, 0x30, 0x30, 0x20, 0x37, 0x32, 0x20, 0x30,
                    0x30, 0x20, 0x31, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x43, 0x20, 0x32, 0x30, 0x20, 0x30, 0x30,
                    0x20, 0x30, 0x42, 0x20, 0x37, 0x31, 0x20, 0x31, 0x38, 0x20, 0x30, 0x30, 0x20, 0x31, 0x30, 0x20,
                    0x46, 0x30, 0x20, 0x30, 0x37, 0x20, 0x31, 0x30, 0x20, 0x32, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,
                    0x30, 0x20, 0x30, 0x46, 0x20, 0x30, 0x46, 0x20, 0x33, 0x33, 0x20, 0x30, 0x45, 0x20, 0x31, 0x43,
                    0x20, 0x32, 0x41, 0x20, 0x33, 0x38, 0x20, 0x34, 0x36, 0x20, 0x35, 0x34, 0x20, 0x36, 0x32, 0x20,
                    0x36, 0x39, 0x20, 0x37, 0x30, 0x20, 0x37, 0x37, 0x20, 0x37, 0x39, 0x20, 0x37, 0x42, 0x20, 0x37,
                    0x44, 0x20, 0x37, 0x45, 0x20, 0x30, 0x32, 0x20, 0x30, 0x32, 0x20, 0x32, 0x32, 0x20, 0x30, 0x30,
                    0x20, 0x32, 0x41, 0x20, 0x34, 0x30, 0x20, 0x32, 0x41, 0x20, 0x42, 0x45, 0x20, 0x33, 0x41, 0x20,
                    0x46, 0x43, 0x20, 0x33, 0x41, 0x20, 0x46, 0x41, 0x20, 0x33, 0x41, 0x20, 0x46, 0x38, 0x20, 0x33,
                    0x42, 0x20, 0x33, 0x38, 0x20, 0x33, 0x42, 0x20, 0x37, 0x38, 0x20, 0x33, 0x42, 0x20, 0x42, 0x36,
                    0x20, 0x34, 0x42, 0x20, 0x46, 0x36, 0x20, 0x34, 0x43, 0x20, 0x33, 0x34, 0x20, 0x34, 0x43, 0x20,
                    0x37, 0x34, 0x20, 0x35, 0x43, 0x20, 0x37, 0x34, 0x20, 0x38, 0x43, 0x20, 0x46, 0x34, 0x20, 0x30,
                    0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,
                    0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20,
                    0x30, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x30, 0x61, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x31, 0x31,
                    0x20, 0x30, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x46, 0x30, 0x0A, 0x20, 0x33, 0x39, 0x20, 0x35,
                    0x31, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x39, 0x36, 0x0A, 0x20,
                    0x33, 0x39, 0x20, 0x32, 0x41, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x34, 0x20, 0x41,
                    0x46, 0x0A, 0x20, 0x33, 0x39, 0x20, 0x32, 0x42, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,
                    0x35, 0x20, 0x44, 0x46, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x32, 0x39, 0x20, 0x30, 0x30, 0x0A, 0x20,
                    0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x38, 0x63, 0x20, 0x30, 0x30, 0x20, 0x38, 0x30, 0x20, 0x65,
                    0x37, 0x20, 0x43, 0x38, 0x20, 0x31, 0x34, 0x20, 0x30, 0x31, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x32,
                    0x39, 0x20, 0x38, 0x30, 0x20, 0x38, 0x43, 0x20, 0x30, 0x30, 0x20, 0x38, 0x30, 0x20, 0x65, 0x37,
                    0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x32, 0x39,
                    0x20, 0x38, 0x30, 0x20, 0x39, 0x34, 0x20, 0x30, 0x30, 0x20, 0x38, 0x30, 0x20, 0x45, 0x37, 0x20,
                    0x41, 0x35, 0x20, 0x30, 0x30, 0x20, 0x30, 0x31, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x32, 0x39, 0x20,
                    0x38, 0x30, 0x20, 0x37, 0x38, 0x20, 0x30, 0x30, 0x20, 0x41, 0x43, 0x20, 0x45, 0x37, 0x20, 0x33,
                    0x43, 0x20, 0x37, 0x38, 0x20, 0x38, 0x32, 0x20, 0x39, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x30,
                    0x41, 0x0A, 0x20, 0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x39,
                    0x63, 0x20, 0x65, 0x37, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,
                    0x0A, 0x20, 0x46, 0x46, 0x20, 0x31, 0x34, 0x0A, 0x20, 0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x30,
                    0x30, 0x20, 0x30, 0x30, 0x20, 0x39, 0x63, 0x20, 0x65, 0x37, 0x20, 0x30, 0x31, 0x20, 0x30, 0x30,
                    0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x49, 0x6E, 0x69, 0x74,
                    0x53, 0x65, 0x71, 0x75, 0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x65,
                    0x72, 0x6D, 0x53, 0x65, 0x71, 0x75, 0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x46, 0x44, 0x20,
                    0x30, 0x33, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x32, 0x38, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x66, 0x66,
                    0x20, 0x36, 0x34, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x31, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x66,
                    0x66, 0x20, 0x36, 0x34, 0x0A, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x65, 0x72, 0x6D, 0x53, 0x65,
                    0x71, 0x75, 0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x3C, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x20, 0x69,
                    0x64, 0x3D, 0x22, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x20, 0x43, 0x6F, 0x6E,
                    0x66, 0x69, 0x67, 0x75, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x42,
                    0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x33, 0x3C, 0x2F,
                    0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x20,
                    0x3C, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x53, 0x74, 0x65, 0x70, 0x73, 0x3E,
                    0x31, 0x30, 0x30, 0x3C, 0x2F, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x53, 0x74,
                    0x65, 0x70, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74,
                    0x44, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x3E, 0x35, 0x30, 0x3C, 0x2F, 0x42, 0x61, 0x63, 0x6B,
                    0x6C, 0x69, 0x67, 0x68, 0x74, 0x44, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x3E, 0x0A, 0x20, 0x3C,
                    0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x4C, 0x6F, 0x77, 0x50, 0x6F, 0x77, 0x65,
                    0x72, 0x3E, 0x32, 0x30, 0x3C, 0x2F, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x4C,
                    0x6F, 0x77, 0x50, 0x6F, 0x77, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68,
                    0x74, 0x6E, 0x65, 0x73, 0x73, 0x4D, 0x69, 0x6E, 0x4C, 0x75, 0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63,
                    0x65, 0x3E, 0x32, 0x30, 0x30, 0x30, 0x3C, 0x2F, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65,
                    0x73, 0x73, 0x4D, 0x69, 0x6E, 0x4C, 0x75, 0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65, 0x3E, 0x0A,
                    0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x4D, 0x61, 0x78, 0x4C,
                    0x75, 0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65, 0x3E, 0x39, 0x38, 0x36, 0x37, 0x30, 0x30, 0x3C,
                    0x2F, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x4D, 0x61, 0x78, 0x4C, 0x75,
                    0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68,
                    0x74, 0x6E, 0x65, 0x73, 0x73, 0x52, 0x61, 0x6E, 0x67, 0x65, 0x4C, 0x65, 0x76, 0x65, 0x6C, 0x30,
                    0x3E, 0x32, 0x30, 0x30, 0x30, 0x20, 0x39, 0x38, 0x36, 0x37, 0x30, 0x30, 0x20, 0x35, 0x30, 0x30,
                    0x20, 0x32, 0x3C, 0x2F, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x52, 0x61,
                    0x6E, 0x67, 0x65, 0x4C, 0x65, 0x76, 0x65, 0x6C, 0x30, 0x3E, 0x0A, 0x20, 0x3C, 0x41, 0x64, 0x61,
                    0x70, 0x74, 0x69, 0x76, 0x65, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x46,
                    0x65, 0x61, 0x74, 0x75, 0x72, 0x65, 0x3E, 0x31, 0x3C, 0x2F, 0x41, 0x64, 0x61, 0x70, 0x74, 0x69,
                    0x76, 0x65, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x46, 0x65, 0x61, 0x74,
                    0x75, 0x72, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x43, 0x41, 0x42, 0x4C, 0x45, 0x6E, 0x61, 0x62, 0x6C,
                    0x65, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x43, 0x41, 0x42, 0x4C, 0x45, 0x6E, 0x61,
                    0x62, 0x6C, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x4C, 0x54, 0x4D, 0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65,
                    0x3E, 0x31, 0x3C, 0x2F, 0x4C, 0x54, 0x4D, 0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65, 0x3E, 0x0A, 0x20,
                    0x3C, 0x48, 0x44, 0x52, 0x42, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x43,
                    0x6F, 0x6E, 0x74, 0x72, 0x6F, 0x6C, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x32, 0x3C, 0x2F, 0x48, 0x44,
                    0x52, 0x42, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x43, 0x6F, 0x6E, 0x74,
                    0x72, 0x6F, 0x6C, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x44, 0x52, 0x42, 0x72,
                    0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x4C, 0x65, 0x76, 0x65, 0x6C, 0x4F, 0x76, 0x65,
                    0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x31, 0x30, 0x30, 0x3C, 0x2F, 0x48, 0x44, 0x52, 0x42, 0x72,
                    0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x4C, 0x65, 0x76, 0x65, 0x6C, 0x4F, 0x76, 0x65,
                    0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x44, 0x52, 0x50, 0x61, 0x6E, 0x65,
                    0x6C, 0x43, 0x6F, 0x6D, 0x70, 0x65, 0x6E, 0x73, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x46, 0x61, 0x63,
                    0x74, 0x6F, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48, 0x44, 0x52, 0x50, 0x61, 0x6E, 0x65, 0x6C, 0x43,
                    0x6F, 0x6D, 0x70, 0x65, 0x6E, 0x73, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x46, 0x61, 0x63, 0x74, 0x6F,
                    0x72, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x00
                })
#if NP05J_ACPI_STAGE == 5 && NP05J_OLED_STANDBY
                If (Arg1 == Zero) { Return (Buffer (Zero) {}) }
#endif
                If ((Arg0 >= SizeOf (PCFG)))
                {
                    Return (Buffer (One) { 0x00 })
                }
                Local0 = Arg0
                Local1 = Arg1
                If ((Local1 > 0x1000))
                {
                    Local1 = 0x1000
                }
                If (((Local0 + Local1) > SizeOf (PCFG)))
                {
                    Local1 = (SizeOf (PCFG) - Local0)
                }
                CreateField (PCFG, (0x08 * Local0), (0x08 * Local1), RBUF)
                Return (RBUF)
            }
            Method (ROM_, 3, NotSerialized)
            {
                Return (_ROM (Arg0, Arg1, Arg2))
            }
            /* External USB-C DP 1.4 Alt-Mode (DP_0 @ 0x0AF54000) Panel XML (matches CRD GPU0.ROE1)
             * Exact binary-verified qcdxkm8480.sys XML_TagDefType integer tags:
             *   DPConnectionType=17 (0x11 MDP_DISPLAY_CONNECT_DP_0)
             *   DPColorFormat=3     (0x03 MDP_PIXEL_FORMAT_RGB_888_24BPP)
             *   DPMaxLaneCount=4    (4-lane Pin C / 2-lane Pin D auto-negotiated via DPCD)
             *   DPEnableSSC=1       (matching SC8480XP CRD ROE1) */
            Method (ROE1, 3, Serialized)
            {
                Name (PCFG, Buffer (0xB1)
                {
                    "<?xml version='1.0' encoding='utf-8'?>\n<DPConnectionType>17</DPConnectionType>\n<DPColorFormat>3</DPColorFormat>\n<DPMaxLaneCount>4</DPMaxLaneCount>\n<DPEnableSSC>1</DPEnableSSC>\n"
                })
                If ((Arg1 == Zero))
                {
                    Return (Buffer (Zero) {})
                }
                If ((Arg0 >= SizeOf (PCFG)))
                {
                    Return (Buffer (One) { 0x00 })
                }
                Local0 = Arg0
                Local1 = Arg1
                If ((Local1 > 0x1000))
                {
                    Local1 = 0x1000
                }
                If (((Local0 + Local1) > SizeOf (PCFG)))
                {
                    Local1 = (SizeOf (PCFG) - Local0)
                }
                CreateField (PCFG, (0x08 * Local0), (0x08 * Local1), RBUF)
                Return (RBUF)
            }
            Method (PGRT, 2, NotSerialized)
            {
                Return (Buffer (One) { 0x00 })
            }
            Method (PBRT, 2, NotSerialized)
            {
                Return (Buffer (One) { 0x00 })
            }
            /* Child Device Info required at end of qcdxkm8480 DxKmDdiStartDevice (0x1407337cc).
             * Returning count=0 (Package (0x01) { Zero }) exits 0x14073385c with STATUS_SUCCESS
             * cleanly without spawning a phantom Camera AVStream child device. */
            Method (CHDV, 0, NotSerialized)
            {
                Return (Package (0x01)
                {
                    Zero
                })
            }
            /* Forward Panel Lid Status from Dual Hall Smart Cover LID0 */
            Method (_LID, 0, NotSerialized)
            {
                Return (\_SB.LID0._LID ())
            }
            Name (_DSD, Package (0x02)
            {
                ToUUID ("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
                Package (0x03)
                {
                    Package (0x02) { "AdrenoChipId", 0x44050001 },
                    Package (0x02) { "AdrenoSlices", 0x03 },
                    Package (0x02) { "AdrenoGmemMB", 0x0C }
                }
            })
            Name (_S0W, Zero) // Keep GPU0 in D0 on EL1 S0ix (PEP manages F0<->F1 Slumber + CX GDSC)
            Method (_PS0, 0, NotSerialized) { Return (Zero) }
            Method (_PS3, 0, NotSerialized) { Return (Zero) }
        }

        /* Path B Direct DPU 12.2 + Dual-DSI v2.9 TPG FIFO Display Helper (Np05jDisplayCtrl.sys):
         * Zero overlapping Memory32Fixed with GPU0 (maps MDSS/DSI0/DSI1/Display_Reserved cleanly
         * inside driver) so Windows PnP NEVER hits Code 12 resource conflict! */
        Device (DISP)
        {
            Name (_HID, "NUBI0505")
            Name (_UID, Zero)
            Name (_CCA, Zero)
            /* Disabled in Native MDSS/DSI mode (GPU0 owns MDSS + exclusive VSYNC IRQ 0x73) */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }

        /* Path B UMDF 2.35 + IddCx 1.11 Indirect Display Driver (Np05jIddDisplay.dll):
         * Auto-enumerated by PnP after GPU0 + DISP -> 2400x1504 @ 60-165Hz ARR, 312 PPI, HDR10! */
        Device (IDD0)
        {
            Name (_HID, "NUBI0506")
            Name (_UID, Zero)
            Name (_DEP, Package (0x01)
            {
                \_SB.DISP
            })
            /* Disabled in Native MDSS/DSI mode (GPU_WORK qcdxkm8480 owns HX8874 60-165Hz HDR10) */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }

        /* =====================================================================
         * STAGE 5: EL1-Safe Essential Subsystems (PDSR, BT ACX Audio, ADSP SSC
         *          Sensors + AOS + TFTP, Hardware TRNG, Hexagon CDSP/NPU)
         * STRICT EL1 SAFETY: ZERO SPMI @ 0x0C400000, ZERO SC8480 UCSI, ZERO apps_smmu!
         * ===================================================================== */
        Device (PDSR)
        {
            Name (_HID, "QCOM0FFA")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.IPCR,
                \_SB.ADSS
            })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (BTA0)
        {
            Name (_HID, "QCOM0FEA")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.BTH0,
                \_SB.ADSS
            })
#if NP05J_ACPI_STAGE >= 5
            Method (_STA, 0, NotSerialized)
            {
                If (LEqual (\_SB.BTEN, 0x42544F4E))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        /* Stage 5+: Qualcomm CPU Audio Processing Group (CAPG) anchored by signed
         * Np05jQcom1044Base.inf (DCH Null Base) -> qc_cpu_audio_processing_ext_ep8480.inf -> Fluence AI APO. */
        Device (AUDP)
        {
            Name (_HID, "QCOM1044")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 5
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        /* SM8750 SSC Sensors (ADSP sensor_pd via qcSenD8480 + qcSensors8480 + pakala JSONs):
         * Pure UMDF 2.33 over QMI IPC Router / FastRPC (zero MMIO/IRQ/SMC) — enabled in Stage 5+!
         * Camera Always-On Sensing (AOS0 QCOM0FEC) remains gated OFF until Stage 6. */
        Device (SENS)
        {
            Name (_HID, "QCOM0693")
            Name (_SUB, "CRD08480")
            Name (_CID, "QCOM1006")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x05)
            {
                \_SB.ADSS,
                \_SB.IPCR,
                \_SB.TFTP,
                \_SB.ADSP,
                \_SB.SEND
            })
#if NP05J_ACPI_STAGE >= 5
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        Device (SENN)
        {
            Name (_HID, "QCOM1048")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x04)
            {
                \_SB.ADSS,
                \_SB.IPCR,
                \_SB.ADSP,
                \_SB.SEND
            })
#if NP05J_ACPI_STAGE >= 5
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        Device (SEND)
        {
            Name (_HID, "QCOM1047")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Name (_DEP, Package (0x05)
            {
                \_SB.ADSS,
                \_SB.IPCR,
                \_SB.TFTP,
                \_SB.ADSP,
                \_SB.PEP0
            })
#if NP05J_ACPI_STAGE >= 5
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        Device (AOS0)
        {
            Name (_HID, "QCOM0FEC")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.ADSS,
                \_SB.IPCR
            })
#if NP05J_ACPI_STAGE >= 6
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
#else
            Method (_STA, 0, NotSerialized) { Return (Zero) }
#endif
        }
        /* Native SM8750P Read-Only Virtual Provisioning (QcSOCPartition8750.sys v700.1.0.0):
         * Strictly file-backed (\SystemRoot\System32\drivers\np05j_dpp\), ZERO raw disk/GPT access. */
        Device (SOCP)
        {
            Name (_HID, "QCOM0FFD")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
#if NP05J_ACPI_STAGE == 5
        /* Fail closed until the current OS handoff observes both DSPs.
         * BytePrefix (0xFF) keeps the AML length stable when DXE commits each gate. */
        Name (CDOK, 0xFF)
        Method (CDST, 0, NotSerialized)
        {
            If (LEqual (CDOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        /* Tier 1B/1C/2B dynamic UEFI NVRAM + probe gates (fail-closed 0xFF -> Zero by default) */
        Name (GPOK, 0xFF)
        Method (GPST, 0, NotSerialized)
        {
            If (LEqual (GPOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (SCOK, 0xFF)
        Method (SCST, 0, NotSerialized)
        {
            If (LEqual (SCOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (CDIK, 0xFF)
        Method (CDIT, 0, NotSerialized)
        {
            If (LEqual (CDIK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (EVOK, 0xFF)
        Method (EVST, 0, NotSerialized)
        {
            If (LEqual (EVOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (SPOK, 0xFF)
        Method (SPST, 0, NotSerialized)
        {
            If (LEqual (SPOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (DPOK, 0xFF)
        Method (DPST, 0, NotSerialized)
        {
            If (LEqual (DPOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Name (GHOK, 0xFF)
        Method (GHST, 0, NotSerialized)
        {
            If (LEqual (GHOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
#define NP05J_CDSP_STA Method (_STA, 0, NotSerialized) { Return (CDST ()) }
#else
        /* Keep GPI1/GPI2 (VMID 0x2d XPU holes + GPII0 overlap) and dead retail SPSS/SPU0
         * fail-closed behind GPOK/SPOK even in Stage 6. */
        Name (GPOK, 0xFF)
        Method (GPST, 0, NotSerialized)
        {
            If (LEqual (GPOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Method (SCST, 0, NotSerialized) { Return (0x0F) }
        Method (CDIT, 0, NotSerialized) { Return (0x0F) }
        Method (EVST, 0, NotSerialized) { Return (0x0F) }
        Name (SPOK, 0xFF)
        Method (SPST, 0, NotSerialized)
        {
            If (LEqual (SPOK, 0x0F)) { Return (0x0F) }
            Return (Zero)
        }
        Method (DPST, 0, NotSerialized) { Return (0x0F) }
        Method (GHST, 0, NotSerialized) { Return (0x0F) }
#define NP05J_CDSP_STA Method (_STA, 0, NotSerialized) { Return (0x0F) }
#endif
        Device (SOCS)
        {
            Name (_HID, "QCOM103B")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Name (_DEP, Package (0x05)
            {
                \_SB.PEP0,
                \_SB.IPCR,
                \_SB.GLNK,
                \_SB.ADSS,
                \_SB.CDSS
            })
            NP05J_CDSP_STA
        }
        Device (FGBC)
        {
            Name (_HID, "QCOM0F77")
            Name (_SUB, "CRD08480")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PMGL })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            /* Binary-verified Qcfgbcl8480.sys @ 0x1cc8/0x17e8/0x1b250: evaluates BCLQ
             * via IOCTL_ACPI_EVAL_METHOD and creates WDF manual queues for each name. */
            Method (BCLQ, 0, NotSerialized)
            {
                Return (Package (0x08)
                {
                    "VPH_BCLBIG_LVL0",
                    "VPH_BCLBIG_LVL1",
                    "VPH_BCLBIG_LVL2",
                    "VPH_BCLBIG_BAN",
                    "BATT_BCLBIG_LVL0",
                    "BATT_BCLBIG_LVL1",
                    "BATT_BCLBIG_LVL2",
                    "BATT_BCLBIG_BAN"
                })
            }
        }
        Device (SYST)
        {
            Name (_HID, "QCOM1005")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Name (_DEP, Package (0x05)
            {
                \_SB.ADSS,
                \_SB.CDSS,
                \_SB.IPCR,
                \_SB.GLNK,
                \_SB.PEP0
            })
            NP05J_CDSP_STA
        }
        Device (RNG0)
        {
            Name (_HID, "QCOM0F85")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x010C3000, 0x00001000)
            })
        }
        /* Disabled on EL1: qcbcryptcipherkm8480.sys has 15 unchecked global g_WdfDevice ->
         * WdfObjectGetTypedContextWorker (#0x650) paths that bugcheck WDF_VIOLATION
         * (0x10D, 0x05, 0x0, 0x1000) on BAM/CRMD/resource error; Oryon Gen 2 native
         * ARMv8.2-A hardware crypto in Windows symcrypt.sys is faster & 100% EL1-safe. */
        Device (QCE0)
        {
            Name (_HID, "QCOM1032")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Method (_STA, 0, NotSerialized) { Return (Zero) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x01DE0000, 0x00020000) // crypto-base
                Memory32Fixed (ReadWrite, 0x01DC4000, 0x0001C000) // crypto-bam-base (non-overlapping)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    304                                           // GIC_SPI 0x110 + 32
                }
            })
        }

        /* NOTE: Do NOT expose SSDD (ACPI\QCOM0F20) on SM8750 EL1 with qcsubsys8480.sys!
         * Binary-verified (qcsubsys8480.sys v70.13): SSDD PrepareHardware (0x0d5610) is the
         * SOLE caller of qmi_cci_wdf_init (0x056430) -> qmi_xport_ipc_init (0x054de8).
         * Registering the SC8480XP QMI IPC transport wakes up ServReg/SYS_M QMI paths on
         * SM8750 ADSP, which blocks ADSS\QCOM0F22 (ADCM/Audio) enumeration, drops ADSP
         * ChargerPD BatteryTag (ValidBatteryCount=0), and fails QCOM0693/QCOM1048 Code 43. */

        /* Production Qualcomm Hexagon CDSP Subsystem + Hexagon NPU (MCDM ComputeAccelerator)
         * Zero collision with ADSP FastRPC (qcadsprpc8480 owns bit0=0x01; qcnspmcdm8480 owns bit3=0x08).
         * Exact SM8750 NP05J CDSP SIDs (0x0C01..0x0C0E) & authentic Hexagon V79 firmware/skels!
         * Zero IoGetIommuInterface / ZERO direct apps_smmu access -> 100% EL1-safe! */
        Device (CDSS)
        {
            Name (_HID, "QCOM0FA6")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x06)
            {
                \_SB.IPCC,
                \_SB.RPEN,
                \_SB.GLNK,
                \_SB.PIL0,
                \_SB.IPCR,
                \_SB.PEP0
            })
#else
            Name (_DEP, Package (0x05)
            {
                \_SB.IPCC,
                \_SB.RPEN,
                \_SB.GLNK,
                \_SB.IPCR,
                \_SB.PEP0
            })
#endif
            NP05J_CDSP_STA
        }
        Device (NSP0)
        {
            Name (_HID, "QCOM0FF0")
            Name (_SUB, "NUBI8750")
            Name (_HRV, One)
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            /* Glymur NSPM parity: depend on SCM0 alongside CDSS/SMMU/GLNK so NPU resume never races SCM */
            Name (_DEP, Package (0x07)
            {
                \_SB.CDSS,
                \_SB.SMMU,
                \_SB.ADSP,
                \_SB.IPCR,
                \_SB.GLNK,
                \_SB.PEP0,
                \_SB.SCM0
            })
#else
            Name (_DEP, Package (0x06)
            {
                \_SB.CDSS,
                \_SB.SMMU,
                \_SB.ADSP,
                \_SB.IPCR,
                \_SB.GLNK,
                \_SB.PEP0
            })
#endif
            NP05J_CDSP_STA
        }
        /* Tier 1A: CDSP Subsystem Thermal Manager (QCOM0FB8, _CID QCOMFFDF -> qcSubsysThermalMgr8480.sys) */
        Device (CSWT)
        {
            Name (_HID, "QCOM0FB8")
            Name (_CID, "QCOMFFDF")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02)
            {
                \_SB.CDSS,
                \_SB.SYST
            })
            NP05J_CDSP_STA
        }

        /* =====================================================================
         * TIER 1B / 1C / 2B: Dynamically Probe-Gated Devices in Stage 5+
         * (Controlled atomically by Np05jAcpiPlatformDxe via GPOK/SCOK/CDIK/EVOK;
         *  fail-closed Zero by default in Stage 5, enabled on NVRAM + probe pass)
         * ===================================================================== */

        /* Tier 1B: QUPv3 GPI DMA Engines (qcom,gpi-dma@800000 & @a00000) -> qcgpi8480
         * Binary-verified against qcgpi8480.sys (0x1da4, 0x172a8) + Glymur DSDT (QGP1/QGP2) +
         * SM8750P vendor_boot_1.dts (qcom,gpii-mask=0x1e):
         *   - _UID MUST equal QUP index (1=TOP_QUP_1, 2=TOP_QUP_2) matching qcgpi8480.inf QUP\1 & QUP\2!
         *   - Single Memory32Fixed starting at +0x4000 len 0x58000 (qcgpi8480 overwrites VA on 2nd region).
         *   - Expose ONLY HLOS-owned GPII 1..4 IRQs (qcom,gpii-mask=0x1e); exclude GPII0 (311/620)
         *     and VMID 0x2d GPII5 (316) so qcgpi8480 never touches protected channels. */
        Device (GPI2)
        {
            Name (_HID, "QCOM0F88")
            Name (_UID, 0x02)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (GPST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00804000, 0x00058000) // TOP_QUP_2 GPI (+0x4000, matches Glymur QGP2)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 621 } // QUP_2 GPII1
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 622 } // QUP_2 GPII2
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 623 } // QUP_2 GPII3
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 624 } // QUP_2 GPII4
            })
        }
        Device (GPI1)
        {
            Name (_HID, "QCOM0F88")
            Name (_UID, 0x01)
            Name (_CCA, Zero)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (GPST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x00A04000, 0x00058000) // TOP_QUP_1 GPI (+0x4000, matches Glymur QGP1)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 312 } // QUP_1 GPII1 (excludes 311 & VMID 0x2d 316)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 313 } // QUP_1 GPII2
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 314 } // QUP_1 GPII3
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 315 } // QUP_1 GPII4
            })
        }

        /* Tier 1C: SOCCP Co-Processor (QCOM1036 -> qcsubsys_ext_soccp8480; NO SSDD QCOM0F20!)
         * WDOG IRQ: vendor_boot_5.dts remoteproc-soccp@a3380000 GIC_SPI 0xA7 -> GSIV 199 (0xC7). */
        Device (SCCP)
        {
            Name (_HID, "QCOM1036")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02) { \_SB.PEP0, \_SB.IPCR })
            Method (_STA, 0, NotSerialized) { Return (SCST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, ) { 0x000000C7 }
            })
        }

        /* Tier 1C: XPU-Safe Crash/Diag/SSG Stack (qcsecapp/qccdi8480 INFs sanitized: 0 IMEM / 0 TCSR) */
        Device (SECA)
        {
            Name (_HID, "QCOM0FCC")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (CDIT ()) }
        }
        Device (CDI0)
        {
            Name (_HID, "QCOM0F2F")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x02) { \_SB.PEP0, \_SB.PIL0 })
#else
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
#endif
            Method (_STA, 0, NotSerialized) { Return (CDIT ()) }
        }
        Device (SSGS)
        {
            Name (_HID, "QCOM1004")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            /* Disabled on NP05J: qcSSGServicesUMD8480.dll requires Windows OEM SSGTZD TA
             * (SMCInvoke listener 0x1000 / IOCTL 0xe6794010) absent in Nubia Android TZ. */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }
        Device (DGRT)
        {
            Name (_HID, "QCOM0F13")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.IPCR })
            Method (_STA, 0, NotSerialized) { Return (CDIT ()) }
        }
        Device (DGCS)
        {
            Name (_HID, "QCOM0F12")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.DGRT })
            Method (_STA, 0, NotSerialized) { Return (CDIT ()) }
        }
        Device (DGBR)
        {
            Name (_HID, "QCOM0FFC")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.DGRT })
            Method (_STA, 0, NotSerialized) { Return (CDIT ()) }
        }

        /* Tier 2B: EVA Computer Vision Engine (opt-in via EVOK, disabled by default)
         * Binary-verified qceva8480.sys @ 0x29118..0x29184 & 0x29b8c + Glymur DSDT EVA0:
         *   - Index 0 MUST be Interrupt (qceva8480 hardcodes ResourcesRaw[0] at 0x29184).
         *   - Index 1 MUST be Memory32Fixed 0x0AB00000 len 0x00100000 (qceva8480 checks
         *     w22 == 1 at 0x29128 before MmMapIoSpaceEx; placing Memory32Fixed at index 0
         *     skips MmMapIoSpaceEx -> NULL VA -> 0xC0000005 at qceva8480+0x309EC!). */
        Device (EVA0)
        {
            Name (_HID, "QCOM0FD7")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x04) { \_SB.SMMU, \_SB.PEP0, \_SB.PIL0, \_SB.TREE })
#else
            Name (_DEP, Package (0x02) { \_SB.SMMU, \_SB.PEP0 })
#endif
            Method (_STA, 0, NotSerialized) { Return (EVST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, ) { 126 }
                Memory32Fixed (ReadWrite, 0x0AB00000, 0x00100000)
            })
        }

        /* Tier 2B: SPSS (QCOM0F8D) + SPU0 (QCOM0F87) opt-in via SPOK (Np05jTierMask BIT4 = 0x10).
         * SM8750 vendor_boot_5.dts remoteproc-spss@1880000 + Glymur DSDT SPSS/QCSP exact parity:
         *   - SPI 352 (0x160) -> GSIV 384 (0x180)
         *   - SPU RMB regs: 0x01881028 (irq_mask), 0x01881024 (irq_clr), 0x0188101C (irq_status),
         *     0x0188103C (rmb_err), 0x01882014 (rmb_err_spare) — all EL1-accessible HLOS bank. */
        Device (SPSS)
        {
            Name (_HID, "QCOM0F8D")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
#if NP05J_ACPI_STAGE >= 6 || NP05J_VPU_PILOT
            Name (_DEP, Package (0x04) { \_SB.PEP0, \_SB.PIL0, \_SB.RPEN, \_SB.GLNK })
#else
            Name (_DEP, Package (0x03) { \_SB.PEP0, \_SB.RPEN, \_SB.GLNK })
#endif
            Method (_STA, 0, NotSerialized) { Return (SPST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, ) { 0x00000180 }
                Memory32Fixed (ReadWrite, 0x01881028, 0x00000004)
                Memory32Fixed (ReadWrite, 0x01881024, 0x00000004)
                Memory32Fixed (ReadWrite, 0x0188101C, 0x00000004)
                Memory32Fixed (ReadWrite, 0x0188103C, 0x00000004)
                Memory32Fixed (ReadWrite, 0x01882014, 0x00000004)
            })
        }
        Device (SPU0)
        {
            Name (_HID, "QCOM0F87")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x02) { \_SB.GLNK, \_SB.SPSS })
            Method (_STA, 0, NotSerialized) { Return (SPST ()) }
        }

        /* Stage 2 Gunyah-WSL Bus Device (opt-in via GHOK / Np05jTierMask BIT6 = 0x40; fail-closed 0x00):
         * Exposes persistent GRMH mailbox page (0x819F5000..0x819F5FFF) and GICv3 GSIVs
         * 992,993 (RM MsgQ SPI 960,961) + 994..1007 (Free Gunyah vIRQ pool SPI 962..975). */
        Device (GHY0)
        {
            Name (_HID, "NUBI0510")
            Name (_UID, 0x00)
            Name (_CCA, 0x01)
            Method (_STA, 0, NotSerialized) { Return (GHST ()) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadOnly, 0x819F5000, 0x00001000)
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    992, 993,
                    994, 995, 996, 997, 998, 999, 1000, 1001,
                    1002, 1003, 1004, 1005, 1006, 1007
                }
            })
        }
        /* Native SM8750P Core SoC Stack (UEFI v5.3):
         *  - LLC0 (QCOM8783): qcsyscache8750.sys (6 MiB LLCC v6, Phase A fail-closed EnableHwActivation=0)
         *  - SPM0/PMAP/PMGP/ADC0 (Stage 5 ONLY; Stage 6 retains legacy SPMI/PMIC/PMAP/PMGP/ADC0):
         *    qcspmi8750/qcpmicapps8750/qcpmicgpio8750/qcadc8750 (v700.1.0.0, EE0-interlocked internal MMIO,
         *    ZERO _CRS overlap with THRM -> zero PnP Code 12!) */
        Device (LLC0)
        {
            Name (_HID, "QCOM8783")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x26800000, 0x00200000) // SM8750P LLCC v6 bcast_or
                Memory32Fixed (ReadWrite, 0x26C00000, 0x00200000) // SM8750P LLCC v6 bcast_and
            })
        }
#if NP05J_ACPI_STAGE == 5
        Device (SPM0)
        {
            Name (_HID, "QCOM0F0B")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (PMAP)
        {
            Name (_HID, "QCOM0F2C")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.SPM0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (PMGP)
        {
            Name (_HID, "QCOM0F2D")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.SPM0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (ADC0)
        {
            Name (_HID, "QCOM0F11")
            Name (_SUB, "NUBI8750")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.SPM0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
#endif
#endif

#if NP05J_ACPI_STAGE >= 6
        /* =====================================================================
         * STAGE 6: Opt-In Advanced Subsystems (SPMI/PMIC, SPSS, SCM, SPU, WDOG, HLED)
         * NOTE: LLCC (qcsyscache8480) & PPX0 (qcppx8480) HARD-EXCLUDED on EL1.
         *       GPI0/GPI1/SCCP/SECA/CDI0/SSGS/DGRT/DGCS/DGBR/EVA0 live in Stage 5+
         *       above (always 0x0F in Stage 6, NVRAM/probe-gated in Stage 5).
         * ===================================================================== */

        /* SPMI PMIC Arbiter & PMIC Stack (Opt-In Stage 6 ONLY — NEVER in Stage 1-5!) */
        Device (SPMI)
        {
            Name (_HID, "QCOM0F0B")
            Name (_CID, "PNP0CA2")
            Name (_UID, One)
            Name (_CCA, Zero)
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x0C400000, 0x00500000)
            })
            Method (CONF, 0, NotSerialized)
            {
                Return (Buffer (0x34)
                {
                    0x00, 0x01, 0x01, 0x02, 0x80, 0x00, 0x02, 0x80,
                    0x07, 0x04, 0x08, 0x0A, 0x02, 0xFF, 0x18, 0x01,
                    0x00, 0x02, 0x0C, 0x40, 0x00, 0x00, 0x00, 0x50,
                    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x03, 0x00, 0x00, 0x0A, 0x00, 0xFF,
                    0x08, 0x01, 0x00, 0x02, 0x0C, 0x40, 0x00, 0x00,
                    0x00, 0x50, 0x00, 0x00
                })
            }
        }
        Device (PMIC)
        {
            Name (_HID, "QCOM0F2B")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.SPMI })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (PMAP)
        {
            Name (_HID, "QCOM0F2C")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PMIC })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (PMGP)
        {
            Name (_HID, "QCOM0F2D")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PMIC })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (ADC0)
        {
            Name (_HID, "QCOM0F11")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PMIC })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }

        /* Opt-In EL1 Gunyah-Compatible SCM / WDOG / HLED
         * (SPSS & SPU0 live in Stage 5+ above behind SPOK gate). */
        Device (SCM0)
        {
            Name (_HID, "QCOM1001")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PEP0 })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
        Device (WDOG)
        {
            Name (_HID, "QCOM0F04")
            Name (_UID, 0x00)
            /* Disabled on EL1: resource-less WDOG has no safe EL1 watchdog contract */
            Method (_STA, 0, NotSerialized) { Return (Zero) }
        }
        Device (HLED)
        {
            Name (_HID, "QCOM0F68")
            Name (_UID, 0x00)
            Name (_DEP, Package (0x01) { \_SB.PMIC })
            Method (_STA, 0, NotSerialized) { Return (0x0F) }
        }
#endif
    }
}
