/*
 * Intel ACPI Component Architecture
 * AML/ASL+ Disassembler version 20230628 (64-bit version)
 * Copyright (c) 2000 - 2023 Intel Corporation
 * 
 * Disassembling to symbolic ASL+ operators
 *
 * Disassembly of /tmp/tmp5onss4wf/DSDT_stage5.aml, Sun Dec 27 15:19:11 2026
 *
 * Original Table Header:
 *     Signature        "DSDT"
 *     Length           0x00006A06 (27142)
 *     Revision         0x02
 *     Checksum         0x26
 *     OEM ID           "QCOM  "
 *     OEM Table ID     "NP05J875"
 *     OEM Revision     0x00008750 (34640)
 *     Compiler ID      "INTL"
 *     Compiler Version 0x20230628 (539166248)
 */
DefinitionBlock ("", "DSDT", 2, "QCOM  ", "NP05J875", 0x00008750)
{
    Scope (_SB)
    {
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
        Name (BTEN, 0x42544F4E)
        Name (PUS4, 0x8000000000000000)
        Name (DDRC, 0xFFFFFFFF)
        Name (DPBM, 0xFFFFFFFF)
        Name (PEPI, Zero)
        Method (_OSC, 4, Serialized)  // _OSC: Operating System Capabilities
        {
            CreateDWordField (Arg3, Zero, STS0)
            CreateDWordField (Arg3, 0x04, CAP0)
            If ((Arg0 == ToUUID ("0811b06e-4a27-44f9-8d60-3cbbc22e7b48") /* Platform-wide Capabilities */))
            {
                If ((ToInteger (Arg1) != One))
                {
                    STS0 |= 0x08
                }

                Local0 = CAP0 /* \_SB_._OSC.CAP0 */
                If (CondRefOf (\_SB.CPCD))
                {
                    CAP0 &= 0x13FF
                }
                Else
                {
                    CAP0 &= 0x039F
                }

                If ((CAP0 != Local0))
                {
                    STS0 |= 0x10
                }

                Return (Arg3)
            }

            STS0 |= 0x04
            Return (Arg3)
        }

        Device (SYSM)
        {
            Name (_HID, "ACPI0010" /* Processor Container Device */)  // _HID: Hardware ID
            Name (_UID, 0x00200000)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
            {
                If ((PEPI == Zero))
                {
                    Return (Package (0x04)
                    {
                        Zero, 
                        0x02000000, 
                        One, 
                        Package (0x0A)
                        {
                            Zero, 
                            Zero, 
                            Zero, 
                            Zero, 
                            Zero, 
                            Zero, 
                            Zero, 
                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            "platform.DIS"
                        }
                    })
                }

                Return (Package (0x05)
                {
                    Zero, 
                    0x02000000, 
                    0x02, 
                    Package (0x0A)
                    {
                        0x1D4C, 
                        0x64, 
                        One, 
                        Zero, 
                        Zero, 
                        Zero, 
                        0x0100, 
                        ResourceTemplate ()
                        {
                            Register (SystemMemory, 
                                0x00,               // Bit Width
                                0x00,               // Bit Offset
                                0x0000000000000000, // Address
                                ,)
                        }, 

                        ResourceTemplate ()
                        {
                            Register (SystemMemory, 
                                0x00,               // Bit Width
                                0x00,               // Bit Offset
                                0x0000000000000000, // Address
                                ,)
                        }, 

                        "platform.SS1"
                    }, 

                    Package (0x0A)
                    {
                        0x2328, 
                        0x1388, 
                        One, 
                        0x20, 
                        Zero, 
                        Zero, 
                        0xC300, 
                        ResourceTemplate ()
                        {
                            Register (SystemMemory, 
                                0x00,               // Bit Width
                                0x00,               // Bit Offset
                                0x0000000000000000, // Address
                                ,)
                        }, 

                        ResourceTemplate ()
                        {
                            Register (SystemMemory, 
                                0x00,               // Bit Width
                                0x00,               // Bit Offset
                                0x0000000000000000, // Address
                                ,)
                        }, 

                        "platform.DRIPS"
                    }
                })
            }

            Device (CLU0)
            {
                Name (_HID, "ACPI0010" /* Processor Container Device */)  // _HID: Hardware ID
                Name (_UID, 0x10)  // _UID: Unique ID
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                {
                    If ((PEPI == Zero))
                    {
                        Return (Package (0x04)
                        {
                            Zero, 
                            0x01000000, 
                            One, 
                            Package (0x0A)
                            {
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.DIS"
                            }
                        })
                    }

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
                            0x02, 
                            0x50, 
                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            "CLU0.CL5"
                        }
                    })
                }

                Device (CPU0)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, Zero)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }

                Device (CPU1)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, One)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }

                Device (CPU2)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x02)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }

                Device (CPU3)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x03)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }

                Device (CPU4)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x04)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }

                Device (CPU5)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x05)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x0230, 
                                0xDE, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU0.C4"
                            }
                        })
                    }
                }
            }

            Device (CLU1)
            {
                Name (_HID, "ACPI0010" /* Processor Container Device */)  // _HID: Hardware ID
                Name (_UID, 0x11)  // _UID: Unique ID
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                {
                    If ((PEPI == Zero))
                    {
                        Return (Package (0x04)
                        {
                            Zero, 
                            0x01000000, 
                            One, 
                            Package (0x0A)
                            {
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU1.DIS"
                            }
                        })
                    }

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
                            0x02, 
                            0x50, 
                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            ResourceTemplate ()
                            {
                                Register (SystemMemory, 
                                    0x00,               // Bit Width
                                    0x00,               // Bit Offset
                                    0x0000000000000000, // Address
                                    ,)
                            }, 

                            "CLU1.CL5"
                        }
                    })
                }

                Device (CPU6)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x06)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x02AE, 
                                0x012E, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU1.C4"
                            }
                        })
                    }
                }

                Device (CPU7)
                {
                    Name (_HID, "ACPI0007" /* Processor Device */)  // _HID: Hardware ID
                    Name (_UID, 0x07)  // _UID: Unique ID
                    Method (_STA, 0, NotSerialized)  // _STA: Status
                    {
                        Return (0x0F)
                    }

                    Method (_LPI, 0, Serialized)  // _LPI: Low Power Idle States
                    {
                        If ((PEPI == Zero))
                        {
                            Return (Package (0x04)
                            {
                                Zero, 
                                Zero, 
                                One, 
                                Package (0x0A)
                                {
                                    One, 
                                    One, 
                                    One, 
                                    Zero, 
                                    Zero, 
                                    Zero, 
                                    ResourceTemplate ()
                                    {
                                        Register (FFixedHW, 
                                            0x20,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x00000000FFFFFFFF, // Address
                                            0x03,               // Access Size
                                            )
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    ResourceTemplate ()
                                    {
                                        Register (SystemMemory, 
                                            0x00,               // Bit Width
                                            0x00,               // Bit Offset
                                            0x0000000000000000, // Address
                                            ,)
                                    }, 

                                    "NCC.C1"
                                }
                            })
                        }

                        Return (Package (0x05)
                        {
                            Zero, 
                            Zero, 
                            0x02, 
                            Package (0x0A)
                            {
                                One, 
                                One, 
                                One, 
                                Zero, 
                                Zero, 
                                Zero, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x00000000FFFFFFFF, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "NCC.C1"
                            }, 

                            Package (0x0A)
                            {
                                0x02AE, 
                                0x012E, 
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                ResourceTemplate ()
                                {
                                    Register (FFixedHW, 
                                        0x20,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000004, // Address
                                        0x03,               // Access Size
                                        )
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                ResourceTemplate ()
                                {
                                    Register (SystemMemory, 
                                        0x00,               // Bit Width
                                        0x00,               // Bit Offset
                                        0x0000000000000000, // Address
                                        ,)
                                }, 

                                "CLU1.C4"
                            }
                        })
                    }
                }
            }
        }

        Method (TSDC, 1, NotSerialized)
        {
            If (((Arg0 & 0x00200000) == Zero))
            {
                Return (Zero)
            }

            Local0 = (Arg0 & 0x0FFF)
            If ((Local0 & 0x0800))
            {
                Local3 = (0x1000 - Local0)
                If ((Local3 >= 0x0AAC))
                {
                    Return (Zero)
                }

                Local1 = (0x0AAC - Local3)
            }
            Else
            {
                Local1 = (0x0AAC + Local0)
            }

            If (((Local1 < 0x091C) || (Local1 > 0x1024)))
            {
                Return (Zero)
            }

            Return (Local1)
        }

        Method (TSMX, 1, NotSerialized)
        {
            If (((Arg0 & 0x00010000) == Zero))
            {
                Return (Zero)
            }

            Local0 = (Arg0 & 0x0FFF)
            If ((Local0 & 0x0800))
            {
                Local3 = (0x1000 - Local0)
                If ((Local3 >= 0x0AAC))
                {
                    Return (Zero)
                }

                Local1 = (0x0AAC - Local3)
            }
            Else
            {
                Local1 = (0x0AAC + Local0)
            }

            If (((Local1 < 0x091C) || (Local1 > 0x1024)))
            {
                Return (Zero)
            }

            Return (Local1)
        }

        ThermalZone (TZC0)
        {
            OperationRegion (TS0R, SystemMemory, 0x0C2280A0, 0x34)
            Field (TS0R, DWordAcc, NoLock, Preserve)
            {
                T0S0,   32, 
                T0S1,   32, 
                T0S2,   32, 
                T0S3,   32, 
                T0S4,   32, 
                T0S5,   32, 
                T0S6,   32, 
                T0S7,   32, 
                T0S8,   32, 
                T0S9,   32, 
                T0SA,   32, 
                T0SB,   32, 
                T0SC,   32
            }

            OperationRegion (TM0R, SystemMemory, 0x0C2280E8, 0x04)
            Field (TM0R, DWordAcc, NoLock, Preserve)
            {
                T0MX,   32
            }

            OperationRegion (TM1R, SystemMemory, 0x0C2290E8, 0x04)
            Field (TM1R, DWordAcc, NoLock, Preserve)
            {
                T1MX,   32
            }

            Method (_TMP, 0, NotSerialized)  // _TMP: Temperature
            {
                Local0 = TSMX (T0MX)
                Local1 = TSMX (T1MX)
                If ((Local1 > Local0))
                {
                    Local0 = Local1
                }

                If ((Local0 == Zero))
                {
                    Local1 = TSDC (T0S1)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S2)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S3)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S4)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S5)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S6)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S7)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S8)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0S9)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0SA)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0SB)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T0SC)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    If ((Local0 == Zero))
                    {
                        Local0 = TSDC (T0S0)
                    }
                }

                If ((Local0 == Zero))
                {
                    Return (0x0C3C)
                }

                Return (Local0)
            }

            Method (_CRT, 0, NotSerialized)  // _CRT: Critical Temperature
            {
                Return (0x0EF8)
            }

            Method (_HOT, 0, NotSerialized)  // _HOT: Hot Temperature
            {
                Return (0x0EC6)
            }

            Method (_PSV, 0, NotSerialized)  // _PSV: Passive Temperature
            {
                Return (0x0DFE)
            }

            Name (_PSL, Package (0x08)  // _PSL: Passive List
            {
                ^SYSM.CLU0.CPU0, 
                ^SYSM.CLU0.CPU1, 
                ^SYSM.CLU0.CPU2, 
                ^SYSM.CLU0.CPU3, 
                ^SYSM.CLU0.CPU4, 
                ^SYSM.CLU0.CPU5, 
                ^SYSM.CLU1.CPU6, 
                ^SYSM.CLU1.CPU7
            })
            Method (_TC1, 0, NotSerialized)  // _TC1: Thermal Constant 1
            {
                Return (0x02)
            }

            Method (_TC2, 0, NotSerialized)  // _TC2: Thermal Constant 2
            {
                Return (0x05)
            }

            Method (_TSP, 0, NotSerialized)  // _TSP: Thermal Sampling Period
            {
                Return (0x1E)
            }

            Method (_TZP, 0, NotSerialized)  // _TZP: Thermal Zone Polling
            {
                Return (0x64)
            }
        }

        ThermalZone (TZC1)
        {
            OperationRegion (TS2R, SystemMemory, 0x0C22A0A0, 0x14)
            Field (TS2R, DWordAcc, NoLock, Preserve)
            {
                T2S0,   32, 
                T2S1,   32, 
                T2S2,   32, 
                T2S3,   32, 
                T2S4,   32
            }

            OperationRegion (TM2R, SystemMemory, 0x0C22A0E8, 0x04)
            Field (TM2R, DWordAcc, NoLock, Preserve)
            {
                T2MX,   32
            }

            OperationRegion (TM3R, SystemMemory, 0x0C22B0E8, 0x04)
            Field (TM3R, DWordAcc, NoLock, Preserve)
            {
                T3MX,   32
            }

            Method (_TMP, 0, NotSerialized)  // _TMP: Temperature
            {
                Local0 = TSMX (T2MX)
                Local1 = TSMX (T3MX)
                If ((Local1 > Local0))
                {
                    Local0 = Local1
                }

                If ((Local0 == Zero))
                {
                    Local1 = TSDC (T2S1)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T2S2)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T2S3)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    Local1 = TSDC (T2S4)
                    If ((Local1 > Local0))
                    {
                        Local0 = Local1
                    }

                    If ((Local0 == Zero))
                    {
                        Local0 = TSDC (T2S0)
                    }
                }

                If ((Local0 == Zero))
                {
                    Return (0x0C3C)
                }

                Return (Local0)
            }

            Method (_CRT, 0, NotSerialized)  // _CRT: Critical Temperature
            {
                Return (0x0EF8)
            }

            Method (_HOT, 0, NotSerialized)  // _HOT: Hot Temperature
            {
                Return (0x0EC6)
            }

            Method (_PSV, 0, NotSerialized)  // _PSV: Passive Temperature
            {
                Return (0x0E1C)
            }

            Name (_PSL, Package (0x08)  // _PSL: Passive List
            {
                ^SYSM.CLU0.CPU0, 
                ^SYSM.CLU0.CPU1, 
                ^SYSM.CLU0.CPU2, 
                ^SYSM.CLU0.CPU3, 
                ^SYSM.CLU0.CPU4, 
                ^SYSM.CLU0.CPU5, 
                ^SYSM.CLU1.CPU6, 
                ^SYSM.CLU1.CPU7
            })
            Method (_TC1, 0, NotSerialized)  // _TC1: Thermal Constant 1
            {
                Return (0x02)
            }

            Method (_TC2, 0, NotSerialized)  // _TC2: Thermal Constant 2
            {
                Return (0x05)
            }

            Method (_TSP, 0, NotSerialized)  // _TSP: Thermal Sampling Period
            {
                Return (0x1E)
            }

            Method (_TZP, 0, NotSerialized)  // _TZP: Thermal Zone Polling
            {
                Return (0x64)
            }
        }

        Device (LID0)
        {
            Name (_HID, EisaId ("PNP0C0D") /* Lid Device */)  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            OperationRegion (HL0R, SystemMemory, 0x0F141004, 0x04)
            Field (HL0R, DWordAcc, NoLock, Preserve)
            {
                H65I,   32
            }

            OperationRegion (HL1R, SystemMemory, 0x0F142004, 0x04)
            Field (HL1R, DWordAcc, NoLock, Preserve)
            {
                H66I,   32
            }

            Method (_LID, 0, NotSerialized)  // _LID: Lid Status
            {
                If ((((H65I & One) == Zero) || ((H66I & One
                    ) == Zero)))
                {
                    Return (Zero)
                }

                Return (One)
            }
        }

        Device (PEP0)
        {
            Name (_HID, "QCOM0F17")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CID, EisaId ("PNP0D80") /* Windows-compatible System Power Management Controller */)  // _CID: Compatible ID
            Name (PHAS, Zero)
            Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
            {
                If ((Arg0 == ToUUID ("8d5ca34c-ae83-4a2a-9dd1-a74ffead548b") /* Unknown UUID */))
                {
                    If ((Arg2 == Zero))
                    {
                        Return (Buffer (One)
                        {
                             0x03                                             // .
                        })
                    }

                    If ((Arg2 == One))
                    {
                        PEPI = One
                        Return (Zero)
                    }

                    Return (Zero)
                }

                If (((Arg0 != ToUUID ("11e00d56-ce64-47ce-837b-1f898f9aa461") /* Unknown UUID */) || (Arg1 != Zero)))
                {
                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
                }

                If ((Arg2 == Zero))
                {
                    Return (Buffer (0x02)
                    {
                         0xF9, 0x03                                       // ..
                    })
                }

                Local0 = PHAS /* \_SB_.PEP0.PHAS */
                If ((Arg2 == 0x03))
                {
                    If ((PHAS == Zero))
                    {
                        PHAS = One
                    }
                }
                ElseIf ((Arg2 == 0x04))
                {
                    PHAS = Zero
                }
                ElseIf ((Arg2 == 0x07))
                {
                    If ((PHAS == One))
                    {
                        PHAS = 0x03
                    }
                }
                ElseIf ((Arg2 == 0x08))
                {
                    PHAS &= 0x09
                }
                ElseIf ((Arg2 == 0x09))
                {
                    If ((PHAS != Zero))
                    {
                        PHAS = 0x09
                    }
                }
                ElseIf ((Arg2 == 0x05))
                {
                    If ((PHAS == 0x03))
                    {
                        PHAS = 0x07
                    }

                    Return (Zero)
                }
                ElseIf ((Arg2 == 0x06))
                {
                    PHAS &= 0x0B
                    Return (Zero)
                }
                Else
                {
                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
                }

                If ((PHAS != Local0))
                {
                    Notify (PEP0, (0x80 + Arg2))
                }

                Return (Zero)
            }
        }

        Device (UFS0)
        {
            Name (_HID, "QCOM24A5")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_S0W, Zero)  // _S0W: S0 Device Wake State
            Name (EMUL, Zero)
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x01D84000,         // Address Base
                    0x0001C000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000129,
                }
            })
            Method (_PS0, 0, NotSerialized)  // _PS0: Power State 0
            {
                Return (Zero)
            }

            Method (_PS3, 0, NotSerialized)  // _PS3: Power State 3
            {
                Return (Zero)
            }

            Device (DEV0)
            {
                Method (_ADR, 0, NotSerialized)  // _ADR: Address
                {
                    Return (0x08)
                }

                Method (_RMV, 0, NotSerialized)  // _RMV: Removal Status
                {
                    Return (Zero)
                }
            }
        }

        Device (URS0)
        {
            Name (_HID, "PNP0CA1")  // _HID: Hardware ID
            Name (_CID, "QCOMFFE1")  // _CID: Compatible ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_S0W, Zero)  // _S0W: S0 Device Wake State
            Name (_DSD, Package (0x02)  // _DSD: Device-Specific Data
            {
                ToUUID ("daffd814-6eba-4d8c-8a91-bc9bbf4aa301") /* Device Properties for _DSD */, 
                Package (0x01)
                {
                    Package (0x02)
                    {
                        "RoleSwitchMode", 
                        0x06
                    }
                }
            })
            OperationRegion (QSCR, SystemMemory, 0x0A6F8808, 0x2C)
            Field (QSCR, DWordAcc, NoLock, Preserve)
            {
                GCFG,   32, 
                Offset (0x08), 
                HSPC,   32, 
                Offset (0x28), 
                SSPC,   32
            }

            OperationRegion (D3CR, SystemMemory, 0x0A60C104, 0x0604)
            Field (D3CR, DWordAcc, NoLock, Preserve)
            {
                GSB1,   32, 
                Offset (0x08), 
                GRXT,   32, 
                GCTL,   32, 
                Offset (0x18), 
                GUC1,   32, 
                Offset (0xFC), 
                U2PC,   32, 
                Offset (0x1BC), 
                U3PP,   32, 
                Offset (0x508), 
                GUC3,   32, 
                Offset (0x5FC), 
                DCFG,   32, 
                DCTL,   32
            }

            OperationRegion (D3LU, SystemMemory, 0x0A60D010, 0x18)
            Field (D3LU, DWordAcc, NoLock, Preserve)
            {
                LU3L,   32, 
                Offset (0x14), 
                LLUC,   32
            }

            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x0A600000,         // Address Base
                    0x00100000,         // Address Length
                    )
            })
            Device (USB0)
            {
                Name (_ADR, Zero)  // _ADR: Address
                Name (_S0W, Zero)  // _S0W: S0 Device Wake State
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Method (_PS0, 0, NotSerialized)  // _PS0: Power State 0
                {
                    HSPC &= 0xEFEFFFFF
                    SSPC &= 0xFEFFFFFF
                    LLUC &= 0xFFFFFBFF
                    DCTL &= 0xFFFFE1FF
                    Return (Zero)
                }

                Method (_PS3, 0, NotSerialized)  // _PS3: Power State 3
                {
                    Return (Zero)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                    {
                        0x000000A5,
                    }
                })
                Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
                {
                    Switch (ToBuffer (Arg0))
                    {
                        Case (ToUUID ("ce2ee385-00e6-48cb-9f05-2edb927c4899") /* USB Controller */){                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If ((ToInteger (Arg1) == Zero))
                                    {
                                        Return (Buffer (One)
                                        {
                                             0x1F                                             // .
                                        })
                                    }

                                    Return (Buffer (One)
                                    {
                                         0x01                                             // .
                                    })
                                }
                                Case (One)
                                {
                                    If ((^^^PMGL.QMPL () == One))
                                    {
                                        GCFG &= 0xFFFFFEF6
                                    }
                                    Else
                                    {
                                        GCFG = ((GCFG & 0xFFFFFEFF) | 0x09)
                                    }

                                    HSPC &= 0xEFEFFFFF
                                    SSPC &= 0xFEFFFFFF
                                    GCTL = ((GCTL & 0xFFFFCFFF) | 0x1005)
                                    U2PC &= 0xFFFFFEBF
                                    U3PP = ((U3PP & 0xFFF9FFFF) | 0x0A000400)
                                    GUC1 = ((GUC1 & 0xFF1FFFFF) | 0x81600400)
                                    GUC3 |= 0x00010000
                                    GSB1 |= 0x1E00
                                    GRXT |= 0x04630000
                                    LU3L = ((LU3L & 0xFF00FF00) | 0x00060005)
                                    LLUC &= 0xFFFFFBFF
                                    DCTL &= 0xFFFFE1FF
                                    Return (Zero)
                                }
                                Case (0x02)
                                {
                                    Return (Zero)
                                }
                                Case (0x03)
                                {
                                    Return (Zero)
                                }
                                Case (0x04)
                                {
                                    Return (0x02)
                                }
                                Default
                                {
                                    Return (Buffer (One)
                                    {
                                         0x00                                             // .
                                    })
                                }

                            }
                        }
                        Default
                        {
                            Return (Buffer (One)
                            {
                                 0x00                                             // .
                            })
                        }

                    }
                }

                Device (RHUB)
                {
                    Name (_ADR, Zero)  // _ADR: Address
                    Device (PRT1)
                    {
                        Name (_ADR, One)  // _ADR: Address
                        Name (_UPC, Package (0x04)  // _UPC: USB Port Capabilities
                        {
                            One, 
                            0x09, 
                            Zero, 
                            Zero
                        })
                        Name (_PLD, Package (0x01)  // _PLD: Physical Location of Device
                        {
                            ToPLD (
                                PLD_Revision           = 0x2,
                                PLD_IgnoreColor        = 0x1,
                                PLD_Red                = 0x0,
                                PLD_Green              = 0x0,
                                PLD_Blue               = 0x0,
                                PLD_Width              = 0x0,
                                PLD_Height             = 0x0,
                                PLD_UserVisible        = 0x1,
                                PLD_Dock               = 0x0,
                                PLD_Lid                = 0x0,
                                PLD_Panel              = "BOTTOM",
                                PLD_VerticalPosition   = "CENTER",
                                PLD_HorizontalPosition = "CENTER",
                                PLD_Shape              = "OVAL",
                                PLD_GroupOrientation   = 0x0,
                                PLD_GroupToken         = 0x0,
                                PLD_GroupPosition      = 0x1,
                                PLD_Bay                = 0x0,
                                PLD_Ejectable          = 0x0,
                                PLD_EjectRequired      = 0x0,
                                PLD_CabinetNumber      = 0x0,
                                PLD_CardCageNumber     = 0x0,
                                PLD_Reference          = 0x0,
                                PLD_Rotation           = 0x0,
                                PLD_Order              = 0x0,
                                PLD_VerticalOffset     = 0x0,
                                PLD_HorizontalOffset   = 0x0)

                        })
                    }

                    Device (PRT2)
                    {
                        Name (_ADR, 0x02)  // _ADR: Address
                        Name (_UPC, Package (0x04)  // _UPC: USB Port Capabilities
                        {
                            One, 
                            0x09, 
                            Zero, 
                            Zero
                        })
                        Name (_PLD, Package (0x01)  // _PLD: Physical Location of Device
                        {
                            ToPLD (
                                PLD_Revision           = 0x2,
                                PLD_IgnoreColor        = 0x1,
                                PLD_Red                = 0x0,
                                PLD_Green              = 0x0,
                                PLD_Blue               = 0x0,
                                PLD_Width              = 0x0,
                                PLD_Height             = 0x0,
                                PLD_UserVisible        = 0x1,
                                PLD_Dock               = 0x0,
                                PLD_Lid                = 0x0,
                                PLD_Panel              = "BOTTOM",
                                PLD_VerticalPosition   = "CENTER",
                                PLD_HorizontalPosition = "CENTER",
                                PLD_Shape              = "OVAL",
                                PLD_GroupOrientation   = 0x0,
                                PLD_GroupToken         = 0x0,
                                PLD_GroupPosition      = 0x1,
                                PLD_Bay                = 0x0,
                                PLD_Ejectable          = 0x0,
                                PLD_EjectRequired      = 0x0,
                                PLD_CabinetNumber      = 0x0,
                                PLD_CardCageNumber     = 0x0,
                                PLD_Reference          = 0x0,
                                PLD_Rotation           = 0x0,
                                PLD_Order              = 0x0,
                                PLD_VerticalOffset     = 0x0,
                                PLD_HorizontalOffset   = 0x0)

                        })
                        Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
                        {
                            Switch (ToBuffer (Arg0))
                            {
                                Case (ToUUID ("ce2ee385-00e6-48cb-9f05-2edb927c4899") /* USB Controller */){                                    Switch (ToInteger (Arg2))
                                    {
                                        Case (Zero)
                                        {
                                            If ((ToInteger (Arg1) == Zero))
                                            {
                                                Return (Buffer (One)
                                                {
                                                     0x21                                             // !
                                                })
                                            }

                                            Return (Buffer (One)
                                            {
                                                 0x01                                             // .
                                            })
                                        }
                                        Case (0x05)
                                        {
                                            Return (One)
                                        }
                                        Default
                                        {
                                            Return (Buffer (One)
                                            {
                                                 0x00                                             // .
                                            })
                                        }

                                    }
                                }
                                Default
                                {
                                    Return (Buffer (One)
                                    {
                                         0x00                                             // .
                                    })
                                }

                            }
                        }
                    }
                }
            }

            Device (UFN0)
            {
                Name (_ADR, One)  // _ADR: Address
                Name (_S0W, Zero)  // _S0W: S0 Device Wake State
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Method (_PS0, 0, NotSerialized)  // _PS0: Power State 0
                {
                    If ((^^^PMGL.QMPL () == One))
                    {
                        GCFG &= 0xFFFFFEF6
                    }
                    Else
                    {
                        GCFG = ((GCFG & 0xFFFFFEFF) | 0x09)
                    }

                    HSPC = ((HSPC & 0xFF7FFFFF) | 0x10100000)
                    SSPC |= 0x01000000
                    GCTL = ((GCTL & 0xFFFFCFFF) | 0x2005)
                    U2PC &= 0xFFFFFEBF
                    U3PP = ((U3PP & 0xFFF9FFFF) | 0x02000000)
                    DCFG = ((DCFG & 0xFFFFFFF8) | 0x05)
                    LLUC &= 0xFFFFFBFF
                    DCTL &= 0xFFFFE1FF
                    Return (Zero)
                }

                Method (_PS3, 0, NotSerialized)  // _PS3: Power State 3
                {
                    HSPC &= 0xEFEFFFFF
                    SSPC &= 0xFEFFFFFF
                    Return (Zero)
                }

                Name (_UPC, Package (0x04)  // _UPC: USB Port Capabilities
                {
                    One, 
                    0x09, 
                    Zero, 
                    Zero
                })
                Name (_PLD, Package (0x01)  // _PLD: Physical Location of Device
                {
                    ToPLD (
                        PLD_Revision           = 0x2,
                        PLD_IgnoreColor        = 0x1,
                        PLD_Red                = 0x0,
                        PLD_Green              = 0x0,
                        PLD_Blue               = 0x0,
                        PLD_Width              = 0x0,
                        PLD_Height             = 0x0,
                        PLD_UserVisible        = 0x1,
                        PLD_Dock               = 0x0,
                        PLD_Lid                = 0x0,
                        PLD_Panel              = "BOTTOM",
                        PLD_VerticalPosition   = "CENTER",
                        PLD_HorizontalPosition = "CENTER",
                        PLD_Shape              = "OVAL",
                        PLD_GroupOrientation   = 0x0,
                        PLD_GroupToken         = 0x0,
                        PLD_GroupPosition      = 0x1,
                        PLD_Bay                = 0x0,
                        PLD_Ejectable          = 0x0,
                        PLD_EjectRequired      = 0x0,
                        PLD_CabinetNumber      = 0x0,
                        PLD_CardCageNumber     = 0x0,
                        PLD_Reference          = 0x0,
                        PLD_Rotation           = 0x0,
                        PLD_Order              = 0x0,
                        PLD_VerticalOffset     = 0x0,
                        PLD_HorizontalOffset   = 0x0)

                })
                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                    {
                        0x000000A5,
                    }
                })
                Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
                {
                    Switch (ToBuffer (Arg0))
                    {
                        Case (ToUUID ("fe56cfeb-49d5-4378-a8a2-2978dbe54ad2") /* Unknown UUID */){                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If ((ToInteger (Arg1) == Zero))
                                    {
                                        Return (Buffer (One)
                                        {
                                             0x03                                             // .
                                        })
                                    }

                                    Return (Buffer (One)
                                    {
                                         0x01                                             // .
                                    })
                                }
                                Case (One)
                                {
                                    Return (0x20)
                                }
                                Default
                                {
                                    Return (Buffer (One)
                                    {
                                         0x00                                             // .
                                    })
                                }

                            }
                        }
                        Case (ToUUID ("18de299f-9476-4fc9-b43b-8aeb713ed751") /* Unknown UUID */){                            Switch (ToInteger (Arg2))
                            {
                                Case (Zero)
                                {
                                    If ((ToInteger (Arg1) == Zero))
                                    {
                                        Return (Buffer (One)
                                        {
                                             0x03                                             // .
                                        })
                                    }

                                    Return (Buffer (One)
                                    {
                                         0x01                                             // .
                                    })
                                }
                                Case (One)
                                {
                                    Return (0x39)
                                }
                                Default
                                {
                                    Return (Buffer (One)
                                    {
                                         0x00                                             // .
                                    })
                                }

                            }
                        }
                        Default
                        {
                            Return (Buffer (One)
                            {
                                 0x00                                             // .
                            })
                        }

                    }
                }
            }
        }

        Device (UAR0)
        {
            Name (_HID, "QCOM0F16")  // _HID: Hardware ID
            Name (_UID, One)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00A9C000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000263,
                }
            })
        }

        Device (SCM0)
        {
            Name (_HID, "QCOM1001")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (MPSS)
        {
            Name (_HID, "QCOM0F5D")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (IPCC)
        {
            Name (_HID, "QCOM1046")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00406000,         // Address Base
                    0x00001000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    0x00000105,
                }
            })
            Method (_DSM, 2, NotSerialized)  // _DSM: Device-Specific Method
            {
                If ((ToInteger (Arg0) == Zero))
                {
                    Return (0x00020000)
                }

                If ((ToInteger (Arg0) == One))
                {
                    Return (One)
                }

                If ((ToInteger (Arg0) == 0x02))
                {
                    Return (0x08)
                }

                If ((ToInteger (Arg0) == 0x03))
                {
                    Return (Package (0x0F)
                    {
                        Zero, 
                        0x20, 
                        0x08, 
                        Zero, 
                        0x08, 
                        Zero, 
                        0x02, 
                        0x03, 
                        0x06, 
                        0x2E, 
                        0x37, 
                        0x38, 
                        Zero, 
                        Zero, 
                        Zero
                    })
                }

                Return (Zero)
            }
        }

        Device (RPEN)
        {
            Name (_HID, "QCOM1000")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (GLNK)
        {
            Name (_DEP, Package (0x03)  // _DEP: Dependencies
            {
                IPCC, 
                RPEN, 
                PEP0
            })
            Name (_HID, "QCOM0F84")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (ABD)
        {
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Name (_HID, "QCOM1045")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            OperationRegion (ROP1, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)  // _REG: Region Availability
            {
                If ((Arg0 == 0x09))
                {
                    AVBL = Arg1
                }
            }
        }

        Device (I2C5)
        {
            Name (_HID, "QCOM0F10")  // _HID: Hardware ID
            Name (_UID, 0x05)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_STR, Unicode ("QUP_1_SE_5"))  // _STR: Description String
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                PEP0, 
                GPI1
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (GPST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00A94000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000186,
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x64, 
                    0x07, 
                    0x1A, 
                    0x0A, 
                    0x0B
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x0190, 
                    0x02, 
                    0x18, 
                    0x05, 
                    0x0C
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x03E8, 
                    One, 
                    0x12, 
                    0x03, 
                    0x09
                }, 

                Package (0x07)
                {
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero
                }
            })
            OperationRegion (ROP0, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)  // _REG: Region Availability
            {
                If ((Arg0 == 0x09))
                {
                    AVBL = Arg1
                }
            }

            Device (RDRV)
            {
                Name (_HID, "ONNN0904")  // _HID: Hardware ID
                Name (_UID, Zero)  // _UID: Unique ID
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (Zero)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    I2cSerialBusV2 (0x001C, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C5",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                })
            }
        }

        Device (PMGL)
        {
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                GLNK, 
                ABD
            })
            Name (_HID, "QCOM0F8E")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (LKUP, Zero)
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Method (GEPT, 0, NotSerialized)
            {
                Return (0x03)
            }

            Field (^ABD.ROP1, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x0003, ControllerInitiated, 0x00000000,
                        AddressingMode7Bit, "\\_SB.ABD",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                ), 
                AccessAs (BufferAcc, AttribRawBytes (0x30)), 
                UCSI,   384
            }

            Field (^ABD.ROP1, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x0004, ControllerInitiated, 0x00000000,
                        AddressingMode7Bit, "\\_SB.ABD",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                ), 
                AccessAs (BufferAcc, AttribRawBytes (0x40)), 
                GOEM,   512
            }

            Name (LORI, Zero)
            Name (LDPA, Zero)
            Name (LDPM, Zero)
            Name (UPNC, Zero)
            Name (LPBF, Buffer (0x10)
            {
                 0x00                                             // .
            })
            Method (UPDG, 0, Serialized)
            {
                Local0 = Package (0x05)
                    {
                        Zero, 
                        Zero, 
                        Zero, 
                        Zero, 
                        Buffer (0x10)
                        {
                             0x00                                             // .
                        }
                    }
                Local0 [Zero] = UPNC /* \_SB_.PMGL.UPNC */
                Local0 [One] = LORI /* \_SB_.PMGL.LORI */
                Local0 [0x02] = LDPA /* \_SB_.PMGL.LDPA */
                Local0 [0x03] = LDPM /* \_SB_.PMGL.LDPM */
                Local0 [0x04] = LPBF /* \_SB_.PMGL.LPBF */
                Return (Local0)
            }

            OperationRegion (GP61, SystemMemory, 0x0F13D004, 0x04)
            Field (GP61, DWordAcc, NoLock, Preserve)
            {
                G61O,   32
            }

            OperationRegion (QMP0, SystemMemory, 0x088E8000, 0x20)
            Field (QMP0, DWordAcc, NoLock, Preserve)
            {
                QMOD,   32, 
                QRST,   32, 
                QPWD,   32, 
                Offset (0x10), 
                QTCC,   32, 
                Offset (0x1C), 
                QOVR,   32
            }

            OperationRegion (U3CB, SystemMemory, 0x00139018, 0x54)
            Field (U3CB, DWordAcc, NoLock, Preserve)
            {
                UMST,   32, 
                Offset (0x50), 
                UCAX,   32
            }

            OperationRegion (QMP1, SystemMemory, 0x088E9E00, 0x48)
            Field (QMP1, DWordAcc, NoLock, Preserve)
            {
                PSRS,   32, 
                Offset (0x14), 
                PSTS,   32, 
                Offset (0x44), 
                QSTR,   32
            }

            Method (QMPL, 0, NotSerialized)
            {
                If (((UMST & 0x80000000) == Zero))
                {
                    If (((UCAX & 0x80000000) == Zero))
                    {
                        If (((PSTS & 0x40) == Zero))
                        {
                            Return (One)
                        }
                    }
                }

                Return (Zero)
            }

            Field (^I2C5.ROP0, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x001C, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C5",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                ), 
                AccessAs (BufferAcc, AttribRawBytes (0x02)), 
                NB7G,   16
            }

            Method (NB7T, 2, Serialized)
            {
                If (((Arg0 == 0x02) || ((Arg0 == One) && (Arg1 == One))))
                {
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x01, 0x0A                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x02, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x18, 0x00                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x19, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x03, 0x0E                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x04, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1A, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1B, 0x03                           // ....
                        }
                }
                Else
                {
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x01, 0x08                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x02, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x18, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x19, 0x01                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x03, 0x08                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x04, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1A, 0x01                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1B, 0x03                           // ....
                        }
                }

                If (((Arg0 == 0x02) || ((Arg0 == One) && (Arg1 == Zero))))
                {
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x05, 0x0E                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x06, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1C, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1D, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x07, 0x0A                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x08, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1E, 0x00                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1F, 0x03                           // ....
                        }
                }
                Else
                {
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x05, 0x08                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x06, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1C, 0x01                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1D, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x07, 0x08                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x08, 0x06                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1E, 0x03                           // ....
                        }
                    NB7G = Buffer (0x04)
                        {
                             0x00, 0x02, 0x1F, 0x01                           // ....
                        }
                }
            }

            Name (UBUF, Buffer (0x32){})
            CreateField (UBUF, Zero, 0x08, BSTA)
            CreateField (UBUF, 0x08, 0x08, BSIZ)
            CreateField (UBUF, 0x10, 0x10, BVER)
            CreateField (UBUF, 0x30, 0x20, BCCI)
            CreateField (UBUF, 0x50, 0x40, BCTL)
            CreateField (UBUF, 0x90, 0x80, BMGI)
            CreateField (UBUF, 0x0110, 0x80, BMGO)
            Method (USBN, 1, Serialized)
            {
                If ((^^ABD.AVBL == One))
                {
                    UBUF = UCSI /* \_SB_.PMGL.UCSI */
                    ^^UCSI.VERS = BVER /* \_SB_.PMGL.BVER */
                    ^^UCSI.MSGI = BMGI /* \_SB_.PMGL.BMGI */
                    ^^UCSI.CCI = BCCI /* \_SB_.PMGL.BCCI */
                }

                Notify (^^UCSI, Arg0)
                Return (Zero)
            }

            Name (PBUF, Buffer (0x10){})
            CreateByteField (PBUF, Zero, BPID)
            CreateField (PBUF, 0x08, 0x02, BORI)
            CreateField (PBUF, 0x0D, 0x03, PVER)
            CreateField (PBUF, 0x10, 0x04, BMUX)
            CreateField (PBUF, 0x15, 0x03, PRST)
            CreateWordField (PBUF, 0x04, BVID)
            CreateWordField (PBUF, 0x06, BSID)
            CreateByteField (PBUF, 0x08, BSSD)
            Method (UPAN, 1, Serialized)
            {
                PBUF = Arg0
                UPNC++
                If ((ObjectType (Arg0) == 0x03))
                {
                    If ((SizeOf (Arg0) >= 0x10))
                    {
                        LPBF = Arg0
                    }
                }

                If ((BPID == Zero))
                {
                    Local0 = (ToInteger (BORI) & 0x03)
                    Local2 = (BSSD & 0x3F)
                    Local6 = (ToInteger (BMUX) & 0x0F)
                    Local3 = Zero
                    Local4 = Zero
                    If (((BSID == 0xFF01) && ((Local6 >= 0x02) || (
                        Local2 != Zero))))
                    {
                        Local3 = One
                        If (((((Local2 == One) || (Local2 == 0x03)) || (Local2 == 
                            0x05)) || ((Local2 == Zero) && (Local6 == 0x02))))
                        {
                            Local4 = One
                        }
                    }

                    If ((Local0 == 0x02))
                    {
                        G61O = 0x02
                        If (((UMST & 0x80000000) == Zero))
                        {
                            If (((UCAX & 0x80000000) == Zero))
                            {
                                QPWD = One
                                QTCC = 0x03
                            }
                        }

                        LORI = 0x02
                        If ((Local3 == One))
                        {
                            ^^I2CS.WCDP (0x02)
                        }
                        Else
                        {
                            ^^I2CS.WCDP (Zero)
                        }

                        If ((^^I2C5.AVBL == One))
                        {
                            If ((Local3 == One))
                            {
                                If ((Local4 == One))
                                {
                                    NB7T (0x02, One)
                                    Local1 = Buffer (0x04)
                                        {
                                             0x00, 0x02, 0x00, 0xF5                           // ....
                                        }
                                }
                                Else
                                {
                                    NB7T (One, One)
                                    Local1 = Buffer (0x04)
                                        {
                                             0x00, 0x02, 0x00, 0xF3                           // ....
                                        }
                                }

                                NB7G = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x09, 0x01                           // ....
                                    }
                            }
                            Else
                            {
                                NB7T (Zero, One)
                                NB7G = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x09, 0x02                           // ....
                                    }
                                Local1 = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x00, 0xCB                           // ....
                                    }
                            }

                            NB7G = Local1
                        }

                        If ((DPST () == 0x0F))
                        {
                            If (((Local3 == One) && ((BSSD & 0x40) != Zero)))
                            {
                                If ((Local4 == One))
                                {
                                    Local5 = 0x94
                                }
                                Else
                                {
                                    Local5 = 0x96
                                }

                                If ((((LDPA == Zero) || ((BSSD & 0x80) != 
                                    Zero)) || (LDPM != Local5)))
                                {
                                    LDPA = One
                                    LDPM = Local5
                                    If ((Local4 == One))
                                    {
                                        Notify (GPU0, 0x94) // Device-Specific
                                    }
                                    Else
                                    {
                                        Notify (GPU0, 0x96) // Device-Specific
                                    }
                                }
                            }
                            ElseIf ((LDPA == One))
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (GPU0, 0x91) // Device-Specific
                            }
                        }
                    }
                    ElseIf ((Local0 == One))
                    {
                        G61O = Zero
                        If (((UMST & 0x80000000) == Zero))
                        {
                            If (((UCAX & 0x80000000) == Zero))
                            {
                                QPWD = One
                                QTCC = 0x02
                            }
                        }

                        LORI = One
                        If ((Local3 == One))
                        {
                            ^^I2CS.WCDP (One)
                        }
                        Else
                        {
                            ^^I2CS.WCDP (Zero)
                        }

                        If ((^^I2C5.AVBL == One))
                        {
                            If ((Local3 == One))
                            {
                                If ((Local4 == One))
                                {
                                    NB7T (0x02, Zero)
                                    Local1 = Buffer (0x04)
                                        {
                                             0x00, 0x02, 0x00, 0xF5                           // ....
                                        }
                                }
                                Else
                                {
                                    NB7T (One, Zero)
                                    Local1 = Buffer (0x04)
                                        {
                                             0x00, 0x02, 0x00, 0xF1                           // ....
                                        }
                                }

                                NB7G = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x09, 0x00                           // ....
                                    }
                            }
                            Else
                            {
                                NB7T (Zero, Zero)
                                NB7G = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x09, 0x02                           // ....
                                    }
                                Local1 = Buffer (0x04)
                                    {
                                         0x00, 0x02, 0x00, 0x3B                           // ...;
                                    }
                            }

                            NB7G = Local1
                        }

                        If ((DPST () == 0x0F))
                        {
                            If (((Local3 == One) && ((BSSD & 0x40) != Zero)))
                            {
                                If ((Local4 == One))
                                {
                                    Local5 = 0x90
                                }
                                Else
                                {
                                    Local5 = 0x95
                                }

                                If ((((LDPA == Zero) || ((BSSD & 0x80) != 
                                    Zero)) || (LDPM != Local5)))
                                {
                                    LDPA = One
                                    LDPM = Local5
                                    If ((Local4 == One))
                                    {
                                        Notify (GPU0, 0x90) // Device-Specific
                                    }
                                    Else
                                    {
                                        Notify (GPU0, 0x95) // Device-Specific
                                    }
                                }
                            }
                            ElseIf ((LDPA == One))
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (GPU0, 0x91) // Device-Specific
                            }
                        }
                    }
                    Else
                    {
                        LORI = Zero
                        ^^I2CS.WCDP (Zero)
                        If ((^^I2C5.AVBL == One))
                        {
                            NB7G = Buffer (0x04)
                                {
                                     0x00, 0x02, 0x09, 0x02                           // ....
                                }
                            NB7G = Buffer (0x04)
                                {
                                     0x00, 0x02, 0x00, 0x00                           // ....
                                }
                        }

                        If ((DPST () == 0x0F))
                        {
                            If ((LDPA == One))
                            {
                                LDPA = Zero
                                LDPM = Zero
                                Notify (GPU0, 0x91) // Device-Specific
                            }
                        }
                    }
                }

                Notify (PMGL, 0xF0) // Hardware-Specific
                Return (Zero)
            }

            Method (LKST, 1, NotSerialized)
            {
                If (((Arg0 > Zero) && (LKUP == Zero)))
                {
                    ^^UCSI.CCI = Zero
                    ^^UCSI.MSGI = Buffer (0x10){}
                }

                LKUP = Arg0
                Notify (^^UCSI, One) // Device Check
                Return (Zero)
            }

            Method (OEMN, 1, NotSerialized)
            {
                Return (Zero)
            }
        }

        Device (CHRG)
        {
            Name (_HID, "NUBI0507")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PMGL
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (UCSI)
        {
            Name (_HID, "USBC000")  // _HID: Hardware ID
            Name (_CID, EisaId ("PNP0CA0"))  // _CID: Compatible ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DDN, "USB Type-C")  // _DDN: DOS Device Name
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                ABD, 
                PMGL
            })
            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x819FC000,         // Address Base
                    0x00000030,         // Address Length
                    )
            })
            OperationRegion (USBC, SystemMemory, 0x819FC000, 0x30)
            Field (USBC, ByteAcc, NoLock, Preserve)
            {
                VERS,   16, 
                RESV,   16, 
                CCI,    32, 
                CTRL,   64, 
                MSGI,   128, 
                MSGO,   128
            }

            Method (_INI, 0, NotSerialized)  // _INI: Initialize
            {
                VERS = 0x0110
            }

            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((^^PMGL.LKUP > Zero))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }

            Name (BUFF, Buffer (0x32){})
            CreateField (BUFF, Zero, 0x08, BSTA)
            CreateField (BUFF, 0x08, 0x08, BSIZ)
            CreateField (BUFF, 0x10, 0x10, BVER)
            CreateField (BUFF, 0x30, 0x20, BCCI)
            CreateField (BUFF, 0x50, 0x40, BCTL)
            CreateField (BUFF, 0x90, 0x80, BMGI)
            CreateField (BUFF, 0x0110, 0x80, BMGO)
            Method (OPMW, 0, Serialized)
            {
                If ((^^ABD.AVBL == One))
                {
                    BSTA = Zero
                    BSIZ = 0x30
                    BCTL = CTRL /* \_SB_.UCSI.CTRL */
                    BMGO = MSGO /* \_SB_.UCSI.MSGO */
                    ^^PMGL.UCSI = BUFF /* \_SB_.UCSI.BUFF */
                }

                Return (Zero)
            }

            Method (OPMR, 0, Serialized)
            {
                If ((^^ABD.AVBL == One))
                {
                    BUFF = ^^PMGL.UCSI /* \_SB_.PMGL.UCSI */
                    VERS = BVER /* \_SB_.UCSI.BVER */
                    MSGI = BMGI /* \_SB_.UCSI.BMGI */
                    CCI = BCCI /* \_SB_.UCSI.BCCI */
                }

                Return (Zero)
            }

            Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
            {
                If ((Arg0 == ToUUID ("6f8398c2-7ca4-11e4-ad36-631042b5008f") /* Unknown UUID */))
                {
                    Switch (ToInteger (Arg2))
                    {
                        Case (Zero)
                        {
                            Return (Buffer (One)
                            {
                                 0x1F                                             // .
                            })
                        }
                        Case (One)
                        {
                            Return (OPMW ())
                        }
                        Case (0x02)
                        {
                            Return (OPMR ())
                        }
                        Case (0x03)
                        {
                            Return (Zero)
                        }
                        Case (0x04)
                        {
                            Return (One)
                        }
                        Default
                        {
                            Return (Buffer (One)
                            {
                                 0x00                                             // .
                            })
                        }

                    }
                }

                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }

            Device (UCN0)
            {
                Name (_ADR, Zero)  // _ADR: Address
                Name (_UPC, Package (0x04)  // _UPC: USB Port Capabilities
                {
                    One, 
                    0x09, 
                    Zero, 
                    Zero
                })
                Name (_PLD, Package (0x01)  // _PLD: Physical Location of Device
                {
                    ToPLD (
                        PLD_Revision           = 0x2,
                        PLD_IgnoreColor        = 0x1,
                        PLD_Red                = 0x0,
                        PLD_Green              = 0x0,
                        PLD_Blue               = 0x0,
                        PLD_Width              = 0x0,
                        PLD_Height             = 0x0,
                        PLD_UserVisible        = 0x1,
                        PLD_Dock               = 0x0,
                        PLD_Lid                = 0x0,
                        PLD_Panel              = "BOTTOM",
                        PLD_VerticalPosition   = "CENTER",
                        PLD_HorizontalPosition = "CENTER",
                        PLD_Shape              = "OVAL",
                        PLD_GroupOrientation   = 0x0,
                        PLD_GroupToken         = 0x0,
                        PLD_GroupPosition      = 0x1,
                        PLD_Bay                = 0x0,
                        PLD_Ejectable          = 0x0,
                        PLD_EjectRequired      = 0x0,
                        PLD_CabinetNumber      = 0x0,
                        PLD_CardCageNumber     = 0x0,
                        PLD_Reference          = 0x0,
                        PLD_Rotation           = 0x0,
                        PLD_Order              = 0x0,
                        PLD_VerticalOffset     = 0x0,
                        PLD_HorizontalOffset   = 0x0)

                })
            }
        }

        Device (BATT)
        {
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PMGL
            })
            Name (_HID, "QCOM0F2A")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (BTNS)
        {
            Name (_HID, "ACPI0011" /* Generic Buttons Device */)  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }

            Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
            {
                If ((Arg0 == ToUUID ("fa6bd625-9ce8-470d-a2c7-b3ca36c4282e") /* Generic Buttons Device */))
                {
                    If ((Arg2 == Zero))
                    {
                        Return (Buffer (One)
                        {
                             0x03                                             // .
                        })
                    }

                    If ((Arg2 == One))
                    {
                        Return (Package (0x04)
                        {
                            Package (0x05)
                            {
                                Zero, 
                                One, 
                                Zero, 
                                One, 
                                0x0D
                            }, 

                            Package (0x05)
                            {
                                One, 
                                Zero, 
                                Zero, 
                                One, 
                                0xCA
                            }, 

                            Package (0x05)
                            {
                                One, 
                                Zero, 
                                One, 
                                One, 
                                0xCD
                            }, 

                            Package (0x05)
                            {
                                One, 
                                Zero, 
                                0x02, 
                                One, 
                                0xCC
                            }
                        })
                    }
                }

                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }
        }

        Device (GIO0)
        {
            Name (_HID, "QCOM0F0C")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x0F100000,         // Address Base
                    0x00102000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    0x000000F0,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    0x000000F0,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    0x000000F0,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Shared, ,, )
                {
                    0x000000F0,
                }
            })
            Name (GPIV, Zero)
            Name (GPIC, 0xD2)
            Name (GPIW, 0x1000)
            Name (GPIB, Package (0x26)
            {
                Zero, 
                0x04, 
                0x08, 
                0x0C, 
                0x03, 
                Zero, 
                0x3C, 
                0x02, 
                0x01C0, 
                0x06, 
                0x0200, 
                0x09, 
                0x0400, 
                0x0A, 
                0x0800, 
                0x0B, 
                0x1000, 
                0x0C, 
                0x2000, 
                0x0D, 
                One, 
                Zero, 
                0x02, 
                One, 
                One, 
                Zero, 
                0x02, 
                One, 
                0x0C, 
                0x02, 
                0x10, 
                0x04, 
                0x0700, 
                0x08, 
                0x80, 
                0x07, 
                One, 
                Zero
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
                Package (0x03)
                {
                    0xFF, 
                    0xFFFF, 
                    Zero
                }
            })
            Method (_DSM, 4, NotSerialized)  // _DSM: Device-Specific Method
            {
                If ((Arg0 == ToUUID ("4f248f40-d5e2-499f-834c-27758ea1cd3f") /* GPIO Controller */))
                {
                    If ((ToInteger (Arg2) == Zero))
                    {
                        Return (Buffer (One)
                        {
                             0x01                                             // .
                        })
                    }

                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
                }
                ElseIf ((Arg0 == ToUUID ("98b9b2a4-1663-4a5f-82f2-c6c99a394726") /* Unknown UUID */))
                {
                    Local0 = ToInteger (Arg2)
                    If ((Local0 == Zero))
                    {
                        If ((ToInteger (Arg1) == Zero))
                        {
                            Return (Buffer (One)
                            {
                                 0x1F                                             // .
                            })
                        }

                        Return (Buffer (One)
                        {
                             0x00                                             // .
                        })
                    }
                    ElseIf ((Local0 == One))
                    {
                        Return (GPIV) /* \_SB_.GIO0.GPIV */
                    }
                    ElseIf ((Local0 == 0x02))
                    {
                        Return (GPIC) /* \_SB_.GIO0.GPIC */
                    }
                    ElseIf ((Local0 == 0x03))
                    {
                        Return (GPIW) /* \_SB_.GIO0.GPIW */
                    }
                    ElseIf ((Local0 == 0x04))
                    {
                        Return (GPIB) /* \_SB_.GIO0.GPIB */
                    }

                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
                }
                ElseIf ((Arg0 == ToUUID ("921b0fd4-567c-43a0-bb14-2648f7b2a18c") /* Unknown UUID */))
                {
                    Local0 = ToInteger (Arg2)
                    If ((Local0 == Zero))
                    {
                        If ((ToInteger (Arg1) == Zero))
                        {
                            Return (Buffer (0x02)
                            {
                                 0xFF, 0x0F                                       // ..
                            })
                        }

                        Return (Buffer (One)
                        {
                             0x00                                             // .
                        })
                    }
                    ElseIf ((Local0 == One))
                    {
                        Return (PDCV) /* \_SB_.GIO0.PDCV */
                    }
                    ElseIf ((Local0 == 0x02))
                    {
                        Return (CIPR) /* \_SB_.GIO0.CIPR */
                    }
                    ElseIf ((Local0 == 0x03))
                    {
                        Return (PDCE) /* \_SB_.GIO0.PDCE */
                    }
                    ElseIf ((Local0 == 0x04))
                    {
                        Return (PDCC) /* \_SB_.GIO0.PDCC */
                    }
                    ElseIf ((Local0 == 0x05))
                    {
                        Return (PDCM) /* \_SB_.GIO0.PDCM */
                    }
                    ElseIf ((Local0 == 0x06))
                    {
                        Return (GICB) /* \_SB_.GIO0.GICB */
                    }
                    ElseIf ((Local0 == 0x07))
                    {
                        Return (GICS) /* \_SB_.GIO0.GICS */
                    }
                    ElseIf ((Local0 == 0x08))
                    {
                        Return (GIC0) /* \_SB_.GIO0.GIC0 */
                    }
                    ElseIf ((Local0 == 0x09))
                    {
                        Return (GIC1) /* \_SB_.GIO0.GIC1 */
                    }
                    ElseIf ((Local0 == 0x0A))
                    {
                        Return (GIC2) /* \_SB_.GIO0.GIC2 */
                    }
                    ElseIf ((Local0 == 0x0B))
                    {
                        Return (GIC3) /* \_SB_.GIO0.GIC3 */
                    }

                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
                }

                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }
        }

        Device (SPI4)
        {
            Name (_HID, "QCOM0F0E")  // _HID: Hardware ID
            Name (_UID, 0x04)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (TP00)
        {
            Name (_HID, "SYNA8874")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                GIO0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00A90000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000185,
                }
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x00A2
                    }
            })
        }

        Device (THRM)
        {
            Name (_HID, "NUBI0501")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x0C228000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0C402000,         // Address Base
                    0x00001000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0C42D000,         // Address Base
                    0x00002000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0C440000,         // Address Base
                    0x00008000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0C500000,         // Address Base
                    0x00400000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0C4C0000,         // Address Base
                    0x00010000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, ExclusiveAndWake, ,, )
                {
                    0x0000030A,
                }
            })
        }

        Device (BTN0)
        {
            Name (_HID, "NUBI0504")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                GIO0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullUp, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x0041
                    }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullUp, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x0042
                    }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullNone, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x00C6
                    }
                GpioInt (Edge, ActiveBoth, ExclusiveAndWake, PullNone, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x00C7
                    }
            })
        }

        Device (I2CS)
        {
            Name (_HID, "QCOM0F10")  // _HID: Hardware ID
            Name (_UID, 0x0C)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_STR, Unicode ("QUP_1_SE_3"))  // _STR: Description String
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                PEP0, 
                GPI1
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (GPST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00A8C000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000184,
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x64, 
                    0x07, 
                    0x1A, 
                    0x0A, 
                    0x0B
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x0190, 
                    0x02, 
                    0x18, 
                    0x05, 
                    0x0C
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x03E8, 
                    One, 
                    0x12, 
                    0x03, 
                    0x09
                }, 

                Package (0x07)
                {
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero
                }
            })
            OperationRegion (ROP0, GenericSerialBus, Zero, 0x0100)
            Name (AVBL, Zero)
            Method (_REG, 2, NotSerialized)  // _REG: Region Availability
            {
                If ((Arg0 == 0x09))
                {
                    AVBL = Arg1
                }
            }

            Field (ROP0, BufferAcc, NoLock, Preserve)
            {
                Connection (
                    I2cSerialBusV2 (0x000E, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2CS",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                ), 
                AccessAs (BufferAcc, AttribRawBytes (0x02)), 
                WCDG,   16
            }

            Method (WCDP, 1, Serialized)
            {
                If ((AVBL == One))
                {
                    If ((Arg0 == Zero))
                    {
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x00, 0x04                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x04, 0x14                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x03, 0x98                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x00, 0x00                           // ....
                            }
                    }
                    Else
                    {
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x00, 0x00                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x25, 0x0C                           // ..%.
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x29, 0x0C                           // ..).
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x80, 0xE0                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x81, 0xC1                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x82, 0xE0                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x00, 0x04                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x03, 0x98                           // ....
                            }
                        If ((Arg0 == One))
                        {
                            WCDG = Buffer (0x04)
                                {
                                     0x00, 0x02, 0x04, 0x54                           // ...T
                                }
                        }
                        Else
                        {
                            WCDG = Buffer (0x04)
                                {
                                     0x00, 0x02, 0x04, 0x94                           // ....
                                }
                        }

                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x03, 0xF8                           // ....
                            }
                        WCDG = Buffer (0x04)
                            {
                                 0x00, 0x02, 0x00, 0x00                           // ....
                            }
                    }
                }
            }

            Device (SBUX)
            {
                Name (_HID, "QCOM9395")  // _HID: Hardware ID
                Name (_UID, Zero)  // _UID: Unique ID
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (Zero)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    I2cSerialBusV2 (0x000E, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2CS",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                })
            }
        }

        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A08") /* PCI Express Bus */)  // _HID: Hardware ID
            Name (_CID, EisaId ("PNP0A03") /* PCI Bus */)  // _CID: Compatible ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_SEG, Zero)  // _SEG: PCI Segment
            Name (_BBN, Zero)  // _BBN: BIOS Bus Number
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_S0W, Zero)  // _S0W: S0 Device Wake State
            OperationRegion (PCBC, SystemMemory, 0x0016B038, 0x04)
            Field (PCBC, DWordAcc, NoLock, Preserve)
            {
                CAHB,   32
            }

            OperationRegion (PRMS, SystemMemory, 0x01C00024, 0x04)
            Field (PRMS, DWordAcc, NoLock, Preserve)
            {
                PMST,   32
            }

            Method (_STA, 0, NotSerialized)  // _STA: Status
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

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0x0000,             // Granularity
                    0x0000,             // Range Minimum
                    0x0001,             // Range Maximum
                    0x0000,             // Translation Offset
                    0x0002,             // Length
                    ,, )
                DWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite,
                    0x00000000,         // Granularity
                    0x40400000,         // Range Minimum
                    0x43FFFFFF,         // Range Maximum
                    0x00000000,         // Translation Offset
                    0x03C00000,         // Length
                    ,, , AddressRangeMemory, TypeStatic)
            })
            Name (_PRT, Package (0x04)  // _PRT: PCI Routing Table
            {
                Package (0x04)
                {
                    0xFFFF, 
                    Zero, 
                    Zero, 
                    0xB5
                }, 

                Package (0x04)
                {
                    0xFFFF, 
                    One, 
                    Zero, 
                    0xB6
                }, 

                Package (0x04)
                {
                    0xFFFF, 
                    0x02, 
                    Zero, 
                    0xB7
                }, 

                Package (0x04)
                {
                    0xFFFF, 
                    0x03, 
                    Zero, 
                    0xB8
                }
            })
            Method (_OSC, 4, Serialized)  // _OSC: Operating System Capabilities
            {
                CreateDWordField (Arg3, Zero, CDW1)
                CreateDWordField (Arg3, 0x08, CDW3)
                If ((Arg0 == ToUUID ("33db4d5b-1ff7-401c-9657-7441c03dd766") /* PCI Host Bridge Device */))
                {
                    If ((ToInteger (Arg1) != One))
                    {
                        CDW1 |= 0x08
                    }

                    Local0 = CDW3 /* \_SB_.PCI0._OSC.CDW3 */
                    CDW3 = Zero
                    If ((CDW3 != Local0))
                    {
                        CDW1 |= 0x10
                    }

                    Return (Arg3)
                }

                CDW1 |= 0x04
                Return (Arg3)
            }

            Method (_DSM, 4, Serialized)  // _DSM: Device-Specific Method
            {
                If ((Arg0 == ToUUID ("e5c937d0-3553-4d7a-9117-ea4d19c3434d") /* Device Labeling Interface */))
                {
                    Switch (ToInteger (Arg2))
                    {
                        Case (Zero)
                        {
                            Return (Buffer (One)
                            {
                                 0x21                                             // !
                            })
                        }
                        Case (0x05)
                        {
                            Return (One)
                        }
                        Default
                        {
                            Return (Buffer (One)
                            {
                                 0x00                                             // .
                            })
                        }

                    }
                }

                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }

            Device (RP00)
            {
                Name (_ADR, Zero)  // _ADR: Address
                Name (_PRT, Package (0x04)  // _PRT: PCI Routing Table
                {
                    Package (0x04)
                    {
                        0xFFFF, 
                        Zero, 
                        Zero, 
                        0xB5
                    }, 

                    Package (0x04)
                    {
                        0xFFFF, 
                        One, 
                        Zero, 
                        0xB6
                    }, 

                    Package (0x04)
                    {
                        0xFFFF, 
                        0x02, 
                        Zero, 
                        0xB7
                    }, 

                    Package (0x04)
                    {
                        0xFFFF, 
                        0x03, 
                        Zero, 
                        0xB8
                    }
                })
                Device (WLAN)
                {
                    Name (_ADR, Zero)  // _ADR: Address
                    Method (_S0W, 0, NotSerialized)  // _S0W: S0 Device Wake State
                    {
                        Return (Zero)
                    }
                }
            }
        }

        Device (WLTM)
        {
            Name (_HID, "QCOM0FC7")  // _HID: Hardware ID
            Name (_CID, "QCOMFFDF")  // _CID: Compatible ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x03)  // _DEP: Dependencies
            {
                PCI0, 
                SYST, 
                IPCC
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((^^PCI0._STA () == 0x0F))
                {
                    Return (CDST ())
                }

                Return (Zero)
            }
        }

        Device (UAR1)
        {
            Name (_HID, "QCOM0F16")  // _HID: Hardware ID
            Name (_UID, 0x0E)  // _UID: Unique ID
            Name (_STR, Unicode ("QUP_2_SE_6_4W"))  // _STR: Description String
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((BTEN == 0x42544F4E))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00898000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000001ED,
                }
            })
        }

        Device (BTH0)
        {
            Name (_HID, "QCOM0F6B")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                UAR1
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((BTEN == 0x42544F4E))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                UartSerialBusV2 (0x0001C200, DataBitsEight, StopBitsOne,
                    0xC0, LittleEndian, ParityTypeNone, FlowControlHardware,
                    0x0010, 0x0010, "\\_SB.UAR1",
                    0x00, ResourceConsumer, , Exclusive,
                    )
            })
        }

        Device (I2C3)
        {
            Name (_HID, "QCOM0F10")  // _HID: Hardware ID
            Name (_UID, 0x03)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_STR, Unicode ("I2C_HUB_SE_3"))  // _STR: Description String
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x0098C000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000001F3,
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x64, 
                    0x07, 
                    0x1A, 
                    0x0A, 
                    0x0B
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x0190, 
                    0x02, 
                    0x18, 
                    0x05, 
                    0x0C
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x03E8, 
                    One, 
                    0x12, 
                    0x03, 
                    0x09
                }, 

                Package (0x07)
                {
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero
                }
            })
            Device (TFA0)
            {
                Name (_HID, "NXP9874")  // _HID: Hardware ID
                Name (_UID, Zero)  // _UID: Unique ID
                Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
                Name (_DEP, Package (0x01)  // _DEP: Dependencies
                {
                    I2C3
                })
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    I2cSerialBusV2 (0x0034, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C3",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                    I2cSerialBusV2 (0x0035, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C3",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                })
            }
        }

        Device (RGB0)
        {
            Name (_HID, "NUBI0502")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                I2C3
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                I2cSerialBusV2 (0x006A, ControllerInitiated, 0x00061A80,
                    AddressingMode7Bit, "\\_SB.I2C3",
                    0x00, ResourceConsumer, , Exclusive,
                    )
            })
        }

        Device (I2C4)
        {
            Name (_HID, "QCOM0F10")  // _HID: Hardware ID
            Name (_UID, 0x04)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_STR, Unicode ("I2C_HUB_SE_4"))  // _STR: Description String
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00990000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000001F4,
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x64, 
                    0x07, 
                    0x1A, 
                    0x0A, 
                    0x0B
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x0190, 
                    0x02, 
                    0x18, 
                    0x05, 
                    0x0C
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x03E8, 
                    One, 
                    0x12, 
                    0x03, 
                    0x09
                }, 

                Package (0x07)
                {
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero
                }
            })
        }

        Device (HAP0)
        {
            Name (_HID, "NUBI0503")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                I2C4, 
                GIO0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                I2cSerialBusV2 (0x005A, ControllerInitiated, 0x000F4240,
                    AddressingMode7Bit, "\\_SB.I2C4",
                    0x00, ResourceConsumer, , Exclusive,
                    )
                I2cSerialBusV2 (0x005B, ControllerInitiated, 0x000F4240,
                    AddressingMode7Bit, "\\_SB.I2C4",
                    0x00, ResourceConsumer, , Exclusive,
                    )
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x00AB
                    }
                GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000,
                    "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                    )
                    {   // Pin list
                        0x00B1
                    }
            })
        }

        Device (I2C8)
        {
            Name (_HID, "QCOM0F10")  // _HID: Hardware ID
            Name (_UID, 0x08)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_STR, Unicode ("I2C_HUB_SE_8"))  // _STR: Description String
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x009A0000,         // Address Base
                    0x00004000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000001F8,
                }
            })
            Name (CLKD, Package (0x04)
            {
                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x64, 
                    0x07, 
                    0x1A, 
                    0x0A, 
                    0x0B
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x0190, 
                    0x02, 
                    0x18, 
                    0x05, 
                    0x0C
                }, 

                Package (0x07)
                {
                    Zero, 
                    0x4B00, 
                    0x03E8, 
                    One, 
                    0x12, 
                    0x03, 
                    0x09
                }, 

                Package (0x07)
                {
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero, 
                    Zero
                }
            })
            Device (BOS0)
            {
                Name (_HID, "NUBI0508")  // _HID: Hardware ID
                Name (_CID, "BOS1921")  // _CID: Compatible ID
                Name (_UID, Zero)  // _UID: Unique ID
                Name (_DEP, Package (0x02)  // _DEP: Dependencies
                {
                    I2C8, 
                    GIO0
                })
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    I2cSerialBusV2 (0x0044, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C8",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                    GpioIo (Exclusive, PullUp, 0x0000, 0x0000, IoRestrictionOutputOnly,
                        "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                        )
                        {   // Pin list
                            0x003C
                        }
                    GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000,
                        "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                        )
                        {   // Pin list
                            0x0039
                        }
                })
            }

            Device (TAG0)
            {
                Name (_HID, "NUBI0509")  // _HID: Hardware ID
                Name (_CID, "FMTAG57")  // _CID: Compatible ID
                Name (_UID, Zero)  // _UID: Unique ID
                Name (_DEP, Package (0x02)  // _DEP: Dependencies
                {
                    I2C8, 
                    GIO0
                })
                Method (_STA, 0, NotSerialized)  // _STA: Status
                {
                    Return (0x0F)
                }

                Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
                {
                    I2cSerialBusV2 (0x0057, ControllerInitiated, 0x00061A80,
                        AddressingMode7Bit, "\\_SB.I2C8",
                        0x00, ResourceConsumer, , Exclusive,
                        )
                    GpioIo (Exclusive, PullNone, 0x0000, 0x0000, IoRestrictionOutputOnly,
                        "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                        )
                        {   // Pin list
                            0x0051
                        }
                    GpioInt (Edge, ActiveLow, Exclusive, PullUp, 0x0000,
                        "\\_SB.GIO0", 0x00, ResourceConsumer, ,
                        )
                        {   // Pin list
                            0x006C
                        }
                })
            }
        }

        Device (IPCR)
        {
            Name (_HID, "QCOM0F0D")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                GLNK, 
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (PIL0)
        {
            Name (_HID, "QCOM0FFB")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_HRV, One)  // _HRV: Hardware Revision
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x03)  // _DEP: Dependencies
            {
                PEP0, 
                SCM0, 
                TREE
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (TREE)
        {
            Name (_HID, "QCOM103E")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                PEP0, 
                SCM0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (ADSS)
        {
            Name (_HID, "QCOM0F1B")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x05)  // _DEP: Dependencies
            {
                IPCC, 
                RPEN, 
                GLNK, 
                PEP0, 
                IPCR
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (ADSP)
        {
            Name (_HID, "QCOM0F5C")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x04)  // _DEP: Dependencies
            {
                ADSS, 
                IPCR, 
                GLNK, 
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (ADRD)
        {
            Name (_HID, "QCOM0F82")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                ADSP
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (TFTP)
        {
            Name (_HID, "QCOM0FFE")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                IPCR, 
                ADSS
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (SMMU)
        {
            Name (_HID, "QCOM0FF9")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Name (GUOK, 0x0F)
        Device (GPU0)
        {
            Name (_HID, "QCOM0F36")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_HRV, 0xA8)  // _HRV: Hardware Revision
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x04)  // _DEP: Dependencies
            {
                SMMU, 
                PEP0, 
                PIL0, 
                LLC0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((GUOK == 0x0F))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x0AE00000,         // Address Base
                    0x00200000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000073,
                }
                Memory32Fixed (ReadWrite,
                    0x03D00000,         // Address Base
                    0x000A0000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000014C,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000150,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000151,
                }
                Memory32Fixed (ReadWrite,
                    0x0B290000,         // Address Base
                    0x00010000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0AA00000,         // Address Base
                    0x00100000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x000000CE,
                }
            })
            Method (RESI, 0, NotSerialized)
            {
                Return (Package (0x0B)
                {
                    0x03, 
                    Zero, 
                    Package (0x03)
                    {
                        "RESOURCE", 
                        "MDP_REGS", 
                        "DISPLAY"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "VSYNC_INTERRUPT", 
                        "DISPLAY"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "GFX_REGS", 
                        "GRAPHICS"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "GFX_IRQ", 
                        "GRAPHICS"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "GMU_TO_HOST_IRQ", 
                        "GRAPHICS"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "GFX_LPAC_IRQ", 
                        "GRAPHICS"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "GPU_PDC_REGS", 
                        "GRAPHICS"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "VIDEO_REGS", 
                        "VIDEO"
                    }, 

                    Package (0x03)
                    {
                        "RESOURCE", 
                        "VIDC_IRQ", 
                        "VIDEO"
                    }
                })
            }

            Method (_ROM, 3, Serialized)  // _ROM: Read-Only Memory
            {
                Name (PCFG, Buffer (0x1C0D)
                {
                    /* 0000 */  0x3C, 0x3F, 0x78, 0x6D, 0x6C, 0x20, 0x76, 0x65,  // <?xml ve
                    /* 0008 */  0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3D, 0x22, 0x31,  // rsion="1
                    /* 0010 */  0x2E, 0x30, 0x22, 0x20, 0x65, 0x6E, 0x63, 0x6F,  // .0" enco
                    /* 0018 */  0x64, 0x69, 0x6E, 0x67, 0x3D, 0x22, 0x75, 0x74,  // ding="ut
                    /* 0020 */  0x66, 0x2D, 0x38, 0x22, 0x3F, 0x3E, 0x0A, 0x3C,  // f-8"?>.<
                    /* 0028 */  0x50, 0x61, 0x6E, 0x65, 0x6C, 0x4E, 0x61, 0x6D,  // PanelNam
                    /* 0030 */  0x65, 0x3E, 0x48, 0x58, 0x38, 0x38, 0x37, 0x34,  // e>HX8874
                    /* 0038 */  0x20, 0x54, 0x4D, 0x3C, 0x2F, 0x50, 0x61, 0x6E,  //  TM</Pan
                    /* 0040 */  0x65, 0x6C, 0x4E, 0x61, 0x6D, 0x65, 0x3E, 0x0A,  // elName>.
                    /* 0048 */  0x3C, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x20, 0x69,  // <Group i
                    /* 0050 */  0x64, 0x3D, 0x22, 0x45, 0x44, 0x49, 0x44, 0x20,  // d="EDID 
                    /* 0058 */  0x43, 0x6F, 0x6E, 0x66, 0x69, 0x67, 0x75, 0x72,  // Configur
                    /* 0060 */  0x61, 0x74, 0x69, 0x6F, 0x6E, 0x22, 0x3E, 0x0A,  // ation">.
                    /* 0068 */  0x20, 0x3C, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61,  //  <Manufa
                    /* 0070 */  0x63, 0x74, 0x75, 0x72, 0x65, 0x49, 0x44, 0x3E,  // ctureID>
                    /* 0078 */  0x30, 0x78, 0x33, 0x41, 0x32, 0x32, 0x3C, 0x2F,  // 0x3A22</
                    /* 0080 */  0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63, 0x74,  // Manufact
                    /* 0088 */  0x75, 0x72, 0x65, 0x49, 0x44, 0x3E, 0x0A, 0x20,  // ureID>. 
                    /* 0090 */  0x3C, 0x50, 0x72, 0x6F, 0x64, 0x75, 0x63, 0x74,  // <Product
                    /* 0098 */  0x43, 0x6F, 0x64, 0x65, 0x3E, 0x30, 0x78, 0x30,  // Code>0x0
                    /* 00A0 */  0x35, 0x30, 0x31, 0x3C, 0x2F, 0x50, 0x72, 0x6F,  // 501</Pro
                    /* 00A8 */  0x64, 0x75, 0x63, 0x74, 0x43, 0x6F, 0x64, 0x65,  // ductCode
                    /* 00B0 */  0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x65, 0x72, 0x69,  // >. <Seri
                    /* 00B8 */  0x61, 0x6C, 0x4E, 0x75, 0x6D, 0x62, 0x65, 0x72,  // alNumber
                    /* 00C0 */  0x3E, 0x30, 0x78, 0x30, 0x30, 0x30, 0x30, 0x30,  // >0x00000
                    /* 00C8 */  0x31, 0x3C, 0x2F, 0x53, 0x65, 0x72, 0x69, 0x61,  // 1</Seria
                    /* 00D0 */  0x6C, 0x4E, 0x75, 0x6D, 0x62, 0x65, 0x72, 0x3E,  // lNumber>
                    /* 00D8 */  0x0A, 0x20, 0x3C, 0x57, 0x65, 0x65, 0x6B, 0x6F,  // . <Weeko
                    /* 00E0 */  0x66, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63,  // fManufac
                    /* 00E8 */  0x74, 0x75, 0x72, 0x65, 0x3E, 0x30, 0x78, 0x30,  // ture>0x0
                    /* 00F0 */  0x31, 0x3C, 0x2F, 0x57, 0x65, 0x65, 0x6B, 0x6F,  // 1</Weeko
                    /* 00F8 */  0x66, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61, 0x63,  // fManufac
                    /* 0100 */  0x74, 0x75, 0x72, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // ture>. <
                    /* 0108 */  0x59, 0x65, 0x61, 0x72, 0x6F, 0x66, 0x4D, 0x61,  // YearofMa
                    /* 0110 */  0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72,  // nufactur
                    /* 0118 */  0x65, 0x3E, 0x30, 0x78, 0x32, 0x33, 0x3C, 0x2F,  // e>0x23</
                    /* 0120 */  0x59, 0x65, 0x61, 0x72, 0x6F, 0x66, 0x4D, 0x61,  // YearofMa
                    /* 0128 */  0x6E, 0x75, 0x66, 0x61, 0x63, 0x74, 0x75, 0x72,  // nufactur
                    /* 0130 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x45, 0x44, 0x49,  // e>. <EDI
                    /* 0138 */  0x44, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E,  // DVersion
                    /* 0140 */  0x3E, 0x31, 0x3C, 0x2F, 0x45, 0x44, 0x49, 0x44,  // >1</EDID
                    /* 0148 */  0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E,  // Version>
                    /* 0150 */  0x0A, 0x20, 0x3C, 0x45, 0x44, 0x49, 0x44, 0x52,  // . <EDIDR
                    /* 0158 */  0x65, 0x76, 0x69, 0x73, 0x69, 0x6F, 0x6E, 0x3E,  // evision>
                    /* 0160 */  0x34, 0x3C, 0x2F, 0x45, 0x44, 0x49, 0x44, 0x52,  // 4</EDIDR
                    /* 0168 */  0x65, 0x76, 0x69, 0x73, 0x69, 0x6F, 0x6E, 0x3E,  // evision>
                    /* 0170 */  0x0A, 0x20, 0x3C, 0x56, 0x69, 0x64, 0x65, 0x6F,  // . <Video
                    /* 0178 */  0x49, 0x6E, 0x70, 0x75, 0x74, 0x44, 0x65, 0x66,  // InputDef
                    /* 0180 */  0x69, 0x6E, 0x69, 0x74, 0x69, 0x6F, 0x6E, 0x3E,  // inition>
                    /* 0188 */  0x30, 0x78, 0x42, 0x35, 0x3C, 0x2F, 0x56, 0x69,  // 0xB5</Vi
                    /* 0190 */  0x64, 0x65, 0x6F, 0x49, 0x6E, 0x70, 0x75, 0x74,  // deoInput
                    /* 0198 */  0x44, 0x65, 0x66, 0x69, 0x6E, 0x69, 0x74, 0x69,  // Definiti
                    /* 01A0 */  0x6F, 0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,  // on>. <Ho
                    /* 01A8 */  0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,  // rizontal
                    /* 01B0 */  0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69,  // ScreenSi
                    /* 01B8 */  0x7A, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x34, 0x3C,  // ze>0x14<
                    /* 01C0 */  0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E,  // /Horizon
                    /* 01C8 */  0x74, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65,  // talScree
                    /* 01D0 */  0x6E, 0x53, 0x69, 0x7A, 0x65, 0x3E, 0x0A, 0x20,  // nSize>. 
                    /* 01D8 */  0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61,  // <Vertica
                    /* 01E0 */  0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53,  // lScreenS
                    /* 01E8 */  0x69, 0x7A, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x43,  // ize>0x0C
                    /* 01F0 */  0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63,  // </Vertic
                    /* 01F8 */  0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65, 0x6E,  // alScreen
                    /* 0200 */  0x53, 0x69, 0x7A, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // Size>. <
                    /* 0208 */  0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x54,  // DisplayT
                    /* 0210 */  0x72, 0x61, 0x6E, 0x73, 0x66, 0x65, 0x72, 0x43,  // ransferC
                    /* 0218 */  0x68, 0x61, 0x72, 0x61, 0x63, 0x74, 0x65, 0x72,  // haracter
                    /* 0220 */  0x69, 0x73, 0x74, 0x69, 0x63, 0x73, 0x3E, 0x30,  // istics>0
                    /* 0228 */  0x78, 0x37, 0x38, 0x3C, 0x2F, 0x44, 0x69, 0x73,  // x78</Dis
                    /* 0230 */  0x70, 0x6C, 0x61, 0x79, 0x54, 0x72, 0x61, 0x6E,  // playTran
                    /* 0238 */  0x73, 0x66, 0x65, 0x72, 0x43, 0x68, 0x61, 0x72,  // sferChar
                    /* 0240 */  0x61, 0x63, 0x74, 0x65, 0x72, 0x69, 0x73, 0x74,  // acterist
                    /* 0248 */  0x69, 0x63, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x46,  // ics>. <F
                    /* 0250 */  0x65, 0x61, 0x74, 0x75, 0x72, 0x65, 0x53, 0x75,  // eatureSu
                    /* 0258 */  0x70, 0x70, 0x6F, 0x72, 0x74, 0x3E, 0x30, 0x78,  // pport>0x
                    /* 0260 */  0x30, 0x32, 0x3C, 0x2F, 0x46, 0x65, 0x61, 0x74,  // 02</Feat
                    /* 0268 */  0x75, 0x72, 0x65, 0x53, 0x75, 0x70, 0x70, 0x6F,  // ureSuppo
                    /* 0270 */  0x72, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x52, 0x65,  // rt>. <Re
                    /* 0278 */  0x64, 0x2E, 0x47, 0x72, 0x65, 0x65, 0x6E, 0x42,  // d.GreenB
                    /* 0280 */  0x69, 0x74, 0x73, 0x3E, 0x30, 0x78, 0x37, 0x45,  // its>0x7E
                    /* 0288 */  0x3C, 0x2F, 0x52, 0x65, 0x64, 0x2E, 0x47, 0x72,  // </Red.Gr
                    /* 0290 */  0x65, 0x65, 0x6E, 0x42, 0x69, 0x74, 0x73, 0x3E,  // eenBits>
                    /* 0298 */  0x0A, 0x20, 0x3C, 0x42, 0x6C, 0x75, 0x65, 0x2E,  // . <Blue.
                    /* 02A0 */  0x57, 0x68, 0x69, 0x74, 0x65, 0x42, 0x69, 0x74,  // WhiteBit
                    /* 02A8 */  0x73, 0x3E, 0x30, 0x78, 0x39, 0x31, 0x3C, 0x2F,  // s>0x91</
                    /* 02B0 */  0x42, 0x6C, 0x75, 0x65, 0x2E, 0x57, 0x68, 0x69,  // Blue.Whi
                    /* 02B8 */  0x74, 0x65, 0x42, 0x69, 0x74, 0x73, 0x3E, 0x0A,  // teBits>.
                    /* 02C0 */  0x20, 0x3C, 0x52, 0x65, 0x64, 0x58, 0x3E, 0x30,  //  <RedX>0
                    /* 02C8 */  0x78, 0x41, 0x45, 0x3C, 0x2F, 0x52, 0x65, 0x64,  // xAE</Red
                    /* 02D0 */  0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x52, 0x65, 0x64,  // X>. <Red
                    /* 02D8 */  0x59, 0x3E, 0x30, 0x78, 0x35, 0x31, 0x3C, 0x2F,  // Y>0x51</
                    /* 02E0 */  0x52, 0x65, 0x64, 0x59, 0x3E, 0x0A, 0x20, 0x3C,  // RedY>. <
                    /* 02E8 */  0x47, 0x72, 0x65, 0x65, 0x6E, 0x58, 0x3E, 0x30,  // GreenX>0
                    /* 02F0 */  0x78, 0x34, 0x32, 0x3C, 0x2F, 0x47, 0x72, 0x65,  // x42</Gre
                    /* 02F8 */  0x65, 0x6E, 0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x47,  // enX>. <G
                    /* 0300 */  0x72, 0x65, 0x65, 0x6E, 0x59, 0x3E, 0x30, 0x78,  // reenY>0x
                    /* 0308 */  0x42, 0x31, 0x3C, 0x2F, 0x47, 0x72, 0x65, 0x65,  // B1</Gree
                    /* 0310 */  0x6E, 0x59, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6C,  // nY>. <Bl
                    /* 0318 */  0x75, 0x65, 0x58, 0x3E, 0x30, 0x78, 0x32, 0x33,  // ueX>0x23
                    /* 0320 */  0x3C, 0x2F, 0x42, 0x6C, 0x75, 0x65, 0x58, 0x3E,  // </BlueX>
                    /* 0328 */  0x0A, 0x20, 0x3C, 0x42, 0x6C, 0x75, 0x65, 0x59,  // . <BlueY
                    /* 0330 */  0x3E, 0x30, 0x78, 0x30, 0x44, 0x3C, 0x2F, 0x42,  // >0x0D</B
                    /* 0338 */  0x6C, 0x75, 0x65, 0x59, 0x3E, 0x0A, 0x20, 0x3C,  // lueY>. <
                    /* 0340 */  0x57, 0x68, 0x69, 0x74, 0x65, 0x58, 0x3E, 0x30,  // WhiteX>0
                    /* 0348 */  0x78, 0x35, 0x30, 0x3C, 0x2F, 0x57, 0x68, 0x69,  // x50</Whi
                    /* 0350 */  0x74, 0x65, 0x58, 0x3E, 0x0A, 0x20, 0x3C, 0x57,  // teX>. <W
                    /* 0358 */  0x68, 0x69, 0x74, 0x65, 0x59, 0x3E, 0x30, 0x78,  // hiteY>0x
                    /* 0360 */  0x35, 0x34, 0x3C, 0x2F, 0x57, 0x68, 0x69, 0x74,  // 54</Whit
                    /* 0368 */  0x65, 0x59, 0x3E, 0x0A, 0x20, 0x3C, 0x45, 0x73,  // eY>. <Es
                    /* 0370 */  0x74, 0x61, 0x62, 0x6C, 0x69, 0x73, 0x68, 0x65,  // tablishe
                    /* 0378 */  0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73,  // dTimings
                    /* 0380 */  0x49, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C, 0x2F,  // I>0x00</
                    /* 0388 */  0x45, 0x73, 0x74, 0x61, 0x62, 0x6C, 0x69, 0x73,  // Establis
                    /* 0390 */  0x68, 0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // hedTimin
                    /* 0398 */  0x67, 0x73, 0x49, 0x3E, 0x0A, 0x20, 0x3C, 0x45,  // gsI>. <E
                    /* 03A0 */  0x73, 0x74, 0x61, 0x62, 0x6C, 0x69, 0x73, 0x68,  // stablish
                    /* 03A8 */  0x65, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // edTiming
                    /* 03B0 */  0x73, 0x49, 0x49, 0x3E, 0x30, 0x78, 0x30, 0x30,  // sII>0x00
                    /* 03B8 */  0x3C, 0x2F, 0x45, 0x73, 0x74, 0x61, 0x62, 0x6C,  // </Establ
                    /* 03C0 */  0x69, 0x73, 0x68, 0x65, 0x64, 0x54, 0x69, 0x6D,  // ishedTim
                    /* 03C8 */  0x69, 0x6E, 0x67, 0x73, 0x49, 0x49, 0x3E, 0x0A,  // ingsII>.
                    /* 03D0 */  0x20, 0x3C, 0x4D, 0x61, 0x6E, 0x75, 0x66, 0x61,  //  <Manufa
                    /* 03D8 */  0x63, 0x74, 0x75, 0x72, 0x65, 0x73, 0x54, 0x69,  // cturesTi
                    /* 03E0 */  0x6D, 0x69, 0x6E, 0x67, 0x3E, 0x30, 0x78, 0x30,  // ming>0x0
                    /* 03E8 */  0x30, 0x3C, 0x2F, 0x4D, 0x61, 0x6E, 0x75, 0x66,  // 0</Manuf
                    /* 03F0 */  0x61, 0x63, 0x74, 0x75, 0x72, 0x65, 0x73, 0x54,  // acturesT
                    /* 03F8 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20,  // iming>. 
                    /* 0400 */  0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72,  // <Standar
                    /* 0408 */  0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73,  // dTimings
                    /* 0410 */  0x31, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74,  // 1/>. <St
                    /* 0418 */  0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69,  // andardTi
                    /* 0420 */  0x6D, 0x69, 0x6E, 0x67, 0x73, 0x32, 0x2F, 0x3E,  // mings2/>
                    /* 0428 */  0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64,  // . <Stand
                    /* 0430 */  0x61, 0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // ardTimin
                    /* 0438 */  0x67, 0x73, 0x33, 0x2F, 0x3E, 0x0A, 0x20, 0x3C,  // gs3/>. <
                    /* 0440 */  0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64,  // Standard
                    /* 0448 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x34,  // Timings4
                    /* 0450 */  0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x74, 0x61,  // />. <Sta
                    /* 0458 */  0x6E, 0x64, 0x61, 0x72, 0x64, 0x54, 0x69, 0x6D,  // ndardTim
                    /* 0460 */  0x69, 0x6E, 0x67, 0x73, 0x35, 0x2F, 0x3E, 0x0A,  // ings5/>.
                    /* 0468 */  0x20, 0x3C, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61,  //  <Standa
                    /* 0470 */  0x72, 0x64, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // rdTiming
                    /* 0478 */  0x73, 0x36, 0x2F, 0x3E, 0x0A, 0x20, 0x3C, 0x53,  // s6/>. <S
                    /* 0480 */  0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x54,  // tandardT
                    /* 0488 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x73, 0x37, 0x2F,  // imings7/
                    /* 0490 */  0x3E, 0x0A, 0x20, 0x3C, 0x53, 0x69, 0x67, 0x6E,  // >. <Sign
                    /* 0498 */  0x61, 0x6C, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // alTiming
                    /* 04A0 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 04A8 */  0x65, 0x2F, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72,  // e/>.</Gr
                    /* 04B0 */  0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72,  // oup>.<Gr
                    /* 04B8 */  0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22,  // oup id="
                    /* 04C0 */  0x44, 0x65, 0x74, 0x61, 0x69, 0x6C, 0x65, 0x64,  // Detailed
                    /* 04C8 */  0x20, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x22,  //  Timing"
                    /* 04D0 */  0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69,  // >. <Hori
                    /* 04D8 */  0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x63,  // zontalSc
                    /* 04E0 */  0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65,  // reenSize
                    /* 04E8 */  0x4D, 0x4D, 0x3E, 0x30, 0x78, 0x43, 0x33, 0x3C,  // MM>0xC3<
                    /* 04F0 */  0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E,  // /Horizon
                    /* 04F8 */  0x74, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65,  // talScree
                    /* 0500 */  0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E,  // nSizeMM>
                    /* 0508 */  0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69,  // . <Verti
                    /* 0510 */  0x63, 0x61, 0x6C, 0x53, 0x63, 0x72, 0x65, 0x65,  // calScree
                    /* 0518 */  0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D, 0x4D, 0x3E,  // nSizeMM>
                    /* 0520 */  0x30, 0x78, 0x37, 0x42, 0x3C, 0x2F, 0x56, 0x65,  // 0x7B</Ve
                    /* 0528 */  0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x63,  // rticalSc
                    /* 0530 */  0x72, 0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65,  // reenSize
                    /* 0538 */  0x4D, 0x4D, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,  // MM>. <Ho
                    /* 0540 */  0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,  // rizontal
                    /* 0548 */  0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C,  // Vertical
                    /* 0550 */  0x53, 0x63, 0x72, 0x65, 0x65, 0x6E, 0x53, 0x69,  // ScreenSi
                    /* 0558 */  0x7A, 0x65, 0x4D, 0x4D, 0x3E, 0x30, 0x78, 0x30,  // zeMM>0x0
                    /* 0560 */  0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A,  // 0</Horiz
                    /* 0568 */  0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x56, 0x65, 0x72,  // ontalVer
                    /* 0570 */  0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x63, 0x72,  // ticalScr
                    /* 0578 */  0x65, 0x65, 0x6E, 0x53, 0x69, 0x7A, 0x65, 0x4D,  // eenSizeM
                    /* 0580 */  0x4D, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F,  // M>.</Gro
                    /* 0588 */  0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72, 0x6F,  // up>.<Gro
                    /* 0590 */  0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22, 0x41,  // up id="A
                    /* 0598 */  0x63, 0x74, 0x69, 0x76, 0x65, 0x20, 0x54, 0x69,  // ctive Ti
                    /* 05A0 */  0x6D, 0x69, 0x6E, 0x67, 0x22, 0x3E, 0x0A, 0x20,  // ming">. 
                    /* 05A8 */  0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E,  // <Horizon
                    /* 05B0 */  0x74, 0x61, 0x6C, 0x41, 0x63, 0x74, 0x69, 0x76,  // talActiv
                    /* 05B8 */  0x65, 0x3E, 0x32, 0x34, 0x30, 0x30, 0x3C, 0x2F,  // e>2400</
                    /* 05C0 */  0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74,  // Horizont
                    /* 05C8 */  0x61, 0x6C, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65,  // alActive
                    /* 05D0 */  0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69,  // >. <Hori
                    /* 05D8 */  0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x46, 0x72,  // zontalFr
                    /* 05E0 */  0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68,  // ontPorch
                    /* 05E8 */  0x3E, 0x31, 0x30, 0x3C, 0x2F, 0x48, 0x6F, 0x72,  // >10</Hor
                    /* 05F0 */  0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x46,  // izontalF
                    /* 05F8 */  0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63,  // rontPorc
                    /* 0600 */  0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72,  // h>. <Hor
                    /* 0608 */  0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x42,  // izontalB
                    /* 0610 */  0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68,  // ackPorch
                    /* 0618 */  0x3E, 0x31, 0x32, 0x3C, 0x2F, 0x48, 0x6F, 0x72,  // >12</Hor
                    /* 0620 */  0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x42,  // izontalB
                    /* 0628 */  0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68,  // ackPorch
                    /* 0630 */  0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69,  // >. <Hori
                    /* 0638 */  0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79,  // zontalSy
                    /* 0640 */  0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E,  // ncPulse>
                    /* 0648 */  0x38, 0x3C, 0x2F, 0x48, 0x6F, 0x72, 0x69, 0x7A,  // 8</Horiz
                    /* 0650 */  0x6F, 0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79, 0x6E,  // ontalSyn
                    /* 0658 */  0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E, 0x0A,  // cPulse>.
                    /* 0660 */  0x20, 0x3C, 0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F,  //  <Horizo
                    /* 0668 */  0x6E, 0x74, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63,  // ntalSync
                    /* 0670 */  0x53, 0x6B, 0x65, 0x77, 0x3E, 0x30, 0x3C, 0x2F,  // Skew>0</
                    /* 0678 */  0x48, 0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74,  // Horizont
                    /* 0680 */  0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x53, 0x6B,  // alSyncSk
                    /* 0688 */  0x65, 0x77, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,  // ew>. <Ho
                    /* 0690 */  0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,  // rizontal
                    /* 0698 */  0x4C, 0x65, 0x66, 0x74, 0x42, 0x6F, 0x72, 0x64,  // LeftBord
                    /* 06A0 */  0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48, 0x6F,  // er>0</Ho
                    /* 06A8 */  0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,  // rizontal
                    /* 06B0 */  0x4C, 0x65, 0x66, 0x74, 0x42, 0x6F, 0x72, 0x64,  // LeftBord
                    /* 06B8 */  0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C, 0x48, 0x6F,  // er>. <Ho
                    /* 06C0 */  0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61, 0x6C,  // rizontal
                    /* 06C8 */  0x52, 0x69, 0x67, 0x68, 0x74, 0x42, 0x6F, 0x72,  // RightBor
                    /* 06D0 */  0x64, 0x65, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48,  // der>0</H
                    /* 06D8 */  0x6F, 0x72, 0x69, 0x7A, 0x6F, 0x6E, 0x74, 0x61,  // orizonta
                    /* 06E0 */  0x6C, 0x52, 0x69, 0x67, 0x68, 0x74, 0x42, 0x6F,  // lRightBo
                    /* 06E8 */  0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C,  // rder>. <
                    /* 06F0 */  0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C,  // Vertical
                    /* 06F8 */  0x41, 0x63, 0x74, 0x69, 0x76, 0x65, 0x3E, 0x31,  // Active>1
                    /* 0700 */  0x35, 0x30, 0x34, 0x3C, 0x2F, 0x56, 0x65, 0x72,  // 504</Ver
                    /* 0708 */  0x74, 0x69, 0x63, 0x61, 0x6C, 0x41, 0x63, 0x74,  // ticalAct
                    /* 0710 */  0x69, 0x76, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x56,  // ive>. <V
                    /* 0718 */  0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x46,  // erticalF
                    /* 0720 */  0x72, 0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63,  // rontPorc
                    /* 0728 */  0x68, 0x3E, 0x35, 0x36, 0x3C, 0x2F, 0x56, 0x65,  // h>56</Ve
                    /* 0730 */  0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x46, 0x72,  // rticalFr
                    /* 0738 */  0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68,  // ontPorch
                    /* 0740 */  0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65, 0x72, 0x74,  // >. <Vert
                    /* 0748 */  0x69, 0x63, 0x61, 0x6C, 0x42, 0x61, 0x63, 0x6B,  // icalBack
                    /* 0750 */  0x50, 0x6F, 0x72, 0x63, 0x68, 0x3E, 0x38, 0x3C,  // Porch>8<
                    /* 0758 */  0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61,  // /Vertica
                    /* 0760 */  0x6C, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F, 0x72,  // lBackPor
                    /* 0768 */  0x63, 0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x56, 0x65,  // ch>. <Ve
                    /* 0770 */  0x72, 0x74, 0x69, 0x63, 0x61, 0x6C, 0x53, 0x79,  // rticalSy
                    /* 0778 */  0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x3E,  // ncPulse>
                    /* 0780 */  0x38, 0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69,  // 8</Verti
                    /* 0788 */  0x63, 0x61, 0x6C, 0x53, 0x79, 0x6E, 0x63, 0x50,  // calSyncP
                    /* 0790 */  0x75, 0x6C, 0x73, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // ulse>. <
                    /* 0798 */  0x56, 0x65, 0x72, 0x74, 0x69, 0x63, 0x61, 0x6C,  // Vertical
                    /* 07A0 */  0x54, 0x6F, 0x70, 0x42, 0x6F, 0x72, 0x64, 0x65,  // TopBorde
                    /* 07A8 */  0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x56, 0x65, 0x72,  // r>0</Ver
                    /* 07B0 */  0x74, 0x69, 0x63, 0x61, 0x6C, 0x54, 0x6F, 0x70,  // ticalTop
                    /* 07B8 */  0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A,  // Border>.
                    /* 07C0 */  0x20, 0x3C, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63,  //  <Vertic
                    /* 07C8 */  0x61, 0x6C, 0x42, 0x6F, 0x74, 0x74, 0x6F, 0x6D,  // alBottom
                    /* 07D0 */  0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x30,  // Border>0
                    /* 07D8 */  0x3C, 0x2F, 0x56, 0x65, 0x72, 0x74, 0x69, 0x63,  // </Vertic
                    /* 07E0 */  0x61, 0x6C, 0x42, 0x6F, 0x74, 0x74, 0x6F, 0x6D,  // alBottom
                    /* 07E8 */  0x42, 0x6F, 0x72, 0x64, 0x65, 0x72, 0x3E, 0x0A,  // Border>.
                    /* 07F0 */  0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65, 0x72, 0x74,  //  <Invert
                    /* 07F8 */  0x44, 0x61, 0x74, 0x61, 0x50, 0x6F, 0x6C, 0x61,  // DataPola
                    /* 0800 */  0x72, 0x69, 0x74, 0x79, 0x3E, 0x46, 0x61, 0x6C,  // rity>Fal
                    /* 0808 */  0x73, 0x65, 0x3C, 0x2F, 0x49, 0x6E, 0x76, 0x65,  // se</Inve
                    /* 0810 */  0x72, 0x74, 0x44, 0x61, 0x74, 0x61, 0x50, 0x6F,  // rtDataPo
                    /* 0818 */  0x6C, 0x61, 0x72, 0x69, 0x74, 0x79, 0x3E, 0x0A,  // larity>.
                    /* 0820 */  0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65, 0x72, 0x74,  //  <Invert
                    /* 0828 */  0x56, 0x73, 0x79, 0x6E, 0x63, 0x50, 0x6F, 0x6C,  // VsyncPol
                    /* 0830 */  0x61, 0x69, 0x72, 0x74, 0x79, 0x3E, 0x46, 0x61,  // airty>Fa
                    /* 0838 */  0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x49, 0x6E, 0x76,  // lse</Inv
                    /* 0840 */  0x65, 0x72, 0x74, 0x56, 0x73, 0x79, 0x6E, 0x63,  // ertVsync
                    /* 0848 */  0x50, 0x6F, 0x6C, 0x61, 0x69, 0x72, 0x74, 0x79,  // Polairty
                    /* 0850 */  0x3E, 0x0A, 0x20, 0x3C, 0x49, 0x6E, 0x76, 0x65,  // >. <Inve
                    /* 0858 */  0x72, 0x74, 0x48, 0x73, 0x79, 0x6E, 0x63, 0x50,  // rtHsyncP
                    /* 0860 */  0x6F, 0x6C, 0x61, 0x72, 0x69, 0x74, 0x79, 0x3E,  // olarity>
                    /* 0868 */  0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F, 0x49,  // False</I
                    /* 0870 */  0x6E, 0x76, 0x65, 0x72, 0x74, 0x48, 0x73, 0x79,  // nvertHsy
                    /* 0878 */  0x6E, 0x63, 0x50, 0x6F, 0x6C, 0x61, 0x72, 0x69,  // ncPolari
                    /* 0880 */  0x74, 0x79, 0x3E, 0x0A, 0x20, 0x3C, 0x42, 0x6F,  // ty>. <Bo
                    /* 0888 */  0x72, 0x64, 0x65, 0x72, 0x43, 0x6F, 0x6C, 0x6F,  // rderColo
                    /* 0890 */  0x72, 0x3E, 0x30, 0x78, 0x30, 0x3C, 0x2F, 0x42,  // r>0x0</B
                    /* 0898 */  0x6F, 0x72, 0x64, 0x65, 0x72, 0x43, 0x6F, 0x6C,  // orderCol
                    /* 08A0 */  0x6F, 0x72, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72,  // or>.</Gr
                    /* 08A8 */  0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47, 0x72,  // oup>.<Gr
                    /* 08B0 */  0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D, 0x22,  // oup id="
                    /* 08B8 */  0x44, 0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x20,  // Display 
                    /* 08C0 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 08C8 */  0x65, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x49, 0x6E,  // e">. <In
                    /* 08D0 */  0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x54,  // terfaceT
                    /* 08D8 */  0x79, 0x70, 0x65, 0x3E, 0x39, 0x3C, 0x2F, 0x49,  // ype>9</I
                    /* 08E0 */  0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65,  // nterface
                    /* 08E8 */  0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // Type>. <
                    /* 08F0 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 08F8 */  0x65, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F,  // eColorFo
                    /* 0900 */  0x72, 0x6D, 0x61, 0x74, 0x3E, 0x33, 0x3C, 0x2F,  // rmat>3</
                    /* 0908 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 0910 */  0x65, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F,  // eColorFo
                    /* 0918 */  0x72, 0x6D, 0x61, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // rmat>. <
                    /* 0920 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 0928 */  0x65, 0x57, 0x69, 0x64, 0x65, 0x47, 0x61, 0x6D,  // eWideGam
                    /* 0930 */  0x75, 0x74, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C,  // ut>True<
                    /* 0938 */  0x2F, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61,  // /Interfa
                    /* 0940 */  0x63, 0x65, 0x57, 0x69, 0x64, 0x65, 0x47, 0x61,  // ceWideGa
                    /* 0948 */  0x6D, 0x75, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x49,  // mut>. <I
                    /* 0950 */  0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63, 0x65,  // nterface
                    /* 0958 */  0x44, 0x69, 0x74, 0x68, 0x65, 0x72, 0x69, 0x6E,  // Ditherin
                    /* 0960 */  0x67, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x30, 0x3C,  // gType>0<
                    /* 0968 */  0x2F, 0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61,  // /Interfa
                    /* 0970 */  0x63, 0x65, 0x44, 0x69, 0x74, 0x68, 0x65, 0x72,  // ceDither
                    /* 0978 */  0x69, 0x6E, 0x67, 0x54, 0x79, 0x70, 0x65, 0x3E,  // ingType>
                    /* 0980 */  0x0A, 0x20, 0x3C, 0x50, 0x69, 0x78, 0x65, 0x6C,  // . <Pixel
                    /* 0988 */  0x41, 0x6C, 0x69, 0x67, 0x6E, 0x6D, 0x65, 0x6E,  // Alignmen
                    /* 0990 */  0x74, 0x3E, 0x31, 0x3C, 0x2F, 0x50, 0x69, 0x78,  // t>1</Pix
                    /* 0998 */  0x65, 0x6C, 0x41, 0x6C, 0x69, 0x67, 0x6E, 0x6D,  // elAlignm
                    /* 09A0 */  0x65, 0x6E, 0x74, 0x3E, 0x0A, 0x3C, 0x2F, 0x47,  // ent>.</G
                    /* 09A8 */  0x72, 0x6F, 0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x47,  // roup>.<G
                    /* 09B0 */  0x72, 0x6F, 0x75, 0x70, 0x20, 0x69, 0x64, 0x3D,  // roup id=
                    /* 09B8 */  0x22, 0x44, 0x53, 0x49, 0x20, 0x49, 0x6E, 0x74,  // "DSI Int
                    /* 09C0 */  0x65, 0x72, 0x66, 0x61, 0x63, 0x65, 0x22, 0x3E,  // erface">
                    /* 09C8 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x68,  // . <DSICh
                    /* 09D0 */  0x61, 0x6E, 0x6E, 0x65, 0x6C, 0x49, 0x64, 0x3E,  // annelId>
                    /* 09D8 */  0x32, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x68,  // 2</DSICh
                    /* 09E0 */  0x61, 0x6E, 0x6E, 0x65, 0x6C, 0x49, 0x64, 0x3E,  // annelId>
                    /* 09E8 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x56, 0x69,  // . <DSIVi
                    /* 09F0 */  0x72, 0x74, 0x75, 0x61, 0x6C, 0x49, 0x64, 0x3E,  // rtualId>
                    /* 09F8 */  0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x56, 0x69,  // 0</DSIVi
                    /* 0A00 */  0x72, 0x74, 0x75, 0x61, 0x6C, 0x49, 0x64, 0x3E,  // rtualId>
                    /* 0A08 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x43, 0x6F,  // . <DSICo
                    /* 0A10 */  0x6C, 0x6F, 0x72, 0x46, 0x6F, 0x72, 0x6D, 0x61,  // lorForma
                    /* 0A18 */  0x74, 0x3E, 0x33, 0x36, 0x3C, 0x2F, 0x44, 0x53,  // t>36</DS
                    /* 0A20 */  0x49, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46, 0x6F,  // IColorFo
                    /* 0A28 */  0x72, 0x6D, 0x61, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // rmat>. <
                    /* 0A30 */  0x44, 0x53, 0x49, 0x54, 0x72, 0x61, 0x66, 0x66,  // DSITraff
                    /* 0A38 */  0x69, 0x63, 0x4D, 0x6F, 0x64, 0x65, 0x3E, 0x31,  // icMode>1
                    /* 0A40 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x72, 0x61,  // </DSITra
                    /* 0A48 */  0x66, 0x66, 0x69, 0x63, 0x4D, 0x6F, 0x64, 0x65,  // fficMode
                    /* 0A50 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x4C,  // >. <DSIL
                    /* 0A58 */  0x61, 0x6E, 0x65, 0x73, 0x3E, 0x34, 0x3C, 0x2F,  // anes>4</
                    /* 0A60 */  0x44, 0x53, 0x49, 0x4C, 0x61, 0x6E, 0x65, 0x73,  // DSILanes
                    /* 0A68 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x52,  // >. <DSIR
                    /* 0A70 */  0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61,  // efreshRa
                    /* 0A78 */  0x74, 0x65, 0x3E, 0x30, 0x78, 0x41, 0x35, 0x30,  // te>0xA50
                    /* 0A80 */  0x30, 0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // 000</DSI
                    /* 0A88 */  0x52, 0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52,  // RefreshR
                    /* 0A90 */  0x61, 0x74, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44,  // ate>. <D
                    /* 0A98 */  0x53, 0x49, 0x4D, 0x69, 0x6E, 0x53, 0x75, 0x70,  // SIMinSup
                    /* 0AA0 */  0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x52, 0x65,  // portedRe
                    /* 0AA8 */  0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61, 0x74,  // freshRat
                    /* 0AB0 */  0x65, 0x3E, 0x30, 0x78, 0x33, 0x43, 0x30, 0x30,  // e>0x3C00
                    /* 0AB8 */  0x30, 0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x4D,  // 00</DSIM
                    /* 0AC0 */  0x69, 0x6E, 0x53, 0x75, 0x70, 0x70, 0x6F, 0x72,  // inSuppor
                    /* 0AC8 */  0x74, 0x65, 0x64, 0x52, 0x65, 0x66, 0x72, 0x65,  // tedRefre
                    /* 0AD0 */  0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x3E, 0x0A,  // shRate>.
                    /* 0AD8 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x49, 0x6E, 0x6A,  //  <DSIInj
                    /* 0AE0 */  0x65, 0x63, 0x74, 0x44, 0x69, 0x73, 0x63, 0x72,  // ectDiscr
                    /* 0AE8 */  0x65, 0x74, 0x65, 0x4D, 0x6F, 0x64, 0x65, 0x73,  // eteModes
                    /* 0AF0 */  0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44,  // >True</D
                    /* 0AF8 */  0x53, 0x49, 0x49, 0x6E, 0x6A, 0x65, 0x63, 0x74,  // SIInject
                    /* 0B00 */  0x44, 0x69, 0x73, 0x63, 0x72, 0x65, 0x74, 0x65,  // Discrete
                    /* 0B08 */  0x4D, 0x6F, 0x64, 0x65, 0x73, 0x3E, 0x0A, 0x20,  // Modes>. 
                    /* 0B10 */  0x3C, 0x44, 0x53, 0x49, 0x41, 0x56, 0x52, 0x53,  // <DSIAVRS
                    /* 0B18 */  0x75, 0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64,  // upported
                    /* 0B20 */  0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C, 0x2F,  // >False</
                    /* 0B28 */  0x44, 0x53, 0x49, 0x41, 0x56, 0x52, 0x53, 0x75,  // DSIAVRSu
                    /* 0B30 */  0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x3E,  // pported>
                    /* 0B38 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79,  // . <DSIDy
                    /* 0B40 */  0x6E, 0x61, 0x6D, 0x69, 0x63, 0x52, 0x65, 0x66,  // namicRef
                    /* 0B48 */  0x72, 0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65,  // reshRate
                    /* 0B50 */  0x73, 0x3E, 0x30, 0x78, 0x33, 0x43, 0x30, 0x30,  // s>0x3C00
                    /* 0B58 */  0x30, 0x30, 0x20, 0x30, 0x78, 0x35, 0x41, 0x30,  // 00 0x5A0
                    /* 0B60 */  0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x37, 0x38,  // 000 0x78
                    /* 0B68 */  0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x39,  // 0000 0x9
                    /* 0B70 */  0x30, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78,  // 00000 0x
                    /* 0B78 */  0x41, 0x35, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x2F,  // A50000</
                    /* 0B80 */  0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D,  // DSIDynam
                    /* 0B88 */  0x69, 0x63, 0x52, 0x65, 0x66, 0x72, 0x65, 0x73,  // icRefres
                    /* 0B90 */  0x68, 0x52, 0x61, 0x74, 0x65, 0x73, 0x3E, 0x0A,  // hRates>.
                    /* 0B98 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,  //  <DSIDyn
                    /* 0BA0 */  0x61, 0x6D, 0x69, 0x63, 0x42, 0x6C, 0x61, 0x6E,  // amicBlan
                    /* 0BA8 */  0x6B, 0x69, 0x6E, 0x67, 0x52, 0x65, 0x66, 0x72,  // kingRefr
                    /* 0BB0 */  0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x4C,  // eshRateL
                    /* 0BB8 */  0x69, 0x73, 0x74, 0x3E, 0x30, 0x78, 0x33, 0x43,  // ist>0x3C
                    /* 0BC0 */  0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78, 0x35,  // 0000 0x5
                    /* 0BC8 */  0x41, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30, 0x78,  // A0000 0x
                    /* 0BD0 */  0x37, 0x38, 0x30, 0x30, 0x30, 0x30, 0x20, 0x30,  // 780000 0
                    /* 0BD8 */  0x78, 0x39, 0x30, 0x30, 0x30, 0x30, 0x30, 0x20,  // x900000 
                    /* 0BE0 */  0x30, 0x78, 0x41, 0x35, 0x30, 0x30, 0x30, 0x30,  // 0xA50000
                    /* 0BE8 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,  // </DSIDyn
                    /* 0BF0 */  0x61, 0x6D, 0x69, 0x63, 0x42, 0x6C, 0x61, 0x6E,  // amicBlan
                    /* 0BF8 */  0x6B, 0x69, 0x6E, 0x67, 0x52, 0x65, 0x66, 0x72,  // kingRefr
                    /* 0C00 */  0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x4C,  // eshRateL
                    /* 0C08 */  0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44,  // ist>. <D
                    /* 0C10 */  0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69,  // SIDynami
                    /* 0C18 */  0x63, 0x48, 0x46, 0x72, 0x6F, 0x6E, 0x74, 0x50,  // cHFrontP
                    /* 0C20 */  0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74,  // orchList
                    /* 0C28 */  0x3E, 0x33, 0x31, 0x32, 0x20, 0x31, 0x35, 0x32,  // >312 152
                    /* 0C30 */  0x20, 0x37, 0x32, 0x20, 0x33, 0x32, 0x20, 0x31,  //  72 32 1
                    /* 0C38 */  0x30, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,  // 0</DSIDy
                    /* 0C40 */  0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x46, 0x72,  // namicHFr
                    /* 0C48 */  0x6F, 0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68,  // ontPorch
                    /* 0C50 */  0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // List>. <
                    /* 0C58 */  0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D,  // DSIDynam
                    /* 0C60 */  0x69, 0x63, 0x48, 0x42, 0x61, 0x63, 0x6B, 0x50,  // icHBackP
                    /* 0C68 */  0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74,  // orchList
                    /* 0C70 */  0x3E, 0x33, 0x32, 0x30, 0x20, 0x31, 0x32, 0x20,  // >320 12 
                    /* 0C78 */  0x38, 0x30, 0x20, 0x34, 0x30, 0x20, 0x31, 0x32,  // 80 40 12
                    /* 0C80 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,  // </DSIDyn
                    /* 0C88 */  0x61, 0x6D, 0x69, 0x63, 0x48, 0x42, 0x61, 0x63,  // amicHBac
                    /* 0C90 */  0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69,  // kPorchLi
                    /* 0C98 */  0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // st>. <DS
                    /* 0CA0 */  0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63,  // IDynamic
                    /* 0CA8 */  0x48, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C,  // HSyncPul
                    /* 0CB0 */  0x73, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E, 0x38,  // seList>8
                    /* 0CB8 */  0x20, 0x31, 0x36, 0x30, 0x20, 0x38, 0x20, 0x38,  //  160 8 8
                    /* 0CC0 */  0x20, 0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44,  //  8</DSID
                    /* 0CC8 */  0x79, 0x6E, 0x61, 0x6D, 0x69, 0x63, 0x48, 0x53,  // ynamicHS
                    /* 0CD0 */  0x79, 0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65,  // yncPulse
                    /* 0CD8 */  0x4C, 0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // List>. <
                    /* 0CE0 */  0x44, 0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D,  // DSIDynam
                    /* 0CE8 */  0x69, 0x63, 0x56, 0x46, 0x72, 0x6F, 0x6E, 0x74,  // icVFront
                    /* 0CF0 */  0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C, 0x69, 0x73,  // PorchLis
                    /* 0CF8 */  0x74, 0x3E, 0x35, 0x36, 0x20, 0x35, 0x36, 0x20,  // t>56 56 
                    /* 0D00 */  0x35, 0x36, 0x20, 0x35, 0x36, 0x20, 0x35, 0x36,  // 56 56 56
                    /* 0D08 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79, 0x6E,  // </DSIDyn
                    /* 0D10 */  0x61, 0x6D, 0x69, 0x63, 0x56, 0x46, 0x72, 0x6F,  // amicVFro
                    /* 0D18 */  0x6E, 0x74, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C,  // ntPorchL
                    /* 0D20 */  0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44,  // ist>. <D
                    /* 0D28 */  0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69,  // SIDynami
                    /* 0D30 */  0x63, 0x56, 0x42, 0x61, 0x63, 0x6B, 0x50, 0x6F,  // cVBackPo
                    /* 0D38 */  0x72, 0x63, 0x68, 0x4C, 0x69, 0x73, 0x74, 0x3E,  // rchList>
                    /* 0D40 */  0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x20,  // 8 8 8 8 
                    /* 0D48 */  0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,  // 8</DSIDy
                    /* 0D50 */  0x6E, 0x61, 0x6D, 0x69, 0x63, 0x56, 0x42, 0x61,  // namicVBa
                    /* 0D58 */  0x63, 0x6B, 0x50, 0x6F, 0x72, 0x63, 0x68, 0x4C,  // ckPorchL
                    /* 0D60 */  0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44,  // ist>. <D
                    /* 0D68 */  0x53, 0x49, 0x44, 0x79, 0x6E, 0x61, 0x6D, 0x69,  // SIDynami
                    /* 0D70 */  0x63, 0x56, 0x53, 0x79, 0x6E, 0x63, 0x50, 0x75,  // cVSyncPu
                    /* 0D78 */  0x6C, 0x73, 0x65, 0x4C, 0x69, 0x73, 0x74, 0x3E,  // lseList>
                    /* 0D80 */  0x38, 0x20, 0x38, 0x20, 0x38, 0x20, 0x38, 0x20,  // 8 8 8 8 
                    /* 0D88 */  0x38, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x79,  // 8</DSIDy
                    /* 0D90 */  0x6E, 0x61, 0x6D, 0x69, 0x63, 0x56, 0x53, 0x79,  // namicVSy
                    /* 0D98 */  0x6E, 0x63, 0x50, 0x75, 0x6C, 0x73, 0x65, 0x4C,  // ncPulseL
                    /* 0DA0 */  0x69, 0x73, 0x74, 0x3E, 0x0A, 0x20, 0x3C, 0x44,  // ist>. <D
                    /* 0DA8 */  0x69, 0x73, 0x70, 0x6C, 0x61, 0x79, 0x50, 0x6F,  // isplayPo
                    /* 0DB0 */  0x77, 0x65, 0x72, 0x53, 0x61, 0x76, 0x69, 0x6E,  // werSavin
                    /* 0DB8 */  0x67, 0x4D, 0x69, 0x6E, 0x52, 0x65, 0x66, 0x72,  // gMinRefr
                    /* 0DC0 */  0x65, 0x73, 0x68, 0x52, 0x61, 0x74, 0x65, 0x3E,  // eshRate>
                    /* 0DC8 */  0x30, 0x78, 0x33, 0x43, 0x30, 0x30, 0x30, 0x30,  // 0x3C0000
                    /* 0DD0 */  0x3C, 0x2F, 0x44, 0x69, 0x73, 0x70, 0x6C, 0x61,  // </Displa
                    /* 0DD8 */  0x79, 0x50, 0x6F, 0x77, 0x65, 0x72, 0x53, 0x61,  // yPowerSa
                    /* 0DE0 */  0x76, 0x69, 0x6E, 0x67, 0x4D, 0x69, 0x6E, 0x52,  // vingMinR
                    /* 0DE8 */  0x65, 0x66, 0x72, 0x65, 0x73, 0x68, 0x52, 0x61,  // efreshRa
                    /* 0DF0 */  0x74, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // te>. <DS
                    /* 0DF8 */  0x49, 0x43, 0x4D, 0x44, 0x53, 0x77, 0x61, 0x70,  // ICMDSwap
                    /* 0E00 */  0x49, 0x6E, 0x74, 0x65, 0x72, 0x66, 0x61, 0x63,  // Interfac
                    /* 0E08 */  0x65, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C,  // e>False<
                    /* 0E10 */  0x2F, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x53,  // /DSICMDS
                    /* 0E18 */  0x77, 0x61, 0x70, 0x49, 0x6E, 0x74, 0x65, 0x72,  // wapInter
                    /* 0E20 */  0x66, 0x61, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // face>. <
                    /* 0E28 */  0x44, 0x53, 0x49, 0x43, 0x4D, 0x44, 0x55, 0x73,  // DSICMDUs
                    /* 0E30 */  0x69, 0x6E, 0x67, 0x54, 0x72, 0x69, 0x67, 0x67,  // ingTrigg
                    /* 0E38 */  0x65, 0x72, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65,  // er>False
                    /* 0E40 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x4D, 0x44,  // </DSICMD
                    /* 0E48 */  0x55, 0x73, 0x69, 0x6E, 0x67, 0x54, 0x72, 0x69,  // UsingTri
                    /* 0E50 */  0x67, 0x67, 0x65, 0x72, 0x3E, 0x0A, 0x20, 0x3C,  // gger>. <
                    /* 0E58 */  0x44, 0x53, 0x49, 0x43, 0x6C, 0x6F, 0x63, 0x6B,  // DSIClock
                    /* 0E60 */  0x48, 0x53, 0x46, 0x6F, 0x72, 0x63, 0x65, 0x52,  // HSForceR
                    /* 0E68 */  0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x3E, 0x30,  // equest>0
                    /* 0E70 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x43, 0x6C, 0x6F,  // </DSIClo
                    /* 0E78 */  0x63, 0x6B, 0x48, 0x53, 0x46, 0x6F, 0x72, 0x63,  // ckHSForc
                    /* 0E80 */  0x65, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74,  // eRequest
                    /* 0E88 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,  // >. <DSIT
                    /* 0E90 */  0x45, 0x76, 0x53, 0x79, 0x6E, 0x63, 0x53, 0x74,  // EvSyncSt
                    /* 0E98 */  0x61, 0x72, 0x74, 0x50, 0x6F, 0x73, 0x3E, 0x31,  // artPos>1
                    /* 0EA0 */  0x35, 0x30, 0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // 504</DSI
                    /* 0EA8 */  0x54, 0x45, 0x76, 0x53, 0x79, 0x6E, 0x63, 0x53,  // TEvSyncS
                    /* 0EB0 */  0x74, 0x61, 0x72, 0x74, 0x50, 0x6F, 0x73, 0x3E,  // tartPos>
                    /* 0EB8 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x45,  // . <DSITE
                    /* 0EC0 */  0x76, 0x53, 0x79, 0x6E, 0x63, 0x49, 0x6E, 0x69,  // vSyncIni
                    /* 0EC8 */  0x74, 0x56, 0x61, 0x6C, 0x3E, 0x31, 0x35, 0x30,  // tVal>150
                    /* 0ED0 */  0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x45,  // 4</DSITE
                    /* 0ED8 */  0x76, 0x53, 0x79, 0x6E, 0x63, 0x49, 0x6E, 0x69,  // vSyncIni
                    /* 0EE0 */  0x74, 0x56, 0x61, 0x6C, 0x3E, 0x0A, 0x20, 0x3C,  // tVal>. <
                    /* 0EE8 */  0x44, 0x53, 0x49, 0x4C, 0x50, 0x31, 0x31, 0x41,  // DSILP11A
                    /* 0EF0 */  0x74, 0x49, 0x6E, 0x69, 0x74, 0x3E, 0x31, 0x3C,  // tInit>1<
                    /* 0EF8 */  0x2F, 0x44, 0x53, 0x49, 0x4C, 0x50, 0x31, 0x31,  // /DSILP11
                    /* 0F00 */  0x41, 0x74, 0x49, 0x6E, 0x69, 0x74, 0x3E, 0x0A,  // AtInit>.
                    /* 0F08 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43,  //  <DSIDSC
                    /* 0F10 */  0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65, 0x3E, 0x54,  // Enable>T
                    /* 0F18 */  0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // rue</DSI
                    /* 0F20 */  0x44, 0x53, 0x43, 0x45, 0x6E, 0x61, 0x62, 0x6C,  // DSCEnabl
                    /* 0F28 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 0F30 */  0x44, 0x53, 0x43, 0x4D, 0x61, 0x6A, 0x6F, 0x72,  // DSCMajor
                    /* 0F38 */  0x56, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E,  // Version>
                    /* 0F40 */  0x31, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53,  // 1</DSIDS
                    /* 0F48 */  0x43, 0x4D, 0x61, 0x6A, 0x6F, 0x72, 0x56, 0x65,  // CMajorVe
                    /* 0F50 */  0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x0A, 0x20,  // rsion>. 
                    /* 0F58 */  0x3C, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x4D,  // <DSIDSCM
                    /* 0F60 */  0x69, 0x6E, 0x6F, 0x72, 0x56, 0x65, 0x72, 0x73,  // inorVers
                    /* 0F68 */  0x69, 0x6F, 0x6E, 0x3E, 0x31, 0x3C, 0x2F, 0x44,  // ion>1</D
                    /* 0F70 */  0x53, 0x49, 0x44, 0x53, 0x43, 0x4D, 0x69, 0x6E,  // SIDSCMin
                    /* 0F78 */  0x6F, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F,  // orVersio
                    /* 0F80 */  0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // n>. <DSI
                    /* 0F88 */  0x44, 0x53, 0x43, 0x53, 0x63, 0x72, 0x56, 0x65,  // DSCScrVe
                    /* 0F90 */  0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3E, 0x30, 0x3C,  // rsion>0<
                    /* 0F98 */  0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53,  // /DSIDSCS
                    /* 0FA0 */  0x63, 0x72, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6F,  // crVersio
                    /* 0FA8 */  0x6E, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // n>. <DSI
                    /* 0FB0 */  0x44, 0x53, 0x43, 0x50, 0x72, 0x6F, 0x66, 0x69,  // DSCProfi
                    /* 0FB8 */  0x6C, 0x65, 0x49, 0x44, 0x3E, 0x38, 0x3C, 0x2F,  // leID>8</
                    /* 0FC0 */  0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x50, 0x72,  // DSIDSCPr
                    /* 0FC8 */  0x6F, 0x66, 0x69, 0x6C, 0x65, 0x49, 0x44, 0x3E,  // ofileID>
                    /* 0FD0 */  0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x44, 0x53,  // . <DSIDS
                    /* 0FD8 */  0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x57, 0x69,  // CSliceWi
                    /* 0FE0 */  0x64, 0x74, 0x68, 0x3E, 0x31, 0x32, 0x30, 0x30,  // dth>1200
                    /* 0FE8 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53, 0x43,  // </DSIDSC
                    /* 0FF0 */  0x53, 0x6C, 0x69, 0x63, 0x65, 0x57, 0x69, 0x64,  // SliceWid
                    /* 0FF8 */  0x74, 0x68, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // th>. <DS
                    /* 1000 */  0x49, 0x44, 0x53, 0x43, 0x53, 0x6C, 0x69, 0x63,  // IDSCSlic
                    /* 1008 */  0x65, 0x48, 0x65, 0x69, 0x67, 0x68, 0x74, 0x3E,  // eHeight>
                    /* 1010 */  0x34, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x44, 0x53,  // 4</DSIDS
                    /* 1018 */  0x43, 0x53, 0x6C, 0x69, 0x63, 0x65, 0x48, 0x65,  // CSliceHe
                    /* 1020 */  0x69, 0x67, 0x68, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // ight>. <
                    /* 1028 */  0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C,  // DSIDSCSl
                    /* 1030 */  0x69, 0x63, 0x65, 0x50, 0x65, 0x72, 0x50, 0x61,  // icePerPa
                    /* 1038 */  0x63, 0x6B, 0x65, 0x74, 0x3E, 0x31, 0x3C, 0x2F,  // cket>1</
                    /* 1040 */  0x44, 0x53, 0x49, 0x44, 0x53, 0x43, 0x53, 0x6C,  // DSIDSCSl
                    /* 1048 */  0x69, 0x63, 0x65, 0x50, 0x65, 0x72, 0x50, 0x61,  // icePerPa
                    /* 1050 */  0x63, 0x6B, 0x65, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // cket>. <
                    /* 1058 */  0x44, 0x53, 0x49, 0x43, 0x6F, 0x6E, 0x74, 0x72,  // DSIContr
                    /* 1060 */  0x6F, 0x6C, 0x6C, 0x65, 0x72, 0x4D, 0x61, 0x70,  // ollerMap
                    /* 1068 */  0x70, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20, 0x20,  // ping>.  
                    /* 1070 */  0x30, 0x30, 0x20, 0x30, 0x31, 0x0A, 0x20, 0x3C,  // 00 01. <
                    /* 1078 */  0x2F, 0x44, 0x53, 0x49, 0x43, 0x6F, 0x6E, 0x74,  // /DSICont
                    /* 1080 */  0x72, 0x6F, 0x6C, 0x6C, 0x65, 0x72, 0x4D, 0x61,  // rollerMa
                    /* 1088 */  0x70, 0x70, 0x69, 0x6E, 0x67, 0x3E, 0x0A, 0x20,  // pping>. 
                    /* 1090 */  0x3C, 0x44, 0x53, 0x49, 0x42, 0x69, 0x74, 0x43,  // <DSIBitC
                    /* 1098 */  0x6C, 0x6F, 0x63, 0x6B, 0x46, 0x72, 0x65, 0x71,  // lockFreq
                    /* 10A0 */  0x75, 0x65, 0x6E, 0x63, 0x79, 0x3E, 0x36, 0x38,  // uency>68
                    /* 10A8 */  0x32, 0x36, 0x38, 0x33, 0x34, 0x38, 0x38, 0x3C,  // 2683488<
                    /* 10B0 */  0x2F, 0x44, 0x53, 0x49, 0x42, 0x69, 0x74, 0x43,  // /DSIBitC
                    /* 10B8 */  0x6C, 0x6F, 0x63, 0x6B, 0x46, 0x72, 0x65, 0x71,  // lockFreq
                    /* 10C0 */  0x75, 0x65, 0x6E, 0x63, 0x79, 0x3E, 0x0A, 0x20,  // uency>. 
                    /* 10C8 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 10D0 */  0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72,  // ngCLKZer
                    /* 10D8 */  0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64,  // oOverrid
                    /* 10E0 */  0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F,  // e>True</
                    /* 10E8 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 10F0 */  0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72, 0x6F,  // gCLKZero
                    /* 10F8 */  0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,  // Override
                    /* 1100 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,  // >. <DSIT
                    /* 1108 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B,  // imingCLK
                    /* 1110 */  0x5A, 0x65, 0x72, 0x6F, 0x56, 0x61, 0x6C, 0x75,  // ZeroValu
                    /* 1118 */  0x65, 0x3E, 0x30, 0x78, 0x31, 0x38, 0x3C, 0x2F,  // e>0x18</
                    /* 1120 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 1128 */  0x67, 0x43, 0x4C, 0x4B, 0x5A, 0x65, 0x72, 0x6F,  // gCLKZero
                    /* 1130 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1138 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 1140 */  0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65,  // ngCLKPre
                    /* 1148 */  0x70, 0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72,  // pareOver
                    /* 1150 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75,  // ride>Tru
                    /* 1158 */  0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69,  // e</DSITi
                    /* 1160 */  0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50,  // mingCLKP
                    /* 1168 */  0x72, 0x65, 0x70, 0x61, 0x72, 0x65, 0x4F, 0x76,  // repareOv
                    /* 1170 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,  // erride>.
                    /* 1178 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  //  <DSITim
                    /* 1180 */  0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72,  // ingCLKPr
                    /* 1188 */  0x65, 0x70, 0x61, 0x72, 0x65, 0x56, 0x61, 0x6C,  // epareVal
                    /* 1190 */  0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C,  // ue>0x06<
                    /* 1198 */  0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // /DSITimi
                    /* 11A0 */  0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65,  // ngCLKPre
                    /* 11A8 */  0x70, 0x61, 0x72, 0x65, 0x56, 0x61, 0x6C, 0x75,  // pareValu
                    /* 11B0 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 11B8 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,  // TimingCL
                    /* 11C0 */  0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76,  // KTrailOv
                    /* 11C8 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54,  // erride>T
                    /* 11D0 */  0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // rue</DSI
                    /* 11D8 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,  // TimingCL
                    /* 11E0 */  0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C, 0x4F, 0x76,  // KTrailOv
                    /* 11E8 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,  // erride>.
                    /* 11F0 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  //  <DSITim
                    /* 11F8 */  0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x54, 0x72,  // ingCLKTr
                    /* 1200 */  0x61, 0x69, 0x6C, 0x56, 0x61, 0x6C, 0x75, 0x65,  // ailValue
                    /* 1208 */  0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F, 0x44,  // >0x06</D
                    /* 1210 */  0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // SITiming
                    /* 1218 */  0x43, 0x4C, 0x4B, 0x54, 0x72, 0x61, 0x69, 0x6C,  // CLKTrail
                    /* 1220 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1228 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 1230 */  0x6E, 0x67, 0x48, 0x53, 0x45, 0x78, 0x69, 0x74,  // ngHSExit
                    /* 1238 */  0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,  // Override
                    /* 1240 */  0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44,  // >True</D
                    /* 1248 */  0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // SITiming
                    /* 1250 */  0x48, 0x53, 0x45, 0x78, 0x69, 0x74, 0x4F, 0x76,  // HSExitOv
                    /* 1258 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,  // erride>.
                    /* 1260 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  //  <DSITim
                    /* 1268 */  0x69, 0x6E, 0x67, 0x48, 0x53, 0x45, 0x78, 0x69,  // ingHSExi
                    /* 1270 */  0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30,  // tValue>0
                    /* 1278 */  0x78, 0x31, 0x35, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // x15</DSI
                    /* 1280 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53,  // TimingHS
                    /* 1288 */  0x45, 0x78, 0x69, 0x74, 0x56, 0x61, 0x6C, 0x75,  // ExitValu
                    /* 1290 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 1298 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53,  // TimingHS
                    /* 12A0 */  0x5A, 0x65, 0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72,  // ZeroOver
                    /* 12A8 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75,  // ride>Tru
                    /* 12B0 */  0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69,  // e</DSITi
                    /* 12B8 */  0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x5A, 0x65,  // mingHSZe
                    /* 12C0 */  0x72, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69,  // roOverri
                    /* 12C8 */  0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // de>. <DS
                    /* 12D0 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48,  // ITimingH
                    /* 12D8 */  0x53, 0x5A, 0x65, 0x72, 0x6F, 0x56, 0x61, 0x6C,  // SZeroVal
                    /* 12E0 */  0x75, 0x65, 0x3E, 0x30, 0x78, 0x31, 0x34, 0x3C,  // ue>0x14<
                    /* 12E8 */  0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // /DSITimi
                    /* 12F0 */  0x6E, 0x67, 0x48, 0x53, 0x5A, 0x65, 0x72, 0x6F,  // ngHSZero
                    /* 12F8 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1300 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 1308 */  0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65, 0x70,  // ngHSPrep
                    /* 1310 */  0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72,  // areOverr
                    /* 1318 */  0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65,  // ide>True
                    /* 1320 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  // </DSITim
                    /* 1328 */  0x69, 0x6E, 0x67, 0x48, 0x53, 0x50, 0x72, 0x65,  // ingHSPre
                    /* 1330 */  0x70, 0x61, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72,  // pareOver
                    /* 1338 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // ride>. <
                    /* 1340 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 1348 */  0x67, 0x48, 0x53, 0x50, 0x72, 0x65, 0x70, 0x61,  // gHSPrepa
                    /* 1350 */  0x72, 0x65, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E,  // reValue>
                    /* 1358 */  0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F, 0x44, 0x53,  // 0x06</DS
                    /* 1360 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48,  // ITimingH
                    /* 1368 */  0x53, 0x50, 0x72, 0x65, 0x70, 0x61, 0x72, 0x65,  // SPrepare
                    /* 1370 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1378 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 1380 */  0x6E, 0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69,  // ngHSTrai
                    /* 1388 */  0x6C, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64,  // lOverrid
                    /* 1390 */  0x65, 0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F,  // e>True</
                    /* 1398 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 13A0 */  0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69, 0x6C,  // gHSTrail
                    /* 13A8 */  0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,  // Override
                    /* 13B0 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,  // >. <DSIT
                    /* 13B8 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48, 0x53, 0x54,  // imingHST
                    /* 13C0 */  0x72, 0x61, 0x69, 0x6C, 0x56, 0x61, 0x6C, 0x75,  // railValu
                    /* 13C8 */  0x65, 0x3E, 0x30, 0x78, 0x30, 0x36, 0x3C, 0x2F,  // e>0x06</
                    /* 13D0 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 13D8 */  0x67, 0x48, 0x53, 0x54, 0x72, 0x61, 0x69, 0x6C,  // gHSTrail
                    /* 13E0 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 13E8 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 13F0 */  0x6E, 0x67, 0x48, 0x53, 0x52, 0x65, 0x71, 0x75,  // ngHSRequ
                    /* 13F8 */  0x65, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72,  // estOverr
                    /* 1400 */  0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65,  // ide>True
                    /* 1408 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  // </DSITim
                    /* 1410 */  0x69, 0x6E, 0x67, 0x48, 0x53, 0x52, 0x65, 0x71,  // ingHSReq
                    /* 1418 */  0x75, 0x65, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72,  // uestOver
                    /* 1420 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // ride>. <
                    /* 1428 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 1430 */  0x67, 0x48, 0x53, 0x52, 0x65, 0x71, 0x75, 0x65,  // gHSReque
                    /* 1438 */  0x73, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E,  // stValue>
                    /* 1440 */  0x30, 0x78, 0x30, 0x37, 0x3C, 0x2F, 0x44, 0x53,  // 0x07</DS
                    /* 1448 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x48,  // ITimingH
                    /* 1450 */  0x53, 0x52, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74,  // SRequest
                    /* 1458 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1460 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 1468 */  0x6E, 0x67, 0x54, 0x41, 0x47, 0x6F, 0x4F, 0x76,  // ngTAGoOv
                    /* 1470 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54,  // erride>T
                    /* 1478 */  0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // rue</DSI
                    /* 1480 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41,  // TimingTA
                    /* 1488 */  0x47, 0x6F, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69,  // GoOverri
                    /* 1490 */  0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // de>. <DS
                    /* 1498 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,  // ITimingT
                    /* 14A0 */  0x41, 0x47, 0x6F, 0x56, 0x61, 0x6C, 0x75, 0x65,  // AGoValue
                    /* 14A8 */  0x3E, 0x30, 0x78, 0x30, 0x32, 0x3C, 0x2F, 0x44,  // >0x02</D
                    /* 14B0 */  0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // SITiming
                    /* 14B8 */  0x54, 0x41, 0x47, 0x6F, 0x56, 0x61, 0x6C, 0x75,  // TAGoValu
                    /* 14C0 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 14C8 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41,  // TimingTA
                    /* 14D0 */  0x47, 0x65, 0x74, 0x4F, 0x76, 0x65, 0x72, 0x72,  // GetOverr
                    /* 14D8 */  0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75, 0x65,  // ide>True
                    /* 14E0 */  0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  // </DSITim
                    /* 14E8 */  0x69, 0x6E, 0x67, 0x54, 0x41, 0x47, 0x65, 0x74,  // ingTAGet
                    /* 14F0 */  0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,  // Override
                    /* 14F8 */  0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49, 0x54,  // >. <DSIT
                    /* 1500 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x47,  // imingTAG
                    /* 1508 */  0x65, 0x74, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E,  // etValue>
                    /* 1510 */  0x30, 0x78, 0x30, 0x34, 0x3C, 0x2F, 0x44, 0x53,  // 0x04</DS
                    /* 1518 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,  // ITimingT
                    /* 1520 */  0x41, 0x47, 0x65, 0x74, 0x56, 0x61, 0x6C, 0x75,  // AGetValu
                    /* 1528 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 1530 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41,  // TimingTA
                    /* 1538 */  0x53, 0x75, 0x72, 0x65, 0x4F, 0x76, 0x65, 0x72,  // SureOver
                    /* 1540 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72, 0x75,  // ride>Tru
                    /* 1548 */  0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54, 0x69,  // e</DSITi
                    /* 1550 */  0x6D, 0x69, 0x6E, 0x67, 0x54, 0x41, 0x53, 0x75,  // mingTASu
                    /* 1558 */  0x72, 0x65, 0x4F, 0x76, 0x65, 0x72, 0x72, 0x69,  // reOverri
                    /* 1560 */  0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53,  // de>. <DS
                    /* 1568 */  0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x54,  // ITimingT
                    /* 1570 */  0x41, 0x53, 0x75, 0x72, 0x65, 0x56, 0x61, 0x6C,  // ASureVal
                    /* 1578 */  0x75, 0x65, 0x3E, 0x30, 0x78, 0x30, 0x30, 0x3C,  // ue>0x00<
                    /* 1580 */  0x2F, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // /DSITimi
                    /* 1588 */  0x6E, 0x67, 0x54, 0x41, 0x53, 0x75, 0x72, 0x65,  // ngTASure
                    /* 1590 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x0A, 0x20,  // Value>. 
                    /* 1598 */  0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69,  // <DSITimi
                    /* 15A0 */  0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65,  // ngCLKPre
                    /* 15A8 */  0x4F, 0x76, 0x65, 0x72, 0x72, 0x69, 0x64, 0x65,  // Override
                    /* 15B0 */  0x3E, 0x54, 0x72, 0x75, 0x65, 0x3C, 0x2F, 0x44,  // >True</D
                    /* 15B8 */  0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67,  // SITiming
                    /* 15C0 */  0x43, 0x4C, 0x4B, 0x50, 0x72, 0x65, 0x4F, 0x76,  // CLKPreOv
                    /* 15C8 */  0x65, 0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A,  // erride>.
                    /* 15D0 */  0x20, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x69, 0x6D,  //  <DSITim
                    /* 15D8 */  0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B, 0x50, 0x72,  // ingCLKPr
                    /* 15E0 */  0x65, 0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30,  // eValue>0
                    /* 15E8 */  0x78, 0x31, 0x35, 0x3C, 0x2F, 0x44, 0x53, 0x49,  // x15</DSI
                    /* 15F0 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,  // TimingCL
                    /* 15F8 */  0x4B, 0x50, 0x72, 0x65, 0x56, 0x61, 0x6C, 0x75,  // KPreValu
                    /* 1600 */  0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x44, 0x53, 0x49,  // e>. <DSI
                    /* 1608 */  0x54, 0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C,  // TimingCL
                    /* 1610 */  0x4B, 0x50, 0x6F, 0x73, 0x74, 0x4F, 0x76, 0x65,  // KPostOve
                    /* 1618 */  0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x54, 0x72,  // rride>Tr
                    /* 1620 */  0x75, 0x65, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54,  // ue</DSIT
                    /* 1628 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B,  // imingCLK
                    /* 1630 */  0x50, 0x6F, 0x73, 0x74, 0x4F, 0x76, 0x65, 0x72,  // PostOver
                    /* 1638 */  0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20, 0x3C,  // ride>. <
                    /* 1640 */  0x44, 0x53, 0x49, 0x54, 0x69, 0x6D, 0x69, 0x6E,  // DSITimin
                    /* 1648 */  0x67, 0x43, 0x4C, 0x4B, 0x50, 0x6F, 0x73, 0x74,  // gCLKPost
                    /* 1650 */  0x56, 0x61, 0x6C, 0x75, 0x65, 0x3E, 0x30, 0x78,  // Value>0x
                    /* 1658 */  0x30, 0x42, 0x3C, 0x2F, 0x44, 0x53, 0x49, 0x54,  // 0B</DSIT
                    /* 1660 */  0x69, 0x6D, 0x69, 0x6E, 0x67, 0x43, 0x4C, 0x4B,  // imingCLK
                    /* 1668 */  0x50, 0x6F, 0x73, 0x74, 0x56, 0x61, 0x6C, 0x75,  // PostValu
                    /* 1670 */  0x65, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F,  // e>.</Gro
                    /* 1678 */  0x75, 0x70, 0x3E, 0x0A, 0x3C, 0x44, 0x53, 0x49,  // up>.<DSI
                    /* 1680 */  0x49, 0x6E, 0x69, 0x74, 0x53, 0x65, 0x71, 0x75,  // InitSequ
                    /* 1688 */  0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A, 0x20, 0x46,  // ence>. F
                    /* 1690 */  0x44, 0x20, 0x30, 0x33, 0x0A, 0x20, 0x32, 0x39,  // D 03. 29
                    /* 1698 */  0x20, 0x38, 0x30, 0x20, 0x39, 0x30, 0x20, 0x30,  //  80 90 0
                    /* 16A0 */  0x30, 0x20, 0x38, 0x31, 0x20, 0x45, 0x37, 0x20,  // 0 81 E7 
                    /* 16A8 */  0x30, 0x33, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,  // 03 00 00
                    /* 16B0 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x41, 0x20, 0x31,  //  00 0A 1
                    /* 16B8 */  0x31, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20,  // 1 00 00 
                    /* 16C0 */  0x41, 0x42, 0x20, 0x33, 0x30, 0x20, 0x38, 0x30,  // AB 30 80
                    /* 16C8 */  0x20, 0x30, 0x35, 0x20, 0x45, 0x30, 0x20, 0x30,  //  05 E0 0
                    /* 16D0 */  0x39, 0x20, 0x36, 0x30, 0x20, 0x30, 0x30, 0x20,  // 9 60 00 
                    /* 16D8 */  0x30, 0x34, 0x20, 0x30, 0x34, 0x20, 0x42, 0x30,  // 04 04 B0
                    /* 16E0 */  0x20, 0x30, 0x34, 0x20, 0x42, 0x30, 0x20, 0x30,  //  04 B0 0
                    /* 16E8 */  0x32, 0x20, 0x30, 0x30, 0x20, 0x30, 0x33, 0x20,  // 2 00 03 
                    /* 16F0 */  0x35, 0x38, 0x20, 0x30, 0x30, 0x20, 0x32, 0x30,  // 58 00 20
                    /* 16F8 */  0x20, 0x30, 0x30, 0x20, 0x37, 0x32, 0x20, 0x30,  //  00 72 0
                    /* 1700 */  0x30, 0x20, 0x31, 0x30, 0x20, 0x30, 0x30, 0x20,  // 0 10 00 
                    /* 1708 */  0x30, 0x43, 0x20, 0x32, 0x30, 0x20, 0x30, 0x30,  // 0C 20 00
                    /* 1710 */  0x20, 0x30, 0x42, 0x20, 0x37, 0x31, 0x20, 0x31,  //  0B 71 1
                    /* 1718 */  0x38, 0x20, 0x30, 0x30, 0x20, 0x31, 0x30, 0x20,  // 8 00 10 
                    /* 1720 */  0x46, 0x30, 0x20, 0x30, 0x37, 0x20, 0x31, 0x30,  // F0 07 10
                    /* 1728 */  0x20, 0x32, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,  //  20 00 0
                    /* 1730 */  0x30, 0x20, 0x30, 0x46, 0x20, 0x30, 0x46, 0x20,  // 0 0F 0F 
                    /* 1738 */  0x33, 0x33, 0x20, 0x30, 0x45, 0x20, 0x31, 0x43,  // 33 0E 1C
                    /* 1740 */  0x20, 0x32, 0x41, 0x20, 0x33, 0x38, 0x20, 0x34,  //  2A 38 4
                    /* 1748 */  0x36, 0x20, 0x35, 0x34, 0x20, 0x36, 0x32, 0x20,  // 6 54 62 
                    /* 1750 */  0x36, 0x39, 0x20, 0x37, 0x30, 0x20, 0x37, 0x37,  // 69 70 77
                    /* 1758 */  0x20, 0x37, 0x39, 0x20, 0x37, 0x42, 0x20, 0x37,  //  79 7B 7
                    /* 1760 */  0x44, 0x20, 0x37, 0x45, 0x20, 0x30, 0x32, 0x20,  // D 7E 02 
                    /* 1768 */  0x30, 0x32, 0x20, 0x32, 0x32, 0x20, 0x30, 0x30,  // 02 22 00
                    /* 1770 */  0x20, 0x32, 0x41, 0x20, 0x34, 0x30, 0x20, 0x32,  //  2A 40 2
                    /* 1778 */  0x41, 0x20, 0x42, 0x45, 0x20, 0x33, 0x41, 0x20,  // A BE 3A 
                    /* 1780 */  0x46, 0x43, 0x20, 0x33, 0x41, 0x20, 0x46, 0x41,  // FC 3A FA
                    /* 1788 */  0x20, 0x33, 0x41, 0x20, 0x46, 0x38, 0x20, 0x33,  //  3A F8 3
                    /* 1790 */  0x42, 0x20, 0x33, 0x38, 0x20, 0x33, 0x42, 0x20,  // B 38 3B 
                    /* 1798 */  0x37, 0x38, 0x20, 0x33, 0x42, 0x20, 0x42, 0x36,  // 78 3B B6
                    /* 17A0 */  0x20, 0x34, 0x42, 0x20, 0x46, 0x36, 0x20, 0x34,  //  4B F6 4
                    /* 17A8 */  0x43, 0x20, 0x33, 0x34, 0x20, 0x34, 0x43, 0x20,  // C 34 4C 
                    /* 17B0 */  0x37, 0x34, 0x20, 0x35, 0x43, 0x20, 0x37, 0x34,  // 74 5C 74
                    /* 17B8 */  0x20, 0x38, 0x43, 0x20, 0x46, 0x34, 0x20, 0x30,  //  8C F4 0
                    /* 17C0 */  0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20,  // 0 00 00 
                    /* 17C8 */  0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,  // 00 00 00
                    /* 17D0 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,  //  00 00 0
                    /* 17D8 */  0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20,  // 0 00 00 
                    /* 17E0 */  0x30, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x30,  // 00. FF 0
                    /* 17E8 */  0x61, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x31, 0x31,  // a. 05 11
                    /* 17F0 */  0x20, 0x30, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20,  //  00. FF 
                    /* 17F8 */  0x46, 0x30, 0x0A, 0x20, 0x33, 0x39, 0x20, 0x35,  // F0. 39 5
                    /* 1800 */  0x31, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x0A,  // 1 00 00.
                    /* 1808 */  0x20, 0x46, 0x46, 0x20, 0x39, 0x36, 0x0A, 0x20,  //  FF 96. 
                    /* 1810 */  0x33, 0x39, 0x20, 0x32, 0x41, 0x20, 0x30, 0x30,  // 39 2A 00
                    /* 1818 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x34, 0x20, 0x41,  //  00 04 A
                    /* 1820 */  0x46, 0x0A, 0x20, 0x33, 0x39, 0x20, 0x32, 0x42,  // F. 39 2B
                    /* 1828 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,  //  00 00 0
                    /* 1830 */  0x35, 0x20, 0x44, 0x46, 0x0A, 0x20, 0x30, 0x35,  // 5 DF. 05
                    /* 1838 */  0x20, 0x32, 0x39, 0x20, 0x30, 0x30, 0x0A, 0x20,  //  29 00. 
                    /* 1840 */  0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x38, 0x63,  // 29 80 8c
                    /* 1848 */  0x20, 0x30, 0x30, 0x20, 0x38, 0x30, 0x20, 0x65,  //  00 80 e
                    /* 1850 */  0x37, 0x20, 0x43, 0x38, 0x20, 0x31, 0x34, 0x20,  // 7 C8 14 
                    /* 1858 */  0x30, 0x31, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x32,  // 01 00. 2
                    /* 1860 */  0x39, 0x20, 0x38, 0x30, 0x20, 0x38, 0x43, 0x20,  // 9 80 8C 
                    /* 1868 */  0x30, 0x30, 0x20, 0x38, 0x30, 0x20, 0x65, 0x37,  // 00 80 e7
                    /* 1870 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30,  //  00 00 0
                    /* 1878 */  0x30, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x32, 0x39,  // 0 00. 29
                    /* 1880 */  0x20, 0x38, 0x30, 0x20, 0x39, 0x34, 0x20, 0x30,  //  80 94 0
                    /* 1888 */  0x30, 0x20, 0x38, 0x30, 0x20, 0x45, 0x37, 0x20,  // 0 80 E7 
                    /* 1890 */  0x41, 0x35, 0x20, 0x30, 0x30, 0x20, 0x30, 0x31,  // A5 00 01
                    /* 1898 */  0x20, 0x30, 0x30, 0x0A, 0x20, 0x32, 0x39, 0x20,  //  00. 29 
                    /* 18A0 */  0x38, 0x30, 0x20, 0x37, 0x38, 0x20, 0x30, 0x30,  // 80 78 00
                    /* 18A8 */  0x20, 0x41, 0x43, 0x20, 0x45, 0x37, 0x20, 0x33,  //  AC E7 3
                    /* 18B0 */  0x43, 0x20, 0x37, 0x38, 0x20, 0x38, 0x32, 0x20,  // C 78 82 
                    /* 18B8 */  0x39, 0x30, 0x0A, 0x20, 0x46, 0x46, 0x20, 0x30,  // 90. FF 0
                    /* 18C0 */  0x41, 0x0A, 0x20, 0x32, 0x39, 0x20, 0x38, 0x30,  // A. 29 80
                    /* 18C8 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x39,  //  00 00 9
                    /* 18D0 */  0x63, 0x20, 0x65, 0x37, 0x20, 0x30, 0x30, 0x20,  // c e7 00 
                    /* 18D8 */  0x30, 0x30, 0x20, 0x30, 0x30, 0x20, 0x30, 0x30,  // 00 00 00
                    /* 18E0 */  0x0A, 0x20, 0x46, 0x46, 0x20, 0x31, 0x34, 0x0A,  // . FF 14.
                    /* 18E8 */  0x20, 0x32, 0x39, 0x20, 0x38, 0x30, 0x20, 0x30,  //  29 80 0
                    /* 18F0 */  0x30, 0x20, 0x30, 0x30, 0x20, 0x39, 0x63, 0x20,  // 0 00 9c 
                    /* 18F8 */  0x65, 0x37, 0x20, 0x30, 0x31, 0x20, 0x30, 0x30,  // e7 01 00
                    /* 1900 */  0x20, 0x30, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x3C,  //  00 00.<
                    /* 1908 */  0x2F, 0x44, 0x53, 0x49, 0x49, 0x6E, 0x69, 0x74,  // /DSIInit
                    /* 1910 */  0x53, 0x65, 0x71, 0x75, 0x65, 0x6E, 0x63, 0x65,  // Sequence
                    /* 1918 */  0x3E, 0x0A, 0x3C, 0x44, 0x53, 0x49, 0x54, 0x65,  // >.<DSITe
                    /* 1920 */  0x72, 0x6D, 0x53, 0x65, 0x71, 0x75, 0x65, 0x6E,  // rmSequen
                    /* 1928 */  0x63, 0x65, 0x3E, 0x0A, 0x20, 0x46, 0x44, 0x20,  // ce>. FD 
                    /* 1930 */  0x30, 0x33, 0x0A, 0x20, 0x30, 0x35, 0x20, 0x32,  // 03. 05 2
                    /* 1938 */  0x38, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x66, 0x66,  // 8 00. ff
                    /* 1940 */  0x20, 0x36, 0x34, 0x0A, 0x20, 0x30, 0x35, 0x20,  //  64. 05 
                    /* 1948 */  0x31, 0x30, 0x20, 0x30, 0x30, 0x0A, 0x20, 0x66,  // 10 00. f
                    /* 1950 */  0x66, 0x20, 0x36, 0x34, 0x0A, 0x3C, 0x2F, 0x44,  // f 64.</D
                    /* 1958 */  0x53, 0x49, 0x54, 0x65, 0x72, 0x6D, 0x53, 0x65,  // SITermSe
                    /* 1960 */  0x71, 0x75, 0x65, 0x6E, 0x63, 0x65, 0x3E, 0x0A,  // quence>.
                    /* 1968 */  0x3C, 0x47, 0x72, 0x6F, 0x75, 0x70, 0x20, 0x69,  // <Group i
                    /* 1970 */  0x64, 0x3D, 0x22, 0x42, 0x61, 0x63, 0x6B, 0x6C,  // d="Backl
                    /* 1978 */  0x69, 0x67, 0x68, 0x74, 0x20, 0x43, 0x6F, 0x6E,  // ight Con
                    /* 1980 */  0x66, 0x69, 0x67, 0x75, 0x72, 0x61, 0x74, 0x69,  // figurati
                    /* 1988 */  0x6F, 0x6E, 0x22, 0x3E, 0x0A, 0x20, 0x3C, 0x42,  // on">. <B
                    /* 1990 */  0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74,  // acklight
                    /* 1998 */  0x54, 0x79, 0x70, 0x65, 0x3E, 0x33, 0x3C, 0x2F,  // Type>3</
                    /* 19A0 */  0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68,  // Backligh
                    /* 19A8 */  0x74, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x20,  // tType>. 
                    /* 19B0 */  0x3C, 0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67,  // <Backlig
                    /* 19B8 */  0x68, 0x74, 0x53, 0x74, 0x65, 0x70, 0x73, 0x3E,  // htSteps>
                    /* 19C0 */  0x31, 0x30, 0x30, 0x3C, 0x2F, 0x42, 0x61, 0x63,  // 100</Bac
                    /* 19C8 */  0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x53, 0x74,  // klightSt
                    /* 19D0 */  0x65, 0x70, 0x73, 0x3E, 0x0A, 0x20, 0x3C, 0x42,  // eps>. <B
                    /* 19D8 */  0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74,  // acklight
                    /* 19E0 */  0x44, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x3E,  // Default>
                    /* 19E8 */  0x35, 0x30, 0x3C, 0x2F, 0x42, 0x61, 0x63, 0x6B,  // 50</Back
                    /* 19F0 */  0x6C, 0x69, 0x67, 0x68, 0x74, 0x44, 0x65, 0x66,  // lightDef
                    /* 19F8 */  0x61, 0x75, 0x6C, 0x74, 0x3E, 0x0A, 0x20, 0x3C,  // ault>. <
                    /* 1A00 */  0x42, 0x61, 0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68,  // Backligh
                    /* 1A08 */  0x74, 0x4C, 0x6F, 0x77, 0x50, 0x6F, 0x77, 0x65,  // tLowPowe
                    /* 1A10 */  0x72, 0x3E, 0x32, 0x30, 0x3C, 0x2F, 0x42, 0x61,  // r>20</Ba
                    /* 1A18 */  0x63, 0x6B, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x4C,  // cklightL
                    /* 1A20 */  0x6F, 0x77, 0x50, 0x6F, 0x77, 0x65, 0x72, 0x3E,  // owPower>
                    /* 1A28 */  0x0A, 0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68,  // . <Brigh
                    /* 1A30 */  0x74, 0x6E, 0x65, 0x73, 0x73, 0x4D, 0x69, 0x6E,  // tnessMin
                    /* 1A38 */  0x4C, 0x75, 0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63,  // Luminanc
                    /* 1A40 */  0x65, 0x3E, 0x32, 0x30, 0x30, 0x30, 0x3C, 0x2F,  // e>2000</
                    /* 1A48 */  0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E, 0x65,  // Brightne
                    /* 1A50 */  0x73, 0x73, 0x4D, 0x69, 0x6E, 0x4C, 0x75, 0x6D,  // ssMinLum
                    /* 1A58 */  0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65, 0x3E, 0x0A,  // inance>.
                    /* 1A60 */  0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74,  //  <Bright
                    /* 1A68 */  0x6E, 0x65, 0x73, 0x73, 0x4D, 0x61, 0x78, 0x4C,  // nessMaxL
                    /* 1A70 */  0x75, 0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65,  // uminance
                    /* 1A78 */  0x3E, 0x39, 0x38, 0x36, 0x37, 0x30, 0x30, 0x3C,  // >986700<
                    /* 1A80 */  0x2F, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74, 0x6E,  // /Brightn
                    /* 1A88 */  0x65, 0x73, 0x73, 0x4D, 0x61, 0x78, 0x4C, 0x75,  // essMaxLu
                    /* 1A90 */  0x6D, 0x69, 0x6E, 0x61, 0x6E, 0x63, 0x65, 0x3E,  // minance>
                    /* 1A98 */  0x0A, 0x20, 0x3C, 0x42, 0x72, 0x69, 0x67, 0x68,  // . <Brigh
                    /* 1AA0 */  0x74, 0x6E, 0x65, 0x73, 0x73, 0x52, 0x61, 0x6E,  // tnessRan
                    /* 1AA8 */  0x67, 0x65, 0x4C, 0x65, 0x76, 0x65, 0x6C, 0x30,  // geLevel0
                    /* 1AB0 */  0x3E, 0x32, 0x30, 0x30, 0x30, 0x20, 0x39, 0x38,  // >2000 98
                    /* 1AB8 */  0x36, 0x37, 0x30, 0x30, 0x20, 0x35, 0x30, 0x30,  // 6700 500
                    /* 1AC0 */  0x20, 0x32, 0x3C, 0x2F, 0x42, 0x72, 0x69, 0x67,  //  2</Brig
                    /* 1AC8 */  0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x52, 0x61,  // htnessRa
                    /* 1AD0 */  0x6E, 0x67, 0x65, 0x4C, 0x65, 0x76, 0x65, 0x6C,  // ngeLevel
                    /* 1AD8 */  0x30, 0x3E, 0x0A, 0x20, 0x3C, 0x41, 0x64, 0x61,  // 0>. <Ada
                    /* 1AE0 */  0x70, 0x74, 0x69, 0x76, 0x65, 0x42, 0x72, 0x69,  // ptiveBri
                    /* 1AE8 */  0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x46,  // ghtnessF
                    /* 1AF0 */  0x65, 0x61, 0x74, 0x75, 0x72, 0x65, 0x3E, 0x31,  // eature>1
                    /* 1AF8 */  0x3C, 0x2F, 0x41, 0x64, 0x61, 0x70, 0x74, 0x69,  // </Adapti
                    /* 1B00 */  0x76, 0x65, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74,  // veBright
                    /* 1B08 */  0x6E, 0x65, 0x73, 0x73, 0x46, 0x65, 0x61, 0x74,  // nessFeat
                    /* 1B10 */  0x75, 0x72, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x43,  // ure>. <C
                    /* 1B18 */  0x41, 0x42, 0x4C, 0x45, 0x6E, 0x61, 0x62, 0x6C,  // ABLEnabl
                    /* 1B20 */  0x65, 0x3E, 0x46, 0x61, 0x6C, 0x73, 0x65, 0x3C,  // e>False<
                    /* 1B28 */  0x2F, 0x43, 0x41, 0x42, 0x4C, 0x45, 0x6E, 0x61,  // /CABLEna
                    /* 1B30 */  0x62, 0x6C, 0x65, 0x3E, 0x0A, 0x20, 0x3C, 0x4C,  // ble>. <L
                    /* 1B38 */  0x54, 0x4D, 0x45, 0x6E, 0x61, 0x62, 0x6C, 0x65,  // TMEnable
                    /* 1B40 */  0x3E, 0x31, 0x3C, 0x2F, 0x4C, 0x54, 0x4D, 0x45,  // >1</LTME
                    /* 1B48 */  0x6E, 0x61, 0x62, 0x6C, 0x65, 0x3E, 0x0A, 0x20,  // nable>. 
                    /* 1B50 */  0x3C, 0x48, 0x44, 0x52, 0x42, 0x42, 0x72, 0x69,  // <HDRBBri
                    /* 1B58 */  0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73, 0x43,  // ghtnessC
                    /* 1B60 */  0x6F, 0x6E, 0x74, 0x72, 0x6F, 0x6C, 0x54, 0x79,  // ontrolTy
                    /* 1B68 */  0x70, 0x65, 0x3E, 0x32, 0x3C, 0x2F, 0x48, 0x44,  // pe>2</HD
                    /* 1B70 */  0x52, 0x42, 0x42, 0x72, 0x69, 0x67, 0x68, 0x74,  // RBBright
                    /* 1B78 */  0x6E, 0x65, 0x73, 0x73, 0x43, 0x6F, 0x6E, 0x74,  // nessCont
                    /* 1B80 */  0x72, 0x6F, 0x6C, 0x54, 0x79, 0x70, 0x65, 0x3E,  // rolType>
                    /* 1B88 */  0x0A, 0x20, 0x3C, 0x48, 0x44, 0x52, 0x42, 0x72,  // . <HDRBr
                    /* 1B90 */  0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73,  // ightness
                    /* 1B98 */  0x4C, 0x65, 0x76, 0x65, 0x6C, 0x4F, 0x76, 0x65,  // LevelOve
                    /* 1BA0 */  0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x31, 0x30,  // rride>10
                    /* 1BA8 */  0x30, 0x3C, 0x2F, 0x48, 0x44, 0x52, 0x42, 0x72,  // 0</HDRBr
                    /* 1BB0 */  0x69, 0x67, 0x68, 0x74, 0x6E, 0x65, 0x73, 0x73,  // ightness
                    /* 1BB8 */  0x4C, 0x65, 0x76, 0x65, 0x6C, 0x4F, 0x76, 0x65,  // LevelOve
                    /* 1BC0 */  0x72, 0x72, 0x69, 0x64, 0x65, 0x3E, 0x0A, 0x20,  // rride>. 
                    /* 1BC8 */  0x3C, 0x48, 0x44, 0x52, 0x50, 0x61, 0x6E, 0x65,  // <HDRPane
                    /* 1BD0 */  0x6C, 0x43, 0x6F, 0x6D, 0x70, 0x65, 0x6E, 0x73,  // lCompens
                    /* 1BD8 */  0x61, 0x74, 0x69, 0x6F, 0x6E, 0x46, 0x61, 0x63,  // ationFac
                    /* 1BE0 */  0x74, 0x6F, 0x72, 0x3E, 0x30, 0x3C, 0x2F, 0x48,  // tor>0</H
                    /* 1BE8 */  0x44, 0x52, 0x50, 0x61, 0x6E, 0x65, 0x6C, 0x43,  // DRPanelC
                    /* 1BF0 */  0x6F, 0x6D, 0x70, 0x65, 0x6E, 0x73, 0x61, 0x74,  // ompensat
                    /* 1BF8 */  0x69, 0x6F, 0x6E, 0x46, 0x61, 0x63, 0x74, 0x6F,  // ionFacto
                    /* 1C00 */  0x72, 0x3E, 0x0A, 0x3C, 0x2F, 0x47, 0x72, 0x6F,  // r>.</Gro
                    /* 1C08 */  0x75, 0x70, 0x3E, 0x0A, 0x00                     // up>..
                })
                If ((Arg1 == Zero))
                {
                    Return (Buffer (Zero){})
                }

                If ((Arg0 >= SizeOf (PCFG)))
                {
                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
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
                Return (RBUF) /* \_SB_.GPU0._ROM.RBUF */
            }

            Method (ROM, 3, NotSerialized)
            {
                Return (_ROM (Arg0, Arg1, Arg2))
            }

            Method (ROE1, 3, Serialized)
            {
                Name (PCFG, Buffer (0xB1)
                {
                    /* 0000 */  0x3C, 0x3F, 0x78, 0x6D, 0x6C, 0x20, 0x76, 0x65,  // <?xml ve
                    /* 0008 */  0x72, 0x73, 0x69, 0x6F, 0x6E, 0x3D, 0x27, 0x31,  // rsion='1
                    /* 0010 */  0x2E, 0x30, 0x27, 0x20, 0x65, 0x6E, 0x63, 0x6F,  // .0' enco
                    /* 0018 */  0x64, 0x69, 0x6E, 0x67, 0x3D, 0x27, 0x75, 0x74,  // ding='ut
                    /* 0020 */  0x66, 0x2D, 0x38, 0x27, 0x3F, 0x3E, 0x0A, 0x3C,  // f-8'?>.<
                    /* 0028 */  0x44, 0x50, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63,  // DPConnec
                    /* 0030 */  0x74, 0x69, 0x6F, 0x6E, 0x54, 0x79, 0x70, 0x65,  // tionType
                    /* 0038 */  0x3E, 0x31, 0x37, 0x3C, 0x2F, 0x44, 0x50, 0x43,  // >17</DPC
                    /* 0040 */  0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F,  // onnectio
                    /* 0048 */  0x6E, 0x54, 0x79, 0x70, 0x65, 0x3E, 0x0A, 0x3C,  // nType>.<
                    /* 0050 */  0x44, 0x50, 0x43, 0x6F, 0x6C, 0x6F, 0x72, 0x46,  // DPColorF
                    /* 0058 */  0x6F, 0x72, 0x6D, 0x61, 0x74, 0x3E, 0x33, 0x3C,  // ormat>3<
                    /* 0060 */  0x2F, 0x44, 0x50, 0x43, 0x6F, 0x6C, 0x6F, 0x72,  // /DPColor
                    /* 0068 */  0x46, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x3E, 0x0A,  // Format>.
                    /* 0070 */  0x3C, 0x44, 0x50, 0x4D, 0x61, 0x78, 0x4C, 0x61,  // <DPMaxLa
                    /* 0078 */  0x6E, 0x65, 0x43, 0x6F, 0x75, 0x6E, 0x74, 0x3E,  // neCount>
                    /* 0080 */  0x34, 0x3C, 0x2F, 0x44, 0x50, 0x4D, 0x61, 0x78,  // 4</DPMax
                    /* 0088 */  0x4C, 0x61, 0x6E, 0x65, 0x43, 0x6F, 0x75, 0x6E,  // LaneCoun
                    /* 0090 */  0x74, 0x3E, 0x0A, 0x3C, 0x44, 0x50, 0x45, 0x6E,  // t>.<DPEn
                    /* 0098 */  0x61, 0x62, 0x6C, 0x65, 0x53, 0x53, 0x43, 0x3E,  // ableSSC>
                    /* 00A0 */  0x31, 0x3C, 0x2F, 0x44, 0x50, 0x45, 0x6E, 0x61,  // 1</DPEna
                    /* 00A8 */  0x62, 0x6C, 0x65, 0x53, 0x53, 0x43, 0x3E, 0x0A,  // bleSSC>.
                    /* 00B0 */  0x00                                             // .
                })
                If ((Arg1 == Zero))
                {
                    Return (Buffer (Zero){})
                }

                If ((Arg0 >= SizeOf (PCFG)))
                {
                    Return (Buffer (One)
                    {
                         0x00                                             // .
                    })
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
                Return (RBUF) /* \_SB_.GPU0.ROE1.RBUF */
            }

            Method (PGRT, 2, NotSerialized)
            {
                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }

            Method (PBRT, 2, NotSerialized)
            {
                Return (Buffer (One)
                {
                     0x00                                             // .
                })
            }

            Method (CHDV, 0, NotSerialized)
            {
                Return (Package (0x01)
                {
                    Zero
                })
            }

            Method (_LID, 0, NotSerialized)  // _LID: Lid Status
            {
                Return (^^LID0._LID ())
            }

            Name (_DSD, Package (0x02)  // _DSD: Device-Specific Data
            {
                ToUUID ("daffd814-6eba-4d8c-8a91-bc9bbf4aa301") /* Device Properties for _DSD */, 
                Package (0x03)
                {
                    Package (0x02)
                    {
                        "AdrenoChipId", 
                        0x44050001
                    }, 

                    Package (0x02)
                    {
                        "AdrenoSlices", 
                        0x03
                    }, 

                    Package (0x02)
                    {
                        "AdrenoGmemMB", 
                        0x0C
                    }
                }
            })
            Name (_S0W, Zero)  // _S0W: S0 Device Wake State
            Method (_PS0, 0, NotSerialized)  // _PS0: Power State 0
            {
                Return (Zero)
            }

            Method (_PS3, 0, NotSerialized)  // _PS3: Power State 3
            {
                Return (Zero)
            }
        }

        Device (DISP)
        {
            Name (_HID, "NUBI0505")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (IDD0)
        {
            Name (_HID, "NUBI0506")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                DISP
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (PDSR)
        {
            Name (_HID, "QCOM0FFA")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                IPCR, 
                ADSS
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (BTA0)
        {
            Name (_HID, "QCOM0FEA")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                BTH0, 
                ADSS
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                If ((BTEN == 0x42544F4E))
                {
                    Return (0x0F)
                }

                Return (Zero)
            }
        }

        Device (AUDP)
        {
            Name (_HID, "QCOM1044")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (SENS)
        {
            Name (_HID, "QCOM0693")  // _HID: Hardware ID
            Name (_SUB, "CRD08480")  // _SUB: Subsystem ID
            Name (_CID, "QCOM1006")  // _CID: Compatible ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x05)  // _DEP: Dependencies
            {
                ADSS, 
                IPCR, 
                TFTP, 
                ADSP, 
                SEND
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (SENN)
        {
            Name (_HID, "QCOM1048")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x04)  // _DEP: Dependencies
            {
                ADSS, 
                IPCR, 
                ADSP, 
                SEND
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (SEND)
        {
            Name (_HID, "QCOM1047")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x05)  // _DEP: Dependencies
            {
                ADSS, 
                IPCR, 
                TFTP, 
                ADSP, 
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (AOS0)
        {
            Name (_HID, "QCOM0FEC")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                ADSS, 
                IPCR
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (SOCP)
        {
            Name (_HID, "QCOM0FFD")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Name (CDOK, 0xFF)
        Method (CDST, 0, NotSerialized)
        {
            If ((CDOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (GPOK, 0xFF)
        Method (GPST, 0, NotSerialized)
        {
            If ((GPOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (SCOK, 0xFF)
        Method (SCST, 0, NotSerialized)
        {
            If ((SCOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (CDIK, 0xFF)
        Method (CDIT, 0, NotSerialized)
        {
            If ((CDIK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (EVOK, 0xFF)
        Method (EVST, 0, NotSerialized)
        {
            If ((EVOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (SPOK, 0xFF)
        Method (SPST, 0, NotSerialized)
        {
            If ((SPOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (DPOK, 0xFF)
        Method (DPST, 0, NotSerialized)
        {
            If ((DPOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Name (GHOK, 0xFF)
        Method (GHST, 0, NotSerialized)
        {
            If ((GHOK == 0x0F))
            {
                Return (0x0F)
            }

            Return (Zero)
        }

        Device (SOCS)
        {
            Name (_HID, "QCOM103B")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x05)  // _DEP: Dependencies
            {
                PEP0, 
                IPCR, 
                GLNK, 
                ADSS, 
                CDSS
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDST ())
            }
        }

        Device (FGBC)
        {
            Name (_HID, "QCOM0F77")  // _HID: Hardware ID
            Name (_SUB, "CRD08480")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PMGL
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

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
            Name (_HID, "QCOM1005")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x05)  // _DEP: Dependencies
            {
                ADSS, 
                CDSS, 
                IPCR, 
                GLNK, 
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDST ())
            }
        }

        Device (RNG0)
        {
            Name (_HID, "QCOM0F85")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x010C3000,         // Address Base
                    0x00001000,         // Address Length
                    )
            })
        }

        Device (QCE0)
        {
            Name (_HID, "QCOM1032")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x01DE0000,         // Address Base
                    0x00020000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x01DC4000,         // Address Base
                    0x0001C000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000130,
                }
            })
        }

        Device (CDSS)
        {
            Name (_HID, "QCOM0FA6")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x06)  // _DEP: Dependencies
            {
                IPCC, 
                RPEN, 
                GLNK, 
                PIL0, 
                IPCR, 
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDST ())
            }
        }

        Device (NSP0)
        {
            Name (_HID, "QCOM0FF0")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_HRV, One)  // _HRV: Hardware Revision
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x07)  // _DEP: Dependencies
            {
                CDSS, 
                SMMU, 
                ADSP, 
                IPCR, 
                GLNK, 
                PEP0, 
                SCM0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDST ())
            }
        }

        Device (CSWT)
        {
            Name (_HID, "QCOM0FB8")  // _HID: Hardware ID
            Name (_CID, "QCOMFFDF")  // _CID: Compatible ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                CDSS, 
                SYST
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDST ())
            }
        }

        Device (GPI2)
        {
            Name (_HID, "QCOM0F88")  // _HID: Hardware ID
            Name (_UID, 0x02)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (GPST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00804000,         // Address Base
                    0x00058000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000026D,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000026E,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000026F,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000270,
                }
            })
        }

        Device (GPI1)
        {
            Name (_HID, "QCOM0F88")  // _HID: Hardware ID
            Name (_UID, One)  // _UID: Unique ID
            Name (_CCA, Zero)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (GPST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x00A04000,         // Address Base
                    0x00058000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000138,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x00000139,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000013A,
                }
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000013B,
                }
            })
        }

        Device (SCCP)
        {
            Name (_HID, "QCOM1036")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                PEP0, 
                IPCR
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (SCST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    0x000000C7,
                }
            })
        }

        Device (SECA)
        {
            Name (_HID, "QCOM0FCC")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                PEP0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDIT ())
            }
        }

        Device (CDI0)
        {
            Name (_HID, "QCOM0F2F")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                PEP0, 
                PIL0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDIT ())
            }
        }

        Device (SSGS)
        {
            Name (_HID, "QCOM1004")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (Zero)
            }
        }

        Device (DGRT)
        {
            Name (_HID, "QCOM0F13")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                IPCR
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDIT ())
            }
        }

        Device (DGCS)
        {
            Name (_HID, "QCOM0F12")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                DGRT
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDIT ())
            }
        }

        Device (DGBR)
        {
            Name (_HID, "QCOM0FFC")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                DGRT
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (CDIT ())
            }
        }

        Device (EVA0)
        {
            Name (_HID, "QCOM0FD7")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Name (_DEP, Package (0x04)  // _DEP: Dependencies
            {
                SMMU, 
                PEP0, 
                PIL0, 
                TREE
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (EVST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive, ,, )
                {
                    0x0000007E,
                }
                Memory32Fixed (ReadWrite,
                    0x0AB00000,         // Address Base
                    0x00100000,         // Address Length
                    )
            })
        }

        Device (SPSS)
        {
            Name (_HID, "QCOM0F8D")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x04)  // _DEP: Dependencies
            {
                PEP0, 
                PIL0, 
                RPEN, 
                GLNK
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (SPST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    0x00000180,
                }
                Memory32Fixed (ReadWrite,
                    0x01881028,         // Address Base
                    0x00000004,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x01881024,         // Address Base
                    0x00000004,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0188101C,         // Address Base
                    0x00000004,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x0188103C,         // Address Base
                    0x00000004,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x01882014,         // Address Base
                    0x00000004,         // Address Length
                    )
            })
        }

        Device (SPU0)
        {
            Name (_HID, "QCOM0F87")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x02)  // _DEP: Dependencies
            {
                GLNK, 
                SPSS
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (SPST ())
            }
        }

        Device (GHY0)
        {
            Name (_HID, "NUBI0510")  // _HID: Hardware ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_CCA, One)  // _CCA: Cache Coherency Attribute
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (GHST ())
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadOnly,
                    0x819F5000,         // Address Base
                    0x00001000,         // Address Length
                    )
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    0x000003E0,
                    0x000003E1,
                    0x000003E2,
                    0x000003E3,
                    0x000003E4,
                    0x000003E5,
                    0x000003E6,
                    0x000003E7,
                    0x000003E8,
                    0x000003E9,
                    0x000003EA,
                    0x000003EB,
                    0x000003EC,
                    0x000003ED,
                    0x000003EE,
                    0x000003EF,
                }
            })
        }

        Device (LLC0)
        {
            Name (_HID, "QCOM8783")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }

            Name (_CRS, ResourceTemplate ()  // _CRS: Current Resource Settings
            {
                Memory32Fixed (ReadWrite,
                    0x26800000,         // Address Base
                    0x00200000,         // Address Length
                    )
                Memory32Fixed (ReadWrite,
                    0x26C00000,         // Address Base
                    0x00200000,         // Address Length
                    )
            })
        }

        Device (SPM0)
        {
            Name (_HID, "QCOM0F0B")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (PMAP)
        {
            Name (_HID, "QCOM0F2C")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                SPM0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (PMGP)
        {
            Name (_HID, "QCOM0F2D")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                SPM0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }

        Device (ADC0)
        {
            Name (_HID, "QCOM0F11")  // _HID: Hardware ID
            Name (_SUB, "NUBI8750")  // _SUB: Subsystem ID
            Name (_UID, Zero)  // _UID: Unique ID
            Name (_DEP, Package (0x01)  // _DEP: Dependencies
            {
                SPM0
            })
            Method (_STA, 0, NotSerialized)  // _STA: Status
            {
                Return (0x0F)
            }
        }
    }
}

