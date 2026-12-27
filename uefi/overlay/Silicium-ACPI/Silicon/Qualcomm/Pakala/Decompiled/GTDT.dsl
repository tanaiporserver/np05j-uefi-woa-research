/*
 * Intel ACPI Component Architecture
 * AML/ASL+ Disassembler version 20230628 (64-bit version)
 * Copyright (c) 2000 - 2023 Intel Corporation
 * 
 * Disassembly of /tmp/tmp3g3i6p13/GTDT.aml, Fri Dec 25 22:11:04 2026
 *
 * ACPI Data Table [GTDT]
 *
 * Format: [HexOffset DecimalOffset ByteLength]  FieldName : FieldValue (in hex)
 */

[000h 0000 004h]                   Signature : "GTDT"    [Generic Timer Description Table]
[004h 0004 004h]                Table Length : 00000068
[008h 0008 001h]                    Revision : 03
[009h 0009 001h]                    Checksum : 47
[00Ah 0010 006h]                      Oem ID : "QCOM  "
[010h 0016 008h]                Oem Table ID : "PAKALA  "
[018h 0024 004h]                Oem Revision : 00008750
[01Ch 0028 004h]             Asl Compiler ID : "PSIL"
[020h 0032 004h]       Asl Compiler Revision : 00000042

[024h 0036 008h]       Counter Block Address : FFFFFFFFFFFFFFFF
[02Ch 0044 004h]                    Reserved : 00000000

[030h 0048 004h]        Secure EL1 Interrupt : 0000001D
[034h 0052 004h]   EL1 Flags (decoded below) : 00000004
                                Trigger Mode : 0
                                    Polarity : 0
                                   Always On : 1

[038h 0056 004h]    Non-Secure EL1 Interrupt : 0000001E
[03Ch 0060 004h]  NEL1 Flags (decoded below) : 00000004
                                Trigger Mode : 0
                                    Polarity : 0
                                   Always On : 1

[040h 0064 004h]     Virtual Timer Interrupt : 0000001B
[044h 0068 004h]    VT Flags (decoded below) : 00000004
                                Trigger Mode : 0
                                    Polarity : 0
                                   Always On : 1

[048h 0072 004h]    Non-Secure EL2 Interrupt : 0000001A
[04Ch 0076 004h]  NEL2 Flags (decoded below) : 00000004
                                Trigger Mode : 0
                                    Polarity : 0
                                   Always On : 1
[050h 0080 008h]  Counter Read Block Address : FFFFFFFFFFFFFFFF

[058h 0088 004h]        Platform Timer Count : 00000000
[05Ch 0092 004h]       Platform Timer Offset : 00000000
[060h 0096 004h]      Virtual EL2 Timer GSIV : 00000000
[064h 0100 004h]     Virtual EL2 Timer Flags : 00000000

Raw Table Data: Length 104 (0x68)

    0000: 47 54 44 54 68 00 00 00 03 47 51 43 4F 4D 20 20  // GTDTh....GQCOM  
    0010: 50 41 4B 41 4C 41 20 20 50 87 00 00 50 53 49 4C  // PAKALA  P...PSIL
    0020: 42 00 00 00 FF FF FF FF FF FF FF FF 00 00 00 00  // B...............
    0030: 1D 00 00 00 04 00 00 00 1E 00 00 00 04 00 00 00  // ................
    0040: 1B 00 00 00 04 00 00 00 1A 00 00 00 04 00 00 00  // ................
    0050: FF FF FF FF FF FF FF FF 00 00 00 00 00 00 00 00  // ................
    0060: 00 00 00 00 00 00 00 00                          // ........
