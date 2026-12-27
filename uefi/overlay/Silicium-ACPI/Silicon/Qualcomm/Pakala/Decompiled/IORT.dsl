/*
 * Intel ACPI Component Architecture
 * AML/ASL+ Disassembler version 20230628 (64-bit version)
 * Copyright (c) 2000 - 2023 Intel Corporation
 * 
 * Disassembly of /tmp/tmp3g3i6p13/IORT.aml, Fri Dec 25 22:11:05 2026
 *
 * ACPI Data Table [IORT]
 *
 * Format: [HexOffset DecimalOffset ByteLength]  FieldName : FieldValue (in hex)
 */

[000h 0000 004h]                   Signature : "IORT"    [IO Remapping Table]
[004h 0004 004h]                Table Length : 000001F4
[008h 0008 001h]                    Revision : 03
[009h 0009 001h]                    Checksum : 03
[00Ah 0010 006h]                      Oem ID : "NUBIA "
[010h 0016 008h]                Oem Table ID : "NP05JGPU"
[018h 0024 004h]                Oem Revision : 00008755
[01Ch 0028 004h]             Asl Compiler ID : "PSIL"
[020h 0032 004h]       Asl Compiler Revision : 00000042

[024h 0036 004h]                  Node Count : 00000003
[028h 0040 004h]                 Node Offset : 00000030
[02Ch 0044 004h]                    Reserved : 00000000

[030h 0048 001h]                        Type : 03
[031h 0049 002h]                      Length : 0114
[033h 0051 001h]                    Revision : 00
[034h 0052 004h]                  Identifier : 00000000
[038h 0056 004h]               Mapping Count : 00000000
[03Ch 0060 004h]              Mapping Offset : 00000000

[040h 0064 008h]                Base Address : 0000000003DA0000
[048h 0072 008h]                        Span : 0000000000040000
[050h 0080 004h]                       Model : 00000003
[054h 0084 004h]       Flags (decoded below) : 00000003
                               DVM Supported : 1
                               Coherent Walk : 1
[058h 0088 004h]     Global Interrupt Offset : 0000003C
[05Ch 0092 004h]     Context Interrupt Count : 00000019
[060h 0096 004h]    Context Interrupt Offset : 0000004C
[064h 0100 004h]         PMU Interrupt Count : 00000000
[068h 0104 004h]        PMU Interrupt Offset : 00000000

[06Ch 0108 004h]                     NSgIrpt : 000002C2
[070h 0112 004h] NSgIrpt Flags (decoded below) : 00000000
                              Edge Triggered : 0
[074h 0116 004h]                  NSgCfgIrpt : 000002C2
[078h 0120 004h] NSgCfgIrpt Flags (decoded below) : 00000000
                              Edge Triggered : 0
[07Ch 0124 008h]           Context Interrupt : 00000000000002C6
[084h 0132 008h]           Context Interrupt : 00000000000002C7
[08Ch 0140 008h]           Context Interrupt : 00000000000002C8
[094h 0148 008h]           Context Interrupt : 00000000000002C9
[09Ch 0156 008h]           Context Interrupt : 00000000000002CA
[0A4h 0164 008h]           Context Interrupt : 00000000000002CB
[0ACh 0172 008h]           Context Interrupt : 00000000000002CC
[0B4h 0180 008h]           Context Interrupt : 00000000000002CD
[0BCh 0188 008h]           Context Interrupt : 00000000000002CE
[0C4h 0196 008h]           Context Interrupt : 00000000000002CF
[0CCh 0204 008h]           Context Interrupt : 00000000000002D0
[0D4h 0212 008h]           Context Interrupt : 00000000000001C6
[0DCh 0220 008h]           Context Interrupt : 00000000000001FC
[0E4h 0228 008h]           Context Interrupt : 000000000000025E
[0ECh 0236 008h]           Context Interrupt : 000000000000025F
[0F4h 0244 008h]           Context Interrupt : 0000000000000260
[0FCh 0252 008h]           Context Interrupt : 0000000000000261
[104h 0260 008h]           Context Interrupt : 00000000000002B4
[10Ch 0268 008h]           Context Interrupt : 00000000000002B6
[114h 0276 008h]           Context Interrupt : 00000000000002B9
[11Ch 0284 008h]           Context Interrupt : 00000000000002BA
[124h 0292 008h]           Context Interrupt : 00000000000002BB
[12Ch 0300 008h]           Context Interrupt : 00000000000002BD
[134h 0308 008h]           Context Interrupt : 00000000000002BE
[13Ch 0316 008h]           Context Interrupt : 00000000000002DC

[144h 0324 001h]                        Type : 01
[145h 0325 002h]                      Length : 008C
[147h 0327 001h]                    Revision : 00
[148h 0328 004h]                  Identifier : 00000001
[14Ch 0332 004h]               Mapping Count : 00000005
[150h 0336 004h]              Mapping Offset : 00000028

[154h 0340 004h]                  Node Flags : 00000000
[158h 0344 008h]           Memory Properties : [IORT Memory Access Properties]
[158h 0344 004h]             Cache Coherency : 00000001
[15Ch 0348 001h]       Hints (decoded below) : 00
                                   Transient : 0
                              Write Allocate : 0
                               Read Allocate : 0
                                    Override : 0
[15Dh 0349 002h]                    Reserved : 0000
[15Fh 0351 001h] Memory Flags (decoded below) : 01
                                   Coherency : 1
                            Device Attribute : 0
[160h 0352 001h]           Memory Size Limit : 31
[161h 0353 00Ah]                 Device Name : "\_SB.GPU0"
[16Bh 0363 001h]                     Padding : 49                                              /* I */\

[16Ch 0364 004h]                  Input base : 03030000
[170h 0368 004h]                    ID Count : 00000000
[174h 0372 004h]                 Output Base : 00000000
[178h 0376 004h]            Output Reference : 00000030
[17Ch 0380 004h]       Flags (decoded below) : 00000000
                              Single Mapping : 0

[180h 0384 004h]                  Input base : 03030020
[184h 0388 004h]                    ID Count : 00000000
[188h 0392 004h]                 Output Base : 00000007
[18Ch 0396 004h]            Output Reference : 00000030
[190h 0400 004h]       Flags (decoded below) : 00000000
                              Single Mapping : 0

[194h 0404 004h]                  Input base : 03030040
[198h 0408 004h]                    ID Count : 00000000
[19Ch 0412 004h]                 Output Base : 00000004
[1A0h 0416 004h]            Output Reference : 00000030
[1A4h 0420 004h]       Flags (decoded below) : 00000000
                              Single Mapping : 0

[1A8h 0424 004h]                  Input base : 03030060
[1ACh 0428 004h]                    ID Count : 00000000
[1B0h 0432 004h]                 Output Base : 00000005
[1B4h 0436 004h]            Output Reference : 00000030
[1B8h 0440 004h]       Flags (decoded below) : 00000000
                              Single Mapping : 0

[1BCh 0444 004h]                  Input base : 03030080
[1C0h 0448 004h]                    ID Count : 00000000
[1C4h 0452 004h]                 Output Base : 00000001
[1C8h 0456 004h]            Output Reference : 00000030
[1CCh 0460 004h]       Flags (decoded below) : 00000000
                              Single Mapping : 0

[1D0h 0464 001h]                        Type : 02
[1D1h 0465 002h]                      Length : 0024
[1D3h 0467 001h]                    Revision : 01
[1D4h 0468 004h]                  Identifier : 00000002
[1D8h 0472 004h]               Mapping Count : 00000000
[1DCh 0476 004h]              Mapping Offset : 00000000

[1E0h 0480 008h]           Memory Properties : [IORT Memory Access Properties]
[1E0h 0480 004h]             Cache Coherency : 00000001
[1E4h 0484 001h]       Hints (decoded below) : 00
                                   Transient : 0
                              Write Allocate : 0
                               Read Allocate : 0
                                    Override : 0
[1E5h 0485 002h]                    Reserved : 0000
[1E7h 0487 001h] Memory Flags (decoded below) : 01
                                   Coherency : 1
                            Device Attribute : 0
[1E8h 0488 004h]               ATS Attribute : 00000000
[1ECh 0492 004h]          PCI Segment Number : 00000000
[1F0h 0496 001h]           Memory Size Limit : 24
[1F1h 0497 002h]          PASID Capabilities : 0000
[1F3h 0499 001h]                    Reserved : 00

Raw Table Data: Length 500 (0x1F4)

    0000: 49 4F 52 54 F4 01 00 00 03 03 4E 55 42 49 41 20  // IORT......NUBIA 
    0010: 4E 50 30 35 4A 47 50 55 55 87 00 00 50 53 49 4C  // NP05JGPUU...PSIL
    0020: 42 00 00 00 03 00 00 00 30 00 00 00 00 00 00 00  // B.......0.......
    0030: 03 14 01 00 00 00 00 00 00 00 00 00 00 00 00 00  // ................
    0040: 00 00 DA 03 00 00 00 00 00 00 04 00 00 00 00 00  // ................
    0050: 03 00 00 00 03 00 00 00 3C 00 00 00 19 00 00 00  // ........<.......
    0060: 4C 00 00 00 00 00 00 00 00 00 00 00 C2 02 00 00  // L...............
    0070: 00 00 00 00 C2 02 00 00 00 00 00 00 C6 02 00 00  // ................
    0080: 00 00 00 00 C7 02 00 00 00 00 00 00 C8 02 00 00  // ................
    0090: 00 00 00 00 C9 02 00 00 00 00 00 00 CA 02 00 00  // ................
    00A0: 00 00 00 00 CB 02 00 00 00 00 00 00 CC 02 00 00  // ................
    00B0: 00 00 00 00 CD 02 00 00 00 00 00 00 CE 02 00 00  // ................
    00C0: 00 00 00 00 CF 02 00 00 00 00 00 00 D0 02 00 00  // ................
    00D0: 00 00 00 00 C6 01 00 00 00 00 00 00 FC 01 00 00  // ................
    00E0: 00 00 00 00 5E 02 00 00 00 00 00 00 5F 02 00 00  // ....^......._...
    00F0: 00 00 00 00 60 02 00 00 00 00 00 00 61 02 00 00  // ....`.......a...
    0100: 00 00 00 00 B4 02 00 00 00 00 00 00 B6 02 00 00  // ................
    0110: 00 00 00 00 B9 02 00 00 00 00 00 00 BA 02 00 00  // ................
    0120: 00 00 00 00 BB 02 00 00 00 00 00 00 BD 02 00 00  // ................
    0130: 00 00 00 00 BE 02 00 00 00 00 00 00 DC 02 00 00  // ................
    0140: 00 00 00 00 01 8C 00 00 01 00 00 00 05 00 00 00  // ................
    0150: 28 00 00 00 00 00 00 00 01 00 00 00 00 00 00 01  // (...............
    0160: 31 5C 5F 53 42 2E 47 50 55 30 00 00 00 00 03 03  // 1\_SB.GPU0......
    0170: 00 00 00 00 00 00 00 00 30 00 00 00 00 00 00 00  // ........0.......
    0180: 20 00 03 03 00 00 00 00 07 00 00 00 30 00 00 00  //  ...........0...
    0190: 00 00 00 00 40 00 03 03 00 00 00 00 04 00 00 00  // ....@...........
    01A0: 30 00 00 00 00 00 00 00 60 00 03 03 00 00 00 00  // 0.......`.......
    01B0: 05 00 00 00 30 00 00 00 00 00 00 00 80 00 03 03  // ....0...........
    01C0: 00 00 00 00 01 00 00 00 30 00 00 00 00 00 00 00  // ........0.......
    01D0: 02 24 00 01 02 00 00 00 00 00 00 00 00 00 00 00  // .$..............
    01E0: 01 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00  // ................
    01F0: 24 00 00 00                                      // $...
