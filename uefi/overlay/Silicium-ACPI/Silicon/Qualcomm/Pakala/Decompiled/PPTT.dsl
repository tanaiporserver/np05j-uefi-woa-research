/*
 * Intel ACPI Component Architecture
 * AML/ASL+ Disassembler version 20230628 (64-bit version)
 * Copyright (c) 2000 - 2023 Intel Corporation
 * 
 * Disassembly of /tmp/tmp3g3i6p13/PPTT.aml, Fri Dec 25 22:11:04 2026
 *
 * ACPI Data Table [PPTT]
 *
 * Format: [HexOffset DecimalOffset ByteLength]  FieldName : FieldValue (in hex)
 */

[000h 0000 004h]                   Signature : "PPTT"    [Processor Properties Topology Table]
[004h 0004 004h]                Table Length : 00000340
[008h 0008 001h]                    Revision : 03
[009h 0009 001h]                    Checksum : 79
[00Ah 0010 006h]                      Oem ID : "QCOM  "
[010h 0016 008h]                Oem Table ID : "PAKALA  "
[018h 0024 004h]                Oem Revision : 00008750
[01Ch 0028 004h]             Asl Compiler ID : "PSIL"
[020h 0032 004h]       Asl Compiler Revision : 00000042


[024h 0036 001h]               Subtable Type : 01 [Cache Type]
[025h 0037 001h]                      Length : 1C
[026h 0038 002h]                    Reserved : 0000
[028h 0040 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[02Ch 0044 004h]         Next Level of Cache : 00000000
[030h 0048 004h]                        Size : 00C00000
[034h 0052 004h]              Number of Sets : 00004000
[038h 0056 001h]               Associativity : 0C
[039h 0057 001h]                  Attributes : 0A
                             Allocation Type : 2
                                  Cache Type : 2
                                Write Policy : 0
[03Ah 0058 002h]                   Line Size : 0040
[03Ch 0060 004h]                    Cache ID : 00000100

[040h 0064 001h]               Subtable Type : 01 [Cache Type]
[041h 0065 001h]                      Length : 1C
[042h 0066 002h]                    Reserved : 0000
[044h 0068 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[048h 0072 004h]         Next Level of Cache : 00000000
[04Ch 0076 004h]                        Size : 00C00000
[050h 0080 004h]              Number of Sets : 00004000
[054h 0084 001h]               Associativity : 0C
[055h 0085 001h]                  Attributes : 0A
                             Allocation Type : 2
                                  Cache Type : 2
                                Write Policy : 0
[056h 0086 002h]                   Line Size : 0040
[058h 0088 004h]                    Cache ID : 00000200

[05Ch 0092 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[05Dh 0093 001h]                      Length : 14
[05Eh 0094 002h]                    Reserved : 0000
[060h 0096 004h]       Flags (decoded below) : 00000001
                            Physical package : 1
                     ACPI Processor ID valid : 0
                       Processor is a thread : 0
                              Node is a leaf : 0
                    Identical Implementation : 0
[064h 0100 004h]                      Parent : 00000000
[068h 0104 004h]           ACPI Processor ID : 00000000
[06Ch 0108 004h]     Private Resource Number : 00000000

[070h 0112 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[071h 0113 001h]                      Length : 18
[072h 0114 002h]                    Reserved : 0000
[074h 0116 004h]       Flags (decoded below) : 00000012
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 0
                    Identical Implementation : 1
[078h 0120 004h]                      Parent : 0000005C
[07Ch 0124 004h]           ACPI Processor ID : 00000010
[080h 0128 004h]     Private Resource Number : 00000001
[084h 0132 004h]            Private Resource : 00000024

[088h 0136 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[089h 0137 001h]                      Length : 18
[08Ah 0138 002h]                    Reserved : 0000
[08Ch 0140 004h]       Flags (decoded below) : 00000012
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 0
                    Identical Implementation : 1
[090h 0144 004h]                      Parent : 0000005C
[094h 0148 004h]           ACPI Processor ID : 00000011
[098h 0152 004h]     Private Resource Number : 00000001
[09Ch 0156 004h]            Private Resource : 00000040

[0A0h 0160 001h]               Subtable Type : 01 [Cache Type]
[0A1h 0161 001h]                      Length : 1C
[0A2h 0162 002h]                    Reserved : 0000
[0A4h 0164 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[0A8h 0168 004h]         Next Level of Cache : 00000000
[0ACh 0172 004h]                        Size : 0000C000
[0B0h 0176 004h]              Number of Sets : 00000080
[0B4h 0180 001h]               Associativity : 06
[0B5h 0181 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[0B6h 0182 002h]                   Line Size : 0040
[0B8h 0184 004h]                    Cache ID : 00000010

[0BCh 0188 001h]               Subtable Type : 01 [Cache Type]
[0BDh 0189 001h]                      Length : 1C
[0BEh 0190 002h]                    Reserved : 0000
[0C0h 0192 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[0C4h 0196 004h]         Next Level of Cache : 00000000
[0C8h 0200 004h]                        Size : 00020000
[0CCh 0204 004h]              Number of Sets : 00000100
[0D0h 0208 001h]               Associativity : 08
[0D1h 0209 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[0D2h 0210 002h]                   Line Size : 0040
[0D4h 0212 004h]                    Cache ID : 00000011

[0D8h 0216 001h]               Subtable Type : 01 [Cache Type]
[0D9h 0217 001h]                      Length : 1C
[0DAh 0218 002h]                    Reserved : 0000
[0DCh 0220 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[0E0h 0224 004h]         Next Level of Cache : 00000000
[0E4h 0228 004h]                        Size : 0000C000
[0E8h 0232 004h]              Number of Sets : 00000080
[0ECh 0236 001h]               Associativity : 06
[0EDh 0237 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[0EEh 0238 002h]                   Line Size : 0040
[0F0h 0240 004h]                    Cache ID : 00000012

[0F4h 0244 001h]               Subtable Type : 01 [Cache Type]
[0F5h 0245 001h]                      Length : 1C
[0F6h 0246 002h]                    Reserved : 0000
[0F8h 0248 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[0FCh 0252 004h]         Next Level of Cache : 00000000
[100h 0256 004h]                        Size : 00020000
[104h 0260 004h]              Number of Sets : 00000100
[108h 0264 001h]               Associativity : 08
[109h 0265 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[10Ah 0266 002h]                   Line Size : 0040
[10Ch 0268 004h]                    Cache ID : 00000013

[110h 0272 001h]               Subtable Type : 01 [Cache Type]
[111h 0273 001h]                      Length : 1C
[112h 0274 002h]                    Reserved : 0000
[114h 0276 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[118h 0280 004h]         Next Level of Cache : 00000000
[11Ch 0284 004h]                        Size : 0000C000
[120h 0288 004h]              Number of Sets : 00000080
[124h 0292 001h]               Associativity : 06
[125h 0293 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[126h 0294 002h]                   Line Size : 0040
[128h 0296 004h]                    Cache ID : 00000014

[12Ch 0300 001h]               Subtable Type : 01 [Cache Type]
[12Dh 0301 001h]                      Length : 1C
[12Eh 0302 002h]                    Reserved : 0000
[130h 0304 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[134h 0308 004h]         Next Level of Cache : 00000000
[138h 0312 004h]                        Size : 00020000
[13Ch 0316 004h]              Number of Sets : 00000100
[140h 0320 001h]               Associativity : 08
[141h 0321 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[142h 0322 002h]                   Line Size : 0040
[144h 0324 004h]                    Cache ID : 00000015

[148h 0328 001h]               Subtable Type : 01 [Cache Type]
[149h 0329 001h]                      Length : 1C
[14Ah 0330 002h]                    Reserved : 0000
[14Ch 0332 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[150h 0336 004h]         Next Level of Cache : 00000000
[154h 0340 004h]                        Size : 0000C000
[158h 0344 004h]              Number of Sets : 00000080
[15Ch 0348 001h]               Associativity : 06
[15Dh 0349 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[15Eh 0350 002h]                   Line Size : 0040
[160h 0352 004h]                    Cache ID : 00000016

[164h 0356 001h]               Subtable Type : 01 [Cache Type]
[165h 0357 001h]                      Length : 1C
[166h 0358 002h]                    Reserved : 0000
[168h 0360 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[16Ch 0364 004h]         Next Level of Cache : 00000000
[170h 0368 004h]                        Size : 00020000
[174h 0372 004h]              Number of Sets : 00000100
[178h 0376 001h]               Associativity : 08
[179h 0377 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[17Ah 0378 002h]                   Line Size : 0040
[17Ch 0380 004h]                    Cache ID : 00000017

[180h 0384 001h]               Subtable Type : 01 [Cache Type]
[181h 0385 001h]                      Length : 1C
[182h 0386 002h]                    Reserved : 0000
[184h 0388 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[188h 0392 004h]         Next Level of Cache : 00000000
[18Ch 0396 004h]                        Size : 0000C000
[190h 0400 004h]              Number of Sets : 00000080
[194h 0404 001h]               Associativity : 06
[195h 0405 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[196h 0406 002h]                   Line Size : 0040
[198h 0408 004h]                    Cache ID : 00000018

[19Ch 0412 001h]               Subtable Type : 01 [Cache Type]
[19Dh 0413 001h]                      Length : 1C
[19Eh 0414 002h]                    Reserved : 0000
[1A0h 0416 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[1A4h 0420 004h]         Next Level of Cache : 00000000
[1A8h 0424 004h]                        Size : 00020000
[1ACh 0428 004h]              Number of Sets : 00000100
[1B0h 0432 001h]               Associativity : 08
[1B1h 0433 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[1B2h 0434 002h]                   Line Size : 0040
[1B4h 0436 004h]                    Cache ID : 00000019

[1B8h 0440 001h]               Subtable Type : 01 [Cache Type]
[1B9h 0441 001h]                      Length : 1C
[1BAh 0442 002h]                    Reserved : 0000
[1BCh 0444 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[1C0h 0448 004h]         Next Level of Cache : 00000000
[1C4h 0452 004h]                        Size : 0000C000
[1C8h 0456 004h]              Number of Sets : 00000080
[1CCh 0460 001h]               Associativity : 06
[1CDh 0461 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[1CEh 0462 002h]                   Line Size : 0040
[1D0h 0464 004h]                    Cache ID : 0000001A

[1D4h 0468 001h]               Subtable Type : 01 [Cache Type]
[1D5h 0469 001h]                      Length : 1C
[1D6h 0470 002h]                    Reserved : 0000
[1D8h 0472 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[1DCh 0476 004h]         Next Level of Cache : 00000000
[1E0h 0480 004h]                        Size : 00020000
[1E4h 0484 004h]              Number of Sets : 00000100
[1E8h 0488 001h]               Associativity : 08
[1E9h 0489 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[1EAh 0490 002h]                   Line Size : 0040
[1ECh 0492 004h]                    Cache ID : 0000001B

[1F0h 0496 001h]               Subtable Type : 01 [Cache Type]
[1F1h 0497 001h]                      Length : 1C
[1F2h 0498 002h]                    Reserved : 0000
[1F4h 0500 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[1F8h 0504 004h]         Next Level of Cache : 00000000
[1FCh 0508 004h]                        Size : 00018000
[200h 0512 004h]              Number of Sets : 00000100
[204h 0516 001h]               Associativity : 06
[205h 0517 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[206h 0518 002h]                   Line Size : 0040
[208h 0520 004h]                    Cache ID : 00000020

[20Ch 0524 001h]               Subtable Type : 01 [Cache Type]
[20Dh 0525 001h]                      Length : 1C
[20Eh 0526 002h]                    Reserved : 0000
[210h 0528 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[214h 0532 004h]         Next Level of Cache : 00000000
[218h 0536 004h]                        Size : 00030000
[21Ch 0540 004h]              Number of Sets : 00000200
[220h 0544 001h]               Associativity : 06
[221h 0545 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[222h 0546 002h]                   Line Size : 0040
[224h 0548 004h]                    Cache ID : 00000021

[228h 0552 001h]               Subtable Type : 01 [Cache Type]
[229h 0553 001h]                      Length : 1C
[22Ah 0554 002h]                    Reserved : 0000
[22Ch 0556 004h]       Flags (decoded below) : 000000FF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 1
                             Line Size valid : 1
                              Cache ID valid : 1
[230h 0560 004h]         Next Level of Cache : 00000000
[234h 0564 004h]                        Size : 00018000
[238h 0568 004h]              Number of Sets : 00000100
[23Ch 0572 001h]               Associativity : 06
[23Dh 0573 001h]                  Attributes : 02
                             Allocation Type : 2
                                  Cache Type : 0
                                Write Policy : 0
[23Eh 0574 002h]                   Line Size : 0040
[240h 0576 004h]                    Cache ID : 00000022

[244h 0580 001h]               Subtable Type : 01 [Cache Type]
[245h 0581 001h]                      Length : 1C
[246h 0582 002h]                    Reserved : 0000
[248h 0584 004h]       Flags (decoded below) : 000000DF
                                  Size valid : 1
                        Number of Sets valid : 1
                         Associativity valid : 1
                       Allocation Type valid : 1
                            Cache Type valid : 1
                          Write Policy valid : 0
                             Line Size valid : 1
                              Cache ID valid : 1
[24Ch 0588 004h]         Next Level of Cache : 00000000
[250h 0592 004h]                        Size : 00030000
[254h 0596 004h]              Number of Sets : 00000200
[258h 0600 001h]               Associativity : 06
[259h 0601 001h]                  Attributes : 04
                             Allocation Type : 0
                                  Cache Type : 1
                                Write Policy : 0
[25Ah 0602 002h]                   Line Size : 0040
[25Ch 0604 004h]                    Cache ID : 00000023

[260h 0608 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[261h 0609 001h]                      Length : 1C
[262h 0610 002h]                    Reserved : 0000
[264h 0612 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[268h 0616 004h]                      Parent : 00000070
[26Ch 0620 004h]           ACPI Processor ID : 00000000
[270h 0624 004h]     Private Resource Number : 00000002
[274h 0628 004h]            Private Resource : 000000A0
[278h 0632 004h]            Private Resource : 000000BC

[27Ch 0636 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[27Dh 0637 001h]                      Length : 1C
[27Eh 0638 002h]                    Reserved : 0000
[280h 0640 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[284h 0644 004h]                      Parent : 00000070
[288h 0648 004h]           ACPI Processor ID : 00000001
[28Ch 0652 004h]     Private Resource Number : 00000002
[290h 0656 004h]            Private Resource : 000000D8
[294h 0660 004h]            Private Resource : 000000F4

[298h 0664 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[299h 0665 001h]                      Length : 1C
[29Ah 0666 002h]                    Reserved : 0000
[29Ch 0668 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[2A0h 0672 004h]                      Parent : 00000070
[2A4h 0676 004h]           ACPI Processor ID : 00000002
[2A8h 0680 004h]     Private Resource Number : 00000002
[2ACh 0684 004h]            Private Resource : 00000110
[2B0h 0688 004h]            Private Resource : 0000012C

[2B4h 0692 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[2B5h 0693 001h]                      Length : 1C
[2B6h 0694 002h]                    Reserved : 0000
[2B8h 0696 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[2BCh 0700 004h]                      Parent : 00000070
[2C0h 0704 004h]           ACPI Processor ID : 00000003
[2C4h 0708 004h]     Private Resource Number : 00000002
[2C8h 0712 004h]            Private Resource : 00000148
[2CCh 0716 004h]            Private Resource : 00000164

[2D0h 0720 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[2D1h 0721 001h]                      Length : 1C
[2D2h 0722 002h]                    Reserved : 0000
[2D4h 0724 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[2D8h 0728 004h]                      Parent : 00000070
[2DCh 0732 004h]           ACPI Processor ID : 00000004
[2E0h 0736 004h]     Private Resource Number : 00000002
[2E4h 0740 004h]            Private Resource : 00000180
[2E8h 0744 004h]            Private Resource : 0000019C

[2ECh 0748 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[2EDh 0749 001h]                      Length : 1C
[2EEh 0750 002h]                    Reserved : 0000
[2F0h 0752 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[2F4h 0756 004h]                      Parent : 00000070
[2F8h 0760 004h]           ACPI Processor ID : 00000005
[2FCh 0764 004h]     Private Resource Number : 00000002
[300h 0768 004h]            Private Resource : 000001B8
[304h 0772 004h]            Private Resource : 000001D4

[308h 0776 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[309h 0777 001h]                      Length : 1C
[30Ah 0778 002h]                    Reserved : 0000
[30Ch 0780 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[310h 0784 004h]                      Parent : 00000088
[314h 0788 004h]           ACPI Processor ID : 00000006
[318h 0792 004h]     Private Resource Number : 00000002
[31Ch 0796 004h]            Private Resource : 000001F0
[320h 0800 004h]            Private Resource : 0000020C

[324h 0804 001h]               Subtable Type : 00 [Processor Hierarchy Node]
[325h 0805 001h]                      Length : 1C
[326h 0806 002h]                    Reserved : 0000
[328h 0808 004h]       Flags (decoded below) : 0000000A
                            Physical package : 0
                     ACPI Processor ID valid : 1
                       Processor is a thread : 0
                              Node is a leaf : 1
                    Identical Implementation : 0
[32Ch 0812 004h]                      Parent : 00000088
[330h 0816 004h]           ACPI Processor ID : 00000007
[334h 0820 004h]     Private Resource Number : 00000002
[338h 0824 004h]            Private Resource : 00000228
[33Ch 0828 004h]            Private Resource : 00000244

Raw Table Data: Length 832 (0x340)

    0000: 50 50 54 54 40 03 00 00 03 79 51 43 4F 4D 20 20  // PPTT@....yQCOM  
    0010: 50 41 4B 41 4C 41 20 20 50 87 00 00 50 53 49 4C  // PAKALA  P...PSIL
    0020: 42 00 00 00 01 1C 00 00 FF 00 00 00 00 00 00 00  // B...............
    0030: 00 00 C0 00 00 40 00 00 0C 0A 40 00 00 01 00 00  // .....@....@.....
    0040: 01 1C 00 00 FF 00 00 00 00 00 00 00 00 00 C0 00  // ................
    0050: 00 40 00 00 0C 0A 40 00 00 02 00 00 00 14 00 00  // .@....@.........
    0060: 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  // ................
    0070: 00 18 00 00 12 00 00 00 5C 00 00 00 10 00 00 00  // ........\.......
    0080: 01 00 00 00 24 00 00 00 00 18 00 00 12 00 00 00  // ....$...........
    0090: 5C 00 00 00 11 00 00 00 01 00 00 00 40 00 00 00  // \...........@...
    00A0: 01 1C 00 00 FF 00 00 00 00 00 00 00 00 C0 00 00  // ................
    00B0: 80 00 00 00 06 02 40 00 10 00 00 00 01 1C 00 00  // ......@.........
    00C0: DF 00 00 00 00 00 00 00 00 00 02 00 00 01 00 00  // ................
    00D0: 08 04 40 00 11 00 00 00 01 1C 00 00 FF 00 00 00  // ..@.............
    00E0: 00 00 00 00 00 C0 00 00 80 00 00 00 06 02 40 00  // ..............@.
    00F0: 12 00 00 00 01 1C 00 00 DF 00 00 00 00 00 00 00  // ................
    0100: 00 00 02 00 00 01 00 00 08 04 40 00 13 00 00 00  // ..........@.....
    0110: 01 1C 00 00 FF 00 00 00 00 00 00 00 00 C0 00 00  // ................
    0120: 80 00 00 00 06 02 40 00 14 00 00 00 01 1C 00 00  // ......@.........
    0130: DF 00 00 00 00 00 00 00 00 00 02 00 00 01 00 00  // ................
    0140: 08 04 40 00 15 00 00 00 01 1C 00 00 FF 00 00 00  // ..@.............
    0150: 00 00 00 00 00 C0 00 00 80 00 00 00 06 02 40 00  // ..............@.
    0160: 16 00 00 00 01 1C 00 00 DF 00 00 00 00 00 00 00  // ................
    0170: 00 00 02 00 00 01 00 00 08 04 40 00 17 00 00 00  // ..........@.....
    0180: 01 1C 00 00 FF 00 00 00 00 00 00 00 00 C0 00 00  // ................
    0190: 80 00 00 00 06 02 40 00 18 00 00 00 01 1C 00 00  // ......@.........
    01A0: DF 00 00 00 00 00 00 00 00 00 02 00 00 01 00 00  // ................
    01B0: 08 04 40 00 19 00 00 00 01 1C 00 00 FF 00 00 00  // ..@.............
    01C0: 00 00 00 00 00 C0 00 00 80 00 00 00 06 02 40 00  // ..............@.
    01D0: 1A 00 00 00 01 1C 00 00 DF 00 00 00 00 00 00 00  // ................
    01E0: 00 00 02 00 00 01 00 00 08 04 40 00 1B 00 00 00  // ..........@.....
    01F0: 01 1C 00 00 FF 00 00 00 00 00 00 00 00 80 01 00  // ................
    0200: 00 01 00 00 06 02 40 00 20 00 00 00 01 1C 00 00  // ......@. .......
    0210: DF 00 00 00 00 00 00 00 00 00 03 00 00 02 00 00  // ................
    0220: 06 04 40 00 21 00 00 00 01 1C 00 00 FF 00 00 00  // ..@.!...........
    0230: 00 00 00 00 00 80 01 00 00 01 00 00 06 02 40 00  // ..............@.
    0240: 22 00 00 00 01 1C 00 00 DF 00 00 00 00 00 00 00  // "...............
    0250: 00 00 03 00 00 02 00 00 06 04 40 00 23 00 00 00  // ..........@.#...
    0260: 00 1C 00 00 0A 00 00 00 70 00 00 00 00 00 00 00  // ........p.......
    0270: 02 00 00 00 A0 00 00 00 BC 00 00 00 00 1C 00 00  // ................
    0280: 0A 00 00 00 70 00 00 00 01 00 00 00 02 00 00 00  // ....p...........
    0290: D8 00 00 00 F4 00 00 00 00 1C 00 00 0A 00 00 00  // ................
    02A0: 70 00 00 00 02 00 00 00 02 00 00 00 10 01 00 00  // p...............
    02B0: 2C 01 00 00 00 1C 00 00 0A 00 00 00 70 00 00 00  // ,...........p...
    02C0: 03 00 00 00 02 00 00 00 48 01 00 00 64 01 00 00  // ........H...d...
    02D0: 00 1C 00 00 0A 00 00 00 70 00 00 00 04 00 00 00  // ........p.......
    02E0: 02 00 00 00 80 01 00 00 9C 01 00 00 00 1C 00 00  // ................
    02F0: 0A 00 00 00 70 00 00 00 05 00 00 00 02 00 00 00  // ....p...........
    0300: B8 01 00 00 D4 01 00 00 00 1C 00 00 0A 00 00 00  // ................
    0310: 88 00 00 00 06 00 00 00 02 00 00 00 F0 01 00 00  // ................
    0320: 0C 02 00 00 00 1C 00 00 0A 00 00 00 88 00 00 00  // ................
    0330: 07 00 00 00 02 00 00 00 28 02 00 00 44 02 00 00  // ........(...D...
