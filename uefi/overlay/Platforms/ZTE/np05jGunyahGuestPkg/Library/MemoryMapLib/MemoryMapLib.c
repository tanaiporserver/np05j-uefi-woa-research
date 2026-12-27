/*
 * MemoryMapLib.c — Pure Gunyah EL2 Guest IPA Memory Map (NP05J SM8750P, 64 MiB @ 0x80000000)
 * Strictly preserves Guest DTB @ 0x82000000 and Handoff Mailbox @ 0x800F0000!
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include <Library/MemoryMapLib.h>

STATIC
EFI_MEMORY_REGION_DESCRIPTOR
gMemoryDescriptor[] = {
  // Name,             Address,    Length,     HobOption, ResourceAttribute, ArmAttributes, ResourceType, MemoryType

  // Guest Low RAM (BootShim staging + Handoff Mailbox @ 0x800F0000)
  {"BootShim_Stage",   0x80000000, 0x000F0000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"Guest_Mailbox",    0x800F0000, 0x00010000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK},
  {"BootShim_Tail",    0x80100000, 0x00100000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},

  // Relocated EDK2 UEFI FD (FD_BASE = 0x80200000, FD_SIZE = 0x00180000 + 512 KiB guard)
  {"UEFI_FD",          0x80200000, 0x00200000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},

  // UEFI Primary Stack (PcdCPUCoresStackBase = 0x80400000, Size = 0x40000)
  {"UEFI_Stack",       0x80400000, 0x00040000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},

  // DXE Heap (27.5 MiB strictly below Gunyah RM-patched Guest DTB @ 0x82000000)
  {"DXE_Heap",         0x80440000, 0x01BC0000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv,   WRITE_BACK},

  // Gunyah RM-Patched Guest DTB @ 0x82000000 (64 KiB, strictly reserved across SEC/DXE/EBS!)
  {"Guest_DTB",        0x82000000, 0x00010000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK},

  // High Guest RAM (31.9 MiB available for Post-EBS FV / kernel payloads)
  {"Guest_High_RAM",   0x82010000, 0x01FF0000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv,   WRITE_BACK},

  // Gunyah Guest GICv3 Distributor & Redistributor (matches Guest DTB interrupt-controller@16000000)
  {"GICD",             0x16000000, 0x00010000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"GICR",             0x16080000, 0x00200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE}
};

VOID
GetMemoryMap (
  OUT EFI_MEMORY_REGION_DESCRIPTOR  **MemoryDescriptor,
  OUT UINT8                         *MemoryDescriptorCount
  )
{
  *MemoryDescriptor      = gMemoryDescriptor;
  *MemoryDescriptorCount = ARRAY_SIZE (gMemoryDescriptor);
}
