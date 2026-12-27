CC      := aarch64-linux-gnu-gcc
OBJCOPY := aarch64-linux-gnu-objcopy

CFLAGS_EL2   := -march=armv8-a -O2 -ffreestanding -nostdlib -fno-pie -fno-stack-protector -Wall -Wextra -Werror
LDFLAGS_EL2  := -T el2_emu.ld -nostdlib -static -Wl,--build-id=none -Wl,--no-warn-rwx-segments

CFLAGS_PROBE := -march=armv8-a+crc -O2 -ffreestanding -nostdlib -fno-pie -Wall -Wextra -Werror

EDK2_INCS    := -I../../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jPmicGlinkDxe -I../../Mu-Silicium/Mu_Basecore/MdePkg/Include -I../../Mu-Silicium/Mu_Basecore/MdePkg/Include/AArch64
CFLAGS_DXEH  := -march=armv8-a -O2 -ffreestanding -nostdlib -fno-pie -fno-stack-protector -fshort-wchar $(EDK2_INCS) -Wall -Wextra -Werror
LDFLAGS_DXEH := -T uefi_dxe_host.ld -nostdlib -static -Wl,--build-id=none -Wl,--no-warn-rwx-segments

.PHONY: all clean

all: el2_emu.elf uefi_probe.bin s2_enforce_probe.bin uefi_dxe_host.bin

el2_emu.elf: el2_vectors.S el2_gunyah.c emu_config.h el2_emu.ld
	$(CC) $(CFLAGS_EL2) el2_vectors.S el2_gunyah.c -o $@ $(LDFLAGS_EL2)

uefi_probe.elf: uefi_probe.S emu_config.h uefi_probe.ld
	$(CC) $(CFLAGS_PROBE) -T uefi_probe.ld -nostdlib -static -Wl,--build-id=none uefi_probe.S -o $@

uefi_probe.bin: uefi_probe.elf
	$(OBJCOPY) -O binary $< $@

s2_enforce_probe.elf: s2_enforce_probe.S emu_config.h uefi_probe.ld
	$(CC) $(CFLAGS_PROBE) -T uefi_probe.ld -nostdlib -static -Wl,--build-id=none s2_enforce_probe.S -o $@

s2_enforce_probe.bin: s2_enforce_probe.elf
	$(OBJCOPY) -O binary $< $@

uefi_dxe_host.elf: uefi_dxe_entry.S uefi_dxe_host.c handoff_host.h emu_config.h uefi_dxe_host.ld
	$(CC) $(CFLAGS_DXEH) uefi_dxe_entry.S uefi_dxe_host.c -o $@ $(LDFLAGS_DXEH)

uefi_dxe_host.bin: uefi_dxe_host.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f el2_emu.elf uefi_probe.elf uefi_probe.bin s2_enforce_probe.elf s2_enforce_probe.bin uefi_dxe_host.elf uefi_dxe_host.bin
