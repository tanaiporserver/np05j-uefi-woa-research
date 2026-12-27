ENTRY(_dxe_host_head)

SECTIONS
{
    . = 0xA7100000;

    .text : {
        KEEP(*(.text.dxe_entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .bss (NOLOAD) : ALIGN(16) {
        __dxe_bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __dxe_bss_end = .;
    }

    /DISCARD/ : {
        *(.note*)
        *(.eh_frame*)
        *(.comment*)
    }
}
