ENTRY(_probe_head)

SECTIONS
{
    . = 0xA7100000;

    .text : {
        KEEP(*(.text.probe))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }

    /DISCARD/ : {
        *(.note*)
        *(.eh_frame*)
        *(.comment*)
    }
}
