OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_mbr_start)

PHDRS
{
    mbr    PT_LOAD FLAGS(7);
    stage2 PT_LOAD FLAGS(7);
}

SECTIONS
{
    . = 0x7C00;
    .mbr : {
        KEEP(*(.mbr_text))
    } :mbr

    . = 0x8000;
    .stage2 : {
        KEEP(*(.stage2_16))
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.data .data.*)
    } :stage2

    .bss : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    } :stage2

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
