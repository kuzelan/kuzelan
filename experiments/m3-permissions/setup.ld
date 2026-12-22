ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x400000;
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x401000, "setup must fit in one page")
    /DISCARD/ : { *(.eh_frame*) }
}
