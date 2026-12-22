ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x400200;
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x401000, "runtime exceeds the v3 text page")
    /DISCARD/ : { *(.eh_frame*) }
}
