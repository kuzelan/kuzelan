ENTRY(_start)
SECTIONS {
    . = 0x400000;
    .text : { KEEP(*(.text._start)) *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.* .bss .bss.*) }
    /DISCARD/ : { *(.eh_frame*) *(.comment) }
}
ASSERT(_start == 0x400000 && SIZEOF(.text) <= 4096 && SIZEOF(.data) == 0, "expected one RX page")
