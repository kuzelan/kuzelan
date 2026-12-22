#![no_std]

// SAFETY: The new text frame covers the return PC of the final Configure.
// Enter only at offset 0xc0. Never touch memory or use the inherited stack.
// The first instruction of the separately linked runtime follows this section.
core::arch::global_asm!(
    r#"
    .section .landing,"ax"
    .balign 4
    .space 0xc0
    cbnz x1, .Lstop
    movz x9, #0xe000
    movk x9, #0xffff, lsl #16
    movk x9, #0xff, lsl #32
    mov sp, x9
    msr TPIDR_EL0, xzr
    msr NZCV, xzr
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
    mov x\reg, xzr
    .endr
    b .Lruntime
.Lstop:
    isb
    b .Lstop
    .org 0x200
.Lruntime:
"#
);
