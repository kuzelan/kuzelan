#![no_main]
#![no_std]

// SAFETY: The pinned one-thread classic Pi root enters with BootInfo in x0.
// Its 4 KiB IPC page immediately precedes BootInfo. Use only the six message
// registers/words and the first extra cap. No stack, other task or driver.
// The observer verifies the selected slots, replies and physical write.
core::arch::global_asm!(
    r#"
    .text
    .global start
start:
    mov x15, #0x77
    sub x19, x0, #4096       // IPC
    ldr x20, [x0, #160]      // end of untypeds = first empty slot
    sub x21, x20, #1         // last normal untyped, checked by observer
    add x25, x0, #4096       // next VA, after BootInfo
    mov x24, #0
again:
    str x20, [x19, #40]      // MR4 destination slot
    mov x1, #1
    str x1, [x19, #48]       // MR5 one object
    mov x1, #2
    str x1, [x19, #976]      // extra cap: root CNode
    mov x0, x21
    mov x1, #0x1086          // Untyped_Retype, 1 cap, 6 words
    mov x2, #7               // classic AArch64 small page
    mov x3, #0
    mov x4, #0
    mov x5, #0
    mov x7, #-1              // seL4_Call
    svc #0
    cbnz x24, denied
    cbnz x1, fail
    mov x24, #1
    b again                  // occupied destination must now fail
denied:
    cmp x1, #8, lsl #12      // seL4_DeleteFirst
    b.ne fail
    mov x1, #3
    str x1, [x19, #976]      // extra cap: initial VSpace
    mov x0, x20
    movz x1, #0x8083
    movk x1, #2, lsl #16    // ARMPageMap (40), 1 cap, 3 words
    mov x2, x25
    mov x3, #3               // read and write
    mov x4, #5               // cacheable, execute never
    mov x7, #-1
    svc #0
    cbnz x1, fail
    ldr x12, [x25]
    mov x13, #0x5a17
    str x13, [x25]
    dsb sy
    ldr x14, [x25]
done:
    b done
fail:
    b fail
"#
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
