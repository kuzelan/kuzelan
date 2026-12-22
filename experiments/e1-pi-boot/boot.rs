#![no_main]
#![no_std]

// SAFETY: Disposable CPU 0 starts here at EL3h with translation off. The host
// supplies four page tables at 0x90000, the untouched kernel at 0x200000 and
// a synthetic image at 0x800000 or just after the kernel at 0x43b000.
// The memory experiment supplies three aligned u64 arguments at 0x94000,
// just beyond the tables in the identity mapping. No stack or Rust code is entered.
// The other three CPUs park separately. Only valid for the E1 QEMU layout.
core::arch::global_asm!(
    r#"
    .text
    .global start
start:
    mov x6, #0x531           // Non-secure AArch64, hypervisor calls enabled
    msr scr_el3, x6
    msr cptr_el3, xzr
    mov x6, #0x3c9           // EL2h, mask DAIF
    msr spsr_el3, x6
    adr x6, enter_el2
    msr elr_el3, x6
    isb
    eret

enter_el2:
    mov x6, #0x80000000
    msr hcr_el2, x6
    mov x6, #0x33ff
    msr cptr_el2, x6
    ldr x6, =0xaaff440c0400  // AttrIdx 4 is normal write-back memory
    msr mair_el2, x6
    ldr x6, =0x80843510      // 48-bit VA, 4 KiB granule, 44-bit PA setting
    msr tcr_el2, x6
    mov x6, #0x90000
    msr ttbr0_el2, x6
    isb
    tlbi alle2is
    dsb sy
    isb
    mrs x6, sctlr_el2
    orr x6, x6, #1
    msr sctlr_el2, x6
    isb

    .if {use_layout}
    ldr x6, =0x94000
    ldp x0, x1, [x6]
    ldr x2, [x6, #16]
    .else
    mov x0, #0x800000        // User page physical start and exclusive end
    add x1, x0, #4096
    mov x2, #0x400000        // Physical minus virtual
    .endif
    mov x3, #0x400000        // User entry
    mov x4, #0              // No device tree passed to the initial task
    mov x5, #0
    mov x6, #0xffc0000000
    br x6
"#,
    use_layout = const cfg!(memory) as usize,
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
