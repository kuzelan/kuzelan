// Appended only to the disposable service-stress image. The second B0
// callback invokes this fixed loop before reading the unchanged M1 store.
#[inline(never)]
fn stress_delay() {
    // SAFETY: x9 is a scratch register. The loop touches no memory or
    // capabilities and cannot access a guest timer.
    unsafe {
        core::arch::asm!(
            "movz x9, #0x71b0",
            "movk x9, #0xb, lsl #16", // 750,000 iterations.
            "2:",
            "sub x9, x9, #1",
            "cbnz x9, 2b",
            out("x9") _,
            options(nomem, nostack, preserves_flags),
        );
    }
}
