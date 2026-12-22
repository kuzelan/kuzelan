#![no_std]
#![no_main]

// SAFETY: This is the only entry. The image reserves 0x402000..0x403000
// for this single thread's stack. No child is runnable at entry.
core::arch::global_asm!(
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start:",
    "mov x9, #0x400000",
    "add sp, x9, #3, lsl #12",
    "b setup",
);

fn stop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

// SAFETY: Unique target of the entry branch. x0 holds seL4's BootInfo.
#[unsafe(no_mangle)]
extern "C" fn setup(info: usize) -> ! {
    if info != 0x406000 {
        stop();
    }
    // SAFETY: The pinned loader places one aligned, immutable plan page here.
    // The plan only remaps this page read-only. No instruction uses child data.
    let plan = unsafe { &*(0x401000 as *const [u64; 512]) };
    let count = plan[0] as usize;
    if !(1..=46).contains(&count) {
        stop();
    }
    for call in plan[1..1 + count * 11].chunks_exact(11) {
        let mut tag = call[1];
        if tag & 127 > 6 {
            stop();
        }
        // SAFETY: The pinned MCS ABI uses a private 4 KiB IPC page just
        // before BootInfo. Message words 4,5 and caps 0..2 fit in this page.
        // x0..x5 marshal the service, tag and four MRs. x6 is the unused
        // reply, x7 selects Call. No pointers survive the synchronous call.
        unsafe {
            let ipc = 0x405000 as *mut u64;
            for i in 0..3 {
                ipc.add(122 + i).write_volatile(call[2 + i]);
            }
            ipc.add(5).write_volatile(call[9]);
            ipc.add(6).write_volatile(call[10]);
            core::arch::asm!(
                "svc #0",
                inout("x0") call[0] => _, inout("x1") tag,
                inout("x2") call[5] => _, inout("x3") call[6] => _,
                inout("x4") call[7] => _, inout("x5") call[8] => _,
                in("x6") 0u64, in("x7") -1i64, options(nostack)
            );
        }
        if tag >> 12 != 0 {
            stop();
        }
    }
    // The final suspend may never return. Any error stalls until host timeout.
    stop()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    stop()
}
