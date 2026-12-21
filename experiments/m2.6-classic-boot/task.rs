#![no_std]
#![no_main]

use core::{arch::asm, panic::PanicInfo};

// SAFETY: unique entry symbol, called once by the loader with a private aligned stack.
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    for &byte in b"KUZELAN:M26:RUST:READY\n" {
        // SAFETY: classic AArch64 DebugPutChar takes a byte in x0, no pointers.
        unsafe {
            asm!("svc #0", in("x7") -9_i64, inout("x0") u64::from(byte) => _,
                out("x1") _, out("x2") _, out("x3") _, out("x4") _, out("x5") _)
        }
    }
    park()
}

fn park() -> ! {
    loop {
        // SAFETY: classic Recv on slot 1 (read-only notification). x0..x5
        // may be replaced. The loader supplies a private IPC buffer.
        unsafe {
            asm!("svc #0", in("x7") -5_i64, inout("x0") 1_u64 => _,
                out("x1") _, out("x2") _, out("x3") _, out("x4") _, out("x5") _)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    park()
}
