#![no_std]
#![no_main]

// SAFETY: Microkit 2.4.0's debug runtime provides this pointer-free C
// function after it sets up the protection domain. We pass only ASCII bytes.
unsafe extern "C" {
    fn microkit_dbg_putc(c: core::ffi::c_int);
}

fn print(bytes: &[u8]) {
    for &byte in bytes {
        // SAFETY: During init the debug console is live. No pointers cross the ABI.
        unsafe { microkit_dbg_putc(i32::from(byte)) }
    }
}

// SAFETY: This is the only definition of the SDK's void init(void) callback.
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    #[cfg(not(live))]
    print(b"KUZELAN:M2:RUST:READY\n");
    #[cfg(live)]
    live_console();
}

#[cfg(live)]
fn live_console() -> ! {
    use core::fmt::Write;

    struct Console;
    impl Write for Console {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            print(text.as_bytes());
            Ok(())
        }
    }

    print(b"\nKUZELAN OS\nseL4 17.0.0  |  Microkit 2.4.0  |  AArch64\nRust task running. Press Ctrl+C to stop.\n\n");
    let mut beat = 0_u64;
    loop {
        // SAFETY: The pinned AArch64 MCS SDK defines seL4_SysYield as -11.
        // Match arm_sys_null in sel4/sel4_arch/syscalls.h. Only x7 is input,
        // no pointers or results. Yield until the live domain's next budget.
        unsafe { core::arch::asm!("svc #0", in("x7") -11_i64) }
        beat = beat.wrapping_add(1);
        let _ = writeln!(Console, "KUZELAN:M2:RUST:HEARTBEAT {beat}");
    }
}

// SAFETY: The SDK requires one void notified(unsigned int) callback.
// This system has no channels or IRQs.
#[unsafe(no_mangle)]
pub extern "C" fn notified(_: core::ffi::c_uint) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
