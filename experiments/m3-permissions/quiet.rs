#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};

// The observer checks this private word both before init and after blocking.
// SAFETY: Unique symbol exported so the host can observe the private marker.
#[unsafe(no_mangle)]
pub static KUZELAN_MARKER: AtomicU64 = AtomicU64::new(0x4b55_5a45_424f_4f54);

// SAFETY: Unique Microkit callback. No arguments cross this ABI.
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    KUZELAN_MARKER.store(0x4b55_5a45_444f_4e45, Ordering::Release);
}

// SAFETY: Unique callback with the SDK's unsigned int argument.
#[unsafe(no_mangle)]
pub extern "C" fn notified(_: core::ffi::c_uint) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
