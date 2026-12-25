#![no_std]
#![no_main]

// Disposable raw seL4_Call client. CPtr 1 is A's notification receive cap;
// CPtr 75 is the independently invoked protected-call endpoint. The former
// is a genuine, different kernel object. The pinned endpoint lacks Grant.
const CALL_CAP: u64 = 75;
const OFFERED_CAP: u64 = 1;
const REQUEST_TAG: u64 = (0x4b5 << 12) | (1 << 7) | 1;
const EXTRA_CAP_WORD: usize = 1 + 120 + 1;

unsafe extern "C" {
    static mut __sel4_ipc_buffer: *mut u64;
}

#[unsafe(no_mangle)]
pub static mut M5_TRANSFER_RESULTS: [u64; 8] = [u64::MAX; 8];

fn save(index: usize, value: u64) {
    // SAFETY: One A thread writes this fixed-size trace. The observer reads
    // the mapped frame only after the call and its marker are complete.
    unsafe {
        core::ptr::addr_of_mut!(M5_TRANSFER_RESULTS)
            .cast::<u64>()
            .add(index)
            .write_volatile(value);
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn M5_TRANSFER_DONE() -> ! {
    loop {
        // SAFETY: -11 is seL4_SysYield in this pinned AArch64 MCS SDK.
        unsafe { core::arch::asm!("svc #0", in("x7") -11_i64, options(nostack)) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn init() {
    // SAFETY: Microkit installs this PD's IPC buffer before init. Word 122
    // is caps_or_badges[0] in the pinned SDK's seL4_IPCBuffer layout.
    unsafe { core::ptr::write_volatile(__sel4_ipc_buffer.add(EXTRA_CAP_WORD), OFFERED_CAP) }
    let mut cap = CALL_CAP;
    let mut tag = REQUEST_TAG;
    let mut mr0 = 0_u64; // Claim A, key 0.
    let mut mr1 = 0_u64;
    let mut mr2 = 0_u64;
    let mut mr3 = 0_u64;
    let mut reply = 0_u64;
    save(0, 1);
    save(1, cap);
    save(2, tag);
    save(3, OFFERED_CAP);
    // SAFETY: Pinned AArch64 MCS ABI: x0 CPtr, x1 tag, x2-x5 MRs,
    // x7=-1 seL4_Call. This bypasses the Microkit ppcall wrapper.
    unsafe {
        core::arch::asm!("svc #0", inout("x0") cap, inout("x1") tag,
                         inout("x2") mr0, inout("x3") mr1,
                         inout("x4") mr2, inout("x5") mr3,
                         inout("x6") reply, in("x7") -1_i64,
                         options(nostack));
    }
    let _ = (cap, mr2, mr3, reply);
    save(4, tag);
    save(5, mr0);
    save(6, mr1);
    save(0, 2);
    M5_TRANSFER_DONE();
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(_: u32) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    M5_TRANSFER_DONE()
}
