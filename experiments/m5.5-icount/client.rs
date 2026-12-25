#![no_std]
#![no_main]

const REQUEST_LABEL: u64 = 0x4b5;
const RESPONSE_LABEL: u64 = 0x4b6;
const CALL_CAP: u64 = 75; // Microkit BASE_ENDPOINT_CAP 74 + local channel 1.

#[unsafe(no_mangle)]
pub static mut M5_RESULTS: [u64; 16] = [u64::MAX; 16];

fn save(index: usize, value: u64) {
    // SAFETY: This role is single-threaded, and only the external observer
    // reads these words. Volatile writes keep the trace in the image.
    unsafe { core::ptr::addr_of_mut!(M5_RESULTS).cast::<u64>().add(index).write_volatile(value) }
}

fn call(tenant: u8, key: u8) -> (u64, u64, u64) {
    let mut cap = CALL_CAP;
    let mut tag = (REQUEST_LABEL << 12) | 1;
    let mut mr0 = u64::from(tenant) | (u64::from(key) << 8);
    let mut mr1 = 0_u64;
    let mut mr2 = 0_u64;
    let mut mr3 = 0_u64;
    let mut reply = 0_u64;
    // SAFETY: The pinned AArch64 MCS seL4 ABI uses x0 for the endpoint CPtr,
    // x1 for the message tag, x2-x5 for MRs and x7=-1 for seL4_Call. The
    // kernel supplies the reply tag and words in the same registers.
    unsafe {
        core::arch::asm!(
            "svc #0",
            inout("x0") cap,
            inout("x1") tag,
            inout("x2") mr0,
            inout("x3") mr1,
            inout("x4") mr2,
            inout("x5") mr3,
            inout("x6") reply,
            in("x7") -1_i64,
            options(nostack),
        );
    }
    let _ = (cap, mr2, mr3, reply);
    (tag, mr0, mr1)
}

fn yield_cpu() {
    // SAFETY: -11 is seL4_SysYield in the pinned AArch64 MCS SDK.
    unsafe { core::arch::asm!("svc #0", in("x7") -11_i64, options(nostack)) }
}

fn record(index: usize, tenant: u8, key: u8) {
    save(index, 1); // Issue marker, then raw request and returned words.
    save(index + 1, u64::from(tenant) | (u64::from(key) << 8));
    let (tag, status, value) = call(tenant, key);
    save(index + 2, tag);
    save(index + 3, status);
    save(index + 4, value);
    save(index, 2);
    if tag != (RESPONSE_LABEL << 12) | 2 {
        save(index, 3); // Invalid reply; the observer rejects this run.
    }
}

#[cfg(role_b)]
fn timed_b0() {
    let mut cap = CALL_CAP;
    let mut tag = (REQUEST_LABEL << 12) | 1;
    let mut mr0 = 1_u64;
    let mut mr1 = 0_u64;
    let mut mr2 = 0_u64;
    let mut mr3 = 0_u64;
    let mut reply = 0_u64;
    save(8, 1);
    save(9, 1);
    // SAFETY: The register convention is the pinned seL4 AArch64 MCS call
    // ABI. Distinct x8 markers bracket the SVC so the external observer can
    // locate issue and completion instructions without a guest timer right.
    unsafe {
        core::arch::asm!(
            "mov x8, #0x55",
            "svc #0",
            "mov x8, #0x66",
            inout("x0") cap,
            inout("x1") tag,
            inout("x2") mr0,
            inout("x3") mr1,
            inout("x4") mr2,
            inout("x5") mr3,
            inout("x6") reply,
            in("x7") -1_i64,
            out("x8") _,
            options(nostack),
        );
    }
    let _ = (cap, mr2, mr3, reply);
    save(10, tag);
    save(11, mr0);
    save(12, mr1);
    save(8, if tag == (RESPONSE_LABEL << 12) | 2 { 2 } else { 3 });
}

#[unsafe(no_mangle)]
pub extern "C" fn init() {
    #[cfg(role_a)]
    {
        record(0, 0, 0);
        // Keep A runnable throughout the measured B call. B can run only
        // when A's pinned scheduling context is depleted or A is blocked.
        save(8, 1);
        loop {
            core::hint::spin_loop();
        }
    }
    #[cfg(role_b)]
    {
        record(0, 1, 0);
        timed_b0();
        // A kernel entry after the measured reply refreshes ksCurTime. The
        // observer checks the compiled Yield and its following instruction.
        yield_cpu();
        save(13, 2);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(_: u32) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        yield_cpu();
    }
}
