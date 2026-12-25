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

#[unsafe(no_mangle)]
pub extern "C" fn init() {
    #[cfg(role_a)]
    {
        // Disposable scheduling control: A has no new authority. Delay only
        // its first request so the unchanged B call can finish first.
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        record(0, 0, 0);
        // A has higher priority than B. Consume one A budget before A2 so
        // the B0 request can occur between the two A requests. The observer
        // checks the actual order and fails if this scheduling hypothesis is
        // wrong; the pause is not an authority or startup safety premise.
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        record(8, 0, 2);
    }
    #[cfg(role_b)]
    {
        record(0, 1, 0);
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
