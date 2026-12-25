#![no_std]
#![no_main]

// Each image sets M5_CASE while compiling this raw-call A role. The separate
// observer pins the resulting ELF and reads the return buffer from its frame.
const CASE: &str = env!("M5_CASE");
const CAP: u64 = 75;
const REQUEST: u64 = 0x4b5;
// seL4_IPCBuffer in the pinned SDK: tag, 120 message words, userData,
// then caps_or_badges[0]. The builder checks that SDK archive's identity.
const FIRST_EXTRA_CAP_WORD: usize = 1 + 120 + 1;

unsafe extern "C" {
    static mut __sel4_ipc_buffer: *mut u64;
}

#[unsafe(no_mangle)]
pub static mut M5_RESULTS: [u64; 8] = [u64::MAX; 8];

fn save(index: usize, word: u64) {
    // SAFETY: This role has one thread and the observer is outside the guest.
    unsafe { core::ptr::addr_of_mut!(M5_RESULTS).cast::<u64>().add(index).write_volatile(word) }
}

fn request() -> (u64, u64) {
    let tag = (REQUEST << 12) | 1;
    match CASE {
        "forged_b0" => (tag, 1),
        "forged_b2" => (tag, 1 | (2 << 8)),
        "wrong_a1" => (tag, 1 << 8),
        "wrong_a3" => (tag, 3 << 8),
        "absent_a0" | "mismatch_a0" => (tag, 0),
        "absent_a2" | "mismatch_a2" => (tag, 2 << 8),
        "bad_label" => (((REQUEST - 1) << 12) | 1, 0),
        "no_word" => (REQUEST << 12, 0),
        "two_words" => ((REQUEST << 12) | 2, 0),
        "high_bits" => (tag, 1 << 16),
        "extra_cap" => ((REQUEST << 12) | (1 << 7) | 1, 0),
        "unwrapped_cap" => ((REQUEST << 12) | (1 << 9) | 1, 0),
        "offered_unwrapped" => ((REQUEST << 12) | (1 << 9) | (1 << 7) | 1, 0),
        _ => panic_case(),
    }
}

fn panic_case() -> ! {
    loop { core::hint::spin_loop() }
}

fn raw_call(raw_tag: u64, raw_word: u64) -> (u64, u64, u64) {
    let mut cap = CAP;
    let mut tag = raw_tag;
    let mut mr0 = raw_word;
    let mut mr1 = 0xfeed_u64;
    let mut mr2 = 0_u64;
    let mut mr3 = 0_u64;
    let mut reply = 0_u64;
    // SAFETY: Pinned AArch64 MCS ABI: x0 cap, x1 tag, x2-x5 MRs, x7=-1
    // seL4_Call. This is deliberately direct, with no Microkit call wrapper.
    unsafe {
        core::arch::asm!("svc #0", inout("x0") cap, inout("x1") tag,
                         inout("x2") mr0, inout("x3") mr1,
                         inout("x4") mr2, inout("x5") mr3,
                         inout("x6") reply, in("x7") -1_i64,
                         options(nostack));
    }
    let _ = (cap, mr2, mr3, reply);
    (tag, mr0, mr1)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn M5_DONE() -> ! {
    loop {
        // SAFETY: -11 is seL4_SysYield in the pinned MCS SDK.
        unsafe { core::arch::asm!("svc #0", in("x7") -11_i64, options(nostack)) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn init() {
    let (tag, word) = request();
    if CASE == "extra_cap" || CASE == "offered_unwrapped" {
        // SAFETY: The pinned SDK's IPC buffer maps this word to
        // caps_or_badges[0]. A offers its real endpoint cap, but its send cap
        // lacks Grant. The observer verifies the word and installed rights.
        unsafe { core::ptr::write_volatile(__sel4_ipc_buffer.add(FIRST_EXTRA_CAP_WORD), CAP) }
    }
    save(0, 1);
    save(1, tag);
    save(2, word);
    let (reply_tag, status, value) = raw_call(tag, word);
    save(3, reply_tag);
    save(4, status);
    save(5, value);
    save(0, 2);
    M5_DONE();
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(_: u32) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { panic_case() }
