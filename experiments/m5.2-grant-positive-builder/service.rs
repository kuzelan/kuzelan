#![no_std]
#![no_main]
#![allow(dead_code)] // The unchanged M1 source includes its host demo module.

// The host demo is unreachable in this freestanding image. Keep the M1 source
// byte-for-byte and satisfy its println macro without introducing std.
macro_rules! println {
    ($($args:tt)*) => {{ let _ = core::format_args!($($args)*); }};
}

include!("../m1-verified-read/src/core.rs");

const STORE_ADDR: usize = 0x4000_0000;
const REQUEST_LABEL: u64 = 0x4b5;
const RESPONSE_LABEL: u64 = 0x4b6;
const TRACE_FIELDS: usize = 8;
const TRACE_CAPACITY: usize = 16;

#[unsafe(no_mangle)]
pub static mut M5_SERVICE_TRACE: [u64; TRACE_FIELDS * TRACE_CAPACITY] =
    [u64::MAX; TRACE_FIELDS * TRACE_CAPACITY];
#[unsafe(no_mangle)]
pub static mut M5_TRACE_COUNT: u64 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgInfo {
    words: [u64; 1],
}

unsafe extern "C" {
    static mut __sel4_ipc_buffer: *mut u64;
}

fn ipc_word(index: usize) -> u64 {
    // SAFETY: Microkit sets the per-domain IPC pointer before calling init or
    // protected. seL4_IPCBuffer has a one-word tag followed by message words.
    unsafe { core::ptr::read_volatile(__sel4_ipc_buffer.add(index + 1)) }
}

fn set_ipc_word(index: usize, value: u64) {
    // SAFETY: This service owns its IPC buffer, and the callback runs on its
    // single thread. Microkit reads MR0/MR1 after protected returns.
    unsafe { core::ptr::write_volatile(__sel4_ipc_buffer.add(index + 1), value) }
}

fn grant_for(caller: u8, key: u8) -> Option<Grant> {
    #[cfg(grant_absent_a0)]
    if caller == 0 && key == 0 {
        return None;
    }
    #[cfg(grant_absent_a2)]
    if caller == 0 && key == 2 {
        return None;
    }
    #[cfg(grant_mismatch_a0)]
    if caller == 0 && key == 0 {
        return Some(Grant { tenant: 0, key: 2 });
    }
    #[cfg(grant_mismatch_a2)]
    if caller == 0 && key == 2 {
        return Some(Grant { tenant: 0, key: 0 });
    }
    match (caller, key) {
        (0, 0) | (1, 0) | (0, 2) => Some(Grant {
            tenant: caller,
            key,
        }),
        _ => None,
    }
}

fn trace_begin(channel: u32, raw_tag: u64) -> Option<usize> {
    // SAFETY: Microkit invokes protected on this service's single thread.
    let count = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(M5_TRACE_COUNT)) };
    if count as usize >= TRACE_CAPACITY {
        return None;
    }
    let slot = count as usize;
    // SAFETY: slot is in the fixed trace buffer and no other writer exists.
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(M5_TRACE_COUNT), count + 1) }
    trace_set(Some(slot), 0, u64::from(channel));
    trace_set(Some(slot), 1, raw_tag);
    Some(slot)
}

fn trace_set(slot: Option<usize>, field: usize, value: u64) {
    if let Some(slot) = slot {
        // SAFETY: trace_begin bounds slot and field is a constant below eight.
        unsafe {
            core::ptr::addr_of_mut!(M5_SERVICE_TRACE)
                .cast::<u64>()
                .add(slot * TRACE_FIELDS + field)
                .write_volatile(value);
        }
    }
}

fn result(slot: Option<usize>, status: u64, value: u64) -> MsgInfo {
    trace_set(slot, 6, status);
    trace_set(slot, 7, value);
    set_ipc_word(0, status);
    set_ipc_word(1, value);
    MsgInfo {
        words: [(RESPONSE_LABEL << 12) | 2],
    }
}

fn deny(slot: Option<usize>) -> MsgInfo {
    result(slot, 0, 0)
}

// SAFETY: Microkit 2.4.0 calls this once before receiving protected calls.
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    let rows: Store = [[Some(11), Some(111), None], [Some(22), Some(222), None]];
    // SAFETY: The exact XML maps this page read/write into the service only.
    // No request can be dispatched until init returns; subsequent reads borrow
    // the initialized bytes immutably.
    unsafe { (STORE_ADDR as *mut Store).write(rows) }
    // SAFETY: The pinned Microkit 2.4.0 runtime installs this service's
    // private, aligned IPC buffer before calling init. The pinned seL4
    // IPCBuffer is 128 u64 words: tag 0, msg 1..120, userData 121,
    // caps_or_badges 122..124, receive path 125..127. These three writes
    // stay within that allocation. This PD has one thread; init completes
    // before any protected callback, so no concurrent service writer exists.
    // The live trial reads these exact words from the installed IPC frame
    // at A's call and service entry before accepting the transfer result.
    unsafe {
        core::ptr::write_volatile(__sel4_ipc_buffer.add(125), 5); // own leaf CNode cap
        core::ptr::write_volatile(__sel4_ipc_buffer.add(126), 6); // empty leaf slot
        core::ptr::write_volatile(__sel4_ipc_buffer.add(127), 9); // leaf depth
    }
}

// SAFETY: Microkit's protected callback ABI passes a channel decoded from
// the kernel endpoint badge and one seL4_MessageInfo_t word.
#[unsafe(no_mangle)]
pub extern "C" fn protected(channel: u32, msginfo: MsgInfo) -> MsgInfo {
    let raw = msginfo.words[0];
    let slot = trace_begin(channel, raw);
    let caller = match channel {
        3 => 0,
        4 => 1,
        _ => return deny(slot),
    };
    trace_set(slot, 3, u64::from(caller));
    if raw >> 12 != REQUEST_LABEL || raw & 0x7f != 1 || raw & 0xf80 != 0 {
        return deny(slot);
    }
    let word = ipc_word(0);
    trace_set(slot, 2, word);
    if word >> 16 != 0 {
        return deny(slot);
    }
    let request = Request {
        tenant: word as u8,
        key: (word >> 8) as u8,
    };
    let context = Context {
        caller,
        grant: grant_for(caller, request.key),
    };
    trace_set(slot, 4, context.grant.map_or(u64::MAX,
                                             |grant| u64::from(grant.tenant)
                                                 | (u64::from(grant.key) << 8)));
    trace_set(slot, 5, 1);
    // SAFETY: init wrote the service-only frame before this callback could
    // run. This service has no later store writer.
    let store = unsafe { &*(STORE_ADDR as *const Store) };
    match read(store, context, request) {
        Outcome::Denied => result(slot, 0, 0),
        Outcome::Missing => result(slot, 1, 0),
        Outcome::Value(value) => result(slot, 2, u64::from(value)),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(_: u32) {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
