//! Job queue for one tenant.
//!
//! Asks the read service for its limits, fills its queue once and then idles.
//! Build it twice, with `--cfg 'tenant="a"'` and with `--cfg 'tenant="b"'`.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const A: u64 = 0;
const B: u64 = 1;

#[cfg(tenant = "a")]
const TENANT: u64 = A;
#[cfg(tenant = "b")]
const TENANT: u64 = B;

// Read service contract.
const REQUEST_LABEL: u64 = 0x4b5;
const REPLY_LABEL: u64 = 0x4b6;
const DENIED: u64 = 0;
const MISSING: u64 = 1;
const VALUE: u64 = 2;

// Capability slots. The service is channel 1 and Microkit puts channel n in slot 74 + n.
const OWN_NOTIFICATION: u64 = 1;
const SERVICE: u64 = 74 + 1;

// seL4 system call numbers.
const SYS_CALL: i64 = -1;
const SYS_WAIT: i64 = -9;

const JOBS: u64 = 40;
const ROOM: usize = 32;
const FREE: u64 = 0;
const DEFAULT_JOB_LIMIT: usize = 4;
const DEFAULT_URGENT_LIMIT: u32 = 2;

/// Status stored for a reply that breaks the contract.
const BROKEN: u64 = 255;

/// Outcome for the test observer. Word 0 is 1 after the start and 2 when the rest is final.
#[unsafe(no_mangle)]
pub static mut QUEUE_RESULT: [u64; 12] = [u64::MAX; 12];

#[derive(Clone, Copy)]
enum Answer {
    Denied,
    Missing,
    Value(u32),
    Broken,
}

/// Asks the service for one cell.
fn read(tenant: u64, key: u64) -> Answer {
    // Message info: label from bit 12, no capabilities, length in the low bits.
    let mut info = REQUEST_LABEL << 12 | 1;
    let mut word0 = tenant | key << 8;
    let mut word1 = 0u64;
    // SAFETY: seL4_Call on the service endpoint. The kernel changes only the listed registers.
    unsafe {
        asm!(
            "svc #0",
            inout("x0") SERVICE => _,
            inout("x1") info,
            inout("x2") word0,
            inout("x3") word1,
            inout("x4") 0u64 => _,
            inout("x5") 0u64 => _,
            in("x6") 0u64,
            in("x7") SYS_CALL,
            options(nostack),
        );
    }

    if info != REPLY_LABEL << 12 | 2 {
        return Answer::Broken;
    }
    match (word0, word1) {
        (DENIED, 0) => Answer::Denied,
        (MISSING, 0) => Answer::Missing,
        (VALUE, value) => u32::try_from(value).map_or(Answer::Broken, Answer::Value),
        _ => Answer::Broken,
    }
}

fn is_urgent(job: u64) -> bool {
    job % 5 == 0
}

/// Admits jobs in order while both limits allow it. Unused places stay `FREE`.
fn fill(job_limit: usize, urgent_limit: u32) -> [u64; ROOM] {
    let mut queue = [FREE; ROOM];
    let mut places = queue.iter_mut().take(job_limit);
    let mut urgent_admitted = 0;
    for job in 1..=JOBS {
        if is_urgent(job) && urgent_admitted == urgent_limit {
            continue;
        }
        let Some(place) = places.next() else { break };
        *place = job;
        urgent_admitted += u32::from(is_urgent(job));
    }
    queue
}

/// Volatile, so that the observer sees the words in program order.
fn record(word: usize, value: u64) {
    // SAFETY: every caller passes a constant below 12, and there is only one thread.
    unsafe { (&raw mut QUEUE_RESULT).cast::<u64>().add(word).write_volatile(value) }
}

/// Stores the status at `word` and the value after it.
fn record_answer(word: usize, answer: Answer) {
    let (status, value) = match answer {
        Answer::Denied => (DENIED, 0),
        Answer::Missing => (MISSING, 0),
        Answer::Value(value) => (VALUE, value.into()),
        Answer::Broken => (BROKEN, 0),
    };
    record(word, status);
    record(word + 1, value);
}

#[unsafe(no_mangle)]
pub extern "C" fn init() {
    record(0, 1);

    let answer = read(TENANT, 0);
    record_answer(1, answer);
    let (mode, job_limit) = match answer {
        Answer::Value(0) => (2, 0),
        Answer::Value(limit) => (1, ROOM.min(limit as usize)),
        Answer::Missing => (3, DEFAULT_JOB_LIMIT),
        Answer::Denied | Answer::Broken => (4, 0),
    };
    record(3, mode);

    // B may not read its key 2, so it uses the default without asking.
    let mut urgent_limit = DEFAULT_URGENT_LIMIT;
    if TENANT == A {
        let answer = read(A, 2);
        record_answer(8, answer);
        urgent_limit = match answer {
            Answer::Value(limit) => limit,
            Answer::Missing => DEFAULT_URGENT_LIMIT,
            Answer::Denied | Answer::Broken => 0,
        };
    }

    let queue = fill(job_limit, urgent_limit);

    // A asks for B's job limit on purpose. The answer is recorded and changes nothing else.
    if TENANT == A {
        record_answer(10, read(B, 0));
    }

    let (mut admitted, mut sum, mut urgent) = (0, 0, 0);
    for &job in queue.iter().filter(|&&job| job != FREE) {
        admitted += 1;
        sum += job;
        urgent += u64::from(is_urgent(job));
    }
    record(4, admitted);
    record(5, JOBS - admitted);
    record(6, sum);
    record(7, urgent);

    record(0, 2);
    queue_done();
}

/// Marks the end for the observer, then idles. Nothing can signal this notification.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn queue_done() -> ! {
    loop {
        // SAFETY: seL4_Wait on this domain's own notification. The kernel changes only x0 to x5.
        unsafe {
            asm!(
                "svc #0",
                inout("x0") OWN_NOTIFICATION => _,
                out("x1") _,
                out("x2") _,
                out("x3") _,
                out("x4") _,
                out("x5") _,
                in("x6") 0u64,
                in("x7") SYS_WAIT,
                options(nostack),
            );
        }
    }
}

/// Microkit needs this symbol. No channel allows notifications, so it is never called.
#[unsafe(no_mangle)]
pub extern "C" fn notified(_channel: u32) {}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
