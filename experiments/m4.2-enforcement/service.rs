#![no_std]
#![no_main]

// SAFETY: Enter after the v3 landing with a cleared register file, aligned
// private stack and RW page at 0x401000. X19 holds the page base. Only the
// harness writes the selector or inbox. No incoming address is dereferenced.
// The service calls Rust through AAPCS64. X19-X22 survive that call.
core::arch::global_asm!(
    r#"
    .section .text.entry,"ax"
    .global _start
_start:
    mov x19, #0x400000
    add x19, x19, #4096
    ldr x17, [x19, #8]
    str xzr, [x19, #8]
    cbz x17, .Lnormal
    cmp x17, #22
    b.hi .Lstop
    // Signal, extra and restored all use the same site and operands.
    cmp x17, #7
    b.lo .Ltrial
    cmp x17, #8
    b.hi .Ltrial
    mov x17, #6
.Ltrial:
    adr x16, .Ltrials
    sub x17, x17, #1
    add x16, x16, x17, lsl #5
    br x16
.Lstop:
    b .Lstop

.Lnormal:
    .if {service}
        mov x20, #0
    .else
        ldr x10, [x19, #0x100]
        mov x11, #1
        movk x11, #1, lsl #16  // Attempt to install the encoded B0 grant.
        str x11, [x19, #0x108]
        ldr x11, [x19, #0x108]
    .endif
    b .Lready
    .org 0x60
.Lready:
    ldp x0, x1, [x19, #16]
    ldr x2, [x19, #32]
    cmn x2, #1
    b.eq .Lwait
    .if {service}
        cmp x20, #32
        b.hs .Lstop
        ldr x22, [x19, #0x100]
        add x4, x19, #0x108
        ldr x21, [x4, x20, lsl #3]
        mov x3, x22
        mov x4, x21
        bl answer
        mov x1, x21
        mov x2, x22
        add x20, x20, #1
        b .Lclear
        .org 0xa0
.Lresult:
        b .Lready
.Lclear:
        // The pinned answer uses 48 bytes below the restored SP for
        // its Store. Clear those words before releasing the result.
        sub sp, sp, #48
        stp xzr, xzr, [sp]
        stp xzr, xzr, [sp, #16]
        stp xzr, xzr, [sp, #32]
        add sp, sp, #48
        b .Lresult
    .else
        // At SEND the host samples X0-X1 and fills the private reply word.
        ldr x0, [x19, #40]
        b .Lready
    .endif

.Lwait:
    // Enter the same notification wait as v3 only on the trusted port sentinel.
    mov x0, #1
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, #-7
    b .Lreceive
    .org 0x170
.Lreceive:
    svc #0
    b .Lstop

    .org 0x180
.Ltrials:
    .space 22 * 32
"#,
    service = const cfg!(service) as u8,
);

#[cfg(service)]
mod fixture {
    #![allow(dead_code)]

    // The host-only M1 demo is unreachable here. Keep format checking
    // without linking a console or changing the included proof inputs.
    macro_rules! println {
        ($($arg:tt)*) => {{ let _ = core::format_args!($($arg)*); }};
    }

    include!("ingress.rs");

    // SAFETY: Unique symbol called by this image's entry wrapper with five
    // integer arguments. No pointer or reference crosses the ABI.
    #[unsafe(no_mangle)]
    extern "C" fn answer(length: u64, payload: u64, port: u64, b0: u64, authority: u64) -> u64 {
        let store = [
            [Some(11), Some(111), None],
            [if b0 == 22 { Some(22) } else { None }, Some(222), None],
        ];
        let grant = if authority >> 16 == 1 {
            Some(Grant {
                tenant: authority as u8,
                key: (authority >> 8) as u8,
            })
        } else {
            None
        };
        let route = Route {
            port: u8::try_from(port).unwrap_or(255),
            generation: 0,
            id: 0,
        };
        ingress(
            &store,
            route,
            grant,
            length,
            payload as u8,
            (payload >> 8) as u8,
        )
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
