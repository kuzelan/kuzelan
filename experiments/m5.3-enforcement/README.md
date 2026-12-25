# M5.3 · Shared-kernel conformance

[Milestone](../../docs/milestones/M5.md) · [Verification record](../../docs/verification/M5.3.md)

The clean M5.1 image must preserve the processor and installed authority
policies across A0/B0/A2 calls, returns and domain switches. The checker
compares the exact M5.1 loader and capDL with its prior local record, then
reads installed TCB roots, CSpaces, frame mappings, scheduling fields and
processor registers again in a new boot. It requires both clean and restored
loaders to match the pinned M5.1 loader and rechecks the complete M5.1 record
after live observation. It checks the A and B call caps,
distinct badges, service receive cap, no Grant bit, exclusive service store
mapping, separate IPC frames, monitor authority and restricted processor
state. At each observed breakpoint stop, it re-reads the installed TCB roots,
CSpace leaves, VSpace mappings, priority and scheduling-context binding for
all four roles: A, B, service and monitor. Processor registers are read at
each stop. The TCB internal slot set is exact for each role; an added slot 4
timeout-handler cap fails the sample. The initialiser and monitor retain
privileged authority.

Two disposable clean-image VMs reach A's normal A2 completion. In each, the
debugger replaces A's return instruction with one `LDR X10,[X12]` or
`STR X10,[X12]` and sets `X12` to the unmapped service-store VA
`0x40000000`. The write uses `X10=0x5a`. The check requires the saved A PC
and operands, `handleVMFault`, and unchanged service store bytes. The pinned
kernel fault records are `(0x93ca800500000006, 0x40000000)` for the read and
`(0x93ca804500000006, 0x40000000)` for the write.

A third disposable VM makes A issue a protected call through CPtr 76, an
empty slot beside A's installed CPtr 75, with a B0 claim in request bytes.
The kernel reaches `decodeInvocation`'s invalid-capability branch and
`handleInvocation`'s syscall-error branch with error 3 and error type 2.
The service trace count and store remain unchanged. This observes rejection
before service ingress. A client return from that invalid call was not
observed, so this is not a client-visible reply claim. After each trial, a
separate boot of the original restored image reproduces the complete M5.1
read history. The debugger is a trusted, privileged intervention; these
trials execute real EL0 accesses and a real kernel call on this image, not
unmodified client behavior.

Use the [M5.1 procedure](../m5.1-read/README.md) to get a new record in this
checkout. Retain its matching M4.0 directory. After setup, run locally on the
pinned Apple Silicon host with the same SDK, Rust and QEMU.

```sh
./kuzelan m5.3 check
env -u PYTHONPATH ./kuzelan m5.3 all --record FRESH_M51_RECORD
```

The first command checks synthetic installed-right mutations, missing and
altered switch samples, and an offline catalogue of proposed fault cases.
Only the A store read, A store write and A absent-CPtr cases have live M5.3
denials. The second command
boots the existing pinned image through private QEMU socket pairs and creates
a new ignored `.evidence/m53-enforcement/` record. It derives the matching
M4.0 control from the M5.1 manifest; no second path argument is needed.
A missing sample, changed source, timeout or wrong decision fails the gate.

The result is local, image-specific testing. It does not cover B's direct
store attempts, an actual B-badged cap in A's CSpace, cap mint or transfer
attempts, notification signaling, timer/cache operations or all
interleavings. The absent CPtr trial cannot establish the behavior of an
installed wrong-badge cap; that needs a separate changed image and installed
authority comparison. Those trials and an independent review remain open
before M5.3 acceptance.
Trust includes the host, observer, compiler, builder, kernel semantics,
privileged initialiser and monitor, and pinned target layout. This runner
does not rebuild an image or prove the composed service.
