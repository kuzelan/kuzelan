# M5.3 VSpace syscall boundary

[Milestone](../../docs/milestones/M5.md) · [Verification record](../../docs/verification/M5.3-vspace.md) · [M5.3 authority](../../docs/verification/M5.3.md)

This experiment asks what A and B can do with their installed VSpace root caps at CPtr 3 on the exact upstream source-kernel M5.1 image. Both clients have distinct roots and ASIDs. They can request a seL4 cache flush for a mapped page in their own VSpace. The service store VA `0x40000000` is not mapped in either client VSpace. The pinned decoder returns success without flushing an unmapped address. A page-map label on the VSpace root is an illegal operation. This is the M5.3 possible-operation boundary, not a claim that every client cache syscall is denied.

From an Apple Silicon checkout with the matching private M4.0 and M5.1 records, run:

```sh
env -u PYTHONPATH python3 -B experiments/m5.3-vspace/test_vspace.py -v
env -u PYTHONPATH python3 -B experiments/m5.3-vspace/run.py check --record .evidence/m51-read/FRESH_RECORD
env -u PYTHONPATH python3 -B experiments/m5.3-vspace/run.py all --record .evidence/m51-read/FRESH_RECORD
```

`check` validates the M5.1 source, exact loader, generated and installed policy, matching M4.0 source-kernel record, VSpace roots, ASIDs, client mappings and the pinned preprocessed VSpace decoder. It does not boot a VM. `all` builds a QEMU plugin with the pinned local plugin header, Apple clang and GLib. A privileged debugger replaces one client's final return instruction with a raw seL4 Call in a disposable VM. The plugin observes the issue instruction and the compiled kernel branch without stopping inside the call; the debugger stops at the next user instruction and checks the returned registers. Six fresh boots cover each operation for A and B. After each, a separate restored-image boot reproduces A0=11, B0=22 and A2=Missing with the same installed authority. Raw plugin logs, binaries and `result.json` stay under ignored `.evidence/m53-vspace/`.

Expected live observations are `doFlush` for each client's own result page, the no-page branch and a successful no-op for the unmapped service address, and `IllegalOperation` for a map label on the root. The plugin watches `doFlush` in every case, so an unexpected flush in a no-op or error case is rejected. All cases require unchanged service trace and store bytes. A changed input, wrong root, missing branch, duplicate or out-of-order plugin event, wrong return, missing restoration or timeout exits nonzero. The offline tests corrupt branch order, target and result observations.

The pinned seL4 kernel and its implementation semantics, Microkit builder and initialiser, monitor, QEMU plugin, debugger and installed-state decoder remain trusted. A debugger-injected instruction is an adversarial trial, not a capability acquired by the client. The local result tests these exact calls on this image. It does not prove arbitrary client control flow, cache side-channel isolation, availability, all seL4 VSpace operations or the kernel implementation. The original M5.3 criterion was later accepted as a scoped tested result using its other gates; this VSpace slice retains the limits above.
