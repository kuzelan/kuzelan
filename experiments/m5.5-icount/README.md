# M5.5 instruction-counted continuous load

This synthetic disposable image retains the pinned restricted seL4 kernel,
service, initialiser, monitor and Microkit builder from M5.1. A returns A0
and spins forever. B returns a warmup B0, then issues a second B0 with no
guest counter instruction. A source-tracked QEMU plugin counts executed guest
instructions at B's compiled SVC and immediate post-return instruction. It
records same-address service events separately using the call and reply
registers, and records vCPU idle callbacks. There is no debugger stop between
the measured issue and return. The observer interrupts QEMU only after B has
written its reply trace.

The generated and installed store-alias checks reject a disposable mapping
to A. Clean and restored loaders and installed authority must match. The
observer requires A's spin and runnable state, pending refill at B issue,
correct B reply and service badge-derived trace, and unchanged store bytes.
A same-image control pauses the debugger one second **before** B's measured
SVC, then repeats the instrumented interval. That pause is diagnostic, not
guest elapsed time.

On Apple Silicon with the pinned local M4.0 and M5.1 records, SDK archive and
Rust caches, run from the repository root:

```sh
env -u PYTHONPATH python3 -B experiments/m5.5-icount/run.py observe \
  --record FRESH_M51_RECORD --m40 MATCHING_M40_RECORD \
  --sdk-archive PINNED_SDK_ARCHIVE \
  --rustup-home PINNED_RUSTUP_HOME --cargo-home PINNED_CARGO_HOME
env -u PYTHONPATH python3 -B experiments/m5.5-icount/run.py all \
  --record FRESH_M51_RECORD --m40 MATCHING_M40_RECORD \
  --sdk-archive PINNED_SDK_ARCHIVE \
  --rustup-home PINNED_RUSTUP_HOME --cargo-home PINNED_CARGO_HOME
```

`observe` saves a private `result.json` under ignored `.evidence/m55-icount/`.
`all` saves the same observations and exits nonzero with the named blocker:
the plugin instruction count has not been calibrated to the seL4 timer or a
continuous QEMU virtual-clock reading at these events. Post-interrupt
`ksCurTime` samples do not bound their staleness relative to the SVC and
return. The observed instruction interval therefore does not close M5.5's
virtual-time or availability criterion. The `CNTVCT_EL0` access control in
[the earlier continuous-load experiment](../m5.5-continuous/README.md)
remains a separate negative result.

The plugin and its private compiled binary are pinned by source and build
hashes. The local QEMU plugin header, Apple clang and GLib versions are
checked before observation. A new platform needs those pins and the processor
policy reviewed again. The plugin, QEMU, initialiser, monitor and kernel
remain trusted. This is an instrumented QEMU observation, not a hardware
latency or general scheduler proof.

[Verification record](../../docs/verification/M5.5-icount.md) ·
[M5 test plan](../../docs/verification/M5-plan.md)
