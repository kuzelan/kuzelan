# M5.5 continuous load with a conservative timer bracket

This synthetic disposable image retains the pinned restricted seL4 kernel,
service, initialiser, monitor and Microkit builder from M5.1. A returns A0
and spins forever. B returns a warmup B0, then issues a second B0 with no
guest counter instruction. A source-tracked QEMU plugin counts executed guest
instructions at B's compiled SVC and immediate post-return instruction. B
records its reply, then executes an explicit `seL4_Yield`. The plugin requires
the ordered call, reply, Yield SVC and post-Yield instruction, the expected
registers and the 62.5 MHz virtual counter frequency. It records same-address
service events separately and vCPU idle callbacks. There is no debugger stop
between the measured issue and return. The observer interrupts QEMU only
after the plugin reaches the instruction following Yield.

The generated and installed store-alias checks reject a disposable mapping
to A. Clean and restored loaders and installed authority must match. The
observer requires A's spin and runnable state, pending refill at B issue,
correct B reply and service badge-derived trace, and unchanged store bytes.
A same-image control pauses the debugger one second **before** B's measured
SVC, then repeats the instrumented interval. That pause is diagnostic, not
guest elapsed time. All three original images and the declared 5,000,000-tick
bound remain in the runner.

A separate disposable stress image inserts a fixed 750,000-iteration loop in
the service callback for the measured second B0, before the unchanged M1
read. The builder transforms only the pinned M5.1 service source, saves the
generated source privately, and checks its hash. A, B, the restricted kernel,
XML priorities, budgets, grants, store and reply format are unchanged. The
stress image has its own mapped-alias rejection and byte-identical restored
image. Generated and installed authority must match the original clean image.
The plugin counts A's pinned spin back-branch, after checking that its opcode
at that virtual address belongs only to A's executable page. It separately
identifies B's immediate return opcode. The stress gate requires at least one
A branch strictly between B's issue and receipt events, a correct Value(22)
reply, no debugger stop inside that interval and the same timer bracket. The
baseline count remains visible separately; stress results do not establish
competition for the original fast service.

At the pre-issue stop the observer reads seL4's `ksCurTime`. The pinned kernel
refreshes that value from `CNTPCT_EL0` on B's later Yield entry. After the
plugin confirms Yield returned, the observer reads it again. With a monotone
QEMU virtual counter, the first value is no later than B's call issue and
the second is no earlier than its return. Their difference is a conservative
upper bound, including any post-reply delay. All three clean, restored and
pre-issue-pause trials must be at most 5,000,000 ticks. The instruction count
is a separate trace check and is never converted into ticks.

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
The terminal and JSON report `LOCAL M5.5 TIMER BRACKETS AND STRESS SCHEDULING OBSERVED`
for the completed observation. Use the exit code for the gate result and
[Decision 0022](../../docs/decisions/0022-m55-acceptance.md) for the accepted scope.
`all` exits zero only after the ordered post-Yield event and conservative
bound pass in all five clean, restored, paused and stress trials, including
positive A execution inside both stress calls. Missing, duplicated or
out-of-order events, a counter-frequency mismatch, timer regression, excess
bound, missing reply or changed authority fail closed. Run the offline falsifiers with
`python3 -B experiments/m5.5-icount/test_timer_bracket.py -v`.
The `CNTVCT_EL0` access control in
[the earlier continuous-load experiment](../m5.5-continuous/README.md)
remains a separate negative result.

The plugin and its private compiled binary are pinned by source and build
hashes. The local QEMU plugin header, Apple clang and GLib versions are
checked before observation. A new platform needs those pins and the processor
policy reviewed again. The plugin, QEMU, initialiser, monitor and kernel
remain trusted. This is a local instrumented QEMU bound for two declared
workloads. The lower pre-issue and upper post-Yield kernel readings are not
exact issue and receipt timestamps. The QEMU plugin header exposes no
read-only virtual-clock sample at an instruction callback. Exact timestamps
need a separately reviewed observation boundary; granting B guest timer
access would change the processor policy. This is not a hardware latency or
general scheduler proof. [Decision 0022](../../docs/decisions/0022-m55-acceptance.md)
accepts M5.5 only as a tested result for these two exact workloads under
[Decision 0021's scope](../../docs/decisions/0021-m55-progress-scope.md).

[Verification record](../../docs/verification/M5.5-icount.md) ·
[M5 test plan](../../docs/verification/M5-plan.md)
