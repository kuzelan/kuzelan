# M5.3 disabled-client FP fault branch

The selected M5.1 image sets `fpu="false"` for A, B and service. This
experiment injects one synthetic AArch64 SIMD instruction into each client
on separate disposable boots after its normal read reply. It follows the
first attempt to the pinned kernel VCPU-fault handler, `handleFault`, and the
compiled branch that would enter `sendIPC`. It reads both clients' TCB FPU
flags and the faulting saved PC, checks that service trace and store bytes
did not change, and repeats a fresh clean A0/B0/A2 history.

Run from the repository root after fresh M4.0 and M5.1 records:

```sh
env -u PYTHONPATH python3 -B experiments/m5.3-fp/run.py check \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
env -u PYTHONPATH python3 -B experiments/m5.3-fp/run.py all \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
```

The runner requires the integrated [Mint/FP helper](../m5.3-mint-fp/README.md)
and its prior M5.3 authority gates. The `--source-root` option is for an
isolated code checkout using read-only source and evidence from a matching
integrated checkout. Output is private under ignored `.evidence/m53-fp/`.

This trial stops before executing the final branch to `sendIPC`. A debugger
step or continuation from that branch did not produce a bounded post-fault
stop in the exploratory runs, so fault-delivery completion and later SIMD
behaviour are **unverified**. The result tests the first SIMD attempt, not
cross-user FP register confidentiality or permanent denial. The kernel,
initialiser, monitor and debugger remain trusted.

[Verification record](../../docs/verification/M5.3-fp.md) ·
[M5.3 Mint and SIMD first-fault sample](../m5.3-mint-fp/README.md)
