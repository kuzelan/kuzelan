# M5.3 disabled-client FP fault completion

This diagnostic follows an injected AArch64 SIMD instruction from each
FPU-disabled client on the pinned M5.1 image. It checks the kernel transfer to
the monitor, the received VCPU fault, the monitor's unhandled-fault branch and
its return to receive. Every target uses a fresh disposable boot. The normal
IPC control checks the same compiled `sendIPC` breakpoint before fault
injection. The final clean boot replays A0/B0/A2.

The runner uses synthetic requests and writes its JSON result to ignored
`.evidence/m53-fp-completion/`. It does not alter the loader or source image.
The debugger's injected opcode is not an installed client capability. Read
the [verification note](../../docs/verification/M5.3-fp-completion.md) for the
trust boundary and remaining claim limit.

```sh
env -u PYTHONPATH python3 -B experiments/m5.3-fp-completion/run.py check \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
env -u PYTHONPATH python3 -B experiments/m5.3-fp-completion/run.py all \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
```

Run `./kuzelan m1 setup` and `./kuzelan m2 setup` first. The existing M4.0 and M5.1 records
must match this exact source and image. A failed boot, missing breakpoint,
timeout or changed authority fails the run. The check action only validates
source and image identity; it does not boot the fault route.
