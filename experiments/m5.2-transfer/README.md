# M5.2 distinct offered-cap control

The [M5.2 record](../../docs/verification/M5.2-transfer.md) tests a real A
notification capability offered with `seL4_Call` while the invoked protected
call endpoint has no Grant right. The A code sets the pinned IPC buffer's first
extra-cap word to CPtr 1 and issues a raw call on the different CPtr 75. A
debugger stop at the compiled `svc` checks the actual registers and offered
word. A second stop checks the service's kernel-delivered tag, first
cap-or-badge word and reply object. The experiment rechecks all four installed
authority sets after the call, then boots a byte-identical restored clean
image and repeats the ordinary A0, B0, A2 history.

On the pinned Apple Silicon host, after `./kuzelan m2 setup` and a fresh
`./kuzelan m4.0 all`, run from the repository root:

```sh
env -u PYTHONPATH python3 -B experiments/m5.2-transfer/run.py check
env -u PYTHONPATH python3 -B experiments/m5.2-transfer/run.py all --m40 .evidence/m40-build/FRESH_RECORD
```

`check` runs four offline negative controls, but cannot establish a live
transfer outcome. `all` rebuilds M5.1 and the disposable A image against the
source-built kernel, records the complete source, image, builder, SDK and QEMU
pins, and writes raw results only under ignored `.evidence/m52-transfer/`.
It fails on wrong issue registers, a missing cap word or boot, changed
generated or installed authority, wrong reply binding, unexpected delivered
metadata or read value, a changed kernel branch, or incomplete restoration.

The pinned Microkit builder does not issue Grant on this protected-call cap,
and the service has no receive CNode cap or target slot. This control therefore
tests the stock no-Grant side only. A later
[test-only builder control](../m5.2-grant-positive-builder/README.md) observed a Grant-enabled
installation on a separate changed image. The local result here is a sampled
QEMU observation, not a kernel implementation proof.
