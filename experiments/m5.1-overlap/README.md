# M5.1 issue, overlap and order challenge

This experiment observes the exact M5.1 client syscall registers, service
receipt, kernel reply-object link, client returns and final buffers. It uses
the pinned clean and restored M5.1 images. Two disposable builds use the same
client and service ELFs, Microkit SDK and source-built kernel. They swap A/B
priorities below the service, then also reorder the two XML declarations.

M5.1's ordinary A0, B0, A2 results must remain Value(11), Value(22), Missing.
The client CPtr is 75, the delivered channel is derived from the installed
endpoint badge, and the reply object must point to the issuing TCB. The
observer checks actual x0-x7 immediately before each `svc #0`, not only
request markers. A second call by a client before its first return fails. The
service and clients have distinct trace frames outside the store. The
initialiser, monitor, QEMU debug path and compiled seL4 remain trusted.

From the repository root, with a fresh M4.0 and M5.1 record and the pinned
Microkit SDK already installed by `./kuzelan m2 setup`:

```sh
python3 -B experiments/m5.1-overlap/run.py check
env -u PYTHONPATH python3 -B experiments/m5.1-overlap/run.py all \
  --record .evidence/m51-read/RECORD \
  --m40 .evidence/m40-build/RECORD
```

`--sdk-archive /path/to/sdk.tar.gz` selects another local copy of the same
archive; its SHA-256 must match the M5.1 record. `observe` runs only the clean
and restored images and needs `--record`. The `all` action saves raw results
and disposable images under this worktree's ignored `.evidence/m51-overlap/`.
The runner rechecks the M5.1 source and every record artifact before starting,
and checks source and image bytes again after the live trials. It requires the
pinned QEMU executable and rejects a missing callback or client return. A
blocked call, failed build or missing sample is not a denial.

The priority-swapped image supplied an instrumented overlap: both issue
events appeared before the first service callback, with three correct replies.
Reordering the XML declarations alone yielded the same loader bytes in this
pinned builder, and did not produce B-first completion. Microkit 2.4.0 also
rejected an attempted service priority below either protected-call client:
`PPCs must be to protection domains of strictly higher priorities`. These
are constraints on this construction, not a proof that reversed client
completion is unreachable in every schedule. The debugger stops can affect
scheduling and timing. The original M5.1 criterion was later accepted as a scoped tested result; this overlap control alone does not qualify arbitrary schedules.

[Verification record](../../docs/verification/M5.1-overlap.md) ·
[M5.1 read experiment](../m5.1-read/README.md) ·
[M5 plan](../../docs/verification/M5-plan.md)
