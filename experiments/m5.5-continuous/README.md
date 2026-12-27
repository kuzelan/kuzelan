# M5.5 continuous A load and guest counter access

This disposable shared-kernel image changes A and B while retaining the
M5.1 service, Microkit builder and runtime, initialiser, monitor and
source-built seL4 kernel. A returns Value(11) for A0, marks entry to an
infinite compiled spin loop, and never starts A2. B receives Value(22) from
a warmup B0 call, then tries to time a second B0 call using `CNTVCT_EL0`
instructions immediately before and after `seL4_Call`. The compiled client
instructions, installed call authority, service store and trace frames are
checked against the pinned build. This is a synthetic workload.

The build action creates clean, forbidden store-alias and restored images.
The independent generated and installed comparators must name the store
alias. Clean and restored loader bytes and installed authority must match.
The access action stops at B's counter instruction after observing A's spin,
B's warmup reply and A's pending scheduling refill. It single-steps the
counter read on a separate boot to test whether EL0 can read it. The full
action fails closed if that read does not reach the next EL0 instruction.
No peer-progress or availability result is credited in that case.
The status describes this guest counter trial only. The accepted
[timer bracket](../m5.5-icount/README.md) uses a separate observer.

From the repository root after building fresh matching M4.0 and M5.1
records, and after `./kuzelan m2 setup`:

```sh
env -u PYTHONPATH python3 -B experiments/m5.5-continuous/run.py access \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
env -u PYTHONPATH python3 -B experiments/m5.5-continuous/run.py all \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD
```

For a separate checkout with the same local caches, use `--sdk-archive`,
`--rustup-home` and `--cargo-home` to point at the pinned local files. The
runner checks their hashes and Rust version. Each attempt saves private
artifacts and raw records under ignored `.evidence/m55-continuous/` in the
active checkout. A failed boot, access step, timeout or missing receipt is
unknown for progress, never a pass. The earlier M5.5 debugger-stop trial
remains a separate instrument-coupled regression.

On the pinned restricted platform, the `access` control reached EL1 while
stepping the B `MRS CNTVCT_EL0`; it did not reach the next EL0 PC. The full
gate therefore exited nonzero before any issue-to-receipt timing claim.
This agrees with the [earlier processor authority record](../../docs/verification/M3-review.md),
which observed an EL0 virtual-counter fault. Granting EL0 access would change
the candidate's processor authority and require a new image review.

The narrow unsafe Rust assembly fixes the tested seL4 register ABI and
uses only B-owned stack words for the two timer samples. It must be reviewed
against the compiled instructions. The protected service and all client
ELFs remain outside the M1 host proof. The initialiser and monitor remain
trusted. The guest-timed path remains unrun on this restricted image.
[M5.5 acceptance](../../docs/decisions/0022-m55-acceptance.md) covers the
separate timer bracket workloads, which keep the guest counter disabled.

[Verification record](../../docs/verification/M5.5-continuous.md) ·
[Existing M5.5 trial](../m5.5-progress/README.md) ·
[M5 test plan](../../docs/verification/M5-plan.md)
