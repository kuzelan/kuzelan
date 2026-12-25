# Disposable Grant-positive builder control

[M5 criterion](../../docs/milestones/M5.md#acceptance-criteria) ·
[Verification record](../../docs/verification/M5.2-grant-positive-builder.md) ·
[Threat model](../../docs/security/THREAT-MODEL.md)

This local experiment checks whether a genuinely Grant-enabled A call can
transfer a distinct notification capability into a service receive slot before
the service rejects the delivered extra-cap metadata. It compares an otherwise
identical no-Grant image and reruns the original clean A0/B0/A2 history.

`builder.patch` is a narrow derivative of pinned Microkit 2.4.0 source
`b2558a900c036bded0b7c54437fcebbdff96f937`. The runner copies that source
and pinned rust-sel4 `c819c27b076130cba9821c4555f23773e4b0bffd` to an
ignored private work area, redirects the latter dependency to the local copy,
and builds the unmodified and patched builder with Rust 1.100.1. Before copying,
it checks every extracted file against the complete deterministic tree digest
of the corresponding pinned local source archive. Only the
patched builder accepts `grant="true"` on A's protected-call end and a service
self CNode cap in leaf slot 5. The service receives into empty leaf slot 6 at
depth 9. Neither the SDK initialiser nor the clean M5.1 sources are edited.

From the repository root, with the pinned source snapshots, Rust toolchain,
offline Cargo cache, SDK archive and M4.0/M5.1 records present:

```sh
python3 -B experiments/m5.2-grant-positive-builder/run.py all \
  --microkit-source .evidence/m32-embedded/microkit-b2558a900c036bded0b7c54437fcebbdff96f937 \
  --rust-sel4-source .evidence/m32-embedded/rust-sel4-c819c27b076130cba9821c4555f23773e4b0bffd \
  --microkit-archive .evidence/m32-embedded/mk.tar.gz \
  --rust-sel4-archive .evidence/m32-embedded/rust.tar.gz \
  --sdk-archive .tools/m2/sdk.tar.gz \
  --rustup-home .tools/rustup \
  --cargo-home .evidence/m52-grant-builder/cargo-home \
  --m40 .evidence/m40-build/FRESH_RECORD \
  --m51 .evidence/m51-read/FRESH_RECORD
```

The command currently pins the exact local M4.0 and M5.1 record hashes listed
in the verification note. A changed record fails closed until reviewed and
repinned. `build` stops after byte and graph comparisons; `all` also boots
the images under QEMU and checks installed authority and the transfer. It
prints the private record directory and SHA-256 digests. Missing tools,
different inputs, failed boots or absent samples fail the command.

Expected: rebuilt unmodified and restored clean loader and capDL JSON match
stock M5.1 byte for byte. Both variants have service leaf slot 5 and empty
slot 6 at startup. Grant adds only A's call Grant right; after A offers CPtr 1,
the kernel places that notification cap in service slot 6 and the service
returns Denied. Without Grant, slot 6 stays empty and the kernel normalizes
metadata so A receives Value(11). The clean and restored images reproduce
A0=11, B0=22 and A2=Missing.

The `all` record checks x2/x3, A's saved result buffer and the service trace:
the Grant denial must leave grant and policy lookup markers untouched and
return `(0, 0)`; no-Grant must enter policy and return `(2, 11)`. It checks
the peer B return registers and saved buffer for `(2, 22)` in both images.
The runner also checks
strict clean-policy rejections of the changed rights, verifies 20 source
hashes and clean M5.1 artifacts, and rechecks inputs at the end. A separate
debugger-assisted callback trace counts the compiled Grant-denial branch's
instructions without treating that count as elapsed time.

This is a single image-family research observation, not a proof of all
kernel transfers, arbitrary startup interleavings, partial setup failure or
revocation. The builder, initialiser, kernel, debugger and observer remain
trusted.

The [builder patch](builder.patch) retains Microkit's BSD-2-Clause terms.
See the [upstream and modification notices](../../THIRD_PARTY.md#microkit-builder-patch)
and [licence text](../../LICENSES/BSD-2-Clause.txt) when sharing it.
