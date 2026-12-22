---
title: M2 follow-up experiments
type: verification
status: partial
tags: [formal-verification, sel4, testing, boot]
milestones: [M2.6, M2.7]
---

# M2 follow-up experiments

**21 December 2026 · Local Apple Silicon runs.** The [verification matrix](placement.md) distinguishes the reference replay, checks on the updated audit and observations on the emulated Pi. The [threat model](../security/THREAT-MODEL.md) and [guidance on incomplete dependencies](README.md#working-with-incomplete-dependencies) still apply. Each run relies on the local host, pinned tools and observers.

## Proof records

For [M2.7.3–4](../milestones/M2.7.md#acceptance-criteria), the [new audit](../../experiments/m2.7-kernel-proofs/README.md) exports each full proposition as rendered text, including premises, and its oracle names. The reader records a digest of that text. Inspect the content when the printer, dependencies or theorem selection change. The [21–22 December AWS replay](M2.7.md#current-worker-attempt) established the six-fact baseline for the 12-thread Linux profile. Each fact reported only `Code_Generator.holds_by_evaluation`.

The original five facts remain. The additional [initial-state witness](https://github.com/seL4/l4v/blob/3f1683ca0e020a137c9c9ab3873eaecb0f8fa75f/proof/crefine/AARCH64/Init_C.thy#L736-L814) depends on the layout and machine assumptions. It leaves open whether a particular machine satisfies them and whether all information-flow premises hold. The audit rejects skipped proofs. Other oracles, axioms and external premises still require human review.

The reader now compares the C input with the decompressed source bytes and index digests inside both UmmTypes and CKernel. It also checks the recorded audit and restored probe theories, the audit export and session completion times. The independent comparison ends at the input to Isabelle’s C parser. The host preprocessor and the evidence-producing host remain trusted.

As a separate read-only check, both archived 693,036-byte C records matched the fresh Pi build. The stored audit matched its original source. The reader rejected one-byte changes to each expected input and a malformed elapsed time in a copy of the log. All six theorem names appear in the archived theory exports under the audit’s imports. Only five were selected by that audit.

Locally, `./kuzelan m2.7 check` and `./kuzelan m2.7 aws test` passed offline. On Isabelle2025-2 the native `./kuzelan m2.7 probe` accepted True, rejected False with TrueI, rejected an admission, rejected a skipped proof through the same audit function and accepted a restored True export. The exits were 0, 1, 1, 1 and 0. An independent reviewer found that extra whitespace could hide a contradictory failure line. After the fix the parser accepted all five original logs and rejected five altered copies of each. The [earlier AWS replay](M2.7.md#earlier-aws-replay) used the five-fact audit. The [new replay](M2.7.md#current-worker-attempt) passed all 14 sessions and the five controls. The four-thread local profile remains open.

## Pi boot

[E1](../../experiments/e1-pi-boot/README.md) starts the exact [M2.6 reference kernel](M2.6.md#what-verification-changes) on QEMU 11.1.3. Run `./kuzelan e1 check` for the offline controls or `./kuzelan e1 all` for the fresh build and three trials. The reference describes 8 GiB. The stock Pi model requires 2 GiB. On both reference attempts the kernel entered EL2 and tried to clear the root CNode at physical `0x1fffc0000`. The active translation tables and exception registers identify the failed store above RAM.

The middle build selected 2 GiB. It reached EL0 with BootInfo and executed the first user instruction. Its configuration header stayed identical while the C and ELF changed. This distinction is why the experiment checks all three files.

### Unchanged reference on 8 GiB

**The local 8 GiB model reached EL0 with the original ELF.** On Apple Silicon run `./kuzelan e1 setup-8g` then `./kuzelan e1 boot-8g` using the [pinned recipe](../../experiments/e1-pi-boot/README.md#local-8-gib-machine). Both the installed QEMU and the local binary’s stock class reproduce the original fault. On two fresh boots of the new class the same kernel, temporary mappings, shim and root task passed the previously faulting store. The debugger observed the root task enter at `0x400000` and set x15 to `0x77`. The virtual BootInfo page matched physical `0x1fffe3000`. The final stock run faulted again.

| QEMU machine | Pi kernel ELF SHA-256 prefix | Observed |
| --- | --- | --- |
| Stock 2 GiB | `a3b6deea8b87` | EL2 abort |
| Stock 2 GiB | `ad8cd9d8ea93` | EL0 with changed C |
| Local 8 GiB | `a3b6deea8b87` | EL0 with reference C and header |

**Original root layout.** The observer compared all 50 BootInfo untyped descriptors with CNode slots 20–69 at EL0 and checked the next slot was empty. An independent reviewer repeated the measurement. Of those entries 33 cover devices and 17 cover 8,208,384 bytes of ordinary memory (7.83 MiB). The [boot code](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/kernel/boot.c) supplies device regions first. The pinned `CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS` is 50. The task cannot use the whole 8 GiB for allocation in this layout. Changing the kernel limit would require a new input comparison and proof review.

The [reference replay](M2.7.md#current-worker-attempt) still concerns kernel C. The compiler, boot code, host, modified emulator and debugger remain trusted. No Pi firmware or device tree participates. The emulated counter remains 62.5 MHz against 54 MHz in the kernel configuration. The baseline ends after one user instruction. It leaves timing, scheduling, user authority, denied operations, hardware and binary correspondence open.

### Root task memory

**21 December 2026 · [E1 memory run](../../experiments/e1-pi-boot/README.md#root-task-memory).** A fresh [M2.6.4](../milestones/M2.6.md#acceptance-criteria) build matched the M2.7 input digests and reference ELF `a3b6deea8b87`. With the same kernel and 8 GiB machine, the initial task received 989,675,520 bytes of ordinary untyped memory (943.83 MiB) simply by moving its original page to physical `0x43b000`. Its virtual entry stayed fixed. We restored the original 7.83 MiB observation after the trials.

**Bound for this handover.** The [pinned boot code](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/kernel/boot.c) gives 33 slots to device ranges, then one to the reclaimable kernel boot section. It walks free regions in address order. Only 16 further ordinary blocks fit. At the limit it continues booting without handing out later blocks. An empty slot in the initial CNode cannot recover a missing untyped.

- With one contiguous image starting at the kernel end, no DTB and virtual base `0x400000`, the initial CNode uses 16 fixed slots, two upper paging slots, one leaf slot per started 512 pages including IPC and BootInfo, one per image page and 50 untypeds. At most 4,020 image pages fit. The [model](../../experiments/e1-pi-boot/root_memory.py) checks each size. Live trials also require a free destination.
- Before reserving the image, the ranges `[0x43b000, 0x3b400000)` and `[0x40000000, 0xfc000000)` require 17 and six maximal aligned blocks respectively. Removing pages cannot merge such blocks. Each block with any remaining pages still costs at least one descriptor. The first seven blocks span 3,013 pages. The eighth alone is 4,096 pages. An adjacent image can therefore save at most seven descriptors. Even then, all 16 available entries are spent below 4 GiB.
- Ending the image at `0x1000000` attains that bound. All remaining low RAM in those two ranges plus the 64 KiB boot section totals 4,131,454,976 bytes (3,940.06 MiB). High RAM still holds kernel objects including the root CNode and BootInfo. No high ordinary untyped reaches the root in this search. This bound applies to the stated layout family. Other boot contracts require their own analysis.

**Use and denial.** Run `./kuzelan e1 memory` after setup. For all seven improvements, the [observer](../../experiments/e1-pi-boot/pi_boot.py) compared the installed untyped and image caps against the predicted layout. A separate probe with the same inventory created, mapped and wrote one 4 KiB frame per layout. At the maximum, retyping slot 3086 into slot 3087 succeeded. Repeating the operation returned `seL4_DeleteFirst` with both cap values unchanged. Mapping then succeeded and the value `0x5a17` appeared at virtual `0xfc7000` and physical `0xf8000000`. Adding one image page past the optimum left only 520,155,136 normal bytes. The [full measurements](../../experiments/e1-pi-boot/README.md#root-task-memory) exclude mapped image pages and device ranges.

Trust the synthetic loader, ABI, probe, kernel behaviour, emulator and observer. These are sampled allocations and an inventory at entry. A full allocator, sustained workload, complete authority inspection, hardware behaviour and boot or binary proof remain open. These tests do not extend the [M2.7 replay](M2.7.md#current-worker-attempt).

## Independent checks

In the original follow-up experiments a separate reviewer checked the native probe logs and restored export and repeated the three stock Pi trials. A fresh reviewer repeated all seven memory layouts with the same M2.6 build, checked each successful and rejected operation and independently confirmed the unique maximum across 4,020 image lengths. These checks share the host, toolchain and emulator. Hardware reproduction and hosted CI for these changes remain open.
