---
title: Decision 0017 · Build a provisional M4 kernel from source
type: decision
status: accepted
tags: [architecture, capabilities, isolation, sel4]
milestones: [M3, M4]
---

# Decision 0017 · Build a provisional M4 kernel from source

## Upstream selection on 24 December 2026

[seL4 PR 1892](https://github.com/seL4/seL4/pull/1892) landed as [8ba0f98](https://github.com/seL4/seL4/commit/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d). Use that exact revision for both new M4.0 profiles. Remove the local edit and retain the old source only for default and failing controls. This leaves M2.6, M2.7 and both historical M3 configurations unchanged. [Build comparison](../verification/M4.0.md#upstream-build-comparison) records the full source delta and cost of repeating the dependent experiments. Only fresh guest observations can support the new source.

## Original question

Can we repeat [M3.9](../verification/M3-review.md) without changing compiled kernel instructions while [seL4 PR 1892](https://github.com/seL4/seL4/pull/1892) is pending? [M4.0](../milestones/M4.md#platform-prerequisite) is a local experiment. [M4.1](../milestones/M4.md#acceptance-criteria) can model the protocol independently.

## Original decision and alternatives

Use the [M2.6 source pin](../../experiments/m2.6-classic-boot/sources.json) at `6afa59fbcddffdb7029ab5559c10a0cad5caaa74` in a separate build. Apply only [314abbc](https://github.com/seL4/seL4/commit/314abbcbfca1606fe573315af09ab9c8920f4c96) to a private copy. In the disabled branch in `include/arch/arm/armv/armv8-a/64/armv/vcpu.h`, give the empty `SCTLR_NATIVE_USER_CACHE_OPS` mask the value zero. Check the preimage and resulting source. Preserve the original disabled-build compiler error as a control and require unchanged default build outputs with the same timer settings. Refuse unexpected inputs, including an already fixed base. Keep sources, SDK copies and images private.

Waiting for upstream delays independent tests. The [old stock control](0016-platform-authority.md) grants excess processor access. Its binary transformation applies only to the original experiment. Never reuse its boot offsets, edit another kernel binary or make the debugger enforce policy.

## Boundary and acceptance

Use QEMU virt-8.2, GICv2, a single Cortex-A53, AArch64 EL2, MCS, one scheduling domain, release settings, no SMC, debug or printing. Set KernelAArch64UserCacheEnable and KernelArmExport{PCNT,PTMR,VCNT,VTMR}User OFF. Require generated configuration, ELF load segment and actual loader payload to agree. Check the new symbol addresses, boot allocations, fault stops and instruction sites against the exact build. Retain separate SDK debug and stock controls.

First qualify a disposable single-task probe. Apply the following obligations separately to client A, client B and the service, including their setup and runtime support. Each has a distinct VM with one user thread reusing the boot TCB, no seL4 VCPU objects, drivers, user devices, DMA or added peers. The service alone owns grants and store. A and B may eventually receive only their own communication rights. The host controls the emulator, debugger, scheduling, restart and relay. It can redirect messages or alter memory. This decision authorises the baseline probe only. Before adding transport, review each specific layout, relay binding, additional right and device. Any added thread requires a fresh scheduling argument.

- Recheck [v3](0015-v3-baseline.md) at boot, before self-Configure, at return, task entry and idle. Compare actual calls, installed capabilities, mappings, aliases, register clearing, scheduling and retired setup authority. Replay the clean and restored handover proofs. Deliberately add send, require the independent inspection to identify it and observe denial, acceptance and denial on restoration. Require allowed private use, read-only, execute and unmapped faults, empty-slot rejection and no debug halt.
- Check the [seven readings and 13 denials](../../experiments/m3-permissions/platform-v3.json) around the relevant transitions and attempts. No unlisted operation is presumed denied. Treat FP/SIMD as available to the sole user. Use synthetic public data only. Before another principal can inherit state require a demonstrated reset or separation. Permit WFI/WFE to stall that VM, with a host watchdog and no progress guarantee. Disable virtual timer exports. Check virtual counter and timer access separately before relying on denial. Never derive timing isolation from these trials.
- Restart by discarding the entire VM. Repeat inspection, allowed and denied trials from fresh boots, including relevant context changes and return paths. The host must retire old routes and advance the generation before reusing identifiers. Forbid warm reuse, unobserved switches and new VCPU paths pending review. Missing or conflicting evidence blocks dependent acceptance under the [assumption rule](../verification/README.md#assumption-rule).

Trust the compiler, loader, runtime ABI, kernel semantics, QEMU, observer and host. The [upstream matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) supplies no matching proof for this QEMU MCS kernel. The classic BCM2711 [reference replay](../verification/M2.7.md) remains separate. A Verus handover proof assumes kernel effects. No implementation proof, hardware result or cross-VM isolation follows.

## Retire the patch after upstream merge

1. Record the actual upstream merge and chosen immutable revision, review its full delta and the disabled mask. Pin a fresh archive separately from the historical inputs. Remove the local edit from the new build. Never apply twice or silently fall back. Keep the old commit, failing control and measurements for comparison. Revise the M4.0 runner's expected broken-build result and exact source and output pins. The original runner at `c66246a` deliberately expects the old compilation failure, so it cannot qualify the merged revision unchanged.
2. Rebuild pristine default and restricted profiles from clean inputs. Expect the formerly broken OFF build to succeed. Compare configuration, preprocessed C, ELF, symbols, device tree, ABI, load bytes and user pages. Explain every difference and review all new pins before acceptance.
3. Repeat the historical M3 primary and v2 comparison as controls. Repeat the **source-built** M4.0 checks above from scratch, including boot, proofs, grant restoration, direct processor and memory trials and restart. Recheck changed observers with missing or malformed readings. Require independent reproduction.
4. Replay M4.1 and every implemented M4.2–M4.5 test against the new inputs. Run the standalone M4.2 CI build with `PYTHONPATH` unset, then the full three-VM gate and M4.4 `check` and `all`. Rebuild each affected guest, repeat port and rights inspection, reversed requests at the two same-grant service positions, reversed replies, impersonation, misbinding, loss, cancellation, duplicate and stale replies across restart, and clean restoration. The M4.4 runner selects the newest M4.0 probe and rechecks source hashes; review and update its source inputs and any changed image or proof pins, then compare the new M4.0 manifest to that probe and the M4.4 live record. Do not reuse the local patched-kernel record for the new source. Mark unimplemented cases open. Preserve both sets of traces and update the [matrix](../verification/placement.md).
5. Re-evaluate the exact proof configuration and follow the [kernel replay policy](../verification/README.md#kernel-replay-policy) before claiming coverage. Upstream inclusion alone changes no proof status. If upstream differs, rejects or replaces the fix, reopen this decision.

After revising and reviewing the replacement recipe and pins, run the following in order in a fresh worktree with an empty evidence directory. Use [M4.0 setup](../../experiments/m4.0-platform/README.md#repeat-the-single-task-probe) with the new inputs. Require all listed commands to exit zero. Attach each new source identity and the comparison with the previous run to the verification record. The M4.2 live runner selects the newest M4.0 probe, so verify that its manifest and the live record name the new build. Add future live commands as they become available.

```sh
./kuzelan m3 all
./kuzelan m3 compare
./kuzelan m4.0 all
./kuzelan m4.1 all
env -u PYTHONPATH ./kuzelan m4.2 build
env -u PYTHONPATH ./kuzelan m4.2 all
env -u PYTHONPATH ./kuzelan m4.2 misbind
./kuzelan m4.4 check
./kuzelan m4.4 all
```

For M4.2 compare the standalone and live runtime hashes, the reviewed clean and extra guest pins, all 88 role trials, the 69 present, absent and restored exchanges, both client buffers, service grants and the six altered trace controls. For M4.3 repeat the clean, exchanged and restored bindings with both stores, identify each wrong socket assignment and distinguish disclosure from detection. For M4.4 repeat the current 19 offline tests, seven live scenarios, fresh restoration and 23 altered-record controls; compare every role and service-call observation to the new manifest and reviewed grants. Have another reviewer repeat the build and live checks from the new revision. The local patched-kernel result at `336b316` and its separate [M4.5 independent repeat](../verification/M4.5.md#post-review-independent-repeat-at-336b316) are not an upstream rerun. The `321516e` and `b731934` records are historical. Keep raw records private.
