---
title: M3.2n–M3.2q · Can startup be safe under any scheduling delay
type: verification
status: complete
tags: [formal-verification, isolation, sel4, testing]
milestones: [M3]
---

# M3.2n–M3.2q · Can startup be safe under any scheduling delay

21 December 2026 · [Milestone](../milestones/M3.md) · [Decision 0014](../decisions/0014-single-handover.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**[Baseline from M3.3](../decisions/0015-v3-baseline.md) · model-proved for one user thread.** Whenever the runtime first executes, the thread has already lost its path to setup authority. An interruption can delay the transition forever. There is no other user thread to dispatch. This safety argument needs no priority order, minimum budget, timer progression or fairness. It still needs the kernel to preserve control flow and enforce the configured authority.

**Current replay.** The original results below predate the platform review. For a new run use the [restricted v3 image and proof identities](M3-review.md#reproduce). The original SDK kernel remains a rejected control for direct processor permissions.

## Reproduce

Use the [release target and tools](M3-release.md#reproduce) and [Verus prerequisites](M3-initialiser.md#reproduce). From the root run `./kuzelan m1 setup` and `./kuzelan m2 setup` once. Run `./kuzelan m3 single` twice and `./kuzelan m3 all`. Require zero exits. The latter now runs 53 tests, reproduces the debug rejection and runs [M3.3](M3-grant.md) including clean v3 before and after the extra grant, followed by [M3.5](M3-enforcement.md). The original combined run had 50 tests. Use `./kuzelan m3 compare` separately for the historical v2 result. A missing sample, mismatched pin, unknown operation, incomplete proof or ineffective control blocks acceptance.

Local working tree on `fee0909710a1`, Apple Silicon, QEMU 11.1.3, Rust 1.100.1, Verus 0.2026.12.13.c2ee748 and Z3 4.16.0. One Cortex-A53, virt-8.2, EL2, GICv2, Microkit 2.4.0 release, AArch64 MCS. This original run used the same kernel, configuration, SDK inputs, host trust and lack of application drivers as v2.

| Input | SHA-256 |
| --- | --- |
| [Contract v3](../../experiments/m3-permissions/contract-v3.json) | `d4a5167ff26464c11d2931fa6ae70c4b0257bf7a1ca2d40d774b561d0a3f6d64` |
| Loader | `ca6ad84b201d1186a5ac5ffb0dba6b4f123ab9871322acc757b97ea4a1e5edc8` |
| Unchanged setup code | `e69e354b57cecd39c10d896ab5a7b5114a909b34b67d6a19b30d2d59dfe22be2` |
| Plan | `381ed8ab2cf00f00fe104f247445f599a9edbd4cc2494d8a967207090ef77fbe` |
| Task text including landing | `d7cc853d0d1776ed12d38b2a32df0afeeb4ec83abd3e8e4b72b0fc4af612931c` |
| Generated Verus crate | `ce0ac95562c0c2dc82b47f40eeef4ceaf12ec488d0ea6300915adf4f8619993c` |

Keep the [launcher](../../experiments/m3-permissions/run.py) output under ignored `.evidence/m3/` private. In `single.json` compare the input pins, all five page hashes, `live.trace`, the installed inventories and `proof`. Independently pack 24 followed by the 24 observed rows of eleven little-endian 64-bit words and pad with zeros to 4096 bytes. Check the plan digest. Decode those rows with [decode_calls](../../experiments/m3-permissions/guest_abi.py) using `expected=24`. Render [single.rs](../../experiments/m3-permissions/single.rs) with [render](../../experiments/m3-permissions/proof_driver.py) using `count=24`. Compare the crate digest before replay.

## Independent build

The original M3.2q build replaced four pages of a verified v2 loader. [Decision 0015](../decisions/0015-v3-baseline.md) removed that dependency. The [shared packager](../../experiments/m3-permissions/guest_image.py) compiles setup and uses the SDK for kernel placement. The [v3 builder](../../experiments/m3-permissions/single_build.py) links the landing routine and quiet task directly as `task.elf` using a temporary linker script. This is the only task supplied to Microkit. The final image contains the setup code, v3 plan, empty setup stack and two task pages. From M3.6 the [boot transformation](../../experiments/m3-permissions/cpu_profile.py) also restricts the kernel. The [decoder](../../experiments/m3-permissions/single_policy.py) checks the exact final image and prefix before QEMU runs.

On 21 December 2026 the new `builds.task.elf` matched the old `builds.single.elf` at `2240025c31c2497b19339391627e3b9873f1a7c076956f54aabff6cd57614517`. The intermediate SDK `stock.img` changed because it now packages v3. Its stock user payload is discarded. Setup, landing object, final loader, contract and generated proof retained their identities. The proof and observations above were repeated.

To test independence, export a fresh source copy without the twelve `COMPARISON_FILES` named by the [launcher](../../experiments/m3-permissions/run.py). Use only the pinned M1 and M2 tools. Run `./kuzelan m3 check`, `./kuzelan m3 single` and `./kuzelan m3 all`. All passed in that export. Both v3 runs reproduced the loader and proof digests above. The standard gate also reproduced the debug rejection. At baseline selection the reverse export omitted the then eleven `BASELINE_FILES`. It passed `./kuzelan m3 compare` with 16 tests and the same v2 image and proof digests. Independent review reproduced both exports. Appending a space to the v3 contract in a disposable copy caused `./kuzelan m3 single` to exit 1 before acceptance. The lead repeated this control. This checks pinning only. [M3.3](M3-grant.md) subsequently measured an actual unintended grant. Shared tools require review when changed.

## M3.2n · Feasibility

On the [pinned seL4 source](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/tcb.c#L1100-L1216), Configure can target the caller. The last call uses boot slot 1, CNode 264 with 58 guard bits, VSpace 256 and frame 263 at `0xfffffff000`. The [MCS implementation](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/tcb.c#L1705-L1790) removes and installs the CSpace root, then the VSpace root, then the buffer and requests rescheduling. Each replacement checks identity against previously resolved slots. The old table still contains the service and source caps. No other user can change them. Original slots 2, 3 and 10 keep copies of the old objects. Their TCB copies can be deleted without [recursive object destruction](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/cnode.c#L615-L650). We found no restart point in these writes for these objects.

The kernel must [activate the new translation](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/arch/arm/64/kernel/thread.c#L14-L22) before returning to EL0. The [invocation path](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/api/syscall.c#L355-L383) must report errors accurately and only return success after installation. The source review and observations support these dependencies. A skipped insert with false success, stale translation, restart into a different page or fabricated user PC would invalidate the result. The [upstream coverage matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) gives no kernel implementation proof for this QEMU configuration.

## M3.2o · Prototype and measurements

The [builder](../../experiments/m3-permissions/single_build.py) packages the v3 plan and a relocated build of the quiet task directly. [Independent policy checks](../../experiments/m3-permissions/single_policy.py) pin the resulting bytes, all 24 operations and their arguments. The first five calls restrict setup and remove the future task frames. Ten objects occupy `0x9840` bytes of untyped slot 51. The plan builds the new mappings, grants only notification receive, reconfigures the existing scheduling context to 1000 µs budget and period, sets priority and ceiling to zero, then replaces the caller’s roots. It never creates or resumes a child.

The [observer](../../experiments/m3-permissions/single_observer.py) captures each invocation and checks its return. It walks physical memory at five stops and checks the user-visible instruction page at the transition. A PC alone cannot distinguish the two mappings.

| Stop | Observed on the release guest |
| --- | --- |
| Boot | One user TCB, boot roots 2 and 3, IPC 10. Boot priority and ceiling 255, round-robin budget 312,500 ticks (5 ms). Original setup mappings initially include writable executable text. |
| Final SVC at `0x4000bc` | Same user, old roots. Two disjoint five-page address spaces. The future component has RX text, RW data, two RW stack pages and RW IPC. All writable pages are non-executable. |
| Return at `0x4000c0` | Same TCB with roots 264 and 256 and buffer 263. Zero reply, new instruction page and ASID 2 with VMID 2. Old table and ASID 1 remain allocated. |
| Runtime at `0x400200` | EL0, x0–x30 and NZCV zero, SP `0xffffffe000`. Only slot 1, unbadged receive on notification 265. No notification binding or user handle to the TCB, address space or boot table. |
| Idle after init | Marker changed from KUZEBOOT to KUZEDONE. Direct receive at `0x400370`, saved PC `0x400374`, sole waiter on 265. Both saved TLS words zero. |

The inventory includes the detached table, capability links, page tables, scheduling context and notification queue. The checks observe stops. They cannot measure all intermediate state, live translation caches or continuous TLS contents.

## M3.2p · Proof and limits

The [driver](../../experiments/m3-permissions/single_proof.py) binds the initial projection to the measured boot and the call sequence to the loader. There are two different checks.

- **Compiled instructions.** The [A64 executor](../../experiments/m3-permissions/setup_machine.py) checks 265 plan reads, 120 IPC writes, 24 calls, every returned error stop, bad boot input and a final return in the old mapping. The [landing checker](../../experiments/m3-permissions/landing_machine.py) checks the actual new text. A nonzero x1 selects the closed loop at `0x40015c`. Zero takes 39 instructions through the branch. The [assembly](../../experiments/m3-permissions/landing.rs) never accesses memory through inherited registers or the old stack. It replaces SP, zeros TPIDR_EL0, NZCV and every integer register and branches directly to the runtime. The Python checkers and their A64 semantics are trusted.
- **State machine.** Verus checks the entire generated crate with `--no-cheating`. The original ten functions passed. [M3.8](M3-review.md) added `history` and `execution`, bringing the checked count to 12. `construction` evaluates the first 23 successful operations, including allocation, mapping and permission checks, and validates the final call. `preserve` and `reachable` establish an invariant by induction for every finite event prefix and arbitrary register index. The transitions split each root replacement into removal and installation. The IPC address and capability installation are grouped. A pause leaves state unchanged. A terminal fault stops progress. An invocation error stops in the old mapping, faults without a mapping or reaches the new error guard. `fail_closed` forbids later entry after failure or an early stop. `entry` requires all three new bindings, clean integer state and the prepared graph. The model defines `regain` under the assumption that receiving cannot amplify authority. Under that assumption `entry` excludes regaining the old table through any slot. The [observer](../../experiments/m3-permissions/single_observer.py) checks the live trace separately against the embedded plan. `witnesses` checks a successful path and a returned error after installing the VSpace.

Apply the [assumption rule](README.md#assumption-rule). The model admits only the measured boot and plan, the specified invocation effects and a closed user population. It abstracts the successful prefix at call boundaries. It treats transparent interruption or retry as delay, with arbitrary pauses between the modelled writes and instructions. It relies on ordinary instruction execution, exception return, accurate context saves, valid translations, no unmodelled user execution inside an invocation and no authority amplification through receive. It models failure to enter the runtime, without requiring cleanup or rollback. A stuck setup may retain privileges. The assembly and model are linked through reviewed checker semantics and the decoded bytes. Verus does not verify the checkers, kernel, runtime, compiler, observer, host or this correspondence. This proof excludes FP/SIMD contents, physical scrubbing, side channels, availability, arbitrary faults, peers, SMP and live permission enforcement.

## M3.2q · Comparison and review

| Property | [v2](M3-scheduling.md) | v3 |
| --- | --- | --- |
| User threads and calls | Two, 31 calls | One, 24 calls |
| What prevents early execution | Proven eligibility and priority until retirement in the pinned scheduler model | Only one instruction stream. The component is reached through the checked return path. |
| Delay or failure | The child waits under the model’s eligibility conditions. Keep the out-of-scope counterexamples. | Indefinite delay can prevent entry. Errors and terminal faults before entry cannot release a child. |
| After handover | Suspended setup retains only self-TCB authority | No setup thread remains. Detached boot objects still exist. |

The [observer challenges](../../experiments/m3-permissions/test_single_observer.py) originally rejected 43 changes to measured copies. New controls cover processor readings and boot evidence. Three verifier inputs change the grant, omit an unmap or select the old IPC address. The original six transition changes start the task on a scheduling pause, retain the old CSpace or buffer, bypass the error guard, leave a register dirty or let receive recover the boot table. M3.8 also challenges the control index and the recorded grant effect. Each must fail the intended assertion or postcondition. The unmodified proof must then pass again. These are host controls. No extra grant ran in a guest at M3.2q.

**Independent review passed.** The reviewer reran the combined gate, matched the original v2 loader and the [initialiser](M3-initialiser.md#reproduce) and [combined](M3-scheduling.md#reproduce) proof digests, checked the landing disassembly and reconstructed the v3 plan and proof hashes from a separate live trace. Changing the landing reply, text hash, CNode guard, boot TCB access, last service or priority ceiling invalidated that trace. Retaining the old VSpace, skipping the TLS clear or ignoring a terminal fault each failed `preserve`. The lead reproduced all nine challenges. Review also repeated `./kuzelan m3 single` with the exact boot budget check and the dispatch-on-pause control. No material finding remained in scope.

[M3.3](M3-grant.md) detected the extra send grant on a disposable guest and reproduced this proof on the restored clean image. [M3.4](M3-reproduction.md) independently reproduced the comparison. [M3.5](M3-enforcement.md) rechecked setup and landing before executing the trial programs.
