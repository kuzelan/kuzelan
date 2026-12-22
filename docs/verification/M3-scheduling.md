---
title: M3.2j–M3.2m · Can the child run before setup retires
type: verification
status: complete
tags: [formal-verification, isolation, sel4, testing]
milestones: [M3]
---

# M3.2j–M3.2m · Can the child run before setup retires

21 December 2026 · [Milestone](../milestones/M3.md) · [Decision 0013](../decisions/0013-scheduling.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**Historical comparison · model-proved for the pinned v2 handover.** [V3](M3-single.md) is the baseline from M3.3. The child can be queued while setup still holds the boot table. The scheduler model cannot select it until setup has successfully detached that table and suspended itself. A returned invocation error prevents child dispatch, even if setup spins indefinitely. The proof derives continuous eligibility from budget accounting, the permitted operations and scheduling rules.

This resolves the [earlier counterexample](M3-initialiser.md#m32g--construction-and-failure) within the supported model. The code still relies on the seL4 scheduler. Correspondence of the model to the exact kernel is a reviewed external dependency. There is no kernel implementation or general fault-tolerance theorem here.

## Reproduce

Use the [same release pins](M3-release.md#reproduce) and [proof prerequisites](M3-initialiser.md#reproduce). From the repository root run `./kuzelan m3 prove` twice, then `./kuzelan m3 compare`. Both commands must succeed to reproduce this comparison. The latter includes 17 v2 tests. The M3.2m run had 41 tests and the original combined M3.2q run had 50. `./kuzelan m3 all` now checks the debug rejection and [v3 grant experiment](M3-grant.md). `./kuzelan m3 release` alone measures the guest. Missing stops, an ineligible setup sample, an unsupported image, a failed proof, unexpected verifier output or an ineffective control block acceptance.

The working tree on `fee0909710a1` used Apple Silicon, QEMU 11.1.3, Rust 1.100.1, Verus 0.2026.12.13.c2ee748 and Z3 4.16.0. The loader remains `e56993e67cbb4221e3bb28b9af4aee64e13735c774a105c2ab70baaa6f67ce19`. The release guest still has one Cortex-A53 vCPU, AArch64 EL2, MCS, the SDK release kernel and two user threads. No guest permission, program or kernel binary changed.

Inspect the private `release.json` named by the [launcher](../../experiments/m3-permissions/run.py). Compare `live.scheduler`, `live.trace`, the installed roots and `initialiser_proof.scheduling`. Reconstruct the [original proof input](M3-initialiser.md#reproduce) and append [scheduling.rs](../../experiments/m3-permissions/scheduling.rs) byte for byte. The M3.2m combined crate SHA-256 was `ecd2c8efae43ab966664ddea88b8aba5ef5c3fd0102b08a7f3de70df55870868`. Keep the original proof identity separate. Dynamic clock samples can differ between runs.

For new runs use the [M3.8 combined digest](M3-review.md#reproduce). The 23-function replay now proves that only successful calls advance the modelled prefix and that the resulting graph is retired at dispatch. Two added controls count a retry as detachment or omit its effect. Both must fail.

## M3.2j · Investigate the counterexample

The earlier proof supplied an eligibility bit. Setting it to false after call 29 allowed dispatch before call 30. The question is whether a supported transition can produce that value. Inspect seL4 revision `62e345c240a15671484530b4e6e069ce266c28d7` and the pinned SDK release configuration and ELF. Check `objdump -t` for scheduler objects and `objdump -d` for `schedule`, `chargeBudget` and `endTimeslice`.

| Source and release check | Consequence for the model |
| --- | --- |
| [Boot thread](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/boot.c#L529-L541) and [boot context](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/boot.c#L439-L445) | Setup starts at priority 255 with a bound round-robin context. Five milliseconds at 62.5 MHz gives 312,500 ticks. The child has priority zero. |
| [Boot schedule](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/boot.c#L626-L635) and [domain rotation](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/thread.c#L326-L337) | The build supports 16 domains. Only domain 0 appears in the active schedule. Expiry rotates back to 0. Both users are in that domain. |
| [Accounting](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/include/kernel/thread.h#L113-L158), [capacity and readiness](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/include/kernel/sporadic.h#L104-L140) | Period zero selects round robin. A partial commit transfers usage from head to tail. At `0xffc001bd7c` the release ELF compares the remaining amount with `0x4e1` and branches if greater. The minimum is 1,250 ticks. |
| [Budget check and restart](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/include/kernel/thread.h#L267-L302) and [exhaustion](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/thread.c#L632-L673) | Insufficient budget restores the sum of both refills, zeros the tail and retries the syscall. Timeout faults require a non-round-robin context. A ready, sufficient refill avoids postponement. |
| [Selection](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/thread.c#L370-L458) and [switch request](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/thread.c#L557-L577) | When Resume proposes a direct switch, the scheduler enqueues eligible setup before deciding whether the candidate has highest priority. A lower-priority child loses both this choice and ordinary ready-queue selection. |

## M3.2k · Connect the model to the running guest

[Decision 0013](../decisions/0013-scheduling.md) retains the two-thread handover. The [observer](../../experiments/m3-permissions/schedule_observer.py) reads physical scheduler state at boot and immediately before each of the final three SVCs. It checks the running owner, period, refill amounts and times, consumption, release queue, all 100 schedule slots, current domain, scheduler action, priority bitmaps, ready queues and capability roots. The [release inspection](M3-release.md) separately checks task entry and wait.

One local trace measured a constant head release time of 321,000 ticks and a head/tail split of 312,500/0. The observer accepts any valid split. The table reports kernel samples, independent of host wall time.

| Before | Kernel time | Pending ticks | Child | Setup root |
| --- | ---: | ---: | --- | --- |
| First setup instruction | 370,625 | 0 | Absent | Boot |
| 29 · Resume | 598,437 | 227,812 | Inactive | Boot |
| 30 · SetSpace | 605,312 | 234,687 | Restart, queued | Boot |
| 31 · Suspend | 624,562 | 253,937 | Restart, queued | Restricted |

No exhaustion occurred in this trace. Additional debugger runs watching the round-robin requeue branch at `0xffc001bdb0` between the return from Resume and task entry also yielded no witness. The model separately exercises exhaustion. A queue entry shows that the child could be selected if setup became unavailable. It does not mean the child has executed.

## M3.2l · Proof across interleavings

The [driver](../../experiments/m3-permissions/initialiser_proof.py) embeds the decoded invocation plan after the observer checks the live calls, checks the original ten obligations and verifies the full combined crate with `--no-cheating`. The original 21 named checks passed twice. The current gate requires all 23, including the history and execution checks, to pass twice. The [compiled setup proof](M3-initialiser.md#m32h--executable-correspondence) restricts execution to the embedded calls and closed stops.

1. **Freeze the scheduling inputs.** `projected` and `projection` check every call against the typed operation model. Scheduling configuration targets the new context and child. Register installation cannot resume it. There is no setup priority change, unbind, domain change, blocking IPC, yield or donation. Only Resume, SetSpace and self-Suspend occupy the last three positions. The root scheduling binding and round-robin classification are fixed in this projection.
2. **Preserve budget.** `refill` proves head plus tail stays 312,500, the head remains sufficient and its release time remains in the past or present. Usage ranges over all nonnegative integers, covering all machine-word values. The model permits a commit or deferral on sufficient budget. Exhaustion restores the full amount. The bounded amount arithmetic fits the kernel words.
3. **Preserve runnable state.** `preserve`, `trace` and `reachable` cover arbitrary finite prefixes including interrupts, budget exhaustion, expiry, retries, successful calls and returned errors. Running and Restart both qualify. A returned error leaves setup executing a closed loop. The model even allows a ready child on any returned error. `error_latched` proves there is no later success path out of that loop.
4. **Select a user.** `arbitration` checks continuation, ordinary selection and direct candidacy. `first_dispatch` derives setup availability for every proper prefix. Child selection implies 31 successes ending in self-suspension and the exact `retired` authority predicate. The [retirement induction](M3-initialiser.md#m32i--retirement-and-review) then excludes a user restart. The earlier conditional theorem alone cannot pass this gate.
5. **Show both outcomes.** `witnesses` checks a complete successful trace and a trace exhausting setup's budget after Resume, retrying and then failing detachment. The second trace stays closed to the child. These are safety results with a success witness. Starvation and eventual completion remain outside scope.

## M3.2m · Controls and review

The original gate rejected four initialiser changes and three scheduling changes. The current gate also rejects the two [history mutations](M3-review.md), bringing the total to nine. Postponing setup on budget overrun must fail `refill`. Bypassing the direct-switch priority check must fail `arbitration`. Blocking setup on a returned suspension error must fail `preserve`. Each must fail its named postcondition alone with every other check successful. Repeat the clean proof. The [observer tests](../../experiments/m3-permissions/test_schedule_observer.py) exercise the exact budget threshold, reordered samples, clock regression, changed queues, a second domain, child priority and missing detachment. No test changes the guest.

Independent review reproduced the debug rejection, release pass and combined digest from the 31 observed invocations. The reviewer checked the pinned scheduler symbols, refill arithmetic and threshold. Changing the setup priority, residual ticks to 1,249, clock ordering, queue pointer, pre-suspension root or child priority separately invalidated the observations. Dropping setup from queue selection after call 30 failed `arbitration`. Deactivating it on a retry at that point failed `preserve`. The lead reproduced all eight controls. Both clean replays passed. No material finding remained within scope.

## Assumption review

Apply the [project rule](README.md#assumption-rule) to this claim.

| Owner and condition | Evidence and blocking condition |
| --- | --- |
| Kuzelan · setup remains eligible | Derived in the pinned model. Retain the old counterexample and the three new controls. Reopen for a changed plan, authority path, workload, scheduler or failed replay. |
| seL4 · supported invocation effects, scheduling and exception handling | Source and ELF review plus observations. The [upstream matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) supplies no matching implementation proof. Kernel bugs or unmodelled effects invalidate the inference to the guest. |
| Environment · one core, correct memory and instruction execution, nondecreasing timer within the [supported time horizon](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/include/kernel/sporadic.h#L34-L55) | Check the guest profile and reject sampled clock regressions and times at or above 2⁶³. The samples cannot establish continuity between stops. Rewinding time before the head release time at exhaustion can postpone setup. |
| Environment · no unexpected thread fault, external suspension or host interference | The instruction and invocation checks cover supported accesses and decoded calls. An [unhandled fault](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/faulthandler.c#L14-L36) can deactivate setup. A returned syscall error follows a different path. |
| Verification tools · faithful decoding and proof inputs | Trust the host, observer, A64 checker, Verus and solver. Require the exact hashes, named checks, denial controls and independent review. |

The proof retains explicit examples of early dispatch after forced inactivity or clock regression at call 29. These violate the named environmental boundary. Any target admitting those events is blocked pending a different handover or proof. No claim covers arbitrary faults, clock rollback, live permission enforcement or a second core. M3.3–M3.5 remain separate.
