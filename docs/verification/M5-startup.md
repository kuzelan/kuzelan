---
title: M5 · Startup on the shared read image
type: verification
status: accepted
tags: [capabilities, isolation, sel4, testing]
milestones: [M3, M4, M5]
---

# M5 · Startup on the shared read image

[M5](../milestones/M5.md) · [Startup requirement](../decisions/0020-m5-shared-kernel.md#startup-safety-gate) · [Threat model](../security/THREAT-MODEL.md) · [Experiment](../../experiments/m5.0-layout/README.md)

Before crediting M5.1–M5.5, check whether a setup failure can leave a child running with unfinished authority. The [model](../../experiments/m5.0-layout/startup_model.py) checks every ordering of the abstract completion events. The [observer](../../experiments/m5.0-layout/startup.py) tests one compiled order on the clean [M5.1](M5.1.md) read image and challenges every invocation in that trace. Timing, progress and other images need separate checks.

A fresh read-only startup challenge at `b3a5e259` checked the exact 188-call
trace, 70 retained-effect retry projections, pre-SVC TCB slots and pinned
restricted kernel source. It found no path in this scoped trace that releases
an unfinished child under the explicitly trusted initialiser, monitor and
kernel semantics. Retype reset can retain a free-index effect before
preemption but creates no requested object before that return; TCB cap and
scheduling mutations do not restart an inactive target. The four Resume
calls follow the final installed-state barrier. This supports a conditional
source-audited startup safety argument for arbitrary scheduling pauses on
this image. The 188 injected errors occur before each intended effect, and
no live post-effect preemption was induced. The kernel implementation,
compiler, observer and arbitrary initialiser control flow are not proved by
this challenge. The [independent repeat](#integrated-launcher-repeat) passed.
The lead subsequently accepted this as the scoped M5 startup gate within the whole-M5 experimental result; the source and observation assumptions remain explicit.

The fresh private source-export rerun without inherited `PYTHONPATH`
passed 14 offline tests, 131,232 abstract states, 32,768 partial Retype
cuts, all 70 retry projections, the early-release mutation, 188 injected
pre-effect failure boots and clean restoration. Its
`.evidence/m5-startup/tmpoy5l394p/startup.json` SHA-256 is
`39f2433c30938d8e840b578cdac1699da82104f6759bd9b2913ce2b5e6586b83`
inside the [source export](M5-plan.md#source-export-verification-on-25-december-2026).
The first export invocation lacked its private M4.0 input; that unsuccessful
attempt was preserved before the byte-verified input was copied and the gate
rerun. No live post-effect preemption was induced in either run.

## Repeat

Run the first command offline. For the second, follow the [M4.0 setup and controls](../../experiments/m4.0-platform/README.md#repeat-the-single-task-probe) and [M5.1 build](../../experiments/m5.1-read/README.md) in the same checkout. Replace `FRESH` with the new M5.1 directory name. The observer checks the clean build record and its paired M4.0 manifest and probe, then boots the image itself. It consumes no prior read observations.

```sh
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py check
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/FRESH
```

In an isolated checkout whose private input evidence is read-only, pass
`--output-dir /private/tmp/PRIVATE-STARTUP-DIR` to the second command. The
destination must be private and writable. The command otherwise writes under
the checkout's ignored `.evidence/m5-startup/` directory.

A successful live run writes a fresh private `startup.json` under `.evidence/m5-startup/`. Inspect the source hashes, image pins, QEMU command, setup calls, mapping inventories, failure positions and restoration. A changed input, timeout, missing stop or unexplained state fails the command. The 45-second deadline per boot limits the observer and establishes no guest timing bound.

## Model and controls

Sixteen completion bits describe the object pool, four page maps, four configured threads including scheduling and register setup, four leaf capability spaces and three links from user roots to leaves. The monitor has one CNode. Completion can occur in any order, even orders infeasible for the real builder. A partially completed stage keeps its bit clear. The initialiser can stop at every cut. Once all bits are set it can resume children in any order. Any released subset may run immediately, before the next resume, or after a failure. Scheduling pauses and repeat dispatches leave these bits unchanged under the authority assumptions below. There is no priority or budget premise.

The invariant requires all 16 bits whenever any child is released, and a successful release for every dispatched child. The model's release guard enforces that same requirement, so the state count alone is not independent evidence that the compiled initialiser uses the guard. The search reaches 131,232 states and checks closure under its modeled transitions. Each of the 65,535 incomplete masks admits no release. With every bit set, each of the four children has three possible states, unreleased, released or dispatched. Every case admits both a running and a stopped initialiser. The [tests](../../experiments/m5.0-layout/startup_test.py) allow an early release with a missing root link as a negative control. A separate mutation moves the first resume ahead of the service root link in the observed trace and must fail the invariant before the trace digest comparison.

The same model projects each of the 70 source-audited late-effect calls as a
retained effect, a kernel preemption with no success reply, a retry at the
same compiled SVC index, and then a successful completion. A Retype reset may
lower the source untyped free index and clear memory before any new object is
created. TCB calls may change internal cap slots, priority or scheduling
context. Those effects are carried across the retry; they are not modeled as
an unchanged failure. Every projection preserves the incomplete setup cut and
an inactive, unreleased child. Negative controls make a partially configured
child runnable or release it before completion and must fail. The observed
183-call setup prefix and the installed-state check at `start_threads` supply
the separate compiled-order and final-state checks.

The 70 projections and 32,768 Retype masks are bookkeeping checks over fixed
effect premises, not independent tests of kernel effect correctness. The
source audit, 12 pre-SVC old-state readings and final installed-state barrier
carry the scoped argument; counting more masks cannot detect a wrong premise.

## Compiled path

The live check uses the [upstream kernel](M4.0.md#upstream-build-comparison) with one virtual CPU. It stops at the entry point of the pinned Microkit initialiser and checks that its boot CNode names only its own TCB. It locates all 25 aligned SVC sites in the executable ELF segment. For each observed invocation it records the instruction address, CPtr, message tag, used message registers, overflow words and extra CPtrs. The message tag on each return must be the expected success tag. A successful self-suspend has no return.

| Zero-based calls | Observed work |
| --- | --- |
| 0–58 | One unmap and 58 retypes, including child TCB slots 212–215 at calls 42–45 |
| 59–128 | Assign ASIDs and map the four spaces, with 5, 5, 8 and 6 pages for A, B, monitor and service |
| 129–163 | Scheduling, notification and TCB configuration, including four register writes with resume disabled |
| 164–182 | Populate the four leaf CNodes and install the last three root links |
| 183–186 | Resume A, B, monitor and service in that order |
| 187 | Suspend the initialiser using slot 1 |

The canonical call sequence SHA-256 is `ff9dddcebadace1349871dcf7e535d4459acc4e609c717e46532d4b86367b5b8`. At `start_threads` the observer independently decodes the [installed state](M5.0.md) again on this read image. It requires all four children inactive with their final roots, mappings, scheduling configuration and endpoint bindings. The initialiser has no observed call that changes those bindings after that point.

### Pinned syscall effect ledger

The [effect ledger](../../experiments/m5.0-layout/startup_effects.py) assigns every one of the 188 compiled calls to exactly one of 17 generated invocation labels. It rejects a changed call digest, count, label or restricted kernel source. The source pin is seL4 `8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d`, archive SHA-256 `8eba986708cce85cf174bf7488a9d6616ff2dc4b46b070b5e371572444f3b741`, and restricted `kernel_all_pp.c` SHA-256 `a0017967a5faa4f2512ad60243187b18caac58282f054ca19444c2dbf9473c10`. The labels below are from that preprocessed configuration, with MCS enabled and one CPU. “Prechecked” describes the C path reviewed, not a verified kernel atomicity theorem. “Open” identifies a path that needs an observed-state argument before excluding a post-effect return.

| Label | Calls | Invocation | Source path | Effect audit |
| ---: | ---: | --- | --- | --- |
| 1 | 58 | UntypedRetype | `src/object/untyped.c` | Open: reset can mutate before preemption |
| 3 | 4 | TCBWriteRegisters | `src/object/tcb.c` | Prechecked, `resumeTarget=0` |
| 5 | 4 | TCBConfigure | `src/object/tcb.c` | Open: sequential TCB cap replacement |
| 8 | 4 | TCBSetSchedParams | `src/object/tcb.c` | Open: fault-cap deletion precedes scheduler updates |
| 9 | 4 | TCBSetTimeoutEndpoint | `src/object/tcb.c` | Open: TCB cap replacement |
| 12 | 1 | TCBSuspend | `src/object/tcb.c` | Prechecked, self-retirement |
| 13 | 4 | TCBResume | `src/object/tcb.c` | Prechecked, each restart is a release effect |
| 14 | 3 | TCBBindNotification | `src/object/tcb.c` | Prechecked |
| 17 | 4 | TCBSetFlags | `src/object/tcb.c` | Prechecked |
| 21 | 34 | CNodeCopy | `src/object/cnode.c` | Prechecked, decode before insert |
| 22 | 12 | CNodeMint | `src/object/cnode.c` | Prechecked, decode before insert |
| 30 | 1 | DomainSetSet | `src/object/domain.c` | Prechecked |
| 33 | 8 | SchedControlConfigureFlags | `src/object/schedcontrol.c` | Prechecked for this single-CPU build |
| 44 | 18 | ARMPageTableMap | `src/arch/arm/64/kernel/vspace.c` | Prechecked, decode before map |
| 46 | 24 | ARMPageMap | `src/arch/arm/64/kernel/vspace.c` | Prechecked, decode before map |
| 47 | 1 | ARMPageUnmap | `src/arch/arm/64/kernel/vspace.c` | Prechecked, unmap path |
| 54 | 4 | ARMASIDPoolAssign | `src/arch/arm/64/kernel/vspace.c` | Prechecked, decode before assign |

In `resetUntypedCap` (pinned `kernel_all_pp.c:25365–25402`), a reused untyped cap with no children and a nonzero free index can have memory cleared and its free index lowered before `preemptionPoint()` returns `EXCEPTION_PREEMPTED`. The following `invokeUntyped_Retype` (`:25415–25436`) propagates that result without creating the requested objects. This is a partial effect during a preempted invocation, not a user error response: `handleInvocation` (`:9493–9500`) returns without replying, and `activateThread` (`:19003–19008`) restarts the syscall PC. The bounded [model](../../experiments/m5.0-layout/startup_model.py) still checks 32,768 unfinished Retype masks with a fixed changed free index and rejects release from such a cut. That count does not challenge the free-index effect premise. The observed first Retype uses untyped slot 139 with size bits 16 and free index 4096, leaving zero free bytes. It succeeded, so the pinned decoder necessarily selected reset on that call; preemption during reset was not observed. The inventory does not establish `ensureNoChildren` or reset reachability at each of the other 57 Retype calls, so the retry projection conservatively admits a partial reset at all 58.

Before each of the 12 TCB calls at indices 135, 137, 139, 143, 145, 147, 151, 152, 154, 158, 160 and 162, the observer now reads the target CPtr, TCB state and all five internal cap slots immediately before SVC. It requires an inactive target and the exact old occupied-slot pattern from the compiled order. Configure requires all five empty; SetSchedParams requires only CTable, VTable and Buffer present; SetTimeoutEndpoint additionally requires the Fault slot for A, B and service. The monitor fault CPtr is zero at call 152, so its Fault slot remains empty at call 154. Any extra, missing or wrong-type slot fails before injection. This is the concrete old-state premise for `installTCBCap` (`:24803–24822`): its first `cteDelete` sees a null destination slot. The source's `finaliseSlot` loop (`:20443–20476`) is skipped on a null slot. The later TCB mutators (`:24824–24916`) install caps or adjust priority and scheduling context without restarting the target. `setPriority` (`:19459–19484`) and `schedContext_bindTCB` (`:23328–23346`) enqueue a thread only if it is runnable; the pinned `isRunnable` (`:8015–8027`) accepts only Running or Restart. The model also allows a retained partial TCB mutation and another same-index retry. This source argument and the live old-slot observations do not constitute a kernel proof.

Each failure boot repeats the successful prefix, substitutes a null CPtr at exactly one invocation and requires kernel error 2. The next observations must be the initialiser abort instruction at `0x222d20`, the kernel fault handler and an inactive initialiser at the next thread activation. Earlier failures leave every created child inactive. A failed resume leaves only the previously resumed children active or waiting. A failed final self-suspend leaves all four released. The observer rechecks child roots, leaf slots, mappings, priorities and FPU flags at activation for all five release and retirement failures. The monitor may already have entered its receive wait. A final clean boot must reproduce the call history and both inventories.

## Retained authority and limits

The recorded release inventory counted 135 frame, 55 untyped, 20 page-table, eight CNode, five TCB, five VSpace, five scheduling-context, five endpoint, four reply and three notification capabilities in the initialiser. It also held one each for IRQ control, ASID control, ASID pool, domain and scheduling control. These counts are read from the private record and are not asserted as fixed totals by the runner. Suspension or a fatal fault does not revoke them. The monitor retains a fault endpoint, a reply object and control of the three user TCBs. Correct initialiser and monitor behaviour remain trusted. Each user has its own VSpace and leaf CNode, but lacks a setup CNode, TCB or untyped cap. User CNode operations remain a separate M5.3 question. No user endpoint offers Grant. The argument relies on seL4 enforcing these bindings and its transfer rules.

The child mappings are disjoint from one another. The initialiser also maps **twelve child image pages** with read, write and execute permissions at `0x253000` through `0x25efff`. These include writable child data. The observer matches every overlap to an image page and rejects extra aliases, including the store. At `start_threads`, a positive stack watch first checks QEMU's data-watch mechanism. The observer then watches the exact `0x253000`–`0x25efff` alias range and executes the pinned `ldr x8, [x0]` at `0x21c7d8` with X0 set to `0x253000` and `0x25eff8` in turn. Each read must stop at that PC with the watched-range trap. QEMU reports the range base (`awatch:253000`) for both stops, so X0 and the pinned instruction establish the individual effective addresses. With the watch removed, a single step must complete at `0x21c7dc` with the expected eight-byte value. The observer restores X0, X8 and PC, checks the full core register set, then reinstalls the same range watch before release. Any access during release and retirement produces an unexpected stop instead of the next SVC, abort or kernel transition. This samples data accesses and supplies no instruction-fetch or arbitrary-control-flow proof.

The bounded model assumes monotone setup and preservation of authority by dispatch, ordinary calls and fault handling. The compiled trace, installed-state checks and failure campaign test those premises on a pinned image. They do not verify every instruction or possible kernel error, the compiler, the loader, the QEMU observer or the kernel implementation. Arbitrary scheduling in the model does not imply that every schedule ran in QEMU. Changes to the image or setup path require fresh inspection. See the [assumption rule](README.md#assumption-rule) and [platform decision](../decisions/0016-platform-authority.md).

## From compiled calls to the startup invariant

At `1815ee2` a static recheck matched the [integrated record](#integrated-launcher-repeat) to all 19 recorded source hashes, the restricted preprocessed kernel, the call digest above and the clean M5.1 loader `f96c11b6c3bad9a4e4c7372cf0277b5c8218d0d25e5dddc09c18a0465721c5e2`. The following zero-based calls set the bits in `baseline.cuts` and `restored.cuts`. Each column gives the last successful call for that stage in [check_history](../../experiments/m5.0-layout/startup_model.py). Bit 0 covers the whole object pool at call 58.

| Child | TCB slot | Page maps (bits 1–4) | Registers with resume off (bits 5–8) | Leaf (bits 9–12) | Root link (bits 13–15) | Resume |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 212 | 76 | 140 | 167 | 180 | 183 |
| B | 213 | 90 | 148 | 171 | 181 | 184 |
| Monitor | 214 | 110 | 155 | 176 | Single CNode | 185 |
| Service | 215 | 128 | 163 | 179 | 182 | 186 |

**Before release.** The initialiser starts alone. The kernel must supply cleared memory for each new TCB. In the pinned `kernel_all_pp.c`, zero means Inactive (4293), and `createObject` initialises the architecture context and domain without starting the thread (22448–22474). No setup call in this trace resumes a child. In particular the four register writes leave the conditional `restart` at 25081–25083 untaken. A pause, abort or partial setup therefore leaves every created child inactive, independent of which stage finished first.

**Retry.** A Retype reset requires no children of the source untyped (25313–25320). Under the kernel's allocation and derivation rules, its partial clear cannot overwrite an already installed object. Each preemption before object creation leaves the same incomplete stage. Another retry or an indefinite stop preserves that condition. For the 12 TCB calls the observed destination slots are empty on first entry. The model also admits partial mutations, but the source argument only needs the target to remain inactive and setup to advance solely on success. The 70 projections each check one retry, with no live post-effect preemption or claim that a retry must succeed. The 188 null-CPtr boots exercise the separate pre-effect failure path.

**Release and failure.** The last root link changes the ready mask from `0x7fff` to `0xffff` with no releases. The [installed-state reader](../../experiments/m5.0-layout/observe.py) checks the resulting bindings at `start_threads`, including scheduling contexts, IPC frames and FPU flags. The [processor switch checks](M5.3.md) are separate. The debugger observes this boundary. The trusted initialiser must follow the successful prefix and stop on errors even without the debugger.

Count a release as soon as `restart` sets the target to Restart (19040–19052, 24796–24800), even if the initialiser has yet to receive the reply. A failure before that effect preserves the previous released subset. A failure after it allows the new child to run immediately. Both subsets consist entirely of finished children. Failure at self-suspend leaves all four released. Neither a late pause nor a permanent stop requires another setup step to make them safe. This reasoning requires the monitor and initialiser to preserve the bindings and the kernel to enforce the transfer restrictions above. A runnable child before the last root link, a setup cap reachable from a user, or an unchecked change to the compiled prefix blocks the dependent M5.1–M5.5 claims. The model covers arbitrary orders of its abstract events. Only the pinned compiled order has the source and observation checks described here.

## Integrated launcher repeat

The source-current PR checkout repeated `all` against `.evidence/m51-read/tmp9nb_a9i1`. Fourteen offline tests, all 70 retained-effect retry projections, 12 exact pre-SVC TCB checks, 188 null-CPtr failure boots and restoration passed. The private `.evidence/m5-startup/tmpae6t5uty/startup.json` SHA-256 is `babfb836821b2bcd5d115c4072274a15aab8cea7fd4de9d01f4d5b59dbfdda96`. This rerun used the integrated source and does not add a live post-effect preemption.

The repeat at `1815ee2` on the same M5.1 input passed again (private `tmpmd4thjrm/startup.json`, SHA-256 `937a3e4ece64278a181139b1f3c89bbdad39795361708c8aab885899efb34fc7`). The only JSON difference was the monitor state at abort on failed call 187. This time it was Restart (2), previously BlockedOnReceive (3). The monitor was already released at call 185, so both samples satisfy the same release invariant. The baseline and restored histories matched across runs.

An [independent run](M5-plan.md#independent-local-repeats-at-1815ee2) passed all 188 failure cuts again. Against the preceding repeat, only the next TCB and monitor state at activation differed on calls 186 and 187. The released monitor was still in Restart and selected next. The initialiser was inactive, and service stayed inactive on failed resume 186. This variation illustrates why a specific next thread is unnecessary for the invariant.

On 25 December 2026, the scoped retry slice on base `624bae6` passed 14
offline controls, the 131,232-state model, all 70 retained-effect/same-index
retry projections, the 12 exact pre-SVC TCB old-slot and inactive readings,
the early-release mutation, all 188 null-CPtr failure boots and clean
restoration. The private startup result SHA-256 is
`0e848c84511962760f590f815496a3398969220803d4c342429a0eb82f175620`.
Its M5.1 input record SHA-256 is
`625f6fcb67ba0d751816edb219c842c90eacedfa311d74b91a7793baed75eb22`;
the restricted kernel ELF is
`7b06101bb35513b09444fe5d68a03593306b02b983d3a078b491661d2b46506f`
and initialiser ELF is
`ec68f4d6e77cd98370298cd23161502d7be54d012033081414f5733beea581ef`.
The private record pins the four startup source SHA-256 values:
`startup.py` `72bdc9e19b73c2ee9baad088cb0917d080aba6f5511fcf4b09e7bf9af3c46825`,
`startup_model.py` `1fd020a25125dcfe1a75d6aa050e6a37c6f6db112eceee409e19cdf3960465bf`,
`startup_effects.py` `9b273e45f75632ed9bdb70a14fbf401934243968e6f45f3f115afc2571c21106`,
and `startup_test.py` `3c4a16cdeb93abd357c372445e7c935f9372f180a810f8125829bfebc65a20fe`.
The command was `env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/tmp4s5q_vjy --output-dir PRIVATE-STARTUP-DIR`, with the
private M5.1 input linked read-only from the earlier isolated checkout. The
output directory was outside published source. No live post-effect
preemption was induced; the source/observer premises and limits above apply.

On 25 December 2026, at base revision `624bae6` plus the startup effect ledger and model changes, `env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/tmp4s5q_vjy` passed 12 offline tests, 131,232 abstract states, 32,768 modeled partial Retype masks, the early-release negative control, all 188 null-CPtr failure boots and clean restoration. The new private result is `.evidence/m5-startup/tmp_r0dgwep/startup.json`, SHA-256 `a260e604db8abd4976e87b6012294eadcc18db7aa239f116f1b85bf0c1a4cd18`. It contains the 188-row, 17-label ledger and source hashes for all four startup Python files. Its 70 open rows are explicit audit gaps, not passed late-effect controls. The pinned M5.1 and M4 input records were linked read-only into this isolated checkout; no earlier evidence was copied. `python3 -B tools/documentation/test_docs.py` passed 15 tests. The structural docs check reports the required `docs/STATUS.md` body update as outstanding in this isolated slice. No new live post-effect fault was injected.

On 25 December 2026 the coordinator reran the eight offline tests, 131,232-state model, 188 null-CPtr failure boots and clean restoration against `.evidence/m51-read/tmp4s5q_vjy`. The fresh private record is `.evidence/m5-startup/tmphj4o1uw3/startup.json`, SHA-256 `7b3327fe36265e974bf19e946f463ae6d9c89e465e2e4b8e99439565a07d71d0`. The compiled order, partial-effect assumption and independent repetition gaps below remain open.

The same-range watch review fix on 25 December 2026 added the two positive alias reads above. Nine offline tests and the 131,232-state model passed. The first live control showed that QEMU stops at the load PC before completing the read, and the far-end control showed that QEMU reports the watch range base rather than the individual address. The corrected observer validates both trap stops, completes both reads under single step, restores the three modified registers, checks the full core register set and re-arms the range watch. A full repeat against the same pinned M5.1 record then passed the early-release rejection, all 188 null-CPtr failure boots and clean restoration. Its private record is `.evidence/m5-startup/tmpo2ykn__b/startup.json`, SHA-256 `a5723d2581795b98feb7062937662d67c1c78756bb7b81ab9782a35189269ee6`. The result supports the watched data-access observation on this image; partial-effect failures, other execution orders and arbitrary-control-flow safety remain open.

Before the post-suspend stop below, one full replay with the new alias control failed at the final clean boot's initialiser activation check. In a targeted repeat, one of 20 clean boots with the new control and one of 20 with the previous stack-only watcher failed the same check, with observed initialiser states 2 and 1 respectively. The later full replay above passed. The intermittent activation stop was not explained by the alias-watch change; these failures remain historical evidence of an observer or startup repeatability issue.

The pinned `8ba0f98` kernel's `suspend` path stores the initialiser's inactive TCB state at `0xffc00189c0`; `activateThread` at `0xffc0017cd4` is a generic kernel exit path that can occur before this self-suspend completes. The observer now stops at `0xffc00189c4`, verifies the preceding `str x11, [x12, #0x340]` bytes, the current and target initialiser TCB, and state zero, then retains the original `activateThread` and state-zero checks. An exploratory unrecorded version of this check passed 20 of 20 targeted clean boots. The changed source passed a further 20 of 20 with per-boot results and the exact command in private ignored `.evidence/m5-startup/clean-repeat-zjsokjym/record.json`, SHA-256 `76c19a1abe93f5ac296f8257176f9ee655a340ead3b77099552986efdf0ae5e2`. That record pins the ignored repeat harness, startup sources, M5.1 record, loader and QEMU inputs; the harness and raw record are not published. The source-matched `env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/tmp4s5q_vjy` passed ten offline controls, 131,232 model states, all 188 null-CPtr failure boots, the early-release rejection, and clean restoration. Both clean boots recorded the post-store stop and inactive initialiser. The new private `.evidence/m5-startup/tmp8pznqfmk/startup.json` SHA-256 is `2886868fe8682a8679f78e8576c16b50429c0a30128f8360b8910dd6b93fce79`; its startup source hashes match this revision. This is consistent with the earlier generic-stop race hypothesis but does not prove that it caused each historical failure. Twenty passing boots do not establish that the intermittent failure is gone. Partial-effect failures, arbitrary execution orders and independent reproduction remain open.

## Local observation

On 24 December 2026 at `45d0a7d` plus the M5 integration changes, the eight offline tests and full search passed. The clean M5.1 loader was `f96c11b6c3bad9a4e4c7372cf0277b5c8218d0d25e5dddc09c18a0465721c5e2`. Both clean boots matched and all 188 separate failure boots reached the expected trap and deactivation. The observer rejected the early resume. It saw no watched data access to the shared image range during handover. The local M5.1 build record SHA-256 was `90ed54d806811ada3db9b426c8fed76931e7e32fdcbc4367240a9cf5603f3248` and the resulting startup record SHA-256 was `78f3f21a8c2b1a09acee72ff95991ebe61a72fc5adbc08858e6fa8e04e14a68a`. These are startup observations on the clean build only. Read history and independent reproduction have separate gates.

The coordinator repeated the full campaign after the M5.1 read observer update on the same pinned loader. The new read build is `.evidence/m51-read/tmp_5xz6pnh`; the startup result is `.evidence/m5-startup/tmpxdf2obd0/startup.json` with SHA-256 `04c955a8c14dc6f8b466eec2c4172b22570bd962556d3b161d121ef6f1410308`. Eight offline tests, all 188 failure boots and restoration passed. This repeat does not extend the image or proof scope.

The final local rerun after the reviewer prompted tighter TCB-binding checks used M4.0 record `.evidence/m40-build/tmpw63ubtuz` and M5.1 record `.evidence/m51-read/tmpp9tcrnfr`. The startup result `.evidence/m5-startup/tmpafw4e5de/startup.json` has SHA-256 `77cce8b54b5533ae8c3cdea80d9bce4cb34a014bb7cced8d92471571a1cc89be`. The eight offline tests, 188 failure boots, early-release rejection and restoration passed. At that earlier snapshot, an independent rerun of this exact candidate was still open.

After the last review-driven observer changes before launcher integration, the coordinator repeated the campaign against `.evidence/m51-read/tmpt669j8jh`. The resulting `.evidence/m5-startup/tmpwqazkxid/startup.json` has SHA-256 `6d4d316de5a2f3994f4e38b9d1ce237a279aadaf8e1eea88adcefb7259ce293e`. All eight offline tests, 188 failure boots and restoration passed. The [integrated repeat and independent rerun](#integrated-launcher-repeat) supersede this local record.
