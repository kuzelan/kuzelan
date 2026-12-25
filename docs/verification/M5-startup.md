---
title: M5 · Startup on the shared read image
type: verification
status: partial
tags: [capabilities, isolation, sel4, testing]
milestones: [M3, M4, M5]
---

# M5 · Startup on the shared read image

[M5](../milestones/M5.md) · [Startup requirement](../decisions/0020-m5-shared-kernel.md#startup-safety-gate) · [Threat model](../security/THREAT-MODEL.md) · [Experiment](../../experiments/m5.0-layout/README.md)

Before crediting M5.1–M5.5, check whether a setup failure can leave a child running with unfinished authority. The [model](../../experiments/m5.0-layout/startup_model.py) checks every ordering of the abstract completion events. The [observer](../../experiments/m5.0-layout/startup.py) tests one compiled order on the clean [M5.1](M5.1.md) read image and challenges every invocation in that trace. Timing, progress and other images need separate checks.

## Repeat

Run the first command offline. For the second, follow the [M4.0 setup and controls](../../experiments/m4.0-platform/README.md#repeat-the-single-task-probe) and [M5.1 build](../../experiments/m5.1-read/README.md) in the same checkout. Replace `FRESH` with the new M5.1 directory name. The observer checks the clean build record and its paired M4.0 manifest and probe, then boots the image itself. It consumes no prior read observations.

```sh
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py check
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/FRESH
```

A successful live run writes a fresh private `startup.json` under `.evidence/m5-startup/`. Inspect the source hashes, image pins, QEMU command, setup calls, mapping inventories, failure positions and restoration. A changed input, timeout, missing stop or unexplained state fails the command. The 45-second deadline per boot limits the observer and establishes no guest timing bound.

## Model and controls

Sixteen completion bits describe the object pool, four page maps, four configured threads including scheduling and register setup, four leaf capability spaces and three links from user roots to leaves. The monitor has one CNode. Completion can occur in any order, even orders infeasible for the real builder. A partially completed stage keeps its bit clear. The initialiser can stop at every cut. Once all bits are set it can resume children in any order. Any released subset may run immediately, before the next resume, or after a failure. Scheduling pauses and repeat dispatches leave these bits unchanged under the authority assumptions below. There is no priority or budget premise.

The invariant requires all 16 bits whenever any child is released, and a successful release for every dispatched child. The model's release guard enforces that same requirement, so the state count alone is not independent evidence that the compiled initialiser uses the guard. The search reaches 131,232 states and checks closure under its modeled transitions. Each of the 65,535 incomplete masks admits no release. With every bit set, each of the four children has three possible states, unreleased, released or dispatched. Every case admits both a running and a stopped initialiser. The [tests](../../experiments/m5.0-layout/startup_test.py) allow an early release with a missing root link as a negative control. A separate mutation moves the first resume ahead of the service root link in the observed trace and must fail the invariant before the trace digest comparison.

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

Each failure boot repeats the successful prefix, substitutes a null CPtr at exactly one invocation and requires kernel error 2. The next observations must be the initialiser abort instruction at `0x222d20`, the kernel fault handler and an inactive initialiser at the next thread activation. Earlier failures leave every created child inactive. A failed resume leaves only the previously resumed children active or waiting. A failed final self-suspend leaves all four released. The observer rechecks child roots, leaf slots, mappings, priorities and FPU flags at activation for all five release and retirement failures. The monitor may already have entered its receive wait. A final clean boot must reproduce the call history and both inventories.

## Retained authority and limits

The recorded release inventory counted 135 frame, 55 untyped, 20 page-table, eight CNode, five TCB, five VSpace, five scheduling-context, five endpoint, four reply and three notification capabilities in the initialiser. It also held one each for IRQ control, ASID control, ASID pool, domain and scheduling control. These counts are read from the private record and are not asserted as fixed totals by the runner. Suspension or a fatal fault does not revoke them. The monitor retains a fault endpoint, a reply object and control of the three user TCBs. Correct initialiser and monitor behaviour remain trusted. Each user has its own VSpace and lacks a TCB, CNode or untyped capability. No user endpoint offers Grant. The argument relies on seL4 enforcing these bindings and its transfer rules.

The child mappings are disjoint from one another. The initialiser also maps **twelve child image pages** with read, write and execute permissions at `0x253000` through `0x25efff`. These include writable child data. The observer matches every overlap to an image page and rejects extra aliases, including the store. At `start_threads`, a positive stack watch first checks QEMU's data-watch mechanism. The observer then watches the exact `0x253000`–`0x25efff` alias range and executes the pinned `ldr x8, [x0]` at `0x21c7d8` with X0 set to `0x253000` and `0x25eff8` in turn. Each read must stop at that PC with the watched-range trap. QEMU reports the range base (`awatch:253000`) for both stops, so X0 and the pinned instruction establish the individual effective addresses. With the watch removed, a single step must complete at `0x21c7dc` with the expected eight-byte value. The observer restores X0, X8 and PC, checks the full core register set, then reinstalls the same range watch before release. Any access during release and retirement produces an unexpected stop instead of the next SVC, abort or kernel transition. This samples data accesses and supplies no instruction-fetch or arbitrary-control-flow proof.

The bounded model assumes monotone setup and preservation of authority by dispatch, ordinary calls and fault handling. The compiled trace, installed-state checks and failure campaign test those premises on a pinned image. They do not verify every instruction or possible kernel error, the compiler, the loader, the QEMU observer or the kernel implementation. Arbitrary scheduling in the model does not imply that every schedule ran in QEMU. Changes to the image or setup path require fresh inspection. See the [assumption rule](README.md#assumption-rule) and [platform decision](../decisions/0016-platform-authority.md).

## Open startup assumption

The failure boots substitute a null CPtr, so each call is rejected before its intended operation. They do not exercise an error after a partial effect. The bounded model treats each completed setup invocation as atomic and assumes monotone completion. Whether every relevant kernel operation either completes or leaves no partial authority on error remains unproved for this image. A partial-effect failure or changed compiled setup order must be analyzed before accepting arbitrary-order startup safety. The observed call order and 188 early rejections do not close that gap.

## Integrated launcher repeat

On 25 December 2026 the coordinator reran the eight offline tests, 131,232-state model, 188 null-CPtr failure boots and clean restoration against `.evidence/m51-read/tmp4s5q_vjy`. The fresh private record is `.evidence/m5-startup/tmphj4o1uw3/startup.json`, SHA-256 `7b3327fe36265e974bf19e946f463ae6d9c89e465e2e4b8e99439565a07d71d0`. The compiled order, partial-effect assumption and independent repetition gaps below remain open.

The same-range watch review fix on 25 December 2026 added the two positive alias reads above. Nine offline tests and the 131,232-state model passed. The first live control showed that QEMU stops at the load PC before completing the read, and the far-end control showed that QEMU reports the watch range base rather than the individual address. The corrected observer validates both trap stops, completes both reads under single step, restores the three modified registers, checks the full core register set and re-arms the range watch. A full repeat against the same pinned M5.1 record then passed the early-release rejection, all 188 null-CPtr failure boots and clean restoration. Its private record is `.evidence/m5-startup/tmpo2ykn__b/startup.json`, SHA-256 `a5723d2581795b98feb7062937662d67c1c78756bb7b81ab9782a35189269ee6`. The result supports the watched data-access observation on this image; partial-effect failures, other execution orders and arbitrary-control-flow safety remain open.

Before the post-suspend stop below, one full replay with the new alias control failed at the final clean boot's initialiser activation check. In a targeted repeat, one of 20 clean boots with the new control and one of 20 with the previous stack-only watcher failed the same check, with observed initialiser states 2 and 1 respectively. The later full replay above passed. The intermittent activation stop was not explained by the alias-watch change; these failures remain historical evidence of an observer or startup repeatability issue.

The pinned `8ba0f98` kernel's `suspend` path stores the initialiser's inactive TCB state at `0xffc00189c0`; `activateThread` at `0xffc0017cd4` is a generic kernel exit path that can occur before this self-suspend completes. The observer now stops at `0xffc00189c4`, verifies the preceding `str x11, [x12, #0x340]` bytes, the current and target initialiser TCB, and state zero, then retains the original `activateThread` and state-zero checks. An exploratory unrecorded version of this check passed 20 of 20 targeted clean boots. The changed source passed a further 20 of 20 with per-boot results and the exact command in private ignored `.evidence/m5-startup/clean-repeat-zjsokjym/record.json`, SHA-256 `76c19a1abe93f5ac296f8257176f9ee655a340ead3b77099552986efdf0ae5e2`. That record pins the ignored repeat harness, startup sources, M5.1 record, loader and QEMU inputs; the harness and raw record are not published. The source-matched `env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record .evidence/m51-read/tmp4s5q_vjy` passed ten offline controls, 131,232 model states, all 188 null-CPtr failure boots, the early-release rejection, and clean restoration. Both clean boots recorded the post-store stop and inactive initialiser. The new private `.evidence/m5-startup/tmp8pznqfmk/startup.json` SHA-256 is `2886868fe8682a8679f78e8576c16b50429c0a30128f8360b8910dd6b93fce79`; its startup source hashes match this revision. This is consistent with the earlier generic-stop race hypothesis but does not prove that it caused each historical failure. Twenty passing boots do not establish that the intermittent failure is gone. Partial-effect failures, arbitrary execution orders and independent reproduction remain open.

## Local observation

On 24 December 2026 at `45d0a7d` plus the M5 integration changes, the eight offline tests and full search passed. The clean M5.1 loader was `f96c11b6c3bad9a4e4c7372cf0277b5c8218d0d25e5dddc09c18a0465721c5e2`. Both clean boots matched and all 188 separate failure boots reached the expected trap and deactivation. The observer rejected the early resume. It saw no watched data access to the shared image range during handover. The local M5.1 build record SHA-256 was `90ed54d806811ada3db9b426c8fed76931e7e32fdcbc4367240a9cf5603f3248` and the resulting startup record SHA-256 was `78f3f21a8c2b1a09acee72ff95991ebe61a72fc5adbc08858e6fa8e04e14a68a`. These are startup observations on the clean build only. Read history and independent reproduction have separate gates.

The coordinator repeated the full campaign after the M5.1 read observer update on the same pinned loader. The new read build is `.evidence/m51-read/tmp_5xz6pnh`; the startup result is `.evidence/m5-startup/tmpxdf2obd0/startup.json` with SHA-256 `04c955a8c14dc6f8b466eec2c4172b22570bd962556d3b161d121ef6f1410308`. Eight offline tests, all 188 failure boots and restoration passed. This repeat does not extend the image or proof scope.

The final local rerun after the reviewer prompted tighter TCB-binding checks used M4.0 record `.evidence/m40-build/tmpw63ubtuz` and M5.1 record `.evidence/m51-read/tmpp9tcrnfr`. The startup result `.evidence/m5-startup/tmpafw4e5de/startup.json` has SHA-256 `77cce8b54b5533ae8c3cdea80d9bce4cb34a014bb7cced8d92471571a1cc89be`. The eight offline tests, 188 failure boots, early-release rejection and restoration passed. An independent rerun of this exact candidate remains open.

After the last review-driven observer changes before launcher integration, the coordinator repeated the campaign against `.evidence/m51-read/tmpt669j8jh`. The resulting `.evidence/m5-startup/tmpwqazkxid/startup.json` has SHA-256 `6d4d316de5a2f3994f4e38b9d1ce237a279aadaf8e1eea88adcefb7259ce293e`. All eight offline tests, 188 failure boots and restoration passed. The integrated launcher repeat above supersedes this local record; independent reproduction remains open.
