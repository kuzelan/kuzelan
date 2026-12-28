---
title: Milestone verification matrix
type: verification
status: partial
tags: [formal-verification, research, testing, sel4]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Milestone verification matrix

**22 December 2026 · Evidence review.** [K0](../milestones/K0.md#acceptance-record) is complete. One host read has an implementation proof. The classic Pi 4B reference kernel proofs were independently replayed. The two Arm virt guests have startup evidence. [E1](M2-followup.md#pi-boot) tests the reference kernel on a local 8 GiB Pi model.

The [M2 debug guest](M3.md#inspection-result) fails v1. [V3](M3-single.md) is the independent M3.3 baseline. Its one-thread handover is safe under arbitrary scheduling delays in the model. The [M3.3 experiment](M3-grant.md) detected a real extra grant and restored v3. [M3.4](M3-reproduction.md) independently reproduced the result. [M3.5](M3-enforcement.md) directly tested the effect of that permission. [M3.6–M3.9](M3-review.md) reopened acceptance and closed it for restricted v3 only. The [two-thread result](M3-scheduling.md) remains a comparison. [M4.2](M4.2.md) runs the read service through a trusted host relay; [M4.4](M4.4.md) adds a faulted host route gate. End-to-end isolation remains open.

[Roadmap](../ROADMAP.md) · [Evidence labels](README.md#how-to-classify-a-claim) · [Comparison method](../research/placement.md) · [Threat model](../security/THREAT-MODEL.md) · [Review status](../STATUS.md)

## Coverage by milestone

Read across one row for the evidence behind a claim. **Open** means unverified for the named scope. A dash means that kind of proof is outside the stated experiment. The assumed column names dependencies to check, including proposed assumptions for future research. A test count cannot measure the percentage of a system proved.

| Milestone | Tested | Model-proved | Implementation-proved | Assumed | Open question or next check |
| --- | --- | --- | --- | --- | --- |
| [K0 · Foundations](../milestones/K0.md) | **Complete** · [Local checks](../STATUS.md#last-checked-snapshot), independent review and [source review](../research/provenance.md#source-release-check) passed | — | — | Existing host and cached classic builder | [Hosted Linux run passed](https://github.com/kuzelan/kuzelan/actions/runs/50758226091). Independent full reproduction remains open |
| [M1 · Host read](M1.md) | Correct reads, denial and wrong-row control | — | **Read result** for the verified Rust body | Caller identity and grants | Who establishes those inputs outside the fixture? |
| [M2 · Boot](M2.md) | Microkit debug startup, missing marker and rebuild | — | Open | Host and observer | [M3.2](M3.md) found excess authority |
| [M2.5 · Proof scope](M2.5.md) | Image substitution detected with identical serial bytes. Changed traces rejected | — | Open | Trusted host and reference image | Bind observations to the running system |
| [M2.6 · Classic comparison](M2.6.md) | Classic debug startup. Separate Pi build rejects missing or changed C and header measurements | — | Open | Builder and observer | [E1](M2-followup.md#root-task-memory) tested allocation and an occupied-slot rejection. Full workload capacity remains open |
| [M2.7 · Reference replay](M2.7.md#historical-replay) | **Achieved** · 14 sessions. Five facts and controls 0/1/0 in the historical replay. Six facts and controls 0/1/1/1/0 in the [latest AWS run](M2.7.md#current-worker-attempt) | Access control and information flow under stated assumptions | Classic BCM2711 C refinement, including fastpath | [Kernel assumptions](M2.7.md#which-claims-the-sessions-address), proof tools and original host | Full four-thread local replay open |
| [M3 · Installed rights and enforcement](M3.md) | **Complete for [restricted v3](M3-review.md)** · Debug and stock excess, extra grant and restoration, processor traps and live enforcement | [Executed prefix, construction and safe handover](M3-review.md) under arbitrary delays | Compiled setup and landing instructions under the trusted A64 checkers | One user thread on v3, boot transformation, toolchain, decoder, kernel effects, ABI, translation, context restoration and observer | Repeat the checks on the M4 guests and transport. No cross-component guarantee |
| [M4.0 · Upstream kernel](M4.0.md#upstream-guest-rerun) | 24 Dec 2026, `29dacc7`, seL4 `8ba0f98`. Both builds matched prior ELFs. Grant restoration and 22 trials repeated | Same bounded allocation and v3 handover | Setup and landing under the A64 checkers | Kernel, host, SDK runtime, observer | No matching kernel proof |
| [M4.2 · Three VMs](M4.2.md#upstream-rerun) | All byte pairs in 24 contexts, 22 trials per role and 23 exchanges per scenario | M4.1 port ownership and v3 setup | Exact reply word for the Rust service function | Trusted host relay, kernel and QEMU isolation | Independently assured transport |
| [M4.3 · Swapped ports](M4.3.md#upstream-rerun) | Five 23-request scenarios, disclosure on both swapped connections and 16 rejected controls | M4.1 binding assumption deliberately false | M1 result follows the port supplied to the service | Host observer and pinned guest images | Authenticate the binding before an isolation claim |
| [M4.4 · Faulted host gate](M4.4.md#upstream-rerun) | 19 offline tests, 88 role trials, seven live scenarios, clean restoration and 23 rejected alterations | Conditional route proof only | M1 service read result only | Host gate, QEMU, kernel and disjoint new run after host restart | Guest replay protection and general transport open. Four routes, three replies and generation 255 tested offline only |
| [M4.5 · Restoration](M4.5.md#independent-upstream-repeat) | Independent upstream repeat at `29dacc7`. Clean images, ports 7/9, receive-only slot 1, A0=11, B0=22, A2=Missing and both buffers | Conditional M4.1 model | M1 service result only | Trusted host, QEMU, kernel and fresh disjoint run after host restart | General cross-VM claim open |
| [M4 · Earlier configuration](M4.5.md#post-review-independent-repeat-at-336b316) | 22 Dec 2026, `336b316`. Independent restoration on patched `6afa59f` with 19 tests, 88 role trials, seven scenarios and 23 altered records. [Earlier repeat](M4.5.md#reproduction-and-evidence-identity) at `b731934` | Same model assumptions | M1 service result only | Local kernel edit and trusted host | Historical evidence stays with its own source |
| [M4 · Separate VMs](../milestones/M4.md) | [Host traces](M4.1.md#model-rerun) and [independent upstream repeat](M4.5.md#independent-upstream-repeat) | Reply ownership for intact modeled routes | M1 service result and bounded host checks | Host, relay binding and restart authority | General cross-VM claim remains open |
| [M5 · Shared core](../milestones/M5.md) | **Accepted in scoped experimental scope.** [M5.1–M5.4](M5-acceptance-assessment.md) have pinned reads, denials, installed-authority and surplus-right controls; [M5.5](../decisions/0022-m55-acceptance.md) has original fast-service and separate delayed-service bounded B replies, with in-call A execution only on stress. A [20-record source export](M5-plan.md#source-export-verification-on-25-december-2026) repeated startup and M5.0–M5.4 gates without inherited `PYTHONPATH`. | All-orders abstract startup model plus conditional pinned compiled-trace/source argument; no kernel or compiler proof | M1 read body reused without an IPC or composition proof | Local badges, test-only patched builder variant, privileged initialiser and monitor, upstream kernel, QEMU clock, debugger and plugin | M5.2 stronger wrong-key pre-policy and measured bound unverified. Live post-effect preemption and arbitrary initialiser behavior unverified; retained initialiser aliases and monitor authority remain trusted. M5.5 exact endpoint timestamps, original fast-service in-call A execution and arbitrary-schedule progress unverified. Enabled-FP separation and broader composition proofs remain open. |
| [M6 · Reuse](../milestones/M6.md) | **M6.1 candidate.** The [permission file](M6.1.md) matches the installed rights of the M5.1 image and names two seeded faults. **M6.2 candidate.** Builds on macOS and Linux [gave the same loaded bytes](M6.2.md). **M6.3 candidate.** A [job queue](M6.3.md) uses the same service bytes and installed rights. **M6.4 candidate.** Both workloads pass the [same fixtures](M6.4.md). The two changed tables ran on edited copies of the service. **M6.5 candidate.** In an edited image the permission check [names an unauthorised capability](M6.5.md) that ordinary reads miss. | None added | M1 `read` source only | Adapter, compiler, image builder, build provenance, kernel, initialiser, monitor, emulator, debugger and the decoder both checks share | Reuse by another person. A repeat of the live checks on another machine. Overlapping calls and the [other M5 checks](M6.3.md#which-premises-carry-over) on the job queue. Queue rules that the [M6.4 tables](M6.4.md#failure-controls) do not reach. Permission faults other than the three tested. Any other set of components. Other schedules. A run on the M4 layout. The lead's acceptance. |
| [M7 · Composition](../milestones/M7.md) | Open | Open | Open | Broker identity and route ownership | Detect a misbinding even when the read is correct |
| [M8 · Guest](../milestones/M8.md) | Open | Open | Open | Runtime enforcement and host accounting | Check stale handles, late replies and exhaustion |
| [M9 · Converter](../milestones/M9.md) | Open | Open | Open | Document adapter, limits and observation points | Check cross-document access and egress under compromise |
| [M10 · Kernel comparison](../milestones/M10.md) | Open | Open | Open | Comparable policies and budgets | Measure converter and privileged faults separately |
| [M11 · Hardware](../milestones/M11.md) | Open | Open | Open | Firmware, boot and device ownership | Observe physical boot, interrupts and forbidden DMA |
| [M12 · Physical partitions](../milestones/M12.md) | Open | Open | Open | RAM, devices, reset and mailbox separation | If justified, check a forbidden transfer and independent reset |
| [M13 · Multicore service](../milestones/M13.md) | Open | Open | Open | Unique owners or synchronised shared state | Interrupt a retry and count actual deliveries |
| [M14 · Pools](../milestones/M14.md) | Open | Open | Open | Revocation and memory clearing | Interrupt reassignment, check stale access and reconcile budgets |
| [M15 · Deployment](../milestones/M15.md) | Open | Open | Open | Build, update and measurement authority | Detect substitution and recheck every permitted transition |

## Checking a configuration

For M3–M15 record **kernel proof coverage, installed authority, caller identity and replies, resource limits and fault isolation** separately for each relevant configuration. System guarantees remain open. M2 and M2.6 supply the startup observations for M3 only. Keep VM and shared-core evidence separate, even when their traces match. M13 needs separate records for workers and shared-memory SMP.

While a dependency lacks a proof, model its contract and challenge the assumption. For example, check M4 loss and cancellation with a bounded queue, compare M5 schedules under load or interrupt each M14 allocation step. A model of cancellation cannot establish that the VM relay rejects stale replies. A failure of the relay must remain visible alongside any conditional theorem.

## M3 evidence by configuration

[Decision 0015](../decisions/0015-v3-baseline.md) selects the [independently built v3 guest](M3-single.md#independent-build) for M3.3–M3.5. A source export without v2 passed the primary gate. The rows through M3.5 describe historical images and proof inputs. Those passes cover the original capability contracts. The stock settings exceed the later platform policy. The v2 reproduction is separate. Preserve startup safety under arbitrary scheduling delays in later milestones and reassess changed images and multi-user layouts.

On 21 December 2026 the [first probe](M3.md#decoding-the-two-paths) matched one notification and one entry page. The [M3.2 inspection](M3.md#inspection-result) then compared the unchanged M2 image and v1 contract on the same host. An independent reviewer reproduced the rejection. M3.3 measured the changed and restored v3 guests. A fresh reviewer repeated all three v3 boots from a clean export. The separate classic guest retains startup evidence only.

| M3.2 comparison | Tested result at task entry |
| --- | --- |
| Policy vs embedded task and monitor | **Mismatch** · the task has an unlisted notification binding and slot 3 supports four unlisted cache operations |
| Embedded vs installed task and monitor | **Match** · 34 objects, including 13 mapped frames. This checks what setup constructed for the children |
| Policy vs installed system | **Reject** · same binding and cache operations, eight writable setup aliases, 91 writable executable setup pages in total and extra debug calls. Cache and debug operations come from the build and dispatcher review |
| Continuing inactivity of setup | **Open** · inactive at the stop, retains 202 capabilities. No proof of future states on this guest |

| [V2 release comparison](M3-release.md) | Tested on one virtual CPU, 21 December 2026 |
| --- | --- |
| M3.2a · Contract | Unbound notification, receive only. Rust completes init and waits on the intended object |
| M3.2b · Cache authority | Task slot 3 empty. Only slot 1 populated. Internal address space intact |
| M3.2c · Memory and setup | Ten distinct user frames at entry and wait. No writable executable pages at either stop. Original boot CNode detached, setup inactive |
| M3.2d · Debug authority | SDK release settings and in-memory syscall dispatcher checked. External observer remains privileged |
| M3.2e · Reproduction | Two independent rebuilds from a separate export on the same host matched the image and passed. No live extra grant |

| [V2 proof](M3-initialiser.md) | Evidence and limits on the same release image |
| --- | --- |
| M3.2f · Specification | Reviewed partial kernel transitions and separate postcondition. Kernel correspondence assumed |
| M3.2g · Plan | Model-proved legality of 31 operations, exact final authority and no early dispatch while setup stays eligible. Removing eligibility exposes the gap after Resume |
| M3.2h · Implementation | Exhaustive abstract execution of the compiled Rust initialiser under the stated A64 and syscall semantics. All error branches stop. No general source or compiler proof |
| M3.2i · Retirement | Model-proved for arbitrary path length in the closed system. No task path to resume setup or use the detached table. Changes to peers, transfers or kernel assumptions require new evidence |

| [V2 scheduling](M3-scheduling.md) | Result for the same guest, 21 December 2026 |
| --- | --- |
| M3.2j · Reachability | Initial M3.2i acceptance reopened. Reviewed the free eligibility input against the pinned MCS implementation. Losing eligibility after Resume would allow early execution. |
| M3.2k · Binding | Tested at boot and before calls 29–31. Observed priority 255 setup, one scheduled domain and the queued priority zero child across detachment. |
| M3.2l · First dispatch | Model-proved that the child cannot run before successful retirement or after a returned setup error. Timer regression and forced setup faults remain outside scope. |
| M3.2m · Reproduction | Independent replay reproduced the combined proof digest and rejected six altered observations and two extra model changes. Retain the old counterexample. Kernel correspondence remains a reviewed external gap. |

| [V3 single user thread](M3-single.md) | Primary baseline from M3.3, 21 December 2026 |
| --- | --- |
| M3.2n · Feasibility | Reviewed self-Configure and ordered root replacement. Correct kernel and exception return remain external dependencies. |
| M3.2o · Prototype | **Tested** in QEMU. Five stops and 24 setup calls. Same TCB, new roots, clean integer entry and one receive-only slot. |
| M3.2p · Safe handover | **Model-proved** for arbitrary scheduling delays, terminal faults and returned errors. Ten Verus checks. **Implementation-proved** for setup and landing instructions only under the trusted A64 checker. No progress or kernel proof. |
| M3.2q · Comparison | 43 altered observations and nine proof changes rejected. Independent replay matched the plan and proof digests and rejected six further observation changes and three proof defects. |

| Layout | Kernel proof coverage | Installed authority | Live enforcement | Caller and reply | Resource limits | Fault isolation |
| --- | --- | --- | --- | --- | --- | --- |
| One task, one vCPU, Microkit debug | No matching proof | **Rejected** at entry. See M3.2 above | Open | Open | Open | Open |
| One task, one vCPU, SDK release kernel with v2 setup · comparison only | No matching proof | **Pass** at entry and wait. [Construction](M3-initialiser.md) and [scheduler proof](M3-scheduling.md) require the pinned MCS model and monotone clock | Open | Open | Open | Open |
| [M3.3 clean v3](M3-grant.md) · one user thread, one vCPU | No matching proof | **Pass** · task slot 1 receive only. [Single-thread proof](M3-single.md) replayed | Open | Open | Open | Open |
| [M3.3 disposable v3](M3-grant.md) · same task with send added | No matching proof | **Rejected** · task slot 1 receive and send, normal wait. Clean proof inapplicable | Open | Open | Open | Open |
| [M3.3 restored v3](M3-grant.md) · new clean build | No matching proof | **Pass** · receive only. Original loader digest and clean proof reproduced | Open | Open | Open | Open |
| One child, one vCPU, classic debug | No matching proof | Open | Open | Open | Open | Open |
| [Restricted v3](M3-review.md) · one thread, one vCPU | No matching proof | **Pass** under both contracts, extra send rejected and restored | 22 restricted trials, stock excess and debug halt controls | Open | Open | Open |

**[M3.4 complete · tested](M3-reproduction.md#observations).** A second reviewer on the same host matched the three M3.3 rows above, the invocation digests and both clean proofs. The middle task waited normally. It never attempted to signal. Withholding its [entry slot reading](M3-reproduction.md#missing-observation-control) left the result **unknown** and stopped the run with exit 1 before any record was written.

**[M3.5 complete · tested](M3-enforcement.md#results).** Separate disposable images on 21 December 2026. Each release boot used one user thread and one vCPU. The debug guest retained the M2 setup and monitor. No matching kernel proof, caller binding, resource bound or cross-component fault isolation result applies to these trials. The earlier quiet guests above retain their original scope.

| [M3.5 guest](M3-enforcement.md#inputs-and-identity) | Installed authority before execution | Live enforcement or effect |
| --- | --- | --- |
| Release · private | RX text, RW data | Executed and read code, wrote and read back 90 |
| Release · write | RX text | Write permission fault, text unchanged |
| Release · execute | RW data, execute-never | Instruction permission fault, marker register unchanged |
| Release · unmapped | No page at `0x402000` | Read translation fault |
| Release · empty | Slot 2 empty | Null capability rejected, notification idle |
| Release · signal | Slot 1 receive | Send denied, notification idle |
| Release · extra | **Rejected** · receive and send | Same request accepted, notification active |
| Release · restored | Slot 1 receive, original trial digest | Send denied again, notification idle |
| Disposable debug · halt | **Rejected** · debugging enabled | Reached kernel halt and masked wait |
| Release · halt | No debug interface | Unknown syscall fault, task inactive, idle thread running |

### Restricted v3 and review

| [M3.6–M3.9](M3-review.md) | Evidence on 21–22 December 2026 | Boundary |
| --- | --- | --- |
| M3.6 · Original SDK kernel | **Rejected** despite a receive-only slot. Direct cache operations completed and the disabled timer compare value changed from 0 to 90 and back. | Single disposable task. No observed peer or host effect |
| M3.6 · Restricted v3 | **Tested** seven register readings, 13 direct denials and nine repeated M3.5 release trials. Same signal denied → accepted → denied. | [Unlisted CPU operations](M3-review.md#unlisted-operations) unassessed by the gate. Derived kernel with six boot changes, no matching kernel proof or timing guarantee |
| M3.7 · Observation integrity | **Tested** complete boot checks on every grant and entry path. Missing IPC rights stopped acceptance. Four debug TCB fault and lookup records checked. | Trusted QEMU and layout. Missing evidence gives no verdict |
| M3.8 · Successful calls | **Model-proved** v3 entry requires 24 successes, v2 dispatch requires 31. Both skipped calls and both omitted effects rejected. | [Pinned inputs](M3-review.md#proof-inputs) for 12 v3, 10 standalone and 23 combined v2 checks. Live trace checked separately. V2 still relies on its scheduler model |
| M3.9 · Independent review | **Reproduced** primary gate without v2, separate v2 replay, changed boot bytes, proof inputs, live effects and negative controls. The [integrated reader](M3-review.md#debugger-integration) rejected all 4,968 malformed memory and register replies and a live padded fault address. | Full gates on Apple Silicon. [Linux observation checks](M3-review.md#rechecking-the-review-findings) on ARM64 and emulated x86-64. [Hosted primary gate](https://github.com/kuzelan/kuzelan/actions/runs/51005469890) passed before the command move. [Unified command](M3-review.md#command-migration) independently repeated locally. Hosted verification remains open |

The restricted M3 guest has no relay. [M4.2](M4.2.md) tests three separate guests and one request outstanding at a time. General resource bounds and cross-component fault isolation remain **open**.

## Related evidence and its limits

| Source | Supported conclusion | Where the evidence stops |
| --- | --- | --- |
| [M1](M1.md) and [read contract](../milestones/M1.md) | **Implementation-proved** for the returned status and value of one immutable read. Identity and grant issuance are **assumed**. | Recheck the body used in each service. Transport, concurrency and installed bindings remain outside this theorem. |
| [M2](M2.md) and [M2.5](M2.5.md) | **Tested** on QEMU virt AArch64, Microkit 2.4.0 debug with MCS. A priority change produced a different image with identical serial bytes. | This establishes neither the running priority nor the installed graph. Repeating a VM does not establish a channel between VMs. |
| [M2.6](M2.6.md) and [M2.7](M2.7.md#historical-replay) | The Pi 4B C and configuration header match the completed reference replay. The classic QEMU debug boot is a separate test. | No binary correspondence, physical boot, multicore or system isolation result. The interrupted attempt remains unsuccessful. |
| [M2.7 tooling](M2.7.md#reproduce) | Offline checks reject incorrect release, runtime and run ID. The [archived AWS result](M2.7.md#rechecking-the-archived-result) was rechecked with its original file layout. The [six-fact audit](M2-followup.md#proof-records) passed five HOL controls locally and on AWS. | The [new worker bundle](M2.7.md#command-migration) has offline checks only. The four-thread local profile still needs a fresh replay and independent review. |
| [Optional AWS worker](aws.md) | [All 14 sessions and six audit facts passed](M2.7.md#current-worker-attempt). Verified expiry, recovery after login loss, archive integrity and cleanup. | The cloud host is trusted. Deliberate interruption has synthetic coverage only. No seL4 deployment on EC2 was tested. |
| [Upstream configuration matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) and [assumptions](https://sel4.systems/Verification/assumptions.html) | Listed AArch64 configurations include the Pi 4B and describe C correctness, access control and information flow under their assumptions. | The E1 reference boot uses matching kernel inputs. Its emulator and loader remain trusted. Boot, debug printing and device address translation fall outside that coverage. Match the revision, theorem, options and platform before claiming any part. |
| [Microkit manual](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) and [seL4 roadmap](https://sel4.systems/roadmap.html) | Microkit 2.4.0 documents protection domains and separate SMP configurations. Upstream lists AArch64 MCS and multikernel verification as ongoing work. | Support for SMP does not establish a per-core multikernel proof. A future upstream result still needs a configuration match and cannot prove Kuzelan's relay, workers or allocator. |

## Updating the matrix

Use the [research method](../ROADMAP.md#research-method) and [verification record](../templates/verification.md). Keep a dated row per configuration when alternatives diverge. Link the milestone acceptance ID, exact property, revision or digest, kernel options, workload, theorem or test, independent check and remaining assumptions. Use **model-proved** only for the stated abstraction and **implementation-proved** only for the verified executable scope. Record counterexamples and blocked checks explicitly. Preserve earlier rows with their dates when evidence changes.

Apply the [assumption rule](README.md#assumption-rule). Reassess the affected cells when a dependency, placement, policy or proof assumption changes. Apply the [kernel replay policy](README.md#kernel-replay-policy) to kernel results. Leave any unsupported claim open and continue independent work under named assumptions.
