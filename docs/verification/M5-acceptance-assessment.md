---
title: M5.1–M5.4 scoped tested acceptance record
type: verification
status: accepted
tags: [capabilities, isolation, sel4, testing]
milestones: [M5]
---

# M5.1–M5.4 scoped tested acceptance record

[Original M5 criteria](../milestones/M5.md#acceptance-criteria) ·
[Ordered test plan](M5-plan.md#falsifiers-and-checks-in-order) ·
[M5.5 acceptance](../decisions/0022-m55-acceptance.md) ·
[Verification matrix](placement.md) · [Threat model](../security/THREAT-MODEL.md)

## Approval and evidence scope

On 25 December 2026, Slav approved M5.1–M5.4 as **scoped tested results against their original milestone criteria**. The earlier consolidated review had identified no row-level counterexample on the pinned images and kept the stronger M5.2 wrong-key plan requirement separate. The approval does not establish an implementation proof or arbitrary-schedule behavior. The independent local repeats and exact observation digests are in the [plan record](M5-plan.md#independent-local-repeats-at-1815ee2). Historical records retain their own revisions and image identities.

| ID | Accepted original-row result | Retained limit |
| --- | --- | --- |
| **M5.1** | [Clean and restored reads](M5.1.md) observed A0 `Value(11)`, B0 `Value(22)` and A2 `Missing` through distinct installed badges, service and client traces. [Present values](M5.1-values.md), [overlap](M5.1-overlap.md) and [reversed completion](M5.1-reverse.md) have separate controls and independent repeats. | The tested histories do not prove the IPC implementation or all possible schedules. |
| **M5.2** | The [15-image matrix](M5.2.md) denied forged B claims, wrong keys, absent and mismatched grants on tested present and absent targets. Four malformed delivered messages were rejected before M1 lookup in **36–42 linked callback instructions**. Three raw sender-metadata cases were kernel-normalized and correctly followed the authorised A0 path. A [separate Grant-positive image](M5.2-grant-positive-builder.md) and no-Grant contrast were independently repeated. | The stronger plan requirement for wrong-key rejection before policy lookup and a measured wrong-key operation bound is **unverified**. Wrong-key traces entered M1 before denial. The instruction counts apply only to malformed callback paths; they are not a time or scheduler bound. General transfer behavior is not proved. |
| **M5.3** | [Generated and installed authority](M5.3.md), [direct A/B trials](M5.3-direct.md), [Mint and SIMD controls](M5.3-mint-fp.md), [VSpace controls](M5.3-vspace.md), and source-pinned transfer and reply reasoning support the clean exact-image comparison. Store faults and notification-send denials reached named kernel paths; forged bindings and absent CPtrs did not select a stronger grant. | An A-held B-badged-cap variant, enabled-FP secrecy, cancellation, arbitrary interleavings and kernel implementation correctness remain unverified. The initialiser and monitor retain trusted authority. |
| **M5.4** | The [notification-path variant](M5.4.md) added A's badge-8 send right. Strict generated and installed checks rejected the surplus by name; ordinary A0/B0/A2 reads passed on that same disposable image and a byte-identical clean image was restored. An independent final-source live repeat matched. | The alternative B-badged-cap variant and actual notification-send effects were not tested. The original row permits the notification-path alternative. |

## Relationship to the later plan and whole M5

The original criterion rows above are the accepted questions. The [later plan](M5-plan.md#falsifiers-and-checks-in-order) also asks for wrong keys to deny before policy lookup within an operation bound. Well-formed wrong keys are passed to M1 without a grant and denied there; malformed delivered messages are rejected in the parser before M1. No measured wrong-key operation bound exists. This mismatch stays visible and is not counted as a passed plan subgate. Rewriting the historical plan or relabeling the traces would conceal the difference.

The plan also requires relevant live checks in an export without inherited `PYTHONPATH`. The [source-export verification](M5-plan.md#source-export-verification-on-25-december-2026) records that reproducibility gate separately from the earlier integrated and independent runs. A failed first startup export invocation due to a missing local M4 record was preserved and corrected by copying the pinned record byte for byte; it was not counted as a security denial.

Whole-M5 startup and layout assurance is distinct from these row approvals. The [startup campaign](M5-startup.md) explored its bounded abstract orders and partial effects, checked the compiled order and 188 pre-effect call failures live, and audited the remaining post-effect paths against pinned kernel and setup source. It did not induce a live post-effect preemption or prove arbitrary initialiser control flow, kernel or compiler semantics. The source-built kernel, Microkit builder, privileged initialiser and monitor, QEMU and observers remain trusted. The M1 host proof covers its sequential policy body, not the freestanding service, IPC, loader or composition. The [M5 milestone](../milestones/M5.md) records the separate whole-layout conclusion.
