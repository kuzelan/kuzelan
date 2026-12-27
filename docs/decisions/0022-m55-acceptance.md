---
title: Decision 0022 · M5.5 tested acceptance
type: decision
status: accepted
tags: [isolation, sel4, testing]
milestones: [M5]
---

# Decision 0022 · M5.5 tested acceptance

[M5.5 criterion](../milestones/M5.md#acceptance-criteria) ·
[Approved result scope](0021-m55-progress-scope.md) ·
[Original test plan](../verification/M5-plan.md#falsifiers-and-checks-in-order) ·
[Pinned experiment and repeats](../verification/M5.5-icount.md) ·
[Guest timer control](../verification/M5.5-continuous.md)

## Accepted decision and scope

On 25 December 2026, Slav formally accepted M5.5's milestone criterion as
**tested on the two exact local QEMU workloads under Decision 0021**. The
acceptance records the original fast-service
bounded reply and the separate disposable service-stress bounded reply with
observed competing A execution as different results. At this decision, the whole M5 milestone was still open; it was accepted
later under the [whole-M5 record](../milestones/M5.md#whole-m5-acceptance-record).
The M5.5 result does not extend to another image, host or schedule.

The original [milestone row](../milestones/M5.md#acceptance-criteria) asks for
a forbidden mapping, clean restoration, one client's budget saturation while
its peer issues a legitimate request, mapping detection, progress measured
against a declared bound, clean repeat and separate confidentiality,
interference and availability conclusions. The record supplies each element
within the tested-image scope:

| Original criterion element | Exact local observation | Limit |
| --- | --- | --- |
| Forbidden mapping and restoration | Generated and installed checks named and rejected A's store-frame alias in original and stress variants. Clean and restored loader bytes matched within each workload. | One injected alias, not every confidentiality channel. |
| A saturated while B requests | A spun continuously and had exhausted its budget at the pre-issue sample, with a future refill. B's legitimate second B0 call returned `Value(22)` in all clean, restored, pause and stress trials. | The original fast-service calls had zero attributed A branches strictly inside the call. |
| Measured progress and clean repeat | The unchanged bound was declared as 5,000,000 ticks before these trials. All fifteen lead, independent and source-export conservative call brackets were at most 3,812,491 ticks. The restored result passed in each workload. | Exact issue and receipt timer values are unmeasured. The result is not a bound for every schedule. |
| Separate property report | The mapping checks support the named confidentiality control; the stress calls each contained 499,648 attributed A spin back-branches between B's issue and receipt; B returned correctly within the timer bound. | Competition is shown only on the delayed-service workload; its causal effect on B latency is not isolated. |

The lead and independent private build records have the same SHA-256,
`2c40729b1d1a93f8e7fb798c7e0587a0ba4a6aabc7542454c7150cc1f8a89087`.
Their `result.json` SHA-256 values are
`a302fd5a8fb01f1a13dff5aeba77c3b88432664c3020bbfcfb9eb72f33389366`
and `3cddc61557869df011b59d5df762c14f0f7494f092c686ead14e37bbc619788e`.
The complete records remain private at `.evidence/m55-icount/tmp6wjuisrx/`
and `.evidence/m55-icount/tmpgdlw6p8r/`. The unsuccessful B-only phasing,
short-delay and debugger-assisted timing trials remain uncredited.

A fresh `env -u PYTHONPATH` live gate in a source export also passed. Its
private record is
`.evidence/m55-icount/source-export-9814d950d901/source/.evidence/m55-icount/tmp1_8f3l92/`;
`build.json` SHA-256 is
`07bda65261fea0717730c778006b91c475070499a5975bbfa720f1c0c89a9c4c`,
and `result.json` SHA-256 is
`b9daafd7ac9ca8aef257b779415c9a99ad15bd055a08a4c02c6002808ab8efb2`.
All pinned build artifacts and seven experiment source hashes matched the
first build. The generated stress-source text hash changed because it embeds
the absolute exported path to M1 core; the resulting service ELF and image
artifact hashes matched. The export's five brackets were 1,937,490,
1,937,490, 2,562,490, 3,187,491 and 3,812,491 ticks, respectively. The
stress and stress-restored calls again contained 499,648 attributed A
back-branches strictly inside each call; the three fast-service calls had
zero. Both mapped controls were rejected by name.

## Why the measured bound suffices

For each observed call, the pinned kernel's pre-issue `ksCurTime` sample is
at or before B's SVC. B's immediate next EL0 instruction marks receipt. The
confirmed post-reply Yield refreshes `ksCurTime` from `CNTPCT_EL0`; its sample
is at or after receipt. With the pinned monotone single-vCPU QEMU counter,
ordered events, no missed refresh and no wrap:

```text
t_before <= t_issue <= t_receipt <= t_after
t_receipt - t_issue <= t_after - t_before <= 5,000,000 ticks
```

The bracket can overstate the call interval because it includes time before
issue and after receipt. It cannot understate that interval under these
assumptions. Therefore it establishes the stated **bounded reply on each
observed call** without recovering exact endpoint values. The predeclared
five-million-tick response limit is the local scheduling/progress bound under
the recorded A spin and budget state. It is not a bound on all possible
schedules, a context-switch count, or native-hardware latency. The eight-
period threshold was selected after an earlier failed two-period
debugger-assisted attempt and is a declared benchmark, not a derived worst
case guarantee.

## Existing plan wording and properties left unverified

The [M5 test plan](../verification/M5-plan.md#falsifiers-and-checks-in-order)
literally requests issue and receipt times. The current trusted observation
boundary cannot provide those exact timer readings. Decision 0021 approved
the conservative bracket as sufficient for the milestone row's measured
progress property; it did not mark the plan's literal timestamp measurement
as passed. That measurement remains **unverified**. Adding direct kernel or
QEMU clock instrumentation would create a new observation boundary. Giving B
guest timer access would change the processor policy and invalidate the
negative guest-timer control. Neither is required to establish the approved
bounded-reply interpretation, and neither was done.

Competing A execution inside B's call on the **original fast-service image**
remains unverified; its measured calls contained zero attributed A branches.
The delayed-service stress result proves overlap only on that separate image.
No arbitrary-schedule progress, original-image overlap, causal latency
effect, native-hardware bound, implementation proof or timing-channel claim
is part of this accepted experimental result. The kernel, builder, initialiser,
monitor, QEMU clock, debugger and plugin remain trusted for this exact-image
test.

Independent experimental repetition and review found no material defect in
the scoped evidence. The literal endpoint-time
plan subgate is an open measurement property, recorded as such under the
approved interpretation; it is not silently scored as passed. The original
milestone row does not demand original-image in-call A execution, exact
endpoint values, an arbitrary-schedule theorem or a separate switch-count
limit. Requiring any of those for this scoped result would add an acceptance
condition to that row. Other M5 criteria and layout-wide assurance were open at this decision and
were assessed separately before the later scoped whole-M5 acceptance.

## Review and reproduction

The earlier independent reviewer repeated the live QEMU gate and reviewed
the complete experiment delta. A separate read-only gate challenge checked
the original milestone row, plan wording, source and image pins, two private
records and the approved inequality; it found no experimental blocker to
this acceptance. A fresh read-only reviewer examined the complete
local delta and proposed decision, including the source-export record. It verified
the three result hashes, source hashes, 48 image artifacts and raw plugin
events per record, allowed B replies, named alias denials and all fifteen
timer brackets. It found no material issue after one stale phrase in
Decision 0021 was corrected. The reviewer reran 13 timer tests, 13 earlier
M5.5 checks, 15 documentation tests, documentation validation for 150 files
and `git diff --check` without running another QEMU session.
Slav accepted the scoped result after those reviews.

From the repository root with the pinned M5.1 and matching M4.0 records:

```sh
python3 -B experiments/m5.5-icount/test_timer_bracket.py -v
env -u PYTHONPATH python3 -B experiments/m5.5-icount/run.py all \
  --record .evidence/m51-read/tmp9nb_a9i1 \
  --m40 .evidence/m40-build/tmpd9abnyia
python3 -B tools/documentation/check_docs.py --base HEAD
python3 -B tools/documentation/test_docs.py
```

The live command creates a fresh ignored private record; inspect its
`build.json`, `result.json`, image digests and raw plugin logs before applying
this accepted scope to that run.
