---
title: Decision 0021 · M5.5 local progress scope
type: decision
status: accepted
tags: [isolation, sel4, testing]
milestones: [M5]
---

# Decision 0021 · M5.5 local progress scope

[M5.5 criterion](../milestones/M5.md#acceptance-criteria) ·
[Test plan](../verification/M5-plan.md#gate-interpretation-on-25-december-2026) ·
[Timer and scheduling evidence](../verification/M5.5-icount.md#separate-service-stress-scheduling-observation-on-25-december-2026) ·
[Guest counter control](../verification/M5.5-continuous.md) ·
[Threat model](../security/THREAT-MODEL.md)

## Question and approval

Should the M5.5 functional scheduling experiment's **local, measured progress**
be accepted as a tested result for two separately identified workloads when
the observer gives a conservative timer bracket rather than exact call
endpoint timestamps? On 25 December 2026, Slav approved this scoped
interpretation of the measured results after independent rationale review.
At that point, this approval did not accept the M5.5 criterion or any other
M5 criterion. Slav subsequently accepted M5.5 in [Decision 0022](0022-m55-acceptance.md).
The literal timestamp requirement in the test plan remains unsatisfied.

## Separate results under the unchanged bound

Both workloads use the pinned single-vCPU Apple Silicon QEMU/seL4/Microkit
profile, the same 62.5 MHz timer, A's continuous spin, a depleted A budget
with a future refill at B's measured issue, and the predeclared 5,000,000-tick
limit. Both require B's legitimate second B0 call to return Value(22), source
and image identity, ordered issue/return/Yield events without an in-call
debugger stop, the generated and installed forbidden-store-alias rejection,
and clean restoration. The [verification record](../verification/M5.5-icount.md)
holds the per-trial values and failed attempts.

| Approved tested result | Workload and observation | Upper brackets across lead and independent records | What it does not show |
| --- | --- | --- | --- |
| Fast-service bounded reply | Original clean, restored and pre-issue-pause trials; B returned Value(22). A was spinning with its budget depleted at B issue. A's attributed branch count inside each measured call was **zero**. | Each was at most **1,937,490 ticks**. | A executing during that call, or progress against every schedule. |
| Service-stress bounded reply with competing execution | A disposable service executes a fixed delay in the second B0 callback. A and B ELFs, kernel payload, priorities, budgets, grants, store and reply format remain the same. B returned Value(22); **499,648** attributed A back-branches occurred strictly between issue and receipt in both stress and stress-restored boots of each record. | Each was at most **3,187,491 ticks**. | Competition in the original fast-service image, a causal estimate of A's effect on latency, or progress against every schedule. |

The lead's private `build.json` SHA-256 is
`2c40729b1d1a93f8e7fb798c7e0587a0ba4a6aabc7542454c7150cc1f8a89087`.
Its `result.json` is
`a302fd5a8fb01f1a13dff5aeba77c3b88432664c3020bbfcfb9eb72f33389366`.
The independent live repeat used the same source and image build identity;
its `result.json` is
`3cddc61557869df011b59d5df762c14f0f7494f092c686ead14e37bbc619788e`.
The records are retained privately under `.evidence/m55-icount/tmp6wjuisrx/`
and `.evidence/m55-icount/tmpgdlw6p8r/`. The different bracket values within
the limit are observations, with no assigned cause. The earlier B-only phasing
and short service-delay failures remain separate and uncredited.

## Why an upper bracket answers this progress question

The measured property is **B received the specified reply within 5,000,000
ticks on each observed call**, under the selected virtual timer and workload.
Let `t_issue` and `t_receipt` be the actual, unobserved timer values at B's
SVC and its immediate next EL0 instruction. The debugger reads the pinned
kernel's earlier `ksCurTime` as `t_before` while B is stopped before issue.
After B's reply and recorded completion, B executes Yield; the pinned kernel
refreshes `ksCurTime` from `CNTPCT_EL0`. The observer confirms the instruction
after Yield before reading `t_after`. If that counter is monotone, the
source-pinned Yield refresh occurs, and no wrap or missed event occurs, then

```text
t_before <= t_issue <= t_receipt <= t_after
0 <= t_receipt - t_issue <= t_after - t_before <= 5,000,000 ticks
```

An old pre-issue sample or a late post-return sample can enlarge the bracket;
neither can make it smaller than the call interval under those assumptions.
Thus exact endpoint timestamps are unnecessary to establish this **upper
bound on the observed call**. The runner checks event order, runtime counter
frequency, non-wrap, the bound, source/image hashes, reply contents and
negative controls. It does not convert plugin instruction counts into time.
The eight-period limit was selected after an earlier debugger-assisted
two-period failure; it is a declared local benchmark, not an independently
derived hardware or all-schedules guarantee.

## Approved scope and properties left open

**Accept the two table rows as distinct tested local progress results.**
The stress row additionally supports
the narrower observed interference condition that A ran while B's call was
outstanding. It does not transfer that condition to the fast-service row.
This scope decision alone left M5.5 **partial** pending a separate acceptance
decision. The later Decision 0022 accepted only the scoped tested criterion.

The [test plan](../verification/M5-plan.md) literally asks for issue and
receipt times. The bracket supplies a sufficient inequality for the stated
bounded-progress property, but does **not** record either exact timestamp.
That measurement remains unverified. An exact endpoint measurement would
need a newly reviewed kernel or QEMU observation mechanism; enabling B's
guest timer would change processor authority. No such change is proposed.
Competing A execution on the original fast-service image also remains
unverified. No arbitrary-schedule, uninstrumented, native-hardware,
application-composition, timing-channel or causal interference guarantee is
proposed.

**Confidentiality:** the disposable store mapping was rejected by generated
and installed checks in both workloads; this tests one alias, not all
possible leaks or timing channels. **Interference:** A executed inside the
stress call, while no such execution was observed in the original call;
neither trace isolates its effect on latency. **Availability:** B's correct
reply met the declared bound in these local trials only.

The compiler, Microkit builder and setup, source-built restricted kernel,
QEMU clock model, debugger and plugin remain trusted for the inequality and
attribution. The experimental image is not an implementation proof. A
changed source, kernel, image, tool or input hash requires a new private
record and review. A failed boot, missing event, timer regression or excess
bound gives no passing progress result.

## Alternatives and decision cost

| Choice | Effect |
| --- | --- |
| Keep exact endpoints as a prerequisite for *any* progress result | Retains the literal plan gate but withholds even the narrower tested bound despite a conservative bracket. M5.5 remains open. |
| Accept the scoped bracketed results above | Records what the two exact images demonstrated while keeping exact timestamps open. Requires continued trust in the pinned timer and observer semantics. **Chosen by the lead for the measured results.** |
| Add direct endpoint clock instrumentation | Could address exact timestamps, but adds a kernel or QEMU observation boundary and requires new source/image controls, replay and independent review. Guest timer access would additionally alter client processor authority. |

The lead can revisit this decision if the timer monotonicity, Yield refresh,
event attribution, bound declaration or any image pin fails review. Approval
of this scoped interpretation alone changed no M5.5 acceptance metadata or
historical evidence. The separate [M5.5 acceptance decision](0022-m55-acceptance.md)
later closed the scoped tested criterion.

## Independent rationale review

A fresh read-only reviewer challenged the complete local delta, this
proposal, both private result and build records, an allowed Value(22) trace,
and the generated and installed mapping denials. They found no material
defect in the conditional upper-bound argument or workload separation.
Documentation validation accepted 149 files; 15 documentation tests, 13
timer falsifiers and `git diff --check` passed. This reviewer inspected the
earlier independent live QEMU repeat but did not run QEMU again. The lead
approved this scope after that review. M5.5 was accepted separately in
Decision 0022.

## Reproduce the local evidence

From the repository root with the pinned M5.1 and matching M4.0 private records:

```sh
python3 -B experiments/m5.5-icount/test_timer_bracket.py -v
env -u PYTHONPATH python3 -B experiments/m5.5-icount/run.py all \
  --record .evidence/m51-read/tmp9nb_a9i1 \
  --m40 .evidence/m40-build/tmpd9abnyia
```

The `all` command writes a fresh ignored `.evidence/m55-icount/` record.
Inspect its `build.json`, `result.json`, image hashes and raw plugin logs
before applying either tested result to that run.
