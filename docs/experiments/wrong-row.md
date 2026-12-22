---
title: Wrong-row negative control
type: experiment
status: complete
tags:
  - testing
  - isolation
  - formal-verification
milestones:
  - M1
---

# Wrong-row negative control

**M1.5** asks whether a read can return a plausible value from the wrong tenant without detection. With the same key present for both tenants, an accidental row swap still returns a valid integer.

## Reproduce

After [local setup](../../README.md#run-locally), run `./kuzelan m1 negative-control` to isolate the violation or `./kuzelan m1 all` for the complete before-and-after check. The [runner](../../experiments/m1-verified-read/run.py) changes only the selected row in a disposable copy. It leaves the [policy](../milestones/M1.md) intact.

| Observation | Meaning |
| --- | --- |
| Mutant builds successfully | The control reached an executable violation. |
| `service::tests::own_value` receives 22 instead of 11 and Cargo exits 101 | The test observed B's data on A's request. |
| Verus exits 1 with only the read postcondition failing | The implementation contradicts the unchanged policy. |
| The full gate exits 0 after both positive rounds and an unchanged source digest | Both detectors fired for the intended reason and the original still passes. |

See the [recorded results](../verification/M1.md). A compiler error, missing tool or unrelated assertion failure would invalidate this experiment. Detecting this mutation does not establish all the broader [isolation properties](../security/tenant-isolation.md).
