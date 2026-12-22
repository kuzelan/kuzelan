---
title: Tenant isolation
type: security-property
status: partial
tags:
  - security
  - isolation
milestones:
  - M1
  - M3
  - M4
  - M5
  - M6
  - M7
  - M8
  - M9
  - M12
  - M13
  - M14
  - M15
---

# Tenant isolation

## Established for one read

Fix the trusted context, grant, untrusted request and caller's row. Changing the other row cannot affect the returned status or integer. An unauthorised read always yields `Denied`, even if the target is missing. The [M1 policy](../milestones/M1.md) also requires successful reads for both tenants.

The [verification record](../verification/M1.md) identifies the executable contract, relational check and witnesses. The [wrong-row experiment](../experiments/wrong-row.md) demonstrates that the test and proof reject the same deliberate error.

## Where the claim stops

The [threat model](THREAT-MODEL.md) assumes a trustworthy issuer. A falsely issued identity can pass a correct check. A caller may also learn information through timing, logs or retained application state outside the returned result.

| Larger claim | Missing evidence |
| --- | --- |
| A client cannot bypass the read | Preserve the [v3 baseline and single-thread proof](../verification/M3-single.md), retain the [independently reproduced inspection](../verification/M3-reproduction.md) and repeat the [live enforcement tests](../verification/M3-enforcement.md) for the actual service. Apply the [M3 permission comparison](../milestones/M3.md) to [M4 VM channels](../milestones/M4.md) and [M5 local endpoints](../milestones/M5.md). Check the [kernel boundary](../architecture/kernel.md) in each layout. |
| A reused service still reads for the intended caller | [M6 service contract](../milestones/M6.md) and [M7 check for a wrong binding](../milestones/M7.md) |
| A later invocation cannot reuse an earlier grant or receive its reply | [Guest lifetime](../architecture/guest-runtime.md) and [M8 failure cases](../milestones/M8.md) |
| A compromised converter cannot read a second document | [M9 experiment](../milestones/M9.md) with allowed conversion and denied access |
| Changing placement preserves access restrictions | [Milestone evidence](../verification/placement.md) for sender binding, effective rights and revocation across [partitions](../milestones/M12.md), [workers](../milestones/M13.md) and [pool reassignments](../milestones/M14.md) |
| The installed system matches the reviewed design | [M15 artefact and update checks](../milestones/M15.md) |

Keep this page at partial coverage until each broader claim has its own result and stated exclusions.
