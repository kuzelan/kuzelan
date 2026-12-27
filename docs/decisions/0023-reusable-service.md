---
title: Decision 0023 · Reuse the linked M5 read service
type: decision
status: proposed
tags: [architecture, capabilities, formal-verification, sel4]
milestones: [M1, M5, M6]
---

# Decision 0023 · Reuse the linked M5 read service

[M6 milestone](../milestones/M6.md) · [Service contract](../architecture/read-service.md) · [Plan](../verification/M6-plan.md) · [Permission contracts](0010-permission-contract.md) · [Verification architecture](0003-verification-architecture.md)

## Question

Which component should a second application reuse in M6, and what exactly must stay the same for the word "unchanged" to mean something?

## Existing components

Sources were read on 27 December 2026. "None found" is the result of a targeted search, not an audit. Nothing was built or replayed.

| Component | Checks the caller | Typed optional read | What is verified | Microkit 2.4.0 on AArch64 |
| --- | --- | --- | --- | --- |
| Kuzelan M5 read service | Yes, from the kernel badge | Yes | [`read` source](../verification/M1.md), in Verus | Observed in M5 |
| [INSPECTA models](https://github.com/loonwerks/INSPECTA-models/tree/aa5e1c42f08e11df31e398937fa1d72150013f21) | None found | None found | Component source, in Verus. Port access is trusted. | Uses 2.3 SDKs and shared-memory ports. No protected calls found. |
| [sDDF](https://github.com/au-ts/sddf) and [LionsOS](https://github.com/au-ts/lionsos) | Yes in the I2C virtualiser, by channel | No. The call returns success or failure. | [SPIN models](https://arxiv.org/abs/2501.06234) of signalling and one driver's source, according to their authors | sDDF yes |
| [CAmkES](https://trustworthy.systems/publications/nicta_full_text/8497.pdf) | Connector authority | No | RPC stubs and capDL refinement in Isabelle, for AArch32 | No |
| [Verus IronKV](https://github.com/verus-lang/verified-ironkv) | None found | Yes | Host program source. Its README excludes the distributed-system proof. | Needs a port from .NET |
| [CapybaraKV](https://github.com/microsoft/verified-storage) | No | Value or an error | Crash consistency and corruption detection, in Verus | Needs a port |

The [November 2026 seL4 agent study](https://arxiv.org/abs/2611.38113) also limits which domain can call which tool through capabilities. We did not find published source to reuse.

Three things the table leaves out:

- **Fit.** The columns come from the M6 question, so they favour a small read service. The other rows are frameworks or stores built for larger jobs.
- **Trust.** The M5 service's request parser, grant table, message path, compiler, image builder and kernel build are trusted, not proved.
- **Licence and upkeep.** INSPECTA is BSD-3-Clause. sDDF, LionsOS and CAmkES use BSD-2-Clause, with some files under other licences. IronKV and CapybaraKV are MIT. This repository is BSD-2-Clause. All six projects were updated between 30 November and 25 December 2026. We would maintain the M5 service ourselves, and would also have to maintain an adapter for any of the others.

## Decision

Reuse the M5 read service. M6 changes the application and keeps the service fixed. This one already has the caller check, the optional result, a proof of its policy function and observations on this platform. Every alternative needs a new policy, adapter or port, which would change the thing under test.

This is a choice of fit. Other projects verify larger components than one function. The experiment also cannot show that third-party components are reusable.

**The unit is the linked service ELF.** Equal source could still link differently, so only equal bytes show that the service did not change. The M1 proof stays attached to the `read` source and does not extend to the ELF.

| Alternative unit | Why not |
| --- | --- |
| The `read` source alone | Each application would write its own parser, grant table and IPC adapter. That repeats the unproved part. |
| The whole M5 image | It contains the original clients, so nothing would be reused. |

## Consequences

The service was built as an experiment, and reuse inherits its limits. Two callers, their grants and the table are compiled in. An application that needs other data needs a different ELF with its own identity. The [contract](../architecture/read-service.md#limits) lists these limits.

Reconsider if an application needs writes, persistence or larger values, or if a maintained Microkit service appears with a proved per-caller read contract.
