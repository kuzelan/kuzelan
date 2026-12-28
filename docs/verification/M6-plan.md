---
title: M6 · Reuse plan and falsifiers
type: verification
status: proposed
tags: [capabilities, formal-verification, sel4, testing]
milestones: [M1, M5, M6]
---

# M6 · Reuse plan and falsifiers

[Milestone](../milestones/M6.md) · [Service contract](../architecture/read-service.md) · [Component choice](../decisions/0023-reusable-service.md) · [M5 acceptance](M5-acceptance-assessment.md) · [Evidence matrix](placement.md) · [Threat model](../security/THREAT-MODEL.md)

## Question

Can a developer who did not write the M5 clients use the same linked read service in a different application? Can a reviewer then tell which guarantees carry over, which were checked again and which are withheld?

The baseline is the accepted [M5.1 image](M5.1.md) on upstream seL4 `8ba0f98` with Microkit 2.4.0. The second workload is a job queue. Tenant A's value at key 0 is the number of jobs the queue may admit. Key 2 is a second, optional setting that is empty in the original fixture. The service, its grants, the kernel, initialiser, monitor and shared-kernel layout stay fixed.

## What is being reused

| Part | Second workload | Evidence that carries over |
| --- | --- | --- |
| M1 `read` source | Same bytes | The implementation proof of that function, given its inputs. It says nothing about the linked ELF. |
| Linked service ELF | Same bytes | None by itself. M5 observed it in other images. |
| Kernel, initialiser, monitor | Same bytes | Source review in the M5 records. No implementation proof covers this configuration. |
| Clients, system description, loader | New files. The system description declares the same components, rights and budgets as M5.1. | None. Startup, installed rights and reads must be observed again. |

## Gates and what would refute them

| ID | Gate | Refuted by |
| --- | --- | --- |
| M6.1 | The [contract](../architecture/read-service.md) states identity, inputs, outputs, errors, limits, required and forbidden access, who can change each and what the caller must do. A live check compares the installed rights of the accepted image with the [permission file](../../experiments/m6-reuse/contract.json) and names both seeded faults. | A caller-visible behaviour of the pinned service that the contract omits or states wrongly, or a permission file that rejects the clean image or accepts a changed one |
| M6.2 | A reviewer starting from an empty `.tools` directory rebuilds the service, replays the M1 proof and its row-swap control, and records every difference. The pinned Apple Silicon host must reproduce the exact file. A Linux host must produce one pinned file with the same loaded bytes. | Any other file on either host, different loaded bytes between them, a passing proof on the swapped row, or an input the instructions did not name |
| M6.3 | A developer working only from the [listed package](#what-the-independent-developer-receives) writes the job queue. Both images contain every loaded byte of the same service ELF. The unmodified M5 checks and the permission file accept both. | A needed service change, a client that repeats the M5 client, an excess right, or a premise in the table below left without an answer |
| M6.4 | Both images run the same fixtures. A0 is 11, B0 is 22 and A2 is Missing. Setting A0 to zero changes only A0, and the job queue then admits no jobs. A's claim to B is denied with B0 present and absent, with identical replies. The original fixture is repeated. | Any other result, a denial that depends on B0, or a job queue that treats Missing, Denied and Value(0) alike |
| M6.5 | The job-queue image gains one unauthorised call capability with the service ELF unchanged. The permission check names its holder, slot, object, badge and rights. The clean image is rebuilt and repeated. | An accepted image, a badge other than B's, a rejection for another reason, or a digest mismatch presented as detection. (The badge was added on 27 December 2026. The first M6.5 run already required it.) |

A failed boot, missing sample or changed input leaves a gate unknown. It never counts as a denial.

The M6.1 check cannot find a behaviour that the prose leaves out. Two other tests can. The specification review tried two of the contract's claims on the running image, and the M6.3 developer records every question the contract failed to answer.

## Choices made before coding

- **Reusable unit.** The unit is the linked service ELF. [Decision 0023](../decisions/0023-reusable-service.md) gives the reasons.
- **Permission check.** The accepted M5 generated and installed checks run unmodified. They reject an extra capability without saying what it is. (Corrected after M6.5. This first said that they do not name its slot, but the generated check does.) M6 therefore adds a small comparison that walks each capability table itself and compares it with the handwritten permission file. It does not use the output of the M5 check, because that check has already enforced the same values. Both checks share one decoder, so a decoder error could mislead both.
- **Fixtures.** The table rows are compiled into the service's `init`, so a changed fixture needs a different service ELF. Recompiling can move other code. Each M6.4 fixture is instead a copy of the accepted ELF with one instruction word changed. The build requires exactly that difference and gives the copy its own digest. The debugger never writes the table.
- **First workload.** The accepted M5.1 clients never claim B. M6.4 uses the M5.2 client that does. The job queue must make one deliberate claim to B so both images exercise the same denial.
- **Unauthorised binding.** M6.5 gives A a second call capability with B's badge. Every ordinary read still works, so only a permission check can find it. The pinned builder refuses to produce that graph. The image is therefore built with an unused badge, and one byte of its embedded specification is changed. The generated graph still shows the unused badge, so only the installed check counts as detection.
- **Observer.** The M5 read observer is tied to the M5 client addresses. A new one is written after the developer's ELF is frozen. The developer must export one result array for it to read.
- **Startup.** The 188-case M5 failure campaign is tied to the M5 client binaries. It is not carried over. The new image repeats the installed-state barrier and the four resume-failure cases.

## Change to the M6.2 gate

The first version of this plan said that any different ELF digest would refute M6.2. A Linux build then gave a different digest. The two files differ in one linker label that is never loaded, and [a stock-kernel image built from each](M6.2.md#the-one-difference) is the same. The gate now pins one file for each host and requires the same loaded bytes in both. It was changed after the result was known, so it is recorded here. The lead accepted the new rule on 27 December 2026. The gate also said "an empty tool cache". It now names the `.tools` directory, because Docker and the host keep caches of their own. The identity in the [contract](../architecture/read-service.md#identity) stays the exact file.

## What the independent developer receives

A separate automated session does this work. It has not seen the M5 clients.

| Supplied | Withheld |
| --- | --- |
| The contract, permission file, permission-contract decision, grant policy and fixture values, without the pages they link to | The M5 client sources and system description |
| `service.elf`, the SDK with the restricted kernel, and the build recipe | `service.rs`, because reading it would hide gaps in the contract |
| The [M1 milestone](../milestones/M1.md) and [M5 acceptance assessment](M5-acceptance-assessment.md) as text, without the pages they link to | The observers, policy checks, this plan and the specification review |
| A short description of the job queue, including its result array and the deliberate claim to B | |

The package sits outside the repository. Every question, guess and rejected build is recorded. This tests whether the written package is enough. It is weaker than reuse by another person, which stays open. The lead [accepted it for this milestone](M6.3.md#who-wrote-the-queue) on 27 December 2026.

## What each new image must re-establish

The M1 proof needs these six premises. The [M5 map](M5-plan.md#m1-assumptions-on-the-clean-m51-path) gives the original evidence.

| M1 premise | On the job-queue image |
| --- | --- |
| Authenticated caller | Read the installed badges again and observe the channel the service receives. |
| Optional one-key grant | Compiled into the same service bytes. Confirm those bytes in the image. |
| Table ownership and no writes during a read | Read the mappings again. Same service bytes. Setup authority stays trusted. |
| Only two untrusted request bytes | Same service bytes. A malformed request from the new client is not part of the gate. |
| Reply to the current caller | Observe each reply on the new image. The observer does not record overlap, so that part is withheld. |
| Sequential read result | Same `read` source. Compare compiled results with the fixtures. |

The reply row was corrected after the M6.3 run. It first said that overlapping calls would not be repeated. A separate debugger probe of the queue image found [overlap](M6.3.md#which-premises-carry-over), but the gate does not record it.

## Two layouts

The milestone also asks for a change of transport where both layouts exist. The M4 virtual-machine layout exists, but its clients do not issue calls. The host debugger carries each request, and the service there is a different binary. The replies also conflict: in [M4](../../experiments/m4.2-enforcement/ingress.rs) the word 2 means Missing, and here status 2 means Value. The job queue binary cannot stay fixed across the two.

M6.1–M6.5 are assessed on the shared kernel only. On 27 December 2026 the lead deferred the cross-layout run, so M6 can be accepted without it. M6 therefore makes no claim that the service behaves the same on the virtual-machine layout. A later run would first need clients that can call between virtual machines, and an adapter with one set of reply codes. [M7](../milestones/M7.md) already asks for one request history to be repeated on both layouts where they are available.

## Retained M5 limits

Wrong keys enter `read` before they are denied. No measured bound covers them. Startup safety is conditional on the trusted initialiser, monitor and kernel. Exact endpoint times, progress under arbitrary schedules, enabled floating point, mid-call cancellation and any proof of the composed system remain unverified. M6 does not reopen or strengthen these.
