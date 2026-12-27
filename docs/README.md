---
title: Kuzelan engineering guide
type: guide
status: active
tags:
  - documentation
  - architecture
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Kuzelan engineering guide

Kuzelan explores how formally verified seL4 configurations, reusable services and untrusted applications can work together on infrastructure you control. The [partition study](research/partitions.md) asks when multiple kernel instances would help. Today you can [run a tenant-bound read](../README.md#run-locally), [inspect the evidence](verification/M1.md) and [boot a separate Rust task](experiments/rust-boot.md). Start with [project status](STATUS.md) for the next engineering task.

## Follow a question

| Question | Reading path |
| --- | --- |
| Where is the code and how do I run it? | [Experiment index](../experiments/README.md) → [Shared tools](../tools/README.md) → [Local checks](STATUS.md#reproduce) |
| What are we building? | [Vision](VISION.md) → [Architecture](ARCHITECTURE.md) → [Roadmap](ROADMAP.md) |
| What would a pre-built service need to demonstrate? | [Evidence for a component](verification/README.md#evidence-for-a-pre-built-component) → [Worked host example](verification/M1.md) |
| Which assumptions block progress? | [Project rule](verification/README.md#assumption-rule) → [Scheduling example](verification/M3-scheduling.md#assumption-review) |
| How was the two-thread comparison verified? | [Decision 0012](decisions/0012-initialiser-proof.md) → [Initialiser proof](verification/M3-initialiser.md) → [Scheduling proof](verification/M3-scheduling.md) |
| Can setup avoid depending on scheduler order? | [V3 baseline](decisions/0015-v3-baseline.md) → [Single-thread proof and comparison](verification/M3-single.md) |
| Can startup look normal with excess permissions? | [M3.3 extra grant and restoration](verification/M3-grant.md) |
| Can another reviewer reproduce the result and catch a missing observation? | [M3.4 independent reproduction](verification/M3-reproduction.md) |
| What happened when the task tried a forbidden operation? | [M3.5 live trials](verification/M3-enforcement.md) → [Acceptance criteria](milestones/M3.md#demonstrate-permission-enforcement) |
| Can a task do anything without a capability? | [Processor authority](decisions/0016-platform-authority.md) → [M3.6–M3.9 review, results and current hashes](verification/M3-review.md) |
| How can I check installed permissions? | [Capabilities](architecture/capabilities.md) → [M3](milestones/M3.md) → [Debug rejection](verification/M3.md) → [V3 inspection](verification/M3-single.md) |
| How does the service identify its caller? | [M4 VM relay](milestones/M4.md) → [M5 local endpoints](milestones/M5.md) |
| Can I reuse a service safely? | [M6 independent integration](milestones/M6.md) → [Read service contract](architecture/read-service.md) → [Test plan](verification/M6-plan.md) → [M7 misbinding control](milestones/M7.md#misbinding-control) |
| What if the converter is compromised? | [M9 workload](milestones/M9.md) → [Threat model](security/THREAT-MODEL.md) |
| Which layouts have evidence today? | [Milestone verification matrix](verification/placement.md) → [Comparison method](research/placement.md) → [Roadmap decision](decisions/0007-roadmap.md) |
| Would a second kernel help? | [M10 comparison](milestones/M10.md) → [M11 hardware and I/O](milestones/M11.md) → [M12 physical partitions](milestones/M12.md) |
| How can a service scale? | [M13 workers](milestones/M13.md) → [M14 resource pools](milestones/M14.md) |
| Where would WebAssembly fit? | [Guest runtime](architecture/guest-runtime.md) → [M8 evaluation](milestones/M8.md) |
| How does a read stay within one tenant? | [Tenant isolation](security/tenant-isolation.md) → [M1 contract](milestones/M1.md) → [Wrong-row experiment](experiments/wrong-row.md) |
| What still needs to be trusted? | [Threat model](security/THREAT-MODEL.md) → [Capabilities](architecture/capabilities.md) → [Guest runtime](architecture/guest-runtime.md) |
| Why start on a host? | [Decision 0001](decisions/0001-host-proof.md) → [Kernel boundary](architecture/kernel.md) → [Boot research](research/boot-paths.md) |
| What did the virtual machine run? | [Boot decision](decisions/0002-microkit-boot.md) → [Serial experiment](experiments/rust-boot.md) → [Coverage record](verification/M2.md) |
| Can we rely on the running image? | [M2.5 review](milestones/M2.5.md) → [Stack and targets](decisions/0003-verification-architecture.md) → [Image substitution](verification/M2.5.md#image-substitution) |
| Which ARM64 proofs have been replayed? | [M2.7 reference result](verification/M2.7.md#historical-replay) → [Kuzelan AWS result](verification/M2.7.md#current-worker-attempt) → [Remaining checks](milestones/M2.7.md#tooling-follow-up) |
| Can I rent a machine for the proof? | [Optional AWS replay](verification/aws.md) → [Decision 0009](decisions/0009-remote-replay.md) |
| Does classic seL4 help? | [M2.6](milestones/M2.6.md) → [Boot and proof boundary](verification/M2.6.md) → [Decision](decisions/0004-classic-comparison.md) |
| How do I check a claim? | [Verification guide](verification/README.md) → [M1 evidence](verification/M1.md) → [M15 deployment assurance](milestones/M15.md) |
| Where did earlier proposal IDs go? | [Milestone history](research/milestone-history.md) |
| Which terms apply to a file? | [Licence summary](../README.md#licensing) → [Decision](decisions/0008-licensing.md) → [Third-party inputs](../THIRD_PARTY.md) |
| How do I contribute? | [Research method](ROADMAP.md#research-method) → [Contribution guide](../CONTRIBUTING.md) → [Writing guide](CONTRIBUTING.md) → [Templates](templates/README.md) → [Engineering rules](../AGENTS.md) |

[Glossary](glossary/README.md) · [Charter](VISION.md) · [K0](milestones/K0.md) · [Provenance](research/provenance.md) · [Original M1 entry point](M1.md)

## Explore in Obsidian

Open the **repository root** as a vault so links to the README, charter and source files stay inside it. Start at `docs/README.md`. Under **Files and links**, turn off **Use Wikilinks**, choose **Relative path to file** for new links and enable automatic link updates on rename. Keep notes in `docs/`. Exclude `target/` from search if build output gets in the way.

Open the tenant isolation page and follow its outgoing links to find the proof. Use Backlinks on the proof page to see which claims depend on it. Search for `tag:#isolation` or `[milestones:M3]` to find related work. GitHub readers can follow the same links. No plugin, sync service or shared workspace settings are required.
