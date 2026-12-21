---
title: Decision 0008 · License Kuzelan source and documentation
type: decision
status: accepted
tags: [documentation, research, operations]
milestones: [K0, M1, M2, M2.6, M2.7]
---

# Decision 0008 · License Kuzelan source and documentation

**20 December 2026** · [Licence summary](../../README.md#licensing) · [Provenance](../research/provenance.md) · [External inputs](../../THIRD_PARTY.md)

## Decision

Use [BSD-2-Clause](../../LICENSE) for original software, including the independent Verus contracts and proofs, configuration, scripts and tests. This allows reuse in research and commercial projects and follows the [seL4 community's approach to user code](https://sel4.systems/Legal/license.html). Downstream changes can remain private. MIT offers similar permissions. BSD-2-Clause makes the notice requirements for source and binary distribution explicit.

Use [CC BY 4.0](../../LICENSES/CC-BY-4.0.txt) for original documentation across the repository. Credit the Kuzelan contributors, identify the source, retain supplied notices, link the licence and indicate changes. Preserve the separate terms of any imported text or illustrations.

Use [GPL-2.0-only](../../LICENSES/GPL-2.0-only.txt) for the [Isabelle session](../../experiments/m2.7-kernel-proofs/replay/audit/ROOT) and [audit theory](../../experiments/m2.7-kernel-proofs/replay/audit/KuzelanAudit.thy). The session depends directly on a GPL-2.0-only l4v theory. This conservative choice follows upstream guidance for dependent proofs. A single permissive label for everything would obscure that dependency. The independent host proof and the replay orchestration remain BSD-2-Clause.

## Maintenance

Record file-level SPDX assignments in [REUSE.toml](../../REUSE.toml). This keeps the verified source, exact-output fixtures, builder recipes and proof inputs byte-stable. The replay runner inventories every file under `experiments/m2.7-kernel-proofs/replay/`, so the GPL text lives in the top-level licence directory. When sharing a subset, include its applicable copyright notices and licence texts with it.

Use a [Developer Certificate of Origin sign-off](../../CONTRIBUTING.md#licensing-and-sign-off) for contributions under the affected files' licences. Contributors retain their rights. Keep the initial distribution source-only. Revisit the inventory before including a dependency, a generated artefact or a binary. Licensing does not grant release approval or change any verification result.
