---
title: Verification guide
type: guide
status: active
tags:
  - formal-verification
  - testing
  - documentation
milestones: []
---

# Verification guide

Start with the [M1 evidence record](M1.md) for a worked example and [local commands](../../README.md#run-locally) to reproduce it. Every security claim needs an explicit scope and a way to tell when it fails.

The [M2 record](M2.md) shows how to separate a tested boot path from kernel verification coverage.

The [M2.5 evidence](M2.5.md) tests whether a serial transcript can identify an image and records the proof assumptions for the next target decision.

The [M2.6 comparison](M2.6.md) separates two QEMU experiments from a Pi 4B reference kernel. The [M2.7 reference replay](M2.7.md#historical-replay) succeeded for that C input. The [Kuzelan AWS replay](M2.7.md#current-worker-attempt) independently completed the same obligations with KuzelanAudit. Validation applies to the recorded execution profile. The [updated audit](M2-followup.md#proof-records) resolved six facts on the AWS profile. [E1](M2-followup.md#pi-boot) separately tests startup and memory allocation using the reference ELF.

The source digest covers the complete working snapshot including documentation. The local review inventory is stored outside the repository. Do not use a positive historical result to fill a gap for a changed image or proof runner.

## How to classify a claim

| Label | What a reviewer should be able to check |
| --- | --- |
| Implementation-proved | An exact executable path satisfies a stated contract within the verifier's assumptions. Identify the body and successful verification obligations. |
| Model-proved | A property holds in an abstraction. State what remains to connect it to running code. |
| Tested | A specific build produced an observed result on named inputs and a named target. |
| Assumed | A dependency such as authentication or grant issuance must behave correctly. Explain what breaks if it does not. |
| Unverified | No adequate evidence exists for the proposed claim. Identify the next check. |

## Working with incomplete dependencies

A missing upstream proof limits the claim that depends on it. Continue with an explicit model, synthetic tests or a comparison of designs when these can answer a narrower question. Preserve the original acceptance criteria. Describe the assumption, its provider, what could falsify it and the strongest conclusion still blocked. Record any failed assumption even if all local proof obligations pass.

Use the [milestone matrix](placement.md) and [comparison method](../research/placement.md). The matrix uses **Open** for an unverified claim. Track a protocol proof separately from evidence that the implementation, transport and installed permissions realise it. For example, losing every reply could satisfy a no-duplicates rule. Require a successful delivery under stated conditions and bounded failure outside them. Keep all existing proof gates and the pre-IPC [permission check](../milestones/M3.md).

## Evidence for a pre-built component

Assess each claim separately. A service can have a proved read function, a tested parser and an unverified recovery path. Record trust separately from proof status. A trusted dependency is one whose failure can invalidate the claim. Treat untrusted application code as potentially hostile even if it passes all its tests.

For a reusable service, a reviewer should be able to answer four questions.

1. **What is guaranteed?** Name the operation, successful outcome, failure behaviour and exclusions. Include the exact contract and a counterexample it rules out.
2. **Under what conditions?** List the assumed caller identity, grants, memory model, runtime, resource limits and platform where relevant. Name who establishes each condition and how a reviewer can check it.
3. **What was checked?** Link the specification, implementation or model, revision, proof tools, reproduction commands, negative controls and outstanding evidence gaps.
4. **What was installed?** Relate the source to build inputs, binary digest, deployed permissions and update path. A matching checksum establishes byte identity with a reference. A source-level proof still depends on the compiler and build unless separate correspondence evidence covers them.

For example, [M1](M1.md) proves that changing only the other row cannot affect the result of the executable read. If a broker supplies the wrong identity and a matching grant, the function can follow its contract and still return the wrong person's data. [M3](../milestones/M3.md) checks installed permissions. [M4](../milestones/M4.md) and [M5](../milestones/M5.md) investigate the binding. [M6](../milestones/M6.md) asks a second developer to reuse the service. [M7](../milestones/M7.md) deliberately breaks the binding while checking the local contracts. [M15](../milestones/M15.md) checks deployment. These studies remain open.

## Kernel replay policy

Run `./m27 check` for the session parser and evidence reader and `./m27 aws test` for the offline controller checks. Run the [documentation checks](../CONTRIBUTING.md) on each change. Recheck the applicable host and boot gates. The replay harness tests use synthetic data. They cannot establish kernel correctness. Keep the full `./m27 all` replay manual, use fresh proof inputs, and review the record with `python3 -B tools/verification/review_m27.py DIRECTORY`. For the [optional AWS profile](aws.md), use `./m27 aws review RUN` with the original checkout and require separate operational and proof review. Report the host, runtime and profile that actually ran. An interrupted run, a passing probe or unobserved CI cannot pass this gate.

A completed replay can support a later change only if its accepted record remains intact, every proof-relevant input matches and the claim has the same assumptions. Compare kernel and l4v revisions, platform, configuration, preprocessed C, generated layouts and theories, Isabelle distribution and runtime, session roots, options, named facts and trusted generation steps. Preserve the original evidence and identify it explicitly. Require a fresh complete replay for any difference, missing comparison, weakened trust, changed proof scope or suspected evidence corruption. Review checker changes by rechecking the original evidence and rerun if provenance or coverage is uncertain.

Editorial changes or changes confined to userspace do not invalidate an unchanged kernel theorem. Reassess any changed boot, authority, compiler or deployment assumptions separately. Eligibility to reuse evidence never gives a new system the original kernel's guarantees. The [historical replay](M2.7.md#historical-replay) satisfies the reference research objective for its original inputs and assumptions. Rechecking its record is an offline review. Require a fresh full replay and independent review for each profile claimed.

## Documentation checks

Run the [documentation validator and tests](../CONTRIBUTING.md) independently of the read proof. They check note structure, local links, reachability and the presence of corresponding documentation edits. They cannot establish that a summary is accurate or that a claim remains true. Review each changed claim against evidence for its exact revision.

## Recording a result

For proposed studies use the [research method](../ROADMAP.md#research-method). Qualify older proposal IDs with their revision and the [milestone mapping](../research/milestone-history.md). A refuted hypothesis is a useful finding. Preserve the failing example and withhold the refuted guarantee.

1. Give the acceptance ID, precise property, input domain, trusted components, exclusions and the strongest unsupported conclusion.
2. Identify the candidate commit or deterministic digest, tool versions, flags, target and setup. Include new files. Record a clean reproduction command and the expected exits.
3. Report actual results, including proof counts and named functions where relevant. Exercise success and failure separately. For a deliberate violation, require the intended failure, restore the original and rerun.
4. Record lead and independent checks separately, fixes, retests, residual risks and a verdict of complete, partial or blocked. Keep raw logs and binaries outside tracked source. Link sanitised evidence or provide enough information to regenerate it.
5. When a boundary changes, explain which evidence remains applicable. For seL4, record kernel revision, hardware, scheduler, configuration, drivers, boot assumptions and the dated coverage comparison separately from boot observations.

The [engineering rules](../../AGENTS.md) govern review and proof integrity. Changes to deployment permissions, interfaces or the code under proof need evidence at the changed boundary.
