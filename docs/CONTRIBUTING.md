---
title: Writing and maintaining notes
type: guide
status: active
tags:
  - documentation
  - testing
milestones: []
---

# Writing and maintaining notes

Git holds the shared documentation. Use a text editor, GitHub or the [Obsidian setup](README.md). Keep one authoritative home for each fact. Link to it from related notes. Use [the glossary](glossary/README.md) for shared terms.

Original Markdown uses [CC BY 4.0](LICENSE). Credit external sources, identify adaptations and check any different terms before including material. See the [licensing decision](decisions/0008-licensing.md) and [contribution sign-off](../CONTRIBUTING.md#licensing-and-sign-off).

## Organise an experiment

Put runnable code, fixtures and tests together in `experiments/<milestone>-<topic>/`. Put the experiment’s command handling in `run.py` and register its public name in the [root launcher](../kuzelan). Keep help usable before setup. Include both files in the relevant input manifests. Review any effect on the [worker bundle](verification/M2.7.md#command-migration). Link its README from the [experiment index](../experiments/README.md), milestone and verification record. Explain the question, commands from the root, expected success and failure, and what remains outside the evidence. Keep the [shared tools](../tools/README.md) separate. The root Cargo workspace points to the [M1 package](../experiments/m1-verified-read/Cargo.toml).

Use `docs/experiments/` for longer walkthroughs such as the [wrong-row exercise](experiments/wrong-row.md). Keep acceptance criteria in `docs/milestones/` and results in `docs/verification/`. Only notes under `docs/` need the properties below. Check licence coverage when adding files.

## During development

| When something changes | Update in the same change |
| --- | --- |
| Behaviour, inputs or limits | Milestone contract, tests and verification record. Update the roadmap if scope changes. |
| Architecture or authority | Component page, decision with alternatives, threat model and affected security properties |
| Tooling, CI or experimental results | Reproduction commands, assumptions and the evidence or experiment record. Keep earlier observations tied to their original revision. |
| Internal refactor | Explain in the affected note what stayed invariant and how you checked it. |

For each development slice update [status](STATUS.md) with the last checked revision, assumptions, blockers and exact next command. Review the actual wording alongside the code. An edit to an unrelated page cannot explain a changed boundary.

Apply the [assumption rule](verification/README.md#assumption-rule) across all milestones. Name the owner, supported range, counterexample and blocked acceptance IDs. Preserve evidence when a proof discharges an earlier premise.

For research changes use the [research method](ROADMAP.md#research-method). Include the baseline, alternatives, a falsifying observation and enough information to reproduce a negative result. If an acceptance ID moves, extend the [milestone history](research/milestone-history.md) and check the meaning of every incoming link. Older evidence keeps its original scope and revision.

Cite the milestone acceptance ID and describe the [execution layout](research/placement.md) in the body. Use current milestone filenames in the YAML list. Update the [evidence matrix](verification/placement.md#updating-the-matrix) when a result, dependency or assumption changes. Leave the old result tied to its original configuration.

## Create a note

1. Copy the nearest [template](templates/README.md) into the appropriate directory under `docs/`. Give the file a stable name. Keep established URLs when reorganising pages.
2. Set the five properties below. Write one H1 matching the title. Keep titles plain, starting with a letter or digit, without colons or hash signs.
3. Add a relative link from a page reachable from [the index](README.md). Link new milestones from the [roadmap](ROADMAP.md). A security property must link directly to the threat model and a verification record. Record unverified claims as open questions.
4. Link by relative path with an explicit extension, for example `[Read](milestones/M1.md)`. Use `%20` for spaces and simple GitHub heading fragments, such as `#contract`. Prefer page links when heading conventions differ. Avoid wikilinks, reference definitions and HTML links.

```yaml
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
  - M15
---
```

Use plain text for title, type and status. Use two-space indented lists for tags and milestones, or a simple inline list such as `[M1, M3]`. Use `[]` if no milestone applies. Supply at least one tag. The [checker](../tools/documentation/check_docs.py) implements this limited YAML format. Keep the vocabulary and checker in sync.

| Property | Allowed values |
| --- | --- |
| type | guide, vision, architecture, status, roadmap, milestone, decision, security-property, threat-model, verification, experiment, research, glossary, template, redirect |
| status | draft, proposed, active, accepted, partial, complete, blocked, superseded, archived |
| tags | architecture, boot, capabilities, deployment, documentation, formal-verification, guest, http, isolation, networking, operations, research, rust, security, sel4, storage, testing |
| milestones | Existing milestone filenames without the extension, such as `M1` or `M2.5`. K0 names the foundation milestone. An M-series review may use one dotted suffix. Use positive integers without leading zeroes in both parts. Include the milestone itself on its own page. |

Status describes the subject of the note. For example, a proved host read still leaves system-wide isolation open. Use the [verification labels](verification/README.md) to describe evidence.

## Check your work

Run from the repository root. After setup also run `./kuzelan m2.6 all` for the classic path. Run `./kuzelan m2.7 check` on each change.

```sh
python3 -B tools/documentation/check_docs.py --base HEAD
python3 -B tools/documentation/test_docs.py
python3 -B tools/command/test_command.py
./kuzelan m1 all
./kuzelan m2 all
./kuzelan m3 all
./kuzelan m2.5 check
```

The first command checks the working tree including staged, unstaged and untracked files. With `--base`, changes outside `docs/` to non-Markdown files require body edits to status and at least one other surviving documentation page. A template, the legacy M1 redirect, a deletion, metadata, title or whitespace alone cannot satisfy this rule. Use the revision before the first commit for a series. Keep the checked changes together when staging. Reviewers assess relevance and truth.

For an exported tree or a static check run `python3 -B tools/documentation/check_docs.py` without a base. It checks the five properties under `docs/`, reachable notes, and local inline links and heading targets across Markdown files. It skips code examples and does not fetch external URLs. Root instructions retain their own format.

CI checks a push or pull request against its base. A new branch, or a branch replaced by a force push whose previous head is missing or outside its new history, is compared with the default branch's merge base. Rewriting the default branch fails the documentation comparison because its previous head cannot be recovered from that merge base. A manual run checks the current snapshot. Missing required default-branch history fails the comparison. Use the [M1](../README.md#run-locally) and [M2](experiments/rust-boot.md) setups for the [v3 baseline](verification/M3-single.md#reproduce) in M3. The primary gate includes [extra-grant detection and restoration](verification/M3-grant.md) and [live enforcement trials](verification/M3-enforcement.md). Run `./kuzelan m3 compare` separately when changing shared tools or reproducing [v2](verification/M3-initialiser.md#reproduce). Manual workflow dispatch also runs that comparison in a separate job. Retain the [M2.5 comparison](verification/M2.5.md#image-substitution). Each implementation check also runs in a source export without Git.
