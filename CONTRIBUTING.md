# Contributing to Kuzelan

Read the [community handbook](https://github.com/kuzelan/.github/blob/main/CONTRIBUTING.md) and [community guidelines](https://github.com/kuzelan/.github/blob/main/CODE_OF_CONDUCT.md). Start with a counterexample, a reproduction or a small documentation correction. Send security findings [privately](SECURITY.md).

For a reproduction, identify the milestone and source digest, target, tools and commands. Give the expected and observed outcomes for both a working case and a deliberate failure. A small synthetic counterexample or a documented negative result is useful even without a patch. Remove local paths, identifiers and private logs.

For a research proposal, follow the [research method](docs/ROADMAP.md#research-method). Identify existing work, a competing explanation, the smallest experiment that distinguishes them and what another researcher could reuse. Explain whether any improvement belongs upstream. Obtain approval before publishing material or contacting another project on Kuzelan's behalf.

When [comparing execution layouts](docs/research/placement.md), include the milestone acceptance ID, policy and exact failure sequence. A model with an explicit assumption can be useful even when a platform proof is missing. Explain how someone could challenge that assumption and which [matrix entry](docs/verification/placement.md) the result would change.

For a technical change, identify the affected property, assumptions, success case and denial case. Follow the [assumption rule](docs/verification/README.md#assumption-rule). Prove or eliminate design premises and identify every dependent result blocked by a counterexample. Include the exact [local checks](README.md#run-locally) and their limits. Update the [engineering notes](docs/CONTRIBUTING.md) in the same change. Explain how an independent reviewer can tell the difference between a failed assertion and a failed build.

## Licensing and sign-off

Public code submissions remain closed. The [K0 approval](docs/milestones/K0.md#acceptance-record) covers the initial source baseline. When submissions open, contribute under the [licence for each affected file](README.md#licensing). Original software and independent proofs use BSD-2-Clause, original documentation uses CC BY 4.0 and the Isabelle audit uses GPL-2.0-only. Retain third-party notices. Identify copied or adapted material, its origin, changes and terms in [THIRD_PARTY.md](THIRD_PARTY.md). Check that you have the right to contribute it.

We use the [Developer Certificate of Origin 1.1](https://developercertificate.org/). Read it before signing. For each contribution commit, use `git commit -s` to add a `Signed-off-by` line with your own name and email. Sign only if you can make the certification. Sign-off and commit metadata become public when published. Maintainers check each contribution for sign-off and compatible terms before merging.

For new paths, check the [file assignments](REUSE.toml) and run `reuse lint` with the [REUSE tool](https://reuse.software/). Include the applicable licence text with any file you redistribute. See the [source review](docs/research/provenance.md) for attribution and release checks.
