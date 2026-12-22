# Shared tools

Run commands from the repository root. See [experiments](../experiments/README.md) for the code and tests specific to a milestone.

| Purpose | Entry point | How to check it |
| --- | --- | --- |
| Check the [experiment command](../kuzelan) | [Command tests](command/test_command.py) | `python3 -B tools/command/test_command.py` checks help and rejection of unsupported requests |
| Validate Markdown links, note properties and development updates | [Documentation checker](documentation/check_docs.py) | `python3 -B tools/documentation/check_docs.py` and `python3 -B tools/documentation/test_docs.py` |
| Read QEMU registers and memory | [Bounded debugger client](verification/qemu_remote.py) | `./kuzelan e1 check` tests the protocol with synthetic responses. [E1](../experiments/e1-pi-boot/README.md) exercises it on the emulated Pi. [M3](../experiments/m3-permissions/README.md) checks strict memory and register decoding with `./kuzelan m3 check` and reads live guests with `./kuzelan m3 all` and `./kuzelan m3 compare` |
| Inspect a local M2.7 proof record | [Evidence reader](verification/review_m27.py) | `./kuzelan m2.7 check` includes the [reader tests](verification/test_review_m27.py) |
| Exercise the remote replay controller offline | [AWS controller](aws/m27_aws.py) | `./kuzelan m2.7 aws test` uses fixtures |

Use the [writing guide](../docs/CONTRIBUTING.md) to compare a change with its base. For an existing proof, follow the [review procedure](../docs/verification/M2.7.md#reproduce) using the matching source checkout.

The [access checks](aws/kuzelan_access.py), [budget rules](aws/verification_budget.py), [bootstrap](aws/m27_bootstrap.sh) and [transfer code](aws/m27_transfer.py) support a separately authorised [AWS run](../docs/verification/aws.md). The [worker](../experiments/m2.7-kernel-proofs/replay/remote_worker.py) belongs to M2.7. Keep credentials, run directories and raw evidence private.
