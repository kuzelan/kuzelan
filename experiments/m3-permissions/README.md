# Inspect the debug and release guests

The [M2 guest](../m2-microkit-boot/README.md) fails its [v1 contract](contract.json). The task and monitor match the embedded configuration, but setup still has writable mappings of their code and data. There is an unlisted binding, cache authority and debug exposure. See the [original results](../../docs/verification/M3.md#inspection-result).

The historical [M3.2a–M3.2e comparison](../../docs/verification/M3-release.md) passes a separate [v2 contract](contract-v2.json). It uses the SDK release kernel and runtime with a small static initialiser, one task and no monitor.

The [restricted v3 baseline](../../docs/verification/M3-review.md) uses a single user thread for both stages. A scheduler delay can leave setup unfinished, but there is no child that can run early.

## Run from the repository root

Use the [M2 prerequisites](../../README.md#boot-the-m2-task). Run `./kuzelan m3 setup` once if M2 is not installed. Run `./kuzelan m1 setup` for the pinned proof tools before `single`, `grant`, `enforce`, `all`, `prove` or `compare`. The observer uses a private socket pair and the [shared QEMU reader](../../tools/verification/qemu_remote.py). Both M3 source manifests include that reader. See the [decoder controls](../../docs/verification/M3-review.md#debugger-integration). No GDB installation, network listener, cloud worker or separate kernel build is needed.

| Command | Expected outcome on the pinned baseline |
| --- | --- |
| `./kuzelan m3 all` | Primary gate. Run 53 tests, require debug rejection, complete the three-boot v3 comparison and check live enforcement |
| `./kuzelan m3 enforce` | Reprove clean v3, then run one debug control, the stock processor control and 22 restricted trials, including the denied → accepted → denied signal |
| `./kuzelan m3 grant` | M3.3. Build, inspect and prove clean v3, detect extra send in the disposable guest, rebuild and reprove clean v3 |
| `./kuzelan m3 single` | Build [v3](contract-v3.json) directly, inspect the transition, verify the linked instructions and replay the proof and controls |
| `./kuzelan m3 check` | Run the primary suite without a guest |
| `./kuzelan m3 probe` | Run the original two-path sample. Notification receive and entry read/execute match. This command leaves the full graph unknown |
| `./kuzelan m3 inspect` | Rebuild, stop at task entry, print the three comparisons and return **2** for contract rejection |
| `./kuzelan m3 release` | Require a clean v2 comparison at entry and after init. Exit **0** on success |
| `./kuzelan m3 prove` | Inspect v2, verify the compiled setup and plan, reject nine proof mutations and repeat the clean proof |
| `./kuzelan m3 compare` | Optional v2 reproduction. Run 17 comparison tests and the full `./kuzelan m3 prove` path |

The [launcher](run.py) fails on unknown inputs, unsupported layouts, incomplete reads or missed stops. An inspection error (exit 1) cannot substitute for a measured rejection. This version never certifies an image. Keep the per-run JSON under ignored `.evidence/m3/` private. Each inspection records the input hashes, tools, debugger command, sample, decoded image, installed inventory and comparisons. JSON object keys for slots and addresses are decimal strings.

## Single-thread handover

Run `./kuzelan m3 single`. The [builder](single_build.py) links only the v3 task. The [shared packager](guest_image.py) assembles it with the release kernel and setup. No v2 image, plan, policy or proof is needed. The [policy](single_policy.py) checks the embedded calls. The [observer](single_observer.py) follows the boot thread across its last call. The [proof driver](single_proof.py) runs the shared setup checker, checks the [landing code](landing.rs) with the [landing checker](landing_machine.py) and verifies the [model](single.rs). Compare the private `single.json` with the [v3 record](../../docs/verification/M3-single.md#reproduce). Keep this experiment separate from v2.

### What the contracts check

Both JSON files are pinned in full. [The task policy](single_policy.py) reads the page layout and scheduling parameters. [The observer](single_observer.py) compares the installed slot rights and badge to the task contract. The behaviour, handover and forbidden lists describe requirements for review. Independent checks use fixed expectations for the calls, object layout, entry state and landing instructions. Editing the prose cannot change those checks. Review the corresponding code and tests whenever the requirements change.

Every clean proof and replay must match its [reviewed generated source](../../docs/verification/M3-review.md#proof-inputs). The [driver](proof_driver.py) checks the model with the embedded calls before invoking Verus. Only expected failures use altered inputs. Keep the negative controls and review any change to a pin alongside the mathematical statements.

## Check processor permissions

[Decision 0016](../../docs/decisions/0016-platform-authority.md) adds the [platform contract](platform-v3.json). After packaging, [cpu_profile.py](cpu_profile.py) checks the stock image and derives the local kernel by clearing six boot immediates’ export bits. The SDK stays unchanged. Inspect the register values alongside the capabilities. The platform checker reads `registers`, `at` and `deny_el0`. Other processor operations remain unassessed by this gate. A missing required sample blocks acceptance. The component graph retains its default denial. Use the [current identities](../../docs/verification/M3-review.md#reproduce) for all new runs. The older digests below identify the historical experiments.

On `./kuzelan m3 enforce` require the [stock control](stock_control.py) to reproduce excess processor authority and all 13 restricted operations to trap. Check the exact syndrome and protected state. Keep the stock and debug results distinct from the restricted guest. The [proof extension](../../docs/verification/M3-review.md) requires the sequence of successful operations and their effects for both v3 and v2.

## Detect one extra permission

Run `./kuzelan m3 grant`. The [control](grant.py) admits only the exact one-bit change to call 21 for measurement. The [observer](single_observer.py) checks the raw capability words against the decoded task CNode and reports rights against the unchanged policy. Expect PASS → REJECT → PASS and exit 0. A missing measurement, unrelated failure or incomplete restoration blocks acceptance. The middle guest receives no proof. The [controls](test_grant.py) challenge both inputs and measured observations.

Compare `single.json`, `extra.json` and `restored.json` against `grant.json` using the [recorded digests and procedure](../../docs/verification/M3-grant.md#reproduce). Keep these files private. [M3.4](../../docs/verification/M3-reproduction.md) reproduced all three boots in a clean export. Run the [missing observation control](../../docs/verification/M3-reproduction.md#missing-observation-control) separately to confirm exit 1 with no new record.

## Exercise permissions

Run `./kuzelan m3 enforce` after both setups. The [runner](enforcement.py) starts with the clean v3 proof. Each [disposable release image](trial_image.py) replaces the quiet task body and data after checking the base image. The [observer](trial_observer.py) repeats the v3 handover inspection through entry before executing the test instructions. The [decision checks](trial_policy.py) require the intended caller, kernel path and physical effects. The [debug guest](debug_trial.py) is separate and bounded by a watchdog.

Expect exit 0 only for the complete [M3.5 results](../../docs/verification/M3-enforcement.md#results) and [controls](test_enforcement.py). The extra right must fail inspection and permit the signal. The debug task must reach the kernel halt path, while the release task must take an unknown syscall fault. A missing stop, changed input or unexpected effect exits 1. Keep `enforcement.json` private. Review the recorded traces alongside the [current input identities](../../docs/verification/M3-review.md#reproduce).

## Follow the release comparison

These commands preserve the v2 experiment. The [v3 baseline](#single-thread-handover) has its own builder and proof.

1. The [builder](release_build.py) replaces the stock user payload with [setup](setup.rs), an invocation plan and [one Rust task](quiet.rs). The host disallows any unreviewed final image.
2. The [policy checker](release_policy.py) reads the actual invocation table separately. The [observer](release_capture.py) traces 31 kernel calls. The [release walker](release_walk.py) records boot authority before detachment, then reads the installed state before and after Rust init.
3. Open the fresh `release.json` under the printed evidence directory. Check `comparison`, the embedded calls and the three inventories under `live`. The historical boot table still exists. Neither user table can reach it. The [controls](test_release.py) require rejection of altered copies, including new setup access and extra task authority.
4. Repeat `./kuzelan m3 release` in a clean source copy. Compare the loader and policy digests with the [record](../../docs/verification/M3-release.md#reproduce). Keep raw observations private.

## Verify initialisation

Run `./kuzelan m3 prove`. The [driver](initialiser_proof.py) reads the pinned code and plan pages from the freshly built image. The [A64 checker](setup_machine.py) covers all returned tags. [Verus](initialiser.rs) checks construction, scheduling, returned errors and retirement. Compare the recorded `initialiser_proof` with the [M3.2f–i record](../../docs/verification/M3-initialiser.md). The [scheduler observer](schedule_observer.py) checks the running setup thread and queues at boot and before calls 29–31. The [scheduling extension](scheduling.rs) derives eligibility in the pinned model. Check `live.scheduler` and `initialiser_proof.scheduling` against the [M3.2j–m record](../../docs/verification/M3-scheduling.md). Preserve the proof input when testing a different guest.

## Follow the original debug comparison

1. Read the [authority graph](../../docs/architecture/capabilities.md#the-m31-contract) and its [M2 binding](policy.py). Keep the contract independent of the build and observation.
2. The [archive decoder](embedded.py) reads the exact loader bytes. The [observer](observer.py) identifies the monitor and task at the same virtual address. The [kernel walker](installed.py) reads physical memory at the task stop with no archive or policy input.
3. The [comparison](reconcile.py) joins objects through original capabilities, verifies the child graphs and accounts for setup separately. In `inspection.json`, follow `comparison.aliases` to see how a read-only task mapping can share a physical page with a writable setup mapping.
4. The [controls](test_policy.py) alter copies of the decoded data, including an extra right in both views. A fresh comparison must recover the original result. The VM is discarded before the task executes. Use `./kuzelan m2 demo` separately to see startup.
