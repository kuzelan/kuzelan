---
title: Run the M2.7 proofs on AWS
type: guide
status: active
tags: [formal-verification, operations, security, testing]
milestones: [M2.7]
---

# Run the M2.7 proofs on AWS

[Decision 0009](../decisions/0009-remote-replay.md) · [Local replay and proof scope](M2.7.md) · [Acceptance](../milestones/M2.7.md#tooling-follow-up) · [Threat model](../security/THREAT-MODEL.md)

Use this optional route to rent a Linux machine for the Isabelle replay. To check the controller without an account, run `./kuzelan m2.7 aws test`. To run entirely on your own machine, follow the [local procedure](M2.7.md#reproduce).

## Prepare once

Use a trusted, private checkout and an isolated personal AWS Organizations member account. Keep the management account and unrelated profiles out of this procedure. The controller requires the member's privileged `OrganizationAccountAccessRole` for provisioning, inspection and recovery. Review the [stack and permissions](../../tools/aws/m27_aws.py), [bootstrap](../../tools/aws/m27_bootstrap.sh) and all uploaded code before using this role. Never give its credentials to a worker. If this trust model is unsuitable, use the local route.

Use macOS or Linux, Python 3.10 or later, [libzstd 1.x for the evidence reader](../../experiments/m2.7-kernel-proofs/README.md#check-the-tools), curl, AWS CLI v2 with [browser sign-in](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html) and 24 GiB free. The controller targets London (`eu-west-2`) and requires a Standard On-Demand quota of at least 16 vCPUs. Keep the machine awake and connected.

1. Create a private directory with `mkdir -m 700 -p ~/.aws/kuzelan`. Inside it create `settings.json` with mode 0600. Replace both example strings in the template below, retaining leading zeros in the member ID.
2. Run `./kuzelan m2.7 aws login`. Confirm the member account and role in your own browser with MFA. The [access checks](../../tools/aws/kuzelan_access.py) verify the caller with STS. They isolate the CLI configuration and login cache and reject static credentials.
3. With authorisation, run `./kuzelan m2.7 aws budget` to create an account-wide monthly USD 20 notification budget if absent. A new budget initialises the private [ledger](../../tools/aws/verification_budget.py). The recurring budget and ledger survive worker deletion. Use `./kuzelan m2.7 aws check` to inspect the session, budget, actual-cost notifications at USD 5, 10, 15 and 20, subscriber, remaining allowance and quota.

```json
{"account": "000000000000", "alerts": "operator@example.invalid"}
```

The default experiment allowance is USD 20. An operator who has explicitly approved USD 30 may set the optional string field `"limit_usd": "30"`. This requires an additional actual-cost alert at USD 30. The account budget and ledger must agree with the setting. Changing the setting alone cannot raise an existing limit. The controller never increases an existing budget or resets past spending.

For an explicitly authorised increase from USD 30 to USD 45, retain the original monthly monitor and all five alerts. An [in-place update](https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_UpdateBudget.html) can temporarily reset reported spending. Add a separate notification-only monitor named after the original with `-45` appended. Require the same coverage and recipient with one absolute actual-cost alert at USD 45. Under the ledger lock, require all prior attempts closed, preserve the entire run history and set both the ledger limit and the private `limit_usd` setting to the string `"45"`. Run `./kuzelan m2.7 aws check` with the existing workspace. The controller requires both monitors and subtracts the higher reported spend alongside the ledger estimates. The USD 16.25 reservation is unchanged. This configuration needs the updated controller.

An existing isolated workspace may be selected with `--workspace NAME` on every account command. This selects `~/.aws/NAME`, the `NAME-bootstrap` profile and the capitalised name followed by `-Monthly` for the budget. Use only one workspace and ledger per experiment. Once a shared ledger records a Kuzelan run, use this controller for subsequent launches. Earlier software may reject the new run names. Never reset the ledger or change workspaces to clear charges. Reconcile missing records and outstanding resources first.

## Launch once

Run the offline tests, check the account, then issue the final command only when willing to incur charges.

```sh
./kuzelan m2.7 check
./kuzelan m2.7 aws test
./kuzelan m2.7 aws check
./kuzelan m2.7 aws --region eu-west-2 --max-cost-usd 16.25
```

The last command authorises one expiry test and one full attempt. The controller checks that the entire request fits before starting, then reserves USD 0.25 and USD 16 respectively under a file lock. A larger argument cannot increase these reservations or the experiment allowance. Prior estimates and current monthly spending both reduce the allowance, including possible overlap. An outstanding reservation blocks new work.

**Estimates cannot cap the provider bill.** [Budget data can lag](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html). Review the [London rates](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/current/eu-west-2/index.csv), [IPv4](https://aws.amazon.com/vpc/pricing/) and [transfer charges](https://aws.amazon.com/s3/pricing/) before launch. The controller checks EC2 and gp3 rates, allows USD 0.005/hour for IPv4, USD 0.01 for requests and storage, USD 0.10/GB for up to two result downloads under 4 GiB each, and adds 25%. It budgets 20 minutes for expiry and 12 hours for the full worker including teardown. Compare the estimate with actual billing afterwards.

## What runs

- A disposable t3.micro must time out waiting for a [CloudFormation creation signal](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-creationpolicy.html). Require the two-minute expiry event, deletion events and empty inventory before starting the full worker. Boot failure or manual deletion cannot substitute.
- The controller starts one m7i.4xlarge with an encrypted 80 GiB gp3 disk, IMDSv2, no key pair and no inbound rules. The full worker has a nine-hour signal deadline and a ten-hour [stack creation timeout](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html) with deletion on failure. The service timeout is 7 h 45 min. The worker schedules power-off at 8 h 30 min and shuts down on exit. These safeguards remain active after a controller disconnect. Provider cleanup can take longer.
- The [controller](../../tools/aws/m27_aws.py) uploads a fixed list of 13 source files, including the [launcher and runner](M2.7.md#command-migration). The [transport](../../tools/aws/m27_transfer.py) checks the bucket owner, region, run tag, encryption, public access block and one-day object expiry. A temporary controller role can upload inputs and read progress and results. The worker role can read only the input and write only status and result. Before launch, the proof directory inventory must match the input list. Remove unrelated files from the source copy. No old proof records, account files or reusable heaps enter the bundle.
- The [worker](../../experiments/m2.7-kernel-proofs/replay/remote_worker.py) builds the pinned inputs, runs the controls and replays the same 14 sessions including KuzelanAudit with 12 proof threads. The host image and installed packages are trusted, mutable inputs. The kernel generator uses a network-disabled container. The controller reports progress and retrieves logs, generated sources, databases and resource samples. The remote host or operator could fabricate results.

## Review and recovery

Retain the exact source tree with each private record. The bundle digest includes filenames, and the reader checks the original generator mount and audit paths. For the two [archived results](M2.7.md#command-migration), use the original command and a copy of the checkout that produced each bundle. The commands below apply to new runs. Do not edit a manifest or relabel an archive to fit a later checkout.

For a read-only local view, run `tail -n 1 -f .evidence/m27-aws/RUN/progress.jsonl` once progress arrives. Ctrl+C stops that view. Each update includes worker time, resource use, the current session and a list of finished sessions. The list includes preparation sessions. Check the timestamp before relying on it. Loss of login can pause updates while the worker continues.

In the [six-fact replay](M2.7.md#current-worker-attempt), monitoring stopped after six required sessions. The proof completed while access was unavailable. After login the original controller retrieved the archive and verified cleanup. The [earlier replay](M2.7.md#earlier-aws-replay) required a separate recovery step. Renew the member login before the transfer role expires where possible. If monitoring fails, inspect the existing attempt before deciding whether more compute is needed.

Keep the printed run ID and the ignored `.evidence/m27-aws/RUN/` directory private. Replace `RUN` below with that ID. Never run two controllers for a single attempt. The evidence contains account identifiers. Keep the exact source tree used for the run.

| Command | Purpose |
| --- | --- |
| `./kuzelan m2.7 aws status RUN` | Inspect progress. If access expires, renew with `./kuzelan m2.7 aws login` in another terminal. The worker can continue while offline. |
| `./kuzelan m2.7 aws resume RUN` | After the original controller exits and input upload is confirmed, resume retrieval, cleanup and validation. If the initial role lookup fails, restore access and retry. The reservation remains open. |
| `./kuzelan m2.7 aws destroy RUN` | Recover an abandoned launch or finish cleanup. Verify stack, instance, disk, interfaces, network, temporary IAM resources and bucket removal. Keep unresolved reservations open. |
| `./kuzelan m2.7 aws review RUN` | Recheck the record offline with the original checkout. Recheck each expiry or interruption run separately. |
| `./kuzelan m2.7 aws canary --max-cost-usd 0.25` | Paid expiry test alone. |
| `./kuzelan m2.7 aws interrupt-test --max-cost-usd 0.25` | Separate paid cancellation exercise after a passing expiry test. Expect exit 130 and independently review deletion. |
| `./kuzelan m2.7 aws run --max-cost-usd 16` | Separate paid full attempt after the latest expiry test passed within 24 hours on the same image. Repeat the expiry test after any safeguard change. |

If the controller reached its 8 h 24 min deadline, renew access and inspect `status RUN` before recovery. The original deadline also applies to `resume`. After the worker has stopped, use `destroy RUN` to recover a completed result and verify removal, then `review RUN` to check the local archive. A successful cleanup can still leave a missing proof record. Inspect an incomplete status or ambiguous upload before deleting storage.

For an ambiguous launch, retry cleanup after the stack deadline plus ten minutes. After two failed downloads, keep the reservation and recoverable object until reconciliation. If the object expires, confirm absence and record lost evidence. A missing result, interrupted attempt, pending cleanup or failed review cannot pass.

After a full automated pass, `reviewed.json` lists the session names, source bundle and record hashes, runtime, CPU, peak memory, estimated cost and cleanup status. Keep this report private.

A second reviewer should check the submitted bundle, stack events, resource inventory, transfer receipt, resource samples and the [proof record](M2.7.md#which-claims-the-sessions-address). For new runs inspect the [five controls](M2-followup.md#proof-records) (0/1/1/1/0), database sources, all sessions, conditional theory selection, six propositions and their oracle dependencies. Use the original evidence reader for the archived five-fact run with 0/1/0 controls. The local reader checks the original worker paths, source hashes, profile, run ID, release and runtime. Progress, exit codes and an internally consistent archive alone cannot establish the research result.
