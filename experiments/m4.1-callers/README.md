# M4.1 · Two callers and one service

Can replies arrive in reverse order while each client receives only the result of its own pending invocation? [M4.1](../../docs/milestones/M4.md#acceptance-criteria) models the three VMs as two endpoint states and a service. A trusted relay preserves each envelope. Everything runs on the host, independently of the kernel experiment.

## Run from the root

Use the [M1 prerequisites](../../README.md#run-locally). Run setup once on a new machine.

```sh
./kuzelan m1 setup
./kuzelan m4.1 check
./kuzelan m4.1 all
```

`check` runs the Rust tests and compares both full traces with the [expected records](run.py). `all` adds the Verus proof, four deliberately broken proofs and a clean replay. Any unexpected result must stop the command. The two valid completion orders print A0 → 11, B0 → 22, A2 → Missing and then the reverse. A reply to a retired invocation must produce no delivery. An authorised read of an empty slot **does** deliver a reply with the value `Missing`.

The [model](model.rs) includes the [M1 read](../m1-verified-read/src/core.rs) directly. The [driver](trace.rs) supplies the fixed store and three independent, single-key grants. Clients can choose only the two request bytes. Their trusted endpoints assign the return routes, so even an assertion of tenant B from port 7 leaves A as the authenticated caller.

Each run writes a fresh private `.evidence/m4.1/*/callers.json`. Check the action, source hashes, test results, 36 trace entries and, for `all`, the proof record. Each line starts with stage, port, generation and request number. Requests append the claimed tenant and key. Service entry adds the grant tenant and key. Replies carry the outcome and receipt also names the receiver before that outcome, with A = 0 and B = 1.

The [verification record](../../docs/verification/M4.1.md) gives the proof bounds, fault controls and assumptions. No guest image, IPC, transport or working relay is part of this experiment.
