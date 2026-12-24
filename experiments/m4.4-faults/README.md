# M4.4 · Bounded trusted host route gate

Can a trusted host retire a cancelled or stale route before a reply reaches a client? [M4.4](../../docs/milestones/M4.md#acceptance-criteria) combines the bounded [protocol](protocol.py) with a [live trusted debugger relay](live.py) and [independent boundary oracle](oracle.py). It follows [Decision 0019](../../docs/decisions/0019-trusted-route-gate.md) and the [threat model](../../docs/security/THREAT-MODEL.md#placement-and-reassignment). See the [verification record](../../docs/verification/M4.4.md) for the exact local run and limits.

From the repository root, run:

```sh
python3 -B experiments/m4.4-faults/test_protocol.py -v
```

The direct protocol suite checks dispatch before reply, exact unsigned `u64` reply values, reverse delivery and duplicate rejection, both cancellation orders, loss, capacity, tick expiry, B-only restart, generation exhaustion, identity collisions and wrong-recipient refusal. `./kuzelan m4.4 check` runs it with the independent oracle tests, **19 offline tests** in the post-review local run at `336b316`. These tests use synthetic identities and values; they do not observe guest memory or service calls.

After [M4.0 setup](../m4.0-platform/README.md#repeat-the-single-task-probe), run from the repository root:

```sh
./kuzelan m1 setup
./kuzelan m2 setup
./kuzelan m4.0 all
./kuzelan m4.4 check
./kuzelan m4.4 all
```

`all` checks the offline suites, M4.2 service proof and input table, the source-built role images and seven live scenarios plus a fresh restoration. Require exit 0 and inspect the printed private `.evidence/m4.4/*/faults.json`. Check its source hashes and M4.0 manifest against the fresh probe. A candidate or partial record is not acceptance. The [upstream run](../../docs/verification/M4.4.md#upstream-rerun) and [M4.5 independent repeat](../../docs/verification/M4.5.md#independent-upstream-repeat) at `29dacc7` each passed 88 role trials, seven scenarios and three clean restoration calls. The oracle rejected all 23 altered records in each run.

The [local run](../../docs/verification/M4.4.md#local-observations) and [independent repeat](../../docs/verification/M4.5.md#post-review-independent-repeat-at-336b316) at `336b316` passed the same checks on the patched kernel. The older `321516e` local and `b731934` independent records used the earlier oracle.

## Contract for a live host adapter

Only a trusted observer may call `observe` to bind A to port 7, B to port 9 and the service to their distinct process and socket identities. The route key is `(port, generation, id)`, with IDs 0 and 1 per client. `issue` reserves the observed sender's route, then `dispatch` authorizes that route **before writing the service inbox**. The adapter independently checks the source and service bindings immediately before dispatch, and reads back the inbox write before advancing the service. Only then may the host accept a service `offer_reply`. `deliver` checks the current owner and consumes the route; the adapter may write only the accepted event's `value` to that event's observed client identity, **after** `deliver` authorizes the write. A rejected event supplies no value or write permission. The API itself performs no guest write and cannot enforce adapter call order or honest debugger observations. The live adapter and independent oracle check those obligations at both guest write boundaries.

The state has two slots per client, at most four pending routes and at most three deferred replies. A fourth deferred reply is refused and its route retired. Completed, cancelled, dropped and expired routes cannot be reopened in that generation. `advance` supplies deterministic logical host ticks; a pending route expires at its issue tick plus **three** ticks. The adapter must advance ticks under loss or guest stalls. This is separate from the debugger's existing **12 second wall-clock deadline** in [qemu_remote.py](../../tools/verification/qemu_remote.py). Neither deadline supplies a deployment liveness guarantee.

`restart_b` retires B's routes, removes B's observation and advances B's generation while retaining the host gate and A state. It refuses a restart at generation 255. A fresh `HostGate` begins at generation 0, so host restart without persisted generation must fail closed. A new run requires a disjoint run identity and destruction of old sockets and queues before any guest write. That disjointness remains a host integration assumption.

The pinned client stops at SEND until its reply. The live record overlaps A0 and B0, then issues A2 after A0 completes. Four-route, three-reply and generation-255 bounds remain offline protocol cases. The live request reorder exchanges A0 and B0 at service call positions 10 and 11, which have the same service-owned A0 grant, and also reverses replies. The [M4.2 image and grant pins](../m4.2-enforcement/README.md) are unchanged. The [verification matrix](../../docs/verification/placement.md) separates the observed host path from unproved guest and kernel guarantees.

For the service fault, B0 reaches the service and its reply is held. A remains ready. The host kills only the service, retires B0, boots and inspects a fresh service process, and rebinds it in the same gate. Offers of B0's old result from the old and new service identities are rejected without either client buffer changing. A then sends fresh A0 and receives Value(11) while both original client processes remain live. The recovered service starts its own grant counter at zero. This arrangement is necessary because a pinned client stopped at SEND cannot issue another request after its outstanding route is retired.
