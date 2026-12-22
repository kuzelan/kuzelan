# M4.4 · Bounded trusted host route gate

Can a trusted host retire a cancelled or stale route before a reply reaches a client? This first [M4.4](../../docs/milestones/M4.md#acceptance-criteria) increment implements an **offline protocol state machine** in [protocol.py](protocol.py). It follows [Decision 0019](../../docs/decisions/0019-trusted-route-gate.md) and the [threat model](../../docs/security/THREAT-MODEL.md#placement-and-reassignment). It does not connect to QEMU, the debugger or the [pinned M4.2 guests](../m4.2-enforcement/README.md).

From the repository root, run:

```sh
python3 -B experiments/m4.4-faults/test_protocol.py -v
```

The direct suite has 10 deterministic tests. It checks dispatch before reply, exact unsigned `u64` reply values, reverse delivery and duplicate rejection, both cancellation orders, lost requests and deferred replies, queue capacity and tick expiry, B-only restart with an old reply and reused ID, refusal to wrap generation 255, observed process/socket collisions and wrong-recipient refusal. The tests use synthetic identities and values. They do not observe guest memory, actual service calls, grants or physical delivery. There is no `./kuzelan m4.4` action or live M4.4 command registered yet.

## Contract for a live host adapter

Only a trusted observer may call `observe` to bind A to port 7, B to port 9 and the service to their distinct process and socket identities. The route key is `(port, generation, id)`, with IDs 0 and 1 per client. `issue` must accept the observed sender and reserve that route **before writing the service inbox**. After the inbox write and independent readback, `dispatch` records the service observation. Only then may the host accept a service `offer_reply`. `deliver` checks the current owner and consumes the route; the adapter may write only the accepted event's `value` to that event's observed client identity, **after** `deliver` authorizes the write. A rejected event supplies no value or write permission. The API itself performs no guest write and cannot enforce adapter call order or honest debugger observations. The live adapter and independent oracle must check those obligations at both guest write boundaries.

The state has two slots per client, at most four pending routes and at most three deferred replies. A fourth deferred reply is refused and its route retired. Completed, cancelled, dropped and expired routes cannot be reopened in that generation. `advance` supplies deterministic logical host ticks; a pending route expires at its issue tick plus **three** ticks. The adapter must advance ticks under loss or guest stalls. This is separate from the debugger's existing **12 second wall-clock deadline** in [qemu_remote.py](../../tools/verification/qemu_remote.py). Neither deadline supplies a deployment liveness guarantee.

`restart_b` retires B's routes, removes B's observation and advances B's generation while retaining the host gate and A state. It refuses a restart at generation 255. A fresh `HostGate` begins at generation 0, so host restart without persisted generation must fail closed. A new run requires a disjoint run identity and destruction of old sockets and queues before any guest write. That disjointness is a live integration assumption, not a property checked by these tests.

The pinned client stops at SEND until its reply. A live experiment can overlap A0 and B0, then issue A2 after A0 completes. Four-route and three-reply limits are offline protocol cases. Request reordering at service call positions 10 and 11, which have the same service-owned A0 grant, and reversed live replies remain to be integrated and observed. Keep the [M4.2 image and grant pins](../m4.2-enforcement/README.md) unchanged. The [verification matrix](../../docs/verification/placement.md) keeps VM evidence open.
