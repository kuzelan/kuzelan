# M4.2 · Enforce the read at the service

Can A learn whether B0 exists by claiming B or appending a grant?
See the [contract](../../docs/milestones/M4.md#acceptance-criteria),
[platform choice](../../docs/decisions/0018-observed-relay.md) and
[verification record](../../docs/verification/M4.2.md).

From the repository root run `./kuzelan m1 setup` once, then
`./kuzelan m4.2 host`. The shorter `./kuzelan m4.2 check` runs Rust tests
only. Inspect `ingress.json` in the printed private evidence directory.
Require exit 0, all contexts and both clean proofs with the three expected
failures between them. A compiler error or unexpected function list fails.

[Ingress](ingress.rs) takes the original length and the first two bytes.
The adapter must preserve the length before bounding the copy. The reply
is one little-endian u64. Zero means malformed length, one Denied, two
Missing and three in the low byte means Value with the u32 in bits 8–39.
Unused high bits must be zero. This checks the service function given its
inputs. The host gate cannot establish the origin of those inputs.

## Rebuild the two runtimes

After M1 and M2 setup, run `./kuzelan m4.2 build` to repeat the CI step.
The runner locates the M3 helpers without a custom `PYTHONPATH`.
It runs the host gate and [builds both roles](roles.py) twice from the same
[entry and service source](service.rs). Require the two pinned 3,584-byte
suffixes and check every trial instruction at its designated site.
These are executable page fragments. Boot and relay evidence is separate.

## Run the three guests

Run `./kuzelan m4.0 all` first, then `./kuzelan m4.2 all`. The latter needs the local QEMU and source-built kernel evidence. It checks every role image against pinned page hashes, runs 22 embedded permission trials per role, and observes the service result and both client buffers over three fresh three-VM scenarios. Keep the printed `ingress.json` in private `.evidence/`. The debugger sockets are trusted test transport.
