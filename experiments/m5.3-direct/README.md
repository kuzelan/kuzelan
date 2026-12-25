# M5.3 direct authority controls

This experiment extends the pinned [M5.3 authority gate](../m5.3-enforcement/README.md) on the same one-core A, B and service image. It tests the M5.3 prohibition on direct store access and selected operations that bypass the read service. The clean installed authority, kernel and role image hashes must match the existing M5.1 record before any trial. Each trial uses a fresh disposable QEMU boot; the debugger injects one EL0 instruction after a valid read reply. That debugger is a trusted test actor, not client authority.

From the repository root, after a fresh M4.0 and M5.1 build:

```sh
env -u PYTHONPATH python3 -B experiments/m5.3-direct/run.py check --record FRESH_M51_RECORD
env -u PYTHONPATH python3 -B experiments/m5.3-direct/run.py all --record FRESH_M51_RECORD
```

`check` validates the exact M5.1 source, image and clean-restoration pins without claiming a live denial. `all` checks B's store read and write VM faults, A and B notification-send invalid-capability errors, 13 A cache/physical-timer traps and A's unknown-syscall fault for DebugHalt. It reads CPACR_EL1 and CPTR_EL2 by name at the pinned A0/B0/A2 switches, including other observed role stops. Every denied operation is followed by a new restored boot that must reproduce A0=11, B0=22 and A2=Missing. A boot failure, missing kernel breakpoint, mismatched saved caller or changed service store fails the run. The private JSON result is written under ignored `.evidence/m53-direct/` and includes source, loader, kernel, command, fault and restoration identities.

This is tested enforcement for one source-pinned QEMU image and selected instructions. It does not prove arbitrary operations, cap minting or transfer, FP/SIMD cross-user secrecy, absence of side channels, native hardware behavior or the composed M5.3 claim. The initialiser, monitor and debugger remain trusted. See the [verification record](../../docs/verification/M5.3-direct.md) and [threat model](../../docs/security/THREAT-MODEL.md).
