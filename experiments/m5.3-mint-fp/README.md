# M5.3 Mint reachability and SIMD fault sample

This [M5.3](../../docs/milestones/M5.md#acceptance-criteria) experiment checks whether A's installed CSpace can invoke CNode Mint to acquire a stronger or B-badged call cap. It also samples one SIMD instruction from each client. See the [verification note](../../docs/verification/M5.3-mint-fp.md) for results and limits. A, B and the service share one source-pinned seL4 kernel; the initialiser and monitor remain trusted.

After fresh M4.0 and M5.1 records, run from the repository root:

```sh
env -u PYTHONPATH python3 -B experiments/m5.3-mint-fp/run.py check --record FRESH_M51_RECORD
env -u PYTHONPATH python3 -B experiments/m5.3-mint-fp/run.py all --record FRESH_M51_RECORD
```

`check` verifies the M5.1 source and image pins, byte-identical clean/restored loader and the restricted kernel's CNodeMint invocation label. `all` reads installed A and B CSpace roots and leaves, rejects synthetic added CNode and B-badge controls, then boots a fresh VM for each live attempt. A issues a six-word CNodeMint request aimed at empty leaf slot 76, naming its existing call cap at slot 75 as source and asking for all rights and B's badge. The clean CSpace has no invocable CNode cap. The request must stop at the kernel null-capability branch before the Mint decoder; the destination slot and service must remain unchanged. The extra-cap root word names A's VSpace cap at slot 3 so extra-cap lookup can complete. It is not a CNode root, and this trial cannot exercise the Mint rights mask or a successful copy.

A and B each execute an injected `MOVI V0.16B,#0x5a` instruction. The pinned bytes are `40e7024f`. Both first attempts must reach the named kernel VCPU fault path with their original PCs saved and no service-state change. This does not show whether the client later resumes or whether other FP/SIMD operations succeed. Each attempted operation is followed by a new restored boot reproducing A0=11, B0=22 and A2=Missing. A missing boot, kernel stop, saved caller, authority comparison or restored history fails. Private JSON stays under ignored `.evidence/m53-mint-fp/`.

The debugger supplies these direct instructions, so it is a trusted test actor, not client authority. A clean same-right self-copy cannot run because neither client can invoke a CNode cap. A disposable image with a CNode cap would need a new generated and installed authority comparison. The earlier [M3 processor review](../../docs/verification/M3-review.md#unlisted-operations) observed FP/SIMD instructions reaching their next instruction on another restricted image. This M5 fault sample does not establish cross-user FP/SIMD confidentiality or native-hardware behavior.
