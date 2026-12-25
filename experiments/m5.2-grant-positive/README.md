# M5.2 Grant-positive image feasibility

The clean M5.1 image has A's protected-call endpoint at slot 75 with Send and
GrantReply, but no Grant. The service leaf CSpace contains endpoint, VSpace
and reply caps at slots 1, 3 and 4, with no invocable CNode cap. A positive
capability-installation trial would need both a Grant-enabled sender and an
addressed empty receiver slot. This experiment checks whether the pinned
Microkit 2.4.0 system description can construct that disposable image.

From a checkout with the pinned SDK archive and matching M4.0/M5.1 records:

```sh
env -u PYTHONPATH python3 -B experiments/m5.2-grant-positive/run.py audit \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD \
  --sdk-archive .tools/m2/sdk.tar.gz
```

The runner checks the clean loader, generated graph, source-built restricted
kernel files and SDK archive against their recorded hashes. It extracts the
pinned builder into private ignored evidence, packages the restricted kernel
as M5.1 does and builds three synthetic XML variants from unchanged role
ELFs. A documented `<cap_tcb>` extra cap must build and appear in the service
root CSpace. A `<cap_cnode>` extra cap and an A-channel `grant` attribute must
each fail with their named builder error. The `audit` action exits zero only
when all three results match; it writes `audit.json` in ignored
`.evidence/m52-grant-positive/`.

`all` runs the same audit and deliberately exits nonzero while there is no
Grant-positive image or live transfer observation. The builder, initialiser,
monitor and kernel remain trusted. This test only bounds the pinned SDF
interface. A reviewed builder or initialiser change would need to provide a
Grant-capable sender and service CNode receive path, followed by generated
and installed policy comparisons, actual offered-cap issue, delivered-cap
inspection, clean restoration and a fresh independent review.

[Verification record](../../docs/verification/M5.2-grant-positive.md) ·
[No-Grant distinct-cap trial](../m5.2-transfer/README.md) ·
[M5 test plan](../../docs/verification/M5-plan.md)
