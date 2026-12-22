# M5.2 · Adversarial local calls

This builds 13 disposable three-domain images on the pinned Apple Silicon host. A is a raw `seL4_Call` client with one case per image. The service and B follow [M5.1](../m5.1-read/README.md), except for three trusted service grant configurations. The [case plan](../../docs/verification/M5.2-plan.md) and [local result](../../docs/verification/M5.2.md) define what each image tests.

After `./kuzelan m2 setup` and a fresh `env -u PYTHONPATH ./kuzelan m4.0 all`:

```sh
env -u PYTHONPATH ./kuzelan m5.2 all --m40 .evidence/m40-build/REPLACE_WITH_FRESH_DIRECTORY
```

The command first rebuilds and validates the normal M5.1 image, then pins each variant ELF, generated graph, loader and source-kernel payload. It observes installed authority, the service callback, kernel reply object, service trace and A's returned words. It deliberately corrupts a copied image record and requires the artifact check to reject it. Evidence is written under ignored `.evidence/m52-adversarial/`.

Eleven variants returned Denied. Two raw tag metadata variants returned A0=11 after seL4 normalized their tags to a valid one-word call before service entry. The runner records this as a **failed malformed-metadata gate** and does not claim M5.2 acceptance. A service cannot reject bits that were removed before its callback. Multi-user startup, processor enforcement, transfer analysis and independent review remain open.
