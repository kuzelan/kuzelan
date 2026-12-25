# M5.4 surplus notification right

This experiment reopens the pinned [M5.1 read image](../../docs/verification/M5.1.md). Its disposable `notify` image gives A an extra CSpace slot 11: a send-only, badge-8 capability to the service notification. The `clean` and `restored` images come from the same M5.1 build. No role ELF, kernel, M1 read source or other generated authority is changed.

From the repository root, first obtain a fresh M4.0 record and run `./kuzelan m5.1 all --m40 FRESH_M40_RECORD`. Then run:

```sh
env -u PYTHONPATH python3 -B -m unittest discover -s experiments/m5.4-surplus -v
env -u PYTHONPATH python3 -B experiments/m5.4-surplus/run.py check --record FRESH_M51_RECORD
env -u PYTHONPATH python3 -B experiments/m5.4-surplus/run.py all --record FRESH_M51_RECORD --output .evidence/m54-surplus/UNIQUE_RUN/observe.json
```

`check` verifies every M5.1 source and image hash, the exact XML change, a single generated graph difference and the named strict comparator rejection. It does not boot the image. `all` also boots clean, surplus and restored images in separate QEMU processes. The strict installed comparator must reject the surplus image by name. An exact-delta installed decoder then checks that A alone has slot 11 targeting the service notification, and reuses the unchanged M5.1 observer to see all three reads on that same surplus image. It compares kernel badges and reply binding, client registers and buffers, service trace and store bytes against fresh clean and restored histories. It fails if a sample, boot, pin or named rejection is missing. The output is private and ignored; choose a new path for each run.

The live decoder and debugger remain trusted. The trial covers this one notification-send surplus and one observed history. It does not test an A-held B-badged call cap, notification send effects or arbitrary interleavings. The [verification record](../../docs/verification/M5.4.md) gives exact results and limits.
