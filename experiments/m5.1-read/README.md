# M5.1 · Local protected-call read

This provisional image has A, B and a service in separate protection domains on one restricted seL4 kernel. The service owns the store frame and maps the kernel-issued protected-call badge's local channel 3 to A and 4 to B. The claimed tenant and key are request bytes, not the caller identity or a grant. The [interface record](../../docs/verification/M5.1-design.md) defines the exact wire format and the [observation](../../docs/verification/M5.1.md) states the limits.

On the pinned Apple Silicon host, after `./kuzelan m2 setup` and a fresh `env -u PYTHONPATH ./kuzelan m4.0 all`, run:

```sh
env -u PYTHONPATH ./kuzelan m5.1 all --m40 .evidence/m40-build/REPLACE_WITH_FRESH_DIRECTORY
```

The command validates the M4.0 source-built kernel control, rebuilds all three role ELFs and the loader, compares generated and installed authority, injects four resume failures, rejects an installed extra notification right and store alias, restores the clean image, and records the exact A0/B0/A2 history from guest memory. The read-history boots use QEMU `-icount shift=0,align=off,sleep=off`; this makes the local trace reproducible but does not establish that debugger stops leave scheduler budgets or virtual time unaffected. The observer records callback ingress, kernel reply ownership and each client's return registers and buffer on both clean and restored images. The client's issue instruction is identified in the ELF but not stopped during this trace. It saves a private record in ignored `.evidence/m51-read/`. The `build` action stops before QEMU observation. The [startup gate](../../docs/verification/M5-startup.md) checks failure cuts separately. Processor enforcement across switches and independent review remain open.
