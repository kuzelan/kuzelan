---
title: Choosing a Rust boot path
type: research
status: complete
tags:
  - research
  - sel4
  - rust
  - boot
milestones:
  - M2
  - M3
---

# Choosing a Rust boot path

The question for [M2](../milestones/M2.md) was how to obtain a task-specific signal from Apple Silicon while retaining a path to inspect permissions. We assessed the alternatives by source and documentation. Only the selected path was built and run.

| Option | What it supplies | What Kuzelan would need to own |
| --- | --- | --- |
| [Rust bindings](https://docs.sel4.systems/projects/rust/) with a standalone root task | Rust API, initial-task runtime and examples | Integrate a matching kernel and loader, choose console output and manage or delegate initial authority and later client setup |
| [Microkit SDK](https://github.com/seL4/microkit/releases/tag/2.4.0) with the [upstream Rust example](https://github.com/seL4/microkit/tree/2.4.0/example/rust) | Board images, system builder, domain runtime, Rust handler abstraction | Pin the Rust bindings and custom target. The example uses unstable Cargo build-std options and a specific Git revision. |
| Microkit with a bare-metal Rust task using the supplied ABI | Same board images and declarative layout, debug console and a report of intended objects | Keep a small C interface accurate. Stable rustc and its bundled linker suffice. No new Cargo dependencies. |

The [decision](../decisions/0002-microkit-boot.md) selects the third option. The report identifies a task scheduling context, memory space, fault endpoint and monitor. It does not demonstrate that instantiated rights match policy. That is an [M3 question](../milestones/M3.md).

## Dependency review

We relied on the [release manifest](https://github.com/seL4/microkit-manifest/blob/2.4.0/main.xml), [kernel licensing notes](https://github.com/seL4/seL4/blob/17.0.0/LICENSE.md) and [Microkit notices](https://github.com/seL4/microkit/blob/2.4.0/LICENSE.md). Kernel code is generally GPLv2. The linked Microkit runtime, header and linker script carry BSD-2-Clause notices. The SDK includes separate terms for other components and documentation. QEMU remains an external host tool. No SDK source, kernel, emulator or generated image is redistributed here. Review the precise licence inventory and distribution obligations before shipping anything. See the later [Kuzelan licensing decision](../decisions/0008-licensing.md) and [external input inventory](../../THIRD_PARTY.md).
