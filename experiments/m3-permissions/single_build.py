"""Build the single-thread baseline directly from the release SDK."""

from pathlib import Path
import shutil
import struct

from probe import PAGE, require
import guest_image

HERE = Path(__file__).parent
TEXT = 0x400000
IPC = 0xfffffff000


def plan():
    rows = []

    def call(service, op, caps=(), args=()):
        require(len(caps) <= 3 and len(args) <= 6, "large invocation")
        tag = op << 12 | len(caps) << 7 | len(args)
        rows.append(struct.pack("<11Q", service, tag, *caps, *([0] * (3 - len(caps))),
                                *args, *([0] * (6 - len(args)))))

    for i, (rights, attrs) in enumerate(((2, 3), (2, 7), (3, 7))):
        call(19 + i, 46, [3], [TEXT + i * PAGE, rights, attrs])
    call(22, 47)
    call(23, 47)
    # No new TCB, scheduling context, or second CNode.
    for dest, kind, bits, count in ((256, 8, 0, 1), (257, 11, 0, 4), (261, 9, 0, 3),
                                    (264, 4, 6, 1), (265, 3, 0, 1)):
        call(51, 1, [2], [kind, bits, 0, 0, dest, count])
    call(6, 54, [256])
    for slot, va in enumerate((TEXT, TEXT, IPC, IPC), 257):
        call(slot, 44, [256], [va, 3])
    for slot, va in ((22, TEXT), (23, TEXT + PAGE), (261, IPC - 3 * PAGE),
                     (262, IPC - 2 * PAGE), (263, IPC)):
        call(slot, 46, [256], [va, 2 if slot == 22 else 3, 3 if slot == 22 else 7])
    call(264, 21, [2], [1, 6, 265, 64, 2])
    call(18, 33, [14], [1000, 1000, 0, 0, 0])
    call(1, 8, [1, 14, 0], [0, 0])
    # Last SVC in the old image. Successful return fetches from the new text.
    call(1, 5, [264, 256, 263], [58, 0, IPC])
    require(len(rows) == 24, "single-thread plan size")
    return (struct.pack("<Q", len(rows)) + b"".join(rows)).ljust(PAGE, b"\0")


def build(m2, work):
    rust, lib = guest_image.prepare(m2, work)
    # Only a temporary SDK script is changed. _text names the beginning of
    # the page extracted by pages(). Hardware resumes at _text + 0xc0.
    script = (lib / "microkit.ld").read_text()
    for old, new in (("ENTRY(_start)", "ENTRY(_text)"), ("0x200000", "0x400000"),
                     ("*(.text.start)", "KEEP(*(.landing))\n        *(.text.start)")):
        require(script.count(old) == 1, "unsupported linker script")
        script = script.replace(old, new)
    (work / "single.ld").write_text(script)
    shutil.copyfile(HERE / "landing.rs", work / "landing.rs")
    run = m2["run"]
    run(*rust, "--crate-type", "lib", "--emit=obj", "landing.rs", "-o", "landing.o", cwd=work)
    run(*rust, "-C", "link-arg=-Tsingle.ld", "-C", "link-arg=landing.o", "-C", "link-arg=-u_start",
        "-L", f"native={lib}",
        "-l", "static=microkit", "quiet.rs", "-o", "task.elf", cwd=work)
    guest_image.assemble(m2, work, TEXT, plan())
