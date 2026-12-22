"""Build the historical two-thread comparison image (v2)."""

import struct

import guest_image
from guest_image import ROOT
from probe import PAGE, require

ENTRY = 0x200000
IPC = 0xfffffff000


def plan():
    """A page of fixed-width seL4 calls, in execution order. See the release SDK ABI."""
    calls = []

    def call(service, label, caps=(), args=()):
        require(len(caps) <= 3 and len(args) <= 6, "large invocation")
        tag = label << 12 | len(caps) << 7 | len(args)
        calls.append(struct.pack("<11Q", service, tag, *caps, *([0] * (3 - len(caps))),
                                 *args, *([0] * (6 - len(args)))))

    # Initial slots 19..23 hold setup text, plan, stack and the two task pages.
    # Map read-only executable text and execute-never data in the setup VSpace.
    for i, (rights, attrs) in enumerate(((2, 3), (2, 7), (3, 7))):
        call(19 + i, 46, [3], [ROOT + i * PAGE, rights, attrs])
    for slot in (22, 23):
        call(slot, 47)  # Unmap before handoff. Never share a user mapping.

    # Untyped_Retype. One non-device range, largest objects first.
    for dest, kind, bits, count in ((256, 8, 0, 1), (257, 11, 0, 4), (261, 9, 0, 3),
                                    (264, 1, 0, 1), (265, 4, 6, 2), (267, 5, 8, 1),
                                    (268, 3, 0, 1)):
        call(51, 1, [2], [kind, bits, 0, 0, dest, count])
    call(6, 54, [256])  # ASIDPool_Assign
    for slot, address in enumerate((ENTRY, ENTRY, IPC, IPC), 257):
        call(slot, 44, [256], [address, 3])  # PageTable_Map
    for slot, address in ((22, ENTRY), (23, ENTRY + PAGE), (261, IPC - 3 * PAGE),
                          (262, IPC - 2 * PAGE), (263, IPC)):
        call(slot, 46, [256], [address, 2 if slot == 22 else 3, 3 if slot == 22 else 7])
    # CNode_Copy into two distinct 6-bit tables. Slot 1 is the only populated slot.
    call(265, 21, [2], [1, 6, 268, 64, 2])
    call(266, 21, [2], [1, 6, 1, 64, 15])
    call(18, 33, [267], [1000, 1000, 0, 0, 0])  # SchedControl_ConfigureFlags
    call(264, 5, [265, 256, 263], [58, 0, IPC])  # TCB_Configure
    call(264, 8, [1, 267, 0], [0, 0])  # SetSchedParams, no fault handler
    call(264, 3, [], [0, 2, ENTRY, IPC - PAGE])  # WriteRegisters
    call(264, 13)  # Resume, child priority 0, setup 255
    call(1, 11, [0, 266, 3], [58, 0])  # SetSpace, detach boot CNode
    call(1, 12)  # Suspend via the sole capability in setup's new CSpace
    require(len(calls) <= 46, "plan too large")
    return (struct.pack("<Q", len(calls)) + b"".join(calls)).ljust(PAGE, b"\0")


def build(m2, work):
    rust, lib = guest_image.prepare(m2, work)
    run = m2["run"]
    run(*rust, "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
        "-l", "static=microkit", "quiet.rs", "-o", "task.elf", cwd=work)
    guest_image.assemble(m2, work, ENTRY, plan())
