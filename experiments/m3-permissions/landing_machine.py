"""Verify the new VSpace's exact straight-line A64 return path.

Assume immutable little-endian instructions, EL0 return at ENTRY with arbitrary
registers, untrapped TPIDR_EL0 and NZCV writes, and ordinary steps or transparent
interruptions. The kernel's success tag and root installation are separate
obligations. No statement here about FP, TPIDRRO_EL0 or the following runtime.
"""

import struct

from probe import PAGE, require
from setup_machine import displacement

TEXT = 0x400000
ENTRY = TEXT + 0xc0
TARGET = TEXT + 0x200


def prove(page: bytes) -> dict:
    require(type(page) is bytes and len(page) == PAGE, "landing text page")
    require(not any(page[:ENTRY - TEXT]), "landing prefix")
    pc = ENTRY

    def fetch():
        nonlocal pc
        require(pc < TARGET, "landing extent")
        op, = struct.unpack_from("<I", page, pc - TEXT)
        pc += 4
        return op

    # CBNZ X1 splits the full 64-bit tag space. The only branch on symbolic
    # state is resolved here. Every nonzero tag must target the closed pair.
    guard = fetch()
    require(guard & 0xff00001f == 0xb5000001, "landing reply guard")
    stop = ENTRY + displacement((guard >> 5) & 0x7ffff, 19)

    # Zero tag. MOVZ replaces all bits of x9, MOVK replaces a single lane.
    # Each instruction fixes the destination, width and shift independently.
    x = [None] * 31
    for shift, opcode in ((0, 0xd2800009), (16, 0xf2a00009), (32, 0xf2c00009)):
        word = fetch()
        require(word & 0xffe0001f == opcode, "landing stack constructor")
        lane = (word >> 5) & 0xffff
        x[9] = lane if shift == 0 else (x[9] & ~(0xffff << shift)) | (lane << shift)
    require(fetch() == 0x9100013f and x[9] == 0xffffffe000, "landing stack")  # ADD SP,X9,#0
    sp = x[9]
    require(fetch() == 0xd51bd05f, "landing TPIDR_EL0")  # MSR TPIDR_EL0,XZR
    require(fetch() == 0xd51b421f, "landing NZCV")       # MSR NZCV,XZR
    for i in range(31):
        require(fetch() == (0xaa1f03e0 | i), "landing register clear")  # ORR Xi,XZR,XZR
        x[i] = 0

    branch = pc
    op = fetch()
    require(op >> 26 == 0b000101 and branch + displacement(op & 0x3ffffff, 26) == TARGET,
            "landing runtime branch")
    steps = (pc - ENTRY) // 4

    # ISB SY followed by B PC-4. Neither instruction can escape or write data.
    require(pc == stop and fetch() == 0xd5033fdf and fetch() == 0x17ffffff, "landing error stop")
    require(not any(page[pc - TEXT:TARGET - TEXT]), "landing suffix")
    return dict(entry=ENTRY, target=TARGET, sp=sp, cleared_gprs=x.count(0), tpidr_el0=0,
                nzcv=0, success_steps=steps, error_stop=stop)
