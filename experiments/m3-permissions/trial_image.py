"""Disposable M3.5 pages derived from the pinned v3 image."""

from hashlib import sha256
import struct

import grant
import cpu_profile
import guest_abi
import landing_machine
from probe import PAGE, require
import setup_machine
import single_policy

ENTRY = 0x400200
TEXT, DATA, HOLE = 0x400000, 0x401000, 0x402000
STOP = 0x14000000  # B .
MARK = 0xd2800eef  # MOV X15,#0x77. Must never execute on the data page.
VALUE = 0xd2800b4a  # MOV X10,#0x5a
BASE = 0xd2a0080c  # MOV X12,#0x400000
NEXT = 0x9140058c  # ADD X12,X12,#4096
STORE = 0xb900018a  # STR W10,[X12]
LOAD = 0xb940018d  # LDR W13,[X12]
SEND = 0x92800087  # MOVN X7,#4 (seL4_Send)
SVC = 0xd4000001  # SVC #0
PROGRAMS = {
    "private": (VALUE, 0x18ffffeb, BASE, NEXT, STORE, LOAD),  # LDR W11,entry
    "write": (VALUE, BASE, STORE),
    "execute": (BASE, NEXT, 0xd61f0180),  # BR X12
    "unmapped": (BASE, 0x9140098c, LOAD),  # ADD X12,X12,#8192
    "signal": (0xd2800020, SEND, SVC),  # MOV X0,#1
    "empty": (0xd2800040, SEND, SVC),  # MOV X0,#2
    "halt": (0x928001a7, SVC),  # MOVN X7,#13 (debug syscall number)
}
# One direct EL0 access per VM. X12 addresses private data. X10 carries
# the timer test value 0x5a (enable bit clear) on every write attempt.
CPU = {
    "dc_cvau": 0xd50b7b2c, "dc_civac": 0xd50b7e2c, "dc_cvac": 0xd50b7a2c, "ic_ivau": 0xd50b752c,
    "ctr": 0xd53b002a, "cntpct": 0xd53be02b, "cntfrq": 0xd53be00d,
    "cntp_ctl": 0xd53be22e, "cntp_cval": 0xd53be24f, "cntp_tval": 0xd53be20e,
    "write_ctl": 0xd51be22a, "write_cval": 0xd51be24a, "write_tval": 0xd51be20a,
}
CASES = ("private", "write", "execute", "unmapped", "empty", "signal", "extra", "restored", "halt", *CPU)
INITIAL = struct.pack("<II", MARK, STOP).ljust(PAGE, b"\0")
WRITTEN = struct.pack("<I", 0x5a) + INITIAL[4:]


def program(case):
    if case in CPU:
        return BASE, NEXT, VALUE, CPU[case]
    return PROGRAMS["signal" if case in ("extra", "restored") else case]


def digest(data):
    return sha256(data).hexdigest()


def build(clean, case):
    spec = single_policy.decode_image(clean)
    single_policy.check_calls(single_policy.contract(), spec["calls"])
    image = grant.specimen(clean)[0] if case == "extra" else clean
    ops = (*program(case), STOP)
    task = image[-2*PAGE:-2*PAGE + 0x200] + struct.pack(f"<{len(ops)}I", *ops)
    return image[:-2*PAGE] + task.ljust(PAGE, b"\0") + INITIAL


IMAGES = guest_abi.layout.IMAGES


def inspect(image, case, proof):
    require(digest(image) == IMAGES[case], "unreviewed enforcement image")
    setup, plan, stack, text, data = (image[i:i + PAGE] for i in range(len(image)-5*PAGE, len(image), PAGE))
    require(digest(plan) == (grant.EXTRA_PLAN if case == "extra" else grant.CLEAN_PLAN)
            and stack == bytes(PAGE) and data == INITIAL, "trial plan or data")
    machine = setup_machine.prove_single(setup, plan)
    landing = landing_machine.prove(text)
    require(machine == proof["machine"] and landing == proof["landing"], "changed handover coverage")
    ops = (*program(case), STOP)
    require(text[0x200:] == struct.pack(f"<{len(ops)}I", *ops).ljust(PAGE-0x200, b"\0"),
            "unexpected task instructions")
    return dict(cpu={k: int(v, 16) for k, v in cpu_profile.contract()["registers"].items()},
                hashes=list(map(digest, (setup, plan, stack, text, data))),
                calls=guest_abi.decode_calls(plan, expected=24), machine=machine, landing=landing)
