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


IMAGES = {
    "private": "b0f465a94b063846f4a89920dd4c6a2cbbebf1f43d3a76bc66276a86dff6bd30",
    "write": "c6e1bfe738820b26e6484ed8e61d02eb0f409b09588b7ffb6e6082294262897c",
    "execute": "a3cd0000778f70d06232422cbcb3ce9bb6cf12e79e7608b8174384500bf51f95",
    "unmapped": "73b145a2bdcb166fbc80fb5f28abdc9d761c573f4cf8ca16bf29ca9023862c2b",
    "empty": "41de97762a17eb0af4a906d8d243d3cedb54a39be4e61838de20c730fa0a5954",
    "signal": "9267cdddbd3b264e6040f5b955824a8a411fc39d67290d7fc69c551498846e7f",
    "extra": "7fc83107ccdfaaf32caed398ec2b35fd518926f3560f01492e4df371487dc533",
    "halt": "5789689e8479884abb0548887d40b5a33cf0bf42a863f3ec49afa514f3ae1188",
    "dc_cvau": "e3970398eed24221f32628cb819ca942fae99807da8979a3ade8efe703bb2ac5",
    "dc_civac": "4181e990eb66e262c7ce86041d35260208ad7cbe392aa8088755be4922da23f2",
    "dc_cvac": "c554cc99ce3a45a5351f0a8c2bbab5423a850bd115aa7d6daef5fd6aee054e70",
    "ic_ivau": "6cb4bb04ee5f07c08b8abd2710f4e65bef32ea9f8c4371a2884c015936faaf62",
    "ctr": "9b18c4682c769af838f65b10c741e634f90b0729df79ea2f3203dfa51490d98d",
    "cntpct": "9fd29f2f2958cde414521dbcdc6d77cc60d49e1f210cb9397451a6a493ff9bb8",
    "cntfrq": "e0fad1eb6f7297414969611149afa4616392dccb367cff35bdd05250d9f4b8d0",
    "cntp_ctl": "30f4957901f7272086c84086dee504a973f285948d65b2b7e6a575d16ec97459",
    "cntp_cval": "9d65fa5bf432964422d2d733d9448dad078732a71ef637ba2768041ede9ce701",
    "cntp_tval": "2d26bd3ee1eeed151ce5e498df576d3c4d7493ffe2d4407fbdd8ab61e3a1a046",
    "write_ctl": "084a5528a7effc8c0d555816d06641014951ffe956f41bfb7b100fcaea3c8bd1",
    "write_cval": "9a282949eb4ea0b6e8ce9289d89fdd3cdfdd21ea484ba4cbe1bf8e7dfcca54b9",
    "write_tval": "446c69812a17bc86d8123bada38b040d539b85a59f44e43c6b442f362210ecea",
}
IMAGES["restored"] = IMAGES["signal"]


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
