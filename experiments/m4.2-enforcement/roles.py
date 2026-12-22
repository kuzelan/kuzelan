"""Build two runtime suffixes for the unchanged v3 landing and private pages."""

from pathlib import Path
import struct

import guest_image
from probe import PAGE, require
import trial_image as trial

HERE = Path(__file__).resolve().parent
READY, SEND, RECEIVED, RESULT, WAIT = 0x400260, 0x400270, 0x400274, 0x4002a0, 0x400370
TRIALS = 0x400380
STRIDE = 32


def trial_pc(case):
    site = "signal" if case in ("extra", "restored") else case
    return TRIALS + STRIDE * trial.CASES.index(site)


def build(m2, work):
    work = work.resolve()
    require(len(trial.CASES) == 22 and trial.CASES[5:8] == ("signal", "extra", "restored"),
            "unexpected trial selectors")
    result = {}
    for role in ("client", "service"):
        elf = work / f"{role}.elf"
        m2["run"]("rustc", "--edition", "2024", "--target", m2["TARGET"], "--cfg", role,
                  "-D", "warnings", "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{HERE / 'service.ld'}", HERE / "service.rs",
                  "-o", elf, cwd=work)
        code, = guest_image.pages(elf, trial.ENTRY, [5])
        suffix = bytearray(code[:trial.DATA - trial.ENTRY])
        start = TRIALS - trial.ENTRY
        size = STRIDE * len(trial.CASES)
        require(not any(code[len(suffix):]) and suffix[start:start+size] == bytes(size),
                "unexpected runtime extent or trial section")
        require(struct.unpack_from("<I", code, WAIT - trial.ENTRY)[0] == trial.SVC,
                "unexpected terminal receive site")
        for case in trial.CASES:
            offset = trial_pc(case) - trial.ENTRY
            ops = (*trial.program(case), trial.STOP)
            require(len(ops) * 4 <= STRIDE, "oversized trial")
            struct.pack_into(f"<{len(ops)}I", suffix, offset, *ops)
        result[role] = bytes(suffix)
    return result


PINS = {
    "client": "ed1878c0fcffb31d4fb1149bf729204d30371e1474f995efe5000327ea44b66a",
    "service": "ceac4133efee6944163160e8655c350f276e7da3f71395ef3553ef7ab8282a9b",
}


def checked(m2, work):
    first = build(m2, work)
    require({k: trial.digest(v) for k, v in first.items()} == PINS, "unreviewed role code")
    repeat = work / "repeat"
    repeat.mkdir()
    require(build(m2, repeat) == first, "runtime rebuild differs")
    for name, code in first.items():
        print(name, trial.digest(code), flush=True)
        for case in trial.CASES:
            offset = trial_pc(case) - trial.ENTRY
            ops = (*trial.program(case), trial.STOP)
            require(struct.unpack_from(f"<{len(ops)}I", code, offset) == ops, "trial drift")
    return first
