"""M3.5 decision checks for the pinned release ELF and synthetic EL0 attempts."""

from probe import PPTR_BASE, require
from release_walk import IDLE_PTR
import trial_image as image

TCB, CNODE, NOTIFICATION = 0xbfc07400, 0x60259000, 0x60259800
USER = PPTR_BASE + TCB
IDLE = 0xffc00111a0
FATAL = ("write", "execute", "unmapped", "halt", *image.CPU)
KERNEL = {
    "syndrome": (0xffc001085c, 0xd53cd053),  # X25 holds ESR_EL2, FaultIP now saved
    "vcpu": (0xffc001c6e0, 0xf0000022),  # handleVCPUFault
    "decode": (0xffc001f130, 0xa9be7bfd),  # decodeInvocation
    "rights": (0xffc001f1dc, 0xb6cffe04),  # TBZ X4,#57,invalid
    "invalid": (0xffc001f19c, 0x90000020),
    "signal": (0xffc001b400, 0xa9be7bfd),  # sendSignal
    "result": (0xffc001f46c, 0xf100101f),  # return to handleInvocation
    "abort": (0xffc0011dc4, 0xb4000301),  # handleVMFault
    "instruction": (0xffc0011dd8, 0xd0000080),
    "data": (0xffc0011e2c, 0xd0000080),
    "unknown": (0xffc001c420, 0xf0000022),  # handleUnknownSyscall
    "fault": (0xffc001bf68, 0x9275d001),  # handleFault
}


def request(case):
    ops = image.program(case)
    i = 4 if case == "private" else len(ops) - 1
    return image.ENTRY + i * 4, ops[i]


def route(case):
    if case == "private":
        return ()
    if case == "halt":
        return ("unknown", "fault")
    if case in image.CPU:
        return ("syndrome", "vcpu", "fault")
    if case in FATAL:
        return ("abort", "instruction" if case == "execute" else "data", "fault")
    if case == "empty":
        return ("decode", "invalid", "result")
    return ("decode", "rights", "signal" if case == "extra" else "invalid", "result")


def authority(case, match):
    require((match["holder"], match["tcb"], match["cnode"], match["slot"],
             match["object"], match["notification"], match["badge"]) ==
            ("task", TCB, CNODE, 1, "notification", NOTIFICATION, 0), "wrong trial holder")
    extra = ["send"] if case == "extra" else []
    require(match["expected"] == ["receive"] and match["installed"] == ["receive"] + extra
            and match["added"] == extra and not match["removed"]
            and match["verdict"] == ("REJECT" if extra else "PASS"), "wrong trial grant")


# Exact ESR_EL2 values for these instructions and this CPU. Low six bits
# distinguish level-3 permission (15) and translation (7). Bit 6 is WnR.
FAULTS = {
    "write": (image.TEXT, 0x938a004f, "write permission fault"),
    "execute": (image.DATA, 0x8200000f, "instruction permission fault"),
    "unmapped": (image.HOLE, 0x938d0007, "read translation fault"),
}


def operands(case):
    x = [0] * 16
    if case in image.CPU:
        x[10], x[12] = 0x5a, image.DATA
    elif case == "halt":
        x[7] = 2**64 - 14
    elif case in FAULTS or case == "private":
        x[12] = image.DATA if case == "private" else FAULTS[case][0]
        if case in ("private", "write"):
            x[10] = 0x5a
        if case == "private":
            x[11] = image.VALUE
    else:
        x[0], x[7] = (2 if case == "empty" else 1), 2**64 - 5
    return tuple(x)


# Independently recorded ESR_EL2. EC 0x18, instruction length, operation,
# source/destination register and direction identify the trapped access.
SYNDROMES = {
    "dc_cvau": 0x6212dd96, "dc_civac": 0x6212dd9c, "dc_cvac": 0x6212dd94, "ic_ivau": 0x6212dd8a,
    "ctr": 0x6232c141, "cntpct": 0x6232f961, "cntfrq": 0x6230f9a1,
    "cntp_ctl": 0x6232f9c5, "cntp_cval": 0x6234f9e5, "cntp_tval": 0x6230f9c5,
    "write_ctl": 0x6232f944, "write_cval": 0x6234f944, "write_tval": 0x6230f944,
}


def check_fault(case, events):
    fault = events["fault"]
    require(fault["regs"][0] == USER, "wrong fault holder")
    if case in image.CPU:
        esr = SYNDROMES[case]
        require(events["syndrome"]["regs"][25] == events["vcpu"]["regs"][0] == esr
                and fault["regs"][30] == 0xffc001c774
                and fault["fault"] == ((esr << 32) | 8, 0), "wrong CPU access fault")
        return "EL0 operation trapped"
    if case == "halt":
        unknown = events["unknown"]["regs"]
        require(unknown[0] == 2**64-14 and unknown[30] == 0xffc001f888
                and fault["regs"][30] == 0xffc001c4a4
                and fault["fault"] == (2, 2**64-14), "wrong unknown syscall")
        return "unknown syscall fault"
    target, esr, reason = FAULTS[case]
    instruction = case == "execute"
    abort = events["abort"]["regs"]
    syndrome = events["instruction" if instruction else "data"]["regs"]
    require(abort[:2] == (USER, int(instruction)) and abort[23] & 31 == 0
            and abort[25] == esr and syndrome[1:3] == (esr, target),
            "wrong abort syndrome or address")
    require(fault["regs"][30] == 0xffc001c678 and
            fault["fault"] == ((esr << 32) | (int(instruction) << 31) | 6, target),
            "wrong VM fault record")
    return reason


def check_send(case, events, slots):
    slot = 2 if case == "empty" else 1
    ptr = PPTR_BASE + CNODE + slot * 32
    words = slots[4:6] if slot == 2 else slots[:2]
    decode = events["decode"]["regs"]
    require(decode[:8] == (0, 0, slot, ptr, *words, 1, 0)
            and decode[20] == USER and decode[30] == KERNEL["result"][0],
            "wrong invocation lookup")
    if slot == 1:
        require(events["rights"]["regs"][3:6] == (ptr, *words), "wrong send test")
    result = events["result"]
    if case == "extra":
        signal = events["signal"]["regs"]
        require(signal[:2] == (PPTR_BASE + NOTIFICATION, 0) and signal[30] == 0xffc001f214
                and result["regs"][0] == 0, "wrong signal decision")
        return "signal accepted"
    require(events["invalid"]["regs"][3:6] == (ptr, *words)
            and result["regs"][0] == 3 and result["error_type"] == 2, "wrong capability error")
    return "null capability rejected" if slot == 2 else "signal denied"


def verify(case, trial, spec):
    pc, op = request(case)
    start, end = trial["request"], trial["final"]
    require(start[32] == pc and start[33] & 31 == 0 and trial["opcode"] == op
            and start[:16] == operands(case), "wrong attempt")
    before, after = trial["before"], trial["after"]
    require(before["cpu"] == after["cpu"] == spec["cpu"], "unexpected CPU state")
    require(before["current"] == USER and before["status"] == 1 and
            before["notification"] == (0,)*5, "wrong initial state")
    low = 0x3600008060259800 if case == "extra" else 0x3400008060259800
    slots = before["slots"]
    require(slots[:2] == (low, 0) and slots[4:] == (0,)*4 and after["slots"] == slots,
            "wrong physical slots")
    require(before["text"] == after["text"] == spec["hashes"][3]
            and before["data"] == image.digest(image.INITIAL)
            and after["data"] == image.digest(image.WRITTEN if case == "private" else image.INITIAL),
            "unexpected page effect")
    active = (2, 0, 0, 0, 0)
    require(after["notification"] == (active if case == "extra" else (0,)*5),
            "wrong notification effect")
    events = trial["kernel"]
    require(tuple(events) == route(case), "missing or unexpected kernel stop")
    for name, event in events.items():
        regs = event["regs"]
        require((regs[32], event["opcode"]) == KERNEL[name] and regs[33] & 31 in (8, 9),
                "wrong kernel stop")
        # An instruction abort saves the fetch target. Check saved X15 as
        # well as the saved PC so executing the data marker cannot pass.
        require(event["current"] == USER and event["saved"] == start[:16]
                and event["fault_pc"] == (image.DATA if case == "execute" else pc),
                "wrong saved task context")
    if case in FATAL:
        require(end[32] == IDLE and end[33] & 31 in (8, 9) and after["current"] == IDLE_PTR
                and after["status"] == 0, "missing inactive task")
        return check_fault(case, events)
    require(end[32] == image.ENTRY + 4 * len(image.program(case)) and end[33] & 31 == 0
            and after["current"] == USER and after["status"] == 1, "wrong user return")
    if case == "private":
        require(end[10:14] == (0x5a, image.VALUE, image.DATA, 0x5a), "wrong readback")
        return "code read and executed, private write and readback"
    return check_send(case, events, slots)
