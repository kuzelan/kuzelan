"""Reviewed SDK observer constants. Select a different pinned layout only in a fresh process."""


class SDK:
    BOOT = 0x6023e000
    SMC = True
    IDLE_PC = 0xffc00111a0
    END = 80
    BASE = 0x60250000
    BITS = 16
    QUEUES = ((0x60022B90, 1), (0x60023530, 2), (0x60022000, 80), (0x60026000, 8192))
    DISPATCH_PA = 0x6001c420
    ERROR_TYPE = 0x600233e8
    FAULT = 0x600233f0
    ESR_INDEX = 1
    FAULT_VCPU = 0xffc001c774
    UNKNOWN_CALL = 0xffc001f888
    FAULT_UNKNOWN = 0xffc001c4a4
    FAULT_VM = 0xffc001c678
    SIGNAL_RETURN = 0xffc001f214
    CURRENT = 0x60023398
    IDLE = 0x60023420
    IDLE_PTR = 0xFFC0020C00
    CURRENT_SC = 0x60023518
    IDLE_SC = 0xFFC0023480
    ASIDS = 0x60022780
    HW_ASIDS = 0x60022B98
    IRQ_NODE = 0x60024000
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
    DISPATCH = "2f9eb0c271c6203defd23fc2aa9cc3d379819e474333efea3db708bf80df6e96"
    PREFIX = "772dd8ddcc7b76af203e97f2915c283ecba1af950efb161d664a3d01822c0bf7"
    EXTRA_IMAGE = "456ff324b021f9e58d7f4824ea596206bbe324ad2201bd28e96b37c13e83609d"
    IMAGE = "e1b86704609baa72e0449207b259c3fb26d99319e8fb9f897962f1fe2bb3b168"
    PAYLOAD = "5414aa729abd27ddcfca60c97f1f14830d164fbd5801bb2e09450f34233e91b0"


_selected = SDK
_started = False


def select(candidate):
    global _selected
    if _started or _selected is not SDK:
        raise RuntimeError("observer layout already selected")
    _selected = candidate


def current():
    global _started
    _started = True
    return _selected
