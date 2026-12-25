"""Pinned, fail-closed inventory of the M5.1 compiled setup invocations.

This is a source audit index, not a kernel implementation proof. In particular,
``late`` entries need a state argument or a live control before an interrupted
invocation can be treated as atomic or unchanged.
"""

from collections import Counter

from policy import require
from startup_model import SETUP, TOTAL, TRACE

KERNEL_REVISION = "8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d"
KERNEL_ARCHIVE = "8eba986708cce85cf174bf7488a9d6616ff2dc4b46b070b5e371572444f3b741"
KERNEL_PP = "a0017967a5faa4f2512ad60243187b18caac58282f054ca19444c2dbf9473c10"

# Numeric labels come from the generated invocation enums in the restricted
# kernel_all_pp.c. Each count is checked against the full, digest-pinned trace.
# "late" means an invoke path can return after a mutation without a proved
# observed-state exclusion. It is deliberately conservative.
LABELS = {
    1: ("UntypedRetype", 58, "src/object/untyped.c", "late"),
    3: ("TCBWriteRegisters", 4, "src/object/tcb.c", "prechecked"),
    5: ("TCBConfigure", 4, "src/object/tcb.c", "late"),
    8: ("TCBSetSchedParams", 4, "src/object/tcb.c", "late"),
    9: ("TCBSetTimeoutEndpoint", 4, "src/object/tcb.c", "late"),
    12: ("TCBSuspend", 1, "src/object/tcb.c", "prechecked"),
    13: ("TCBResume", 4, "src/object/tcb.c", "prechecked"),
    14: ("TCBBindNotification", 3, "src/object/tcb.c", "prechecked"),
    17: ("TCBSetFlags", 4, "src/object/tcb.c", "prechecked"),
    21: ("CNodeCopy", 34, "src/object/cnode.c", "prechecked"),
    22: ("CNodeMint", 12, "src/object/cnode.c", "prechecked"),
    30: ("DomainSetSet", 1, "src/object/domain.c", "prechecked"),
    33: ("SchedControlConfigureFlags", 8, "src/object/schedcontrol.c", "prechecked"),
    44: ("ARMPageTableMap", 18, "src/arch/arm/64/kernel/vspace.c", "prechecked"),
    46: ("ARMPageMap", 24, "src/arch/arm/64/kernel/vspace.c", "prechecked"),
    47: ("ARMPageUnmap", 1, "src/arch/arm/64/kernel/vspace.c", "prechecked"),
    54: ("ARMASIDPoolAssign", 4, "src/arch/arm/64/kernel/vspace.c", "prechecked"),
}

# Exact zero-based SVC positions in TRACE. The tuple is (target CPtr, label,
# occupied TCB slots before the call). Kernel tcb_cnode_index_t numbers are
# CTable=0, VTable=1, Buffer=2, Fault=3, Timeout=4. A null old slot makes
# installTCBCap's cteDelete return without its preemption loop on first entry.
TCB_CALLS = {
    135: (212, 5, ()), 137: (212, 8, (0, 1, 2)),
    139: (212, 9, (0, 1, 2, 3)),
    143: (213, 5, ()), 145: (213, 8, (0, 1, 2)),
    147: (213, 9, (0, 1, 2, 3)),
    151: (214, 5, ()), 152: (214, 8, (0, 1, 2)),
    154: (214, 9, (0, 1, 2)),  # monitor fault CPtr is null
    158: (215, 5, ()), 160: (215, 8, (0, 1, 2)),
    162: (215, 9, (0, 1, 2, 3)),
}
RETRY_CALLS = tuple(range(1, 59)) + tuple(TCB_CALLS)


def check_kernel_source(manifest):
    """Reject a ledger applied to a different kernel revision or C build."""
    require(manifest["revision"] == KERNEL_REVISION
            and manifest["archive"] == KERNEL_ARCHIVE
            and manifest["cases"]["restricted"]["sha256"]["kernel_all_pp.c"] == KERNEL_PP,
            "startup effects audit does not match restricted kernel source")


def ledger(calls, manifest):
    """Return one audited row per exact compiled call, with open risks visible."""
    check_kernel_source(manifest)
    require(len(calls) == TOTAL and sum(row[1] for row in LABELS.values()) == TOTAL
            and len(LABELS) == 17, "incomplete startup effects ledger")
    from hashlib import sha256
    import json
    require(sha256(json.dumps(calls, separators=(",", ":")).encode()).hexdigest() == TRACE,
            "startup effects ledger has a different compiled trace")
    counts = Counter(call[2] >> 12 for call in calls)
    require(counts == Counter({label: row[1] for label, row in LABELS.items()}),
            "startup effects ledger has different invocation labels")
    require(len(RETRY_CALLS) == 70 and max(RETRY_CALLS) < SETUP
            and all(calls[i][1] == cptr and calls[i][2] >> 12 == label
                    for i, (cptr, label, _) in TCB_CALLS.items())
            and all(calls[i][2] >> 12 == 1 for i in range(1, 59)),
            "startup retry index or target changed")
    return [dict(index=i, label=call[2] >> 12,
                 name=LABELS[call[2] >> 12][0],
                 source=LABELS[call[2] >> 12][2],
                 effect_audit=LABELS[call[2] >> 12][3])
            for i, call in enumerate(calls)]
