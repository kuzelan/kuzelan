"""Two observations on the pinned M2 kernel. Never a whole-graph verdict."""

import struct

ENTRY = 0x200000
# ksCurThread in the pinned kernel's .bss, translated via the ELF load segment.
CURRENT = 0x6003C928
PPTR_BASE = 1 << 39
PAGE = 4096
PA_MASK = (1 << 40) - PAGE


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ram(pa, size):
    require(0x40000000 <= pa and pa + size <= 0xC0000000, "outside guest RAM")
    return pa


def inspect_task(read, entry_bytes):
    """Walk from the current TCB. No builder report, XML or policy inputs."""
    def fetch(pa, size):
        data = read(ram(pa, size), size)
        require(len(data) == size, "short physical read")
        return data

    def word(pa):
        return int.from_bytes(fetch(pa, 8), "little")

    def cap(pa, tag):
        low, high = struct.unpack("<QQ", fetch(pa, 16))
        require(low >> 59 == tag, f"expected cap type {tag} at {pa:#x}")
        return low, high

    def cnode(pa, guard_bits, radix):
        low, guard = cap(pa, 10)
        require((low >> 53) & 63 == guard_bits and guard == 0 and
                (low >> 47) & 63 == radix, "unsupported CNode guard or radix")
        base = ((low & ((1 << 47) - 1)) << 1) - PPTR_BASE
        size = 32 << radix
        require(base % size == 0, "misaligned CNode")
        return ram(base, size)

    tcb = word(CURRENT) - PPTR_BASE
    require(tcb % PAGE == 2048, "unexpected TCB offset")
    slots = tcb - 2048
    # CPtr 1 consumes 6 root bits, a 49-bit zero guard and 9 leaf bits.
    root = cnode(slots, 0, 6)
    leaf = cnode(root, 49, 9)
    ntfn, badge = cap(leaf + 32, 6)
    obj = (ntfn & ((1 << 57) - 1)) - PPTR_BASE
    require(obj % 64 == 0, "misaligned notification")
    rights = [name for bit, name in ((58, "receive"), (57, "send")) if ntfn & (1 << bit)]

    # AArch64 EL2, 40-bit stage 2, two concatenated root pages.
    low, high = cap(slots + 32, 9)
    require(low == (9 << 59 | 1 << 58) and high >> 48, "unmapped VSpace")
    vspace = (high & ((1 << 48) - 1)) - PPTR_BASE
    require(vspace % (2 * PAGE) == 0, "misaligned VSpace")
    table = ram(vspace, 2 * PAGE)
    descriptors = []
    for shift, mask in ((30, 1023), (21, 511), (12, 511)):
        pte = word(table + 8 * ((ENTRY >> shift) & mask))
        descriptors.append(pte)
        table = ram(pte & PA_MASK, PAGE)
        if shift != 12:
            require(pte & ~PA_MASK == 3, "unsupported table descriptor")
    # seL4 4 KiB software tag, AF, normal memory, valid page. Decode S2AP and XN.
    require(pte & ~(PA_MASK | (3 << 6) | (1 << 54)) == (1 << 58 | 0x43F),
            "unsupported page descriptor")
    mapping = [name for bit, name in ((6, "read"), (7, "write")) if pte & (1 << bit)]
    if not pte & (1 << 54):
        mapping.append("execute")
    require(len(entry_bytes) == 64 and fetch(table, 64) == entry_bytes,
            "translated frame differs from task entry")
    return dict(tcb=tcb, root=root, leaf=leaf, slot=1, notification=ram(obj, 64),
                rights=rights, badge=badge, vspace=vspace, asid=high >> 48,
                descriptors=descriptors, entry=ENTRY, frame=table, mapping=mapping)


def compare(observed, contract):
    """Compare only the sampled fields. Object ownership remains unknown."""
    for obj, kind, fields in (
        ("task.notification", "cap", {"slot": "slot", "badge": "badge", "rights": "rights"}),
        ("task.text", "mapping", {"entry": "entry", "rights": "mapping"}),
    ):
        edges = [e for e in contract["edges"] if e["holder"] == "task" and e["object"] == obj]
        require(len(edges) == 1 and edges[0]["kind"] == kind, f"missing or ambiguous {obj}")
        for key, field in fields.items():
            require(field in observed and key in edges[0] and observed[field] == edges[0][key],
                    f"{obj} {key} mismatch: observed {observed.get(field)!r}")
