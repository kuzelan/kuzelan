"""Sample the pinned release scheduler at setup entry and just before SVCs 29–31."""

from probe import PPTR_BASE, require
from release_walk import CURRENT, CURRENT_SC

# Release ELF addresses. The kernel supports 16 domains and 100 schedule slots.
ACTION = 0x60022B90
TIME = 0x60023500
CONSUMED = 0x60023520
RELEASE_QUEUE = 0x60023530
DOMAIN = 0x60023540
SCHEDULE = 0x60023550
INDEX = 0x60023878
BITMAPS = 0x60022000
QUEUES = 0x60026000
MIN_BUDGET = 1250  # endTimeslice in the pinned ELF compares rAmount > 0x4e1.


def occupied(words):
    return [[i, n] for i, n in enumerate(words) if n]


def sample(walker, boot, call):
    read = walker.words
    current, = read(CURRENT)
    # Also checks Running, unqueued, SC ownership, no donation, two RR refills.
    root = walker._thread("initialiser", current, 1)
    require(current == PPTR_BASE + boot["threads"]["initialiser"]["pa"]
            and read(CURRENT_SC) == (PPTR_BASE + root["sc"],), "scheduler current owner")
    require(read(ACTION) == (0,) and read(RELEASE_QUEUE, 2) == (0, 0), "pending scheduler action")
    require(read(SCHEDULE, 100) == (2**56 - 1,) + (0,) * 99 and read(INDEX, 2) == (0, 0)
            and read(DOMAIN) == (0,), "unexpected domain schedule")
    ready, head, tail_time, tail = read(root["sc"] + 96, 4)
    require(ready == tail_time, "round-robin release time")
    child = None
    if call:
        # Inspect the original boot slots even after setup drops its old root.
        slots = walker.slots(boot["boot_root"] + 264 * 32, 3)
        require(set(slots) == {0, 1, 2} and slots[0]["type"] == "tcb"
                and slots[2]["type"] == "cnode", "missing handover objects")
        pa = slots[0]["pa"]
        state, flags = read(pa + 0x340, 2)
        domain, maximum, priority = read(pa + 0x388, 3)
        require(read(pa + 0x3b8, 2) == (0, 0), "linked child")
        child = dict(pa=pa, state=state, flags=flags, priority=priority, maximum=maximum,
                     domain=domain, replacement=slots[2]["pa"])
    return dict(before_call=call, current=root["pa"], state=root["state"], root=root["slots"][0],
                priority=root["priority"], domain=root["domain"], sc=root["sc"],
                period=root["sc_period_ticks"], ready=ready, now=read(TIME)[0],
                head=head, tail=tail, consumed=read(CONSUMED)[0], child=child,
                queues=occupied(read(QUEUES, 8192)), bitmaps=occupied(read(BITMAPS, 80)))


def validate(samples, boot):
    require([s["before_call"] for s in samples] == [0, 29, 30, 31], "scheduler stop sequence")
    root = boot["threads"]["initialiser"]
    base = boot["cnodes"][boot["boot_root"]]["slots"][51]["pa"]
    now = samples[0]["ready"]
    for s in samples:
        call = s["before_call"]
        require(s["current"] == root["pa"] and s["state"] == 1 and s["priority"] == 255
                and s["domain"] == 0 and s["sc"] == root["sc"] and s["period"] == 0,
                "unexpected setup scheduler state")
        require(0 <= now <= s["now"] < 2**63 and s["ready"] == samples[0]["ready"]
                and s["head"] + s["tail"] == 312500 and s["tail"] >= 0
                and 0 <= s["consumed"] <= s["head"] - MIN_BUDGET, "setup refill or time")
        now = s["now"]
        node = (dict(type="cnode", pa=base + 0xa000, guard=0, guard_bits=58, radix=6)
                if call == 31 else root["slots"][0])
        require(s["root"] == node, "setup root switch")
        # Restart and tcbQueued are both encoded as 2 here. The only nonempty
        # list is domain 0, priority 0. Its L2 bitmap words are reverse indexed.
        queued = call >= 30
        child = base + 0x9400
        expected = dict(pa=child, state=2 if queued else 0, flags=2 if queued else 0,
                        priority=0, maximum=0, domain=0, replacement=base + 0xa000)
        require(s["child"] == (expected if call else None), "unexpected child at handover")
        peer = PPTR_BASE + child
        require(s["queues"] == ([[0, peer], [1, peer]] if queued else [])
                and s["bitmaps"] == ([[0, 1], [19, 1]] if queued else []), "ready queue drift")
