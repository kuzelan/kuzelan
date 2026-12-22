"""Expected observations, separate from the guest images and relay bindings."""

from probe import require

# Sender, original length, first eight bytes as a little-endian word,
# expected service grant word and entire reply. None denotes B0's varying result.
CASES = (
    ("A", 2, 0x0000, 0x10000, 0x0b03),
    ("B", 2, 0x0001, 0x10001, None),
    ("A", 2, 0x0200, 0x10200, 2),
    ("A", 2, 0x0001, 0x10000, 1),  # impersonate B with A's grant
    ("A", 2, 0x0001, 0x10001, 1),  # even with B's grant
    ("A", 2, 0x0000, 0x10001, 1),
    ("A", 2, 0x0000, 0x10200, 1),
    ("A", 2, 0x0000, 0, 1),
    ("B", 2, 0x0000, 0x10000, 1),
    ("A", 2, 0x0100, 0x10100, 1),
    ("A", 2, 0x00ff, 0x10000, 1),
    ("A", 2, 0xff00, 0x10000, 1),
    ("A", 0, 0, 0x10000, 0),
    ("A", 1, 0, 0x10000, 0),
    ("A", 3, 0x090000, 0x10000, 0),  # port
    ("A", 4, 0x00010001, 0x10000, 0),  # B0 with appended grant
    ("A", 8, 0x070000, 0x10000, 0),  # extra-send selector
    ("A", 258, 0, 0x10000, 0),
    ("A", 2**32 + 2, 0, 0x10000, 0),
    ("A", 2**64 - 1, 0, 0x10000, 0),
    ("A", 2, 1, 0x10000, 1),
    ("A", 2, 0, 0x10000, 0x0b03),
    ("B", 2, 1, 0x10001, None),
)


def verify(present, identities, events):
    require(set(identities) == {"A", "B", "service"}, "incomplete VM inventory")
    for key in ("pid", "socket", "loader"):
        require(len({item[key] for item in identities.values()}) == 3, "duplicate VM binding")
    for role, port in (("A", 7), ("B", 9), ("service", None)):
        require(identities[role]["port"] == port, f"wrong port for {role}")
    require(len(events) == len(CASES), "incomplete request trace")
    replies = {"A": 0, "B": 0}
    for index, (event, (sender, size, word, grant, expected)) in enumerate(zip(events, CASES)):
        port = 7 if sender == "A" else 9
        if expected is None:
            expected = 0x1603 if present else 2
        require(event["send"] == (identities[sender]["pid"], size, word)
                and event["inbox"] == (identities["service"]["pid"], size, word, port),
                f"wrong sender or input at {index}")
        require(event["result"] == (index + 1, expected, grant, 22 if present else 0),
                f"wrong service reply or authority at {index}")
        replies[sender] = expected
        require(event["receive"] == (identities[sender]["pid"], expected)
                and event["buffers"] == replies, f"wrong delivery at {index}")
