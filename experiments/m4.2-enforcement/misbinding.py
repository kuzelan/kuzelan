"""Independently compare the two deliberately exchanged host port bindings."""

from copy import deepcopy

import oracle
import relay
from probe import require

PORTS = {"A": 7, "B": 9}
# The service uses the unchanged grants and request bytes from M4.2.
# Only a forged port changes the policy outcome at indexes 4 and 8.
SWAPPED_PRESENT = (1, 1, 1, 1, 0x1603, 1, 1, 1, 0x0b03, 1, 1, 1,
                   0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1)
SWAPPED_ABSENT = SWAPPED_PRESENT[:4] + (2,) + SWAPPED_PRESENT[5:]
DISCLOSURES = {"A": 4, "B": 8}


def verify(present, identities, events):
    """Use the fixed role policy, never a mapping supplied by the relay."""
    require(set(identities) == {"A", "B", "service"}, "incomplete VM inventory")
    for field in ("pid", "socket", "loader"):
        require(len({identities[name][field] for name in identities}) == 3,
                f"duplicate {field}")
    require(identities["A"]["role"] == "A"
            and identities["B"]["role"] == "B"
            and identities["service"]["role"] == ("present" if present else "absent"),
            "wrong image role")
    require(identities["service"]["port"] is None
            and identities["A"]["port"] == PORTS["B"]
            and identities["B"]["port"] == PORTS["A"], "wrong connection assignments")
    require(len(events) == len(oracle.CASES) == len(SWAPPED_PRESENT),
            "missing exchange")
    results = SWAPPED_PRESENT if present else SWAPPED_ABSENT
    buffers = {"A": 0, "B": 0}
    for index, (event, (sender, length, request, grant, _)) in enumerate(
            zip(events, oracle.CASES)):
        observed_port = PORTS["B" if sender == "A" else "A"]
        value = results[index]
        require(event["send"] == (identities[sender]["pid"], length, request),
                f"changed request at {index}")
        require(event["inbox"] == (identities["service"]["pid"], length, request,
                                   observed_port), f"wrong service origin at {index}")
        require(event["result"] == (index + 1, value, grant, 22 if present else 0),
                f"wrong service decision at {index}")
        buffers[sender] = value
        require(event["receive"] == (identities[sender]["pid"], value)
                and event["buffers"] == buffers, f"wrong destination or buffer at {index}")


def compare(clean, swapped, present):
    oracle.verify(present, clean["identities"], clean["events"])
    verify(present, swapped["identities"], swapped["events"])
    for role in ("A", "B", "service"):
        require(clean["identities"][role]["role"] == swapped["identities"][role]["role"]
                and clean["identities"][role]["loader"] == swapped["identities"][role]["loader"],
                f"changed image for {role}")
    for index, (first, second) in enumerate(zip(clean["events"], swapped["events"])):
        require(first["send"][1:] == second["send"][1:]
                and first["inbox"][1:3] == second["inbox"][1:3]
                and first["result"][0] == second["result"][0]
                and first["result"][2:] == second["result"][2:],
                f"changed bytes, grant or store at {index}")
        require(first["inbox"][3] != second["inbox"][3],
                f"port did not change at {index}")
    leaked_a = swapped["events"][DISCLOSURES["A"]]["result"][1]
    leaked_b = swapped["events"][DISCLOSURES["B"]]["result"][1]
    require(clean["events"][4]["result"][1] == clean["events"][8]["result"][1] == 1
            and leaked_a == (0x1603 if present else 2)
            and leaked_b == 0x0b03, "expected disclosure not observed")
    return {
        "detected_by": "host comparison after delivery",
        "detected_by_clients": False,
        "failed_assumption": "host socket-to-principal binding",
        "wrong_connections": [
            dict(role=role, socket=swapped["identities"][role]["socket"],
                 expected_port=PORTS[role], observed_port=swapped["identities"][role]["port"])
            for role in ("A", "B")
        ],
        "disclosure": {
            "A": "B0 present" if present else "B0 absent",
            "B": "A0 value 11",
        },
    }


def controls(present, clean, swapped):
    rejected = []

    def check(label, changed):
        try:
            compare(clean, changed, present)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"ineffective M4.3 control {label}")

    labelled = deepcopy(swapped)
    for role in ("A", "B"):
        labelled["identities"][role]["port"] = PORTS[role]
    check("changed labels only", labelled)

    partial = deepcopy(swapped)
    partial["identities"]["B"]["port"] = PORTS["B"]
    check("one connection unchanged", partial)

    copied = deepcopy(swapped)
    inbox = copied["events"][4]["inbox"]
    copied["events"][4]["inbox"] = (*inbox[:3], PORTS["A"])
    check("one request follows old connection", copied)

    missing = deepcopy(swapped)
    missing["events"].pop()
    check("missing event", missing)

    changed = deepcopy(swapped)
    changed["events"][4]["send"] = (changed["events"][4]["send"][0], 2, 0)
    check("changed request bytes", changed)

    changed = deepcopy(swapped)
    changed["events"][4]["result"] = (5, changed["events"][4]["result"][1], 0x10000,
                                     changed["events"][4]["result"][3])
    check("changed service grant", changed)

    changed = deepcopy(swapped)
    changed["events"][8]["receive"] = clean["events"][8]["receive"]
    check("misdelivered reply", changed)

    changed = deepcopy(swapped)
    changed["events"][4]["result"] = (5, 1, changed["events"][4]["result"][2],
                                     changed["events"][4]["result"][3])
    check("disclosure omitted", changed)
    return rejected


def exercise(directory, command, env, images):
    scenarios = {}
    for label, fixture in (("clean_present", "present"), ("clean_absent", "absent")):
        scenarios[label] = relay.scenario(directory, command, env, images, fixture)
    for label, fixture in (("swapped_present", "present"), ("swapped_absent", "absent")):
        scenarios[label] = relay.scenario(directory, command, env, images, fixture,
                                           binding="swapped", check=verify)
    scenarios["restored"] = relay.scenario(directory, command, env, images, "present")
    decisions = {}
    for fixture in ("present", "absent"):
        decisions[fixture] = compare(scenarios[f"clean_{fixture}"],
                                     scenarios[f"swapped_{fixture}"], fixture == "present")
    require([event["result"][1] for event in scenarios["restored"]["events"]]
            == [event["result"][1] for event in scenarios["clean_present"]["events"]]
            and scenarios["restored"]["identities"]["A"]["port"] == PORTS["A"]
            and scenarios["restored"]["identities"]["B"]["port"] == PORTS["B"],
            "clean restoration differs")
    rejected = controls(True, scenarios["clean_present"], scenarios["swapped_present"])
    rejected += controls(False, scenarios["clean_absent"], scenarios["swapped_absent"])
    return dict(scenarios=scenarios, decisions=decisions, rejected=rejected)
