"""M3.3. Admit one pinned disposable image for measurement only."""

from hashlib import sha256

import guest_abi
import cpu_profile
from probe import PAGE, require
import single_observer
import single_policy
import single_proof

CLEAN_PLAN = "381ed8ab2cf00f00fe104f247445f599a9edbd4cc2494d8a967207090ef77fbe"
EXTRA_PLAN = "b934d9d73d72000db9aa30b677b2aeb4c8315300c0ee839e6f249cab30e4790c"
EXTRA_IMAGE = "456ff324b021f9e58d7f4824ea596206bbe324ad2201bd28e96b37c13e83609d"
# Count, twenty 11-word records, service, tag, three caps and four arguments.
OFFSET = 8 + (20 * 11 + 9) * 8


def add_send(plan):
    require(len(plan) == PAGE and sha256(plan).hexdigest() == CLEAN_PLAN and plan[OFFSET] == 2,
            "expected pinned receive-only plan")
    changed = plan[:OFFSET] + bytes([3]) + plan[OFFSET+1:]
    require(sha256(changed).hexdigest() == EXTRA_PLAN, "unexpected extra-send plan")
    return changed


def specimen(clean):
    """Construct the control from a verified clean loader. Never relax the clean decoder."""
    spec = single_policy.decode_image(clean)
    single_policy.check_calls(single_policy.contract(), spec["calls"])
    plan = add_send(clean[-4*PAGE:-3*PAGE])
    image = clean[:-4*PAGE] + plan + clean[-3*PAGE:]
    require(sha256(image).hexdigest() == EXTRA_IMAGE, "unexpected extra-send image")
    calls = guest_abi.decode_calls(plan, expected=24)
    require(calls == spec["calls"][:20] + [(264, 21, [2], [1, 6, 265, 64, 3])] + spec["calls"][21:],
            "expected only CNode_Copy send")
    hashes = spec["hashes"].copy()
    hashes[1] = sha256(plan).hexdigest()
    return image, dict(spec, hashes=hashes, calls=calls)


def rejection(live, spec):
    # No hash, exception or trace alone supplies this verdict. The observer
    # must finish the same physical inspection as it does for the clean guest.
    result = single_observer.inspect(live, spec)
    require(result["verdict"] == "REJECT" and result["added"] == ["send"]
            and not result["removed"] and result["installed"] == ["receive", "send"],
            "missing installed extra send")
    return result


def compare(clean, extra, restored):
    """The clean proof belongs only to the two independently built clean runs."""
    runs = (clean, extra, restored)
    require([r["loader_sha256"] for r in runs] ==
            [single_policy.IMAGE, EXTRA_IMAGE, single_policy.IMAGE], "wrong image sequence")
    for run in runs:
        require(run["contract_sha256"] == single_policy.CONTRACT, "v3 contract changed")
        require(run["platform_sha256"] == cpu_profile.CONTRACT
                and run["kernel_payload_sha256"] == cpu_profile.KERNEL, "wrong platform or kernel")
        for key in ("sources", "builds", "kernel_sha256", "config_sha256", "sdk_sha256",
                    "qemu_sha256", "command"):
            require(run[key] == clean[key], f"changed experiment input: {key}")
        for key in ("holder", "tcb", "cnode", "slot", "object", "notification", "badge", "expected"):
            require(run["comparison"][key] == clean["comparison"][key], f"changed target: {key}")
    require(clean["comparison"] == restored["comparison"] and clean["embedded"] == restored["embedded"]
            and clean["comparison"]["verdict"] == "PASS" and clean["comparison"]["installed"] == ["receive"],
            "clean authority not restored")
    require(extra["comparison"]["verdict"] == "REJECT" and extra["comparison"]["added"] == ["send"]
            and not extra["comparison"]["removed"] and extra["proof"] is None,
            "expected only extra send and no control proof")
    require(clean["live"] is not restored["live"] and clean["proof"] is not restored["proof"],
            "reused baseline result")
    require(clean["proof"] == restored["proof"] and clean["proof"]["replay"]
            and clean["proof"]["proof_sha256"] == single_proof.PROOF,
            "clean proof not reproduced")
