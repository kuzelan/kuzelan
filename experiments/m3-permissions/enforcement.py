"""M3.5. Fresh disposable guests, one direct attempt per boot."""

from pathlib import Path
import tempfile

import cpu_profile
import debug_trial
import grant
import guest_abi
from probe import PAGE, require
import single_build
import stock_control
import trial_image as image
import trial_observer
import trial_policy


def measure(m2, prepare, baseline, case):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        _, board, tools = prepare(m2, work, "release", guest_abi.KERNEL)
        require(all(baseline[k] == v for k, v in tools.items()), "different release inputs")
        guest_abi.profile((board / "include/kernel/gen_config.h").read_bytes())
        single_build.build(m2, work)
        loader = work / "loader.img"
        require(all(m2["sha"](work / k) == v for k, v in baseline["builds"].items()),
                "different underlying v3 build")
        payload = image.build(cpu_profile.restrict(loader.read_bytes()), case)
        spec = image.inspect(payload, case, baseline["proof"])
        if case != "extra":
            require(spec["calls"] == baseline["embedded"]["calls"], "different proved plan")
        loader.write_bytes(payload)
        require(loader.read_bytes() == payload, "different trial loader")
        record = trial_observer.capture(tools["command"], work, m2["ENV"], spec, case)
        require(loader.read_bytes() == payload, "trial loader changed during observation")
    decision = trial_policy.verify(case, record["trial"], spec)
    record.update(case=case, decision=decision, loader_sha256=image.digest(payload), embedded=spec,
                  program=image.program(case), task_sha256=image.digest(payload[-2*PAGE:]))
    return payload, record


def compare(images, runs):
    require(tuple(runs) == image.CASES and tuple(images) == image.CASES, "wrong trial sequence")
    for name, record in runs.items():
        require(record["case"] == name and image.digest(images[name]) == record["loader_sha256"]
                == image.IMAGES[name], "wrong trial identity")
    base, extra, restored = (runs[k] for k in ("signal", "extra", "restored"))
    start = len(images["signal"]) - 4 * PAGE + grant.OFFSET
    first = images["signal"]
    require(first[start] == 2 and images["extra"] == first[:start] + b"\x03" + first[start+1:]
            and images["restored"] == first, "wrong signal image change")
    require(base["live"] is not restored["live"] and base["trial"] is not restored["trial"]
            and base["comparison"] == restored["comparison"], "missing fresh restoration")
    for record in (extra, restored):
        require(record["task_sha256"] == base["task_sha256"]
                and record["trial"]["request"][:32] == base["trial"]["request"][:32],
                "signal attempt changed")
    return start


def run(m2, prepare, baseline):
    from test_enforcement import challenge

    debug = debug_trial.run(m2, prepare)
    print("debug:", debug["decision"], flush=True)
    stock = stock_control.run(m2, prepare, baseline)
    print("stock v3: REJECT, direct cache and timer access reproduced", flush=True)
    require(tuple(cpu_profile.contract()["deny_el0"]) == tuple(image.CPU)
            and set(image.CPU) == set(trial_policy.SYNDROMES), "platform coverage changed")
    images, runs = {}, {}
    for case in image.CASES:
        images[case], record = measure(m2, prepare, baseline, case)
        runs[case] = record
        print(case, record["loader_sha256"], "authority", record["comparison"]["verdict"],
              "| observed", record["decision"], flush=True)
    offset = compare(images, runs)
    rejected = challenge(images, runs)
    return dict(debug=debug, stock=stock, release=runs, signal_offset=offset, rejected=rejected, baseline=baseline)
