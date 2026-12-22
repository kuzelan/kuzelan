"""Replay the separate v3 model against the linked setup, plan and landing bytes."""

from hashlib import sha256
from pathlib import Path
import subprocess

import proof_driver as driver
import landing_machine
from probe import PAGE, require
import guest_abi
import setup_machine
import single_policy

MODEL = Path(__file__).with_name("single.rs")
PROOF = "531cb2c37ccb4d9c37d8684cb3940881c0fc835a5e3240b179f2937ad382da3f"
FUNCTIONS = {"init::" + name for name in (
    "vacant", "build", "construction", "preserve", "run", "reachable", "history", "execution", "entry",
    "fail_closed", "forward", "witnesses",
)}


def prove(tools, image, boot):
    spec = single_policy.decode_image(image)
    calls = spec["calls"]
    single_policy.check_calls(single_policy.contract(), calls)
    guest_abi.check_boot(boot, spec)
    driver.bind_boot(boot)
    machine = setup_machine.prove_single(image[-5*PAGE:-4*PAGE], image[-4*PAGE:-3*PAGE])
    require(machine == dict(calls=24, error_stops=24, wrong_boot_stops=1,
                            final_return_stops=1, plan_reads=265, ipc_writes=120,
                            instructions=1033, stop_pairs=5), "single setup coverage")
    landing = landing_machine.prove(image[-2*PAGE:-PAGE])
    require(landing == dict(entry=0x4000c0, target=0x400200, sp=0xffffffe000, cleared_gprs=31,
                            tpidr_el0=0, nzcv=0, success_steps=39, error_stop=0x40015c),
            "single landing coverage")
    z3 = subprocess.run([tools["BIN"] / "z3", "--version"], env=tools["ENV"], check=True,
                        capture_output=True, text=True, timeout=10).stdout.strip()
    require(z3.startswith("Z3 version 4.16.0 "), "unexpected solver")
    model = MODEL.read_text()
    source = driver.render(model, calls, count=24)
    functions = driver.verify(tools, source, expected=FUNCTIONS, pin=PROOF)
    controls = {
        "send": (20, (264, 21, [2], [1, 6, 265, 64, 3]), "assert(prepared(build(23).s))"),
        "omit_unmap": (3, calls[0], "assert(image().len() == 24 && build(23).ok)"),
        "old_ipc_va": (23, (1, 5, [264, 256, 263], [58, 0, 0x405000]),
                       "assert(configure(image()[23]))"),
    }
    for pos, row, failure in controls.values():
        changed = calls.copy()
        changed[pos] = row
        driver.verify(tools, driver.render(model, changed, count=24), failed_assertion=failure,
                      expected=FUNCTIONS)
    # Change only verifier inputs in temporary directories.
    defects = {
        "drop_grant_effect": ("if x.i == 30 { h.graph }",
                              "if x.i == 30 || x.i == 20 { h.graph }", "execution"),
        "dispatch_on_pause": ("x.stopped || e == Event::Pause { x }",
                              "x.stopped { x } else if e == Event::Pause { Cut { i: 70, ..x } }",
                              "preserve"),
        "skip_grant": ("Cut { i: i+1, ..x }\n    } else if i == 24",
                       "Cut { i: if i == 20 { 22int } else { i+1 }, ..x }\n    } else if i == 24",
                       "preserve"),
        "old_cspace": ("cs: c.caps[0]", "cs: 2", "preserve"),
        "old_ipc": ("buffer: c.caps[2]", "buffer: 10", "preserve"),
        "ignore_error": ("i == 31 && x.failed", "i == 31 && x.failed && x.buffer != 263", "preserve"),
        "dirty_register": ("cleared: true", "cleared: false", "preserve"),
        "regain_boot": ("if regain(s, slot)", "if slot == 1", "preserve"),
    }
    for name, (old, new, failed) in defects.items():
        require(source.count(old) == 1, f"missing {name} control")
        driver.verify(tools, source.replace(old, new), failed=failed, expected=FUNCTIONS)
    require(driver.verify(tools, source, expected=FUNCTIONS, pin=PROOF) == functions, "handover replay differs")
    return dict(machine=machine, landing=landing, verus=tools["VERUS"], solver=z3, functions=functions,
                proof_sha256=sha256(source.encode()).hexdigest(), rejected=[*controls, *defects],
                replay=True)
