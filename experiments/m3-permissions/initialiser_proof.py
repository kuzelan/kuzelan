"""Bind both proofs to the same measured release payload. No builder imports."""

from hashlib import sha256
from functools import partial
from pathlib import Path
import subprocess

from probe import require
import proof_driver
from proof_driver import HOLE, bind_boot
import schedule_observer
import release_policy as policy
import setup_machine

MODEL = Path(__file__).with_name("initialiser.rs")
SCHEDULER = MODEL.with_name("scheduling.rs")
PROOF = "3859835d78a2ee1c53516c81cb9667dde745f737694f46efb804f54044fd2272"
SCHEDULE = "589f0d3b50b214d14455833268d7d255b188d9fd209fa205b508dd6ccb2b0b24"
FUNCTIONS = {"init::" + name for name in (
    "run", "vacant", "construction", "scheduling_witness", "path", "prefix",
    "failure_stop", "no_first_change", "retirement", "handover")}
COMBINED = FUNCTIONS | {"init::" + name for name in (
    "projected", "projection", "refill", "arbitration", "preserve", "trace", "reachable",
    "error_latched", "history", "execution", "first_dispatch", "witness", "witnesses")}
LEGAL = "assert(image().len() == 31 && run(image(), 31).legal)"
SAFE = "assert(run(image(), 31).safe && retired(run(image(), 31).s))"


# Historical v2 helpers retain their original defaults for reproducing evidence.
render = partial(proof_driver.render, count=31)
check_report = partial(proof_driver.check_report, expected=FUNCTIONS)
verify = partial(proof_driver.verify, expected=FUNCTIONS)


def scheduling(tools, source):
    combined = source + SCHEDULER.read_text()
    functions = verify(tools, combined, expected=COMBINED, pin=SCHEDULE)
    controls = {
        "postpone_on_overrun": ("restored < 1250", "restored < 1250 || e.usage > b.head", "refill"),
        "skip_priority": ("let fastfail = child_prio < root_prio;",
                          "let fastfail = false;", "arbitration"),
        "retry_detach": ("Cut { budget, state: 2, ..x }",
                         "Cut { budget, state: 2, count: if x.count == 29 && e.outcome == Outcome::Retry "
                         "{ 30int } else { x.count }, ..x }", "preserve"),
        "drop_detach_effect": ("graph: effect(h.graph, c)",
                               "graph: if x.count == 29 { h.graph } else { effect(h.graph, c) }",
                               "execution"),
        "block_on_suspend_error": ("failed: true, state: 1",
                                   "failed: true, state: if x.count == 30 { 0int } else { 1int }",
                                   "preserve"),
    }
    for name, (target, replacement, failed) in controls.items():
        require(combined.count(target) == 1, f"missing {name} control")
        verify(tools, combined.replace(target, replacement), failed=failed, expected=COMBINED)
    require(verify(tools, combined, expected=COMBINED, pin=SCHEDULE) == functions, "schedule replay differs")
    return dict(functions=functions, proof_sha256=sha256(combined.encode()).hexdigest(),
                rejected=list(controls), replay=True)


def prove(tools, image, boot, samples):
    spec = policy.decode_image(image)
    policy.check_boot(boot, spec)
    bind_boot(boot)
    schedule_observer.validate(samples, boot)
    code, plan = image[-5*4096:-4*4096], image[-4*4096:-3*4096]
    machine = setup_machine.prove(code, plan)
    require(machine == dict(calls=31, error_stops=31, wrong_boot_stops=1,
                            final_return_stops=1, plan_reads=342, ipc_writes=155,
                            instructions=1327, stop_pairs=5), "machine proof coverage")
    z3 = subprocess.run([tools["BIN"] / "z3", "--version"], env=tools["ENV"], check=True,
                        capture_output=True, text=True, timeout=10).stdout.strip()
    require(z3.startswith("Z3 version 4.16.0 "), "unexpected solver")
    model = MODEL.read_text()
    calls = spec["calls"]
    source = render(model, calls)
    functions = verify(tools, source, pin=PROOF)
    # Alter proof data in memory only. No alternate guest or grant is installed.
    controls = {
        "send": (22, (265, 21, [2], [1, 6, 268, 64, 3]), SAFE),
        "omit_unmap": (3, calls[0], LEGAL),
        "omit_detach": (29, calls[0], SAFE),
    }
    for name, (position, replacement, failure) in controls.items():
        changed = calls.copy()
        changed[position] = replacement
        verify(tools, render(model, changed), failed_assertion=failure)
    # Allow a receive-cap holder to change authority arbitrarily.
    require(source.count("obj != 268") == 1, "retirement control missing")
    verify(tools, source.replace("obj != 268", "obj != 269"), failed="no_first_change")
    require(verify(tools, source, pin=PROOF) == functions, "initialiser replay differs")
    return dict(machine=machine, verus=tools["VERUS"], solver=z3, functions=functions,
                code_sha256=sha256(code).hexdigest(), plan_sha256=sha256(plan).hexdigest(),
                proof_sha256=sha256(source.encode()).hexdigest(),
                rejected=[*controls, "arbitrary_receive_effect"], replay=True,
                scheduling=scheduling(tools, source))
