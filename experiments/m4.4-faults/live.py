"""Observed three-VM M4.4 transfers through the trusted host route gate."""

from contextlib import ExitStack
from dataclasses import asdict
import json
from pathlib import Path
import struct

import guests
import protocol
import roles
from observer import core_registers
from probe import require
import trial_image as trial

REQUESTS = {"A0": (2, 0), "B0": (2, 1), "A2": (2, 0x200),
            "B1": (2, 0x101)}


def identity(vm, generation=0):
    role = "service" if vm.role in ("present", "absent") else vm.role
    return dict(vm.identity, role=role, guest_role=vm.role,
                port=protocol.PORTS.get(role), generation=generation)


class Trace:
    def __init__(self, directory, command, env, images, name):
        self.directory, self.command, self.env, self.images = directory, command, env, images
        self.name = name
        self.gate = protocol.HostGate()
        self.stack = ExitStack()
        self.service = None
        self.service_context = None
        self.service_calls = 0
        self.service_restarts = []
        self.clients = {}
        self.b_context = None
        self.identities = {}
        self.calls = []
        self.steps = []
        self.restarts = []
        self.order = dict(dispatch=[], delivery=[])
        self.guests = {}
        self.pending = {}
        self.finished_buffers = {}

    def __enter__(self):
        self.stack.__enter__()
        self._start_service()
        self.clients["A"] = self.stack.enter_context(guests.boot(
            self.directory, self.command, self.env, "A", self.images))
        self._start_b()
        for role, vm in (("service", self.service), *self.clients.items()):
            event = self.gate.observe(role, vm.vm.pid, vm.remote.stream.fileno())
            require(event.accepted, f"gate observation {role}: {event.reason}")
            self.identities[role] = identity(vm)
            self.step("observe", role, event=event,
                      inspection=dict(target=identity(vm), live=vm.record["comparison"]))
        require(self.service.advance(roles.READY)[20] == 0, "dirty service counter")
        self.service.check_data()
        for name, vm in self.clients.items():
            regs = vm.advance(roles.READY)
            require(regs[10:12] == ({"A": 0xaa, "B": 0xbb}[name], 0x10001),
                    "wrong private read or grant write")
            struct.pack_into("<Q", vm.data, 0x108, 0x10001)
            vm.check_data()
            self.service.check_data()
        return self

    def __exit__(self, *args):
        try:
            if args[0] is not None:
                try:
                    partial = Path(self.directory).parent / f"partial-{self.name}.json"
                    partial.write_text(json.dumps(dict(error=str(args[1]), **self.record()),
                                                  indent=2, sort_keys=True) + "\n")
                except (OSError, TypeError):
                    pass  # Keep the original live failure visible.
            if self.b_context is not None:
                self.b_context.__exit__(*args)
        finally:
            try:
                if self.service_context is not None:
                    self.service_context.__exit__(*args)
            finally:
                self.stack.__exit__(*args)

    def _start_service(self):
        self.service_context = guests.boot(
            self.directory, self.command, self.env, "present", self.images)
        self.service = self.service_context.__enter__()
        self.service_calls = 0

    def _start_b(self):
        self.b_context = guests.boot(self.directory, self.command, self.env, "B", self.images)
        self.clients["B"] = self.b_context.__enter__()
        self.finished_buffers.pop("B", None)

    def buffers(self):
        # Read the actual private words, including on a rejected offer.
        return {name: (self.finished_buffers[name] if name in self.finished_buffers
                       else struct.unpack("<Q", vm.remote.read(trial.DATA + 40, 8))[0])
                for name, vm in self.clients.items()}

    def step(self, kind, role=None, route=None, event=None, **extra):
        snap = asdict(self.gate.snapshot())
        record = dict(kind=kind, role=role, route=asdict(route) if route else None,
                      event=asdict(event) if event else None, snapshot=snap,
                      buffers=self.buffers(), queue_depth=len(snap["deferred"]))
        record.update(extra)
        self.steps.append(record)
        return record

    def send(self, role, request, slot):
        vm = self.clients[role]
        length, word = REQUESTS[request]
        require(role not in self.pending, "live client already pending")
        readback = vm.write(roles.READY, length, word, 0)
        observed = vm.advance(roles.SEND)
        require(observed[:2] == (length, word), "changed guest send")
        self.step("send", role, request=[length, word], send=[vm.vm.pid, *observed[:2]],
                  inspection=dict(target=identity(vm, self.gate.snapshot().generations[0 if role == "A" else 1]),
                                  readback=list(readback)))
        event = self.gate.issue(vm.vm.pid, vm.remote.stream.fileno(), slot)
        require(event.accepted, f"gate issue: {event.reason}")
        self.pending[role] = event.route
        self.step("issue", role, event.route, event)
        return event.route

    def prewrite_authorized(self, role, route):
        vm = self.clients[role]
        # Route port is derived from inspected VM identity, never packet bytes.
        snapshot = self.gate.snapshot()
        observed = dict(snapshot.observations)
        return (route.port == protocol.PORTS[role]
                and route in snapshot.pending and route not in snapshot.dispatched
                and route.generation == snapshot.generations[0 if role == "A" else 1]
                and observed.get(role) == protocol.Identity(vm.vm.pid,
                                                            vm.remote.stream.fileno())
                and observed.get("service") == protocol.Identity(
                    self.service.vm.pid, self.service.remote.stream.fileno()))

    def try_stale_dispatch(self, role, route):
        """Exercise the adapter guard with no service write or counter change."""
        service = self.service
        before_inbox = service.remote.read(trial.DATA + 16, 24)
        before_counter = core_registers(service.remote)[20]
        require(not self.prewrite_authorized(role, route), "stale route authorized")
        event = self.gate.dispatch(route, service.vm.pid, service.remote.stream.fileno())
        require(not event.accepted and event.reason == "stale_route", "stale gate dispatch")
        after_inbox = service.remote.read(trial.DATA + 16, 24)
        after_counter = core_registers(service.remote)[20]
        require((before_inbox, before_counter) == (after_inbox, after_counter),
                "rejected request changed service")
        before = self.buffers()
        self.step("reject", role, route, event, failure="stale_route",
                  before_buffers=before, prewrite_rejected=True,
                  service_before=dict(inbox=list(struct.unpack("<3Q", before_inbox)),
                                      counter=before_counter),
                  service_after=dict(inbox=list(struct.unpack("<3Q", after_inbox)),
                                     counter=after_counter))

    def dispatch(self, role, request):
        route = self.pending[role]
        vm = self.clients[role]
        length, word = REQUESTS[request]
        require(self.prewrite_authorized(role, route),
                "service write lacks live observed route")
        vm.check(roles.SEND)
        self.service.check(roles.READY)
        event = self.gate.dispatch(route, self.service.vm.pid,
                                   self.service.remote.stream.fileno())
        require(event.accepted, f"gate dispatch: {event.reason}")
        self.step("dispatch", role, route, event)
        # The serialized host driver makes no gate transition before this
        # single authorized write and its independent debugger readback.
        inbox = self.service.write(roles.READY, length, word, route.port)
        require(inbox == (length, word, route.port), "service inbox readback")
        self.step("service_inbox", role, route, inbox=[self.service.vm.pid, *inbox],
                  inspection=dict(target=identity(self.service), readback=list(inbox)))
        regs = self.service.advance(roles.RESULT)
        self.service.check_data()
        result = [regs[20], *regs[:3]]
        require(result[0] == self.service_calls + 1, "service counter changed")
        call = dict(index=len(self.calls), role=role, request=[length, word],
                    service_epoch=len(self.service_restarts),
                    route=asdict(route), send=[vm.vm.pid, length, word],
                    inbox=[self.service.vm.pid, *inbox], result=result,
                    buffers=self.buffers())
        self.calls.append(call)
        self.service_calls += 1
        self.order["dispatch"].append(role)
        self.step("service_result", role, route, request=[length, word],
                  result=result, inspection=dict(target=identity(self.service),
                                                 readback=result))
        self.service.advance(roles.READY)
        return result[1]

    def offer(self, role, value):
        route = self.pending[role]
        before = self.buffers()
        event = self.gate.offer_reply(route, value, self.service.vm.pid,
                                       self.service.remote.stream.fileno())
        require(event.accepted, f"gate offer: {event.reason}")
        step = self.step("offer", role, route, event, before_buffers=before)
        require(step["buffers"] == before, "offer changed client buffer")
        return route

    def reject_offer(self, route, value, reason):
        before = self.buffers()
        event = self.gate.offer_reply(route, value, self.service.vm.pid,
                                       self.service.remote.stream.fileno())
        require(not event.accepted and event.reason == reason, "unexpected rejected offer")
        step = self.step("reject", route=route, event=event,
                         before_buffers=before, failure=reason)
        require(step["buffers"] == before, "rejected offer changed client buffer")

    def reject(self, role, route, event, reason):
        before = self.buffers()
        require(not event.accepted and event.reason == reason, "unexpected gate rejection")
        step = self.step("reject", role, route, event,
                         before_buffers=before, failure=reason)
        require(step["buffers"] == before, "rejected gate event changed client buffer")

    def retire(self, kind, role):
        route = self.pending.pop(role)
        if kind == "drop":
            event = self.gate.drop(route)
        else:
            vm = self.clients[role]
            event = self.gate.cancel(route, vm.vm.pid, vm.remote.stream.fileno())
        require(event.accepted, f"gate {kind}: {event.reason}")
        self.step(kind, role, route, event)
        return route

    def tick(self):
        event = self.gate.advance()
        require(event.accepted, "logical clock did not advance")
        self.step("tick", event=event, failure="deadline" if event.expired else None)
        for route in event.expired:
            self.pending.pop("A" if route.port == 7 else "B", None)
        return event

    def expire(self, route):
        for _ in range(protocol.WAIT_TICKS - 1):
            require(not self.tick().expired, "early reply expiry")
        require(self.tick().expired == (route,), "missing reply expiry")

    def deliver(self, role):
        route = self.pending.pop(role)
        vm = self.clients[role]
        event = self.gate.deliver(route, vm.vm.pid, vm.remote.stream.fileno())
        require(event.accepted, f"gate delivery: {event.reason}")
        self.step("deliver", role, route, event)
        readback = vm.write(roles.SEND, event.value)
        require(readback == (event.value,), "client reply readback")
        self.step("client_write", role, route,
                  inspection=dict(target=identity(vm, route.generation),
                                  readback=list(readback)))
        regs = vm.advance(roles.RECEIVED)
        require(regs[0] == event.value, "guest received wrong result")
        self.order["delivery"].append(role)
        self.step("receive", role, route, receive=[vm.vm.pid, regs[0]])
        vm.advance(roles.READY)
        return event.value

    def call(self, role, request, slot, *, hold=False):
        self.send(role, request, slot)
        value = self.dispatch(role, request)
        route = self.offer(role, value)
        if not hold:
            self.deliver(role)
        return route

    def restart_b(self, *, finish=False):
        require("B" not in self.pending or not finish, "cannot finish pending B")
        old = identity(self.clients["B"], self.gate.snapshot().generations[1])
        if finish:
            self.finished_buffers["B"] = self.buffers()["B"]
            self.clients["B"].finish()
            self.step("finish", "B", inspection=dict(target=old, done=True))
        self.guests[f"B_generation_{old['generation']}"] = self.clients["B"].record
        self.b_context.__exit__(None, None, None)
        self.b_context = None
        event = self.gate.restart_b()
        require(event.accepted, f"B restart: {event.reason}")
        self.pending.pop("B", None)
        # Do not query a dead B socket: the snapshot records A's actual buffer;
        # the new B buffer is inspected as soon as its VM has booted.
        self._start_b()
        new = identity(self.clients["B"], self.gate.snapshot().generations[1])
        observed = self.gate.observe("B", new["pid"], new["socket"])
        require(observed.accepted, f"new B observation: {observed.reason}")
        self.restarts.append(dict(old=old, new=new, generation=new["generation"]))
        self.step("restart", "B", event=event, inspection=dict(old=old, new=new,
                live=self.clients["B"].record["comparison"]))
        self.step("observe", "B", event=observed,
                  inspection=dict(target=new, live=self.clients["B"].record["comparison"]))
        regs = self.clients["B"].advance(roles.READY)
        require(regs[10:12] == (0xbb, 0x10001), "wrong B restart read or grant write")
        struct.pack_into("<Q", self.clients["B"].data, 0x108, 0x10001)
        self.clients["B"].check_data()
        self.service.check_data()

    def restart_service(self):
        require(self.service.vm.poll() is not None, "service did not stop")
        old = identity(self.service)
        self.guests[f"service_epoch_{len(self.service_restarts)}"] = self.service.record
        self.service_context.__exit__(None, None, None)
        self.service_context = None
        self._start_service()
        new = identity(self.service)
        require(new["pid"] != old["pid"],
                "service did not acquire a fresh process")
        self.service_restarts.append(dict(old=old, new=new))
        self.step("service_restart", "service", inspection=dict(
            old=old, new=new, live=self.service.record["comparison"]))
        event = self.gate.observe("service", new["pid"], new["socket"])
        require(event.accepted, f"new service observation: {event.reason}")
        self.step("observe", "service", event=event,
                  inspection=dict(target=new, live=self.service.record["comparison"]))
        require(self.service.advance(roles.READY)[20] == 0, "dirty recovered service")
        self.service.check_data()

    def finish(self):
        require(not self.pending, "unfinished live route")
        generations = self.gate.snapshot().generations
        for role, vm in (("A", self.clients["A"]), ("B", self.clients["B"]),
                         ("service", self.service)):
            if role in ("A", "B"):
                self.finished_buffers[role] = self.buffers()[role]
            vm.finish()
            self.guests[role] = vm.record
            generation = generations[0 if role == "A" else 1] if role != "service" else 0
            self.step("finish", role, inspection=dict(
                target=identity(vm, generation), done=True))

    def record(self):
        return dict(identities=self.identities, calls=self.calls, steps=self.steps,
                    restarts=self.restarts, service_restarts=self.service_restarts,
                    order=self.order, guests=self.guests)


def baseline(directory, command, env, images, reverse=False):
    name = "baseline_reverse" if reverse else "baseline_forward"
    with Trace(directory, command, env, images, name) as t:
        t.send("A", "A0", 0)
        t.send("B", "B0", 0)
        for role, request in (("A", "A0"), ("B", "B0")):
            value = t.dispatch(role, request)
            t.offer(role, value)
        for role in (("B", "A") if reverse else ("A", "B")):
            t.deliver(role)
        t.call("A", "A2", 1)
        t.finish()
        return t.record()


def same_grant(directory, command, env, images, reverse=False):
    name = "same_grant_reverse" if reverse else "same_grant_forward"
    with Trace(directory, command, env, images, name) as t:
        for index in range(10):
            t.call("B", "B0", index % 2)
            if index % 2:
                t.restart_b(finish=True)
        order = ("B", "A") if reverse else ("A", "B")
        for role in order:
            t.send(role, "A0" if role == "A" else "B0", 0)
        for role in order:
            value = t.dispatch(role, "A0" if role == "A" else "B0")
            t.offer(role, value)
        for role in reversed(order):
            t.deliver(role)
        t.call("A", "A2", 1)
        t.finish()
        return t.record()


def restart(directory, command, env, images):
    with Trace(directory, command, env, images, "restart") as t:
        t.call("B", "A0", 1)
        old = t.call("B", "B0", 0, hold=True)
        require(t.calls[-1]["result"][1] == 0x1603, "old B0 was not Value22")
        t.call("A", "A2", 0, hold=True)
        a_pending = t.pending["A"]
        t.restart_b()
        require(a_pending in t.gate.snapshot().pending, "A route lost across B restart")
        t.deliver("A")
        t.call("A", "A0", 1)
        t.send("B", "B1", 0)
        t.reject_offer(old, 0x1603, "stale_route")
        value = t.dispatch("B", "B1")
        require(value == 1, "new B1 was not Denied")
        t.offer("B", value)
        t.deliver("B")
        t.finish()
        return t.record()


def faults(directory, command, env, images):
    with Trace(directory, command, env, images, "faults") as t:
        # A live B send is lost before the service inbox. Its slot expires
        # under a deterministic host clock, separately from Remote's 12 s cap.
        lost = t.send("B", "B0", 0)
        b = t.clients["B"]
        t.reject("B", lost, t.gate.issue(b.vm.pid, b.remote.stream.fileno(), 0),
                 "id_exhausted")
        require(not t.tick().expired and not t.tick().expired, "early timeout")
        require(t.tick().expired == (lost,), "missing timeout")
        t.try_stale_dispatch("B", lost)
        t.reject_offer(lost, 22, "stale_route")
        t.reject("B", lost, t.gate.deliver(lost, b.vm.pid,
                                           b.remote.stream.fileno()), "stale_route")
        t.restart_b()
        t.call("B", "B0", 0)  # recovery after request loss
        t.call("A", "A0", 0)
        held = t.call("B", "B0", 1, hold=True)
        t.reject_offer(held, 22, "duplicate_reply")
        t.reject_offer(protocol.Route(15, held.generation, held.id), 22, "stale_route")
        t.reject_offer(protocol.Route(9, 255, held.id), 22, "stale_route")
        a = t.clients["A"]
        t.reject("A", held, t.gate.deliver(
            held, a.vm.pid, a.remote.stream.fileno()), "wrong_owner")
        t.deliver("B")
        b = t.clients["B"]
        t.reject("B", held, t.gate.cancel(held, b.vm.pid,
                                          b.remote.stream.fileno()), "stale_route")
        t.restart_b(finish=True)
        lost = t.send("B", "B0", 0)
        t.retire("drop", "B")  # dropped request, no service inbox write
        t.reject_offer(lost, 22, "stale_route")
        t.restart_b()
        t.call("B", "B0", 0)
        dropped_reply = t.call("B", "B0", 1, hold=True)
        t.retire("drop", "B")
        b = t.clients["B"]
        t.reject_offer(dropped_reply, 22, "stale_route")
        t.reject("B", dropped_reply, t.gate.deliver(
            dropped_reply, b.vm.pid, b.remote.stream.fileno()), "stale_route")
        t.restart_b()
        expired_reply = t.call("B", "B0", 0, hold=True)
        t.expire(expired_reply)  # separately bound sustained reply loss
        b = t.clients["B"]
        t.reject("B", expired_reply, t.gate.deliver(
            expired_reply, b.vm.pid, b.remote.stream.fileno()), "stale_route")
        t.restart_b()
        t.call("B", "B0", 0)  # recovery after reply loss
        cancelled = t.call("B", "B0", 1, hold=True)
        t.retire("cancel", "B")
        t.reject_offer(cancelled, 22, "stale_route")
        b = t.clients["B"]
        t.reject("B", cancelled, t.gate.deliver(
            cancelled, b.vm.pid, b.remote.stream.fileno()), "stale_route")
        t.restart_b()
        completed = t.call("A", "A0", 1)
        a = t.clients["A"]
        t.reject("A", completed, t.gate.cancel(
            completed, a.vm.pid, a.remote.stream.fileno()), "stale_route")
        t.call("B", "B0", 0)  # recovery after cancellation
        t.finish()
        return t.record()


def service_fault(directory, command, env, images):
    with Trace(directory, command, env, images, "service_fault") as t:
        b_route = t.call("B", "B0", 0, hold=True)
        stale_value = t.calls[-1]["result"][1]
        before = t.buffers()
        old_service = identity(t.service)
        t.service.vm.kill()
        exit_code = t.service.vm.wait(timeout=5)
        require(exit_code is not None and t.service.vm.poll() is not None,
                "service VM did not terminate")
        event = t.gate.fail_service(old_service["pid"], old_service["socket"])
        require(event.accepted and event.reason == "service_failed"
                and set(event.expired) == {b_route},
                "service fault did not retire the pending route")
        t.pending.clear()
        step = t.step("service_fault", "service", event=event,
                      before_buffers=before,
                      inspection=dict(target=old_service, exit_code=exit_code,
                                      terminated=True))
        require(step["buffers"] == before and not t.gate.snapshot().pending
                and not t.gate.snapshot().deferred,
                "service fault leaked a reply or route")
        t.restart_service()
        t.reject("B", b_route, t.gate.offer_reply(
            b_route, stale_value, old_service["pid"], old_service["socket"]),
            "wrong_service")
        t.reject_offer(b_route, stale_value, "stale_route")
        require(t.call("A", "A0", 0) == protocol.Route(7, 0, 0),
                "fresh A route changed after service recovery")
        require(t.calls[-1]["result"][1] == 0x0b03, "fresh A0 was not Value11")
        require(t.buffers() == {"A": 0x0b03, "B": 0},
                "recovered request changed wrong client buffer")
        t.guests.update(service=t.service.record, A=t.clients["A"].record,
                        B=t.clients["B"].record)
        return t.record()


def exercise(directory, command, env, images):
    scenarios = {}
    for name, fn, reverse in (("baseline_forward", baseline, False),
                               ("baseline_reverse", baseline, True),
                               ("same_grant_forward", same_grant, False),
                               ("same_grant_reverse", same_grant, True)):
        scenarios[name] = fn(directory, command, env, images, reverse)
    scenarios["restart"] = restart(directory, command, env, images)
    scenarios["faults"] = faults(directory, command, env, images)
    scenarios["service_fault"] = service_fault(directory, command, env, images)
    restored = baseline(directory, command, env, images)
    require([(c["request"], c["result"]) for c in restored["calls"]]
            == [(c["request"], c["result"]) for c in scenarios["baseline_forward"]["calls"]],
            "clean restoration changed service results")
    require(all(restored["identities"][role]["loader"]
                == scenarios["baseline_forward"]["identities"][role]["loader"]
                for role in ("A", "B", "service")), "clean restoration changed guest images")
    return dict(scenarios=scenarios, restoration=restored, rejected=[])
