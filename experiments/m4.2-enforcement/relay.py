"""One outstanding synthetic message over three private, trusted test sockets."""

from contextlib import ExitStack
from copy import deepcopy
import struct

import guests
import oracle
from probe import require
import roles


def requests():
    a, b, a2 = b"\0\0", b"\1\0", b"\0\2"
    for i, frame in enumerate((
        a, b, a2, b, b, a, a, a, a, b"\0\1", b"\xff\0", b"\0\xff",
        b"", b"\0", a + b"\x09", b + b, a + b"\7" + bytes(5), bytes(258),
    )):
        yield "B" if i in (1, 8) else "A", len(frame), frame[:8]
    # Synthetic length fields exercise narrowing without a large allocation.
    for size in (2**32 + 2, 2**64 - 1):
        yield "A", size, bytes(8)
    for client, frame in (("A", b), ("A", a), ("B", b)):
        yield client, 2, frame


def transfer(sender, size, frame, ports, service, clients):
    require(len(frame) == min(size, 8) and 0 <= size < 2**64, "invalid fixture")
    sender.write(roles.READY, size, int.from_bytes(frame, "little"), 0)
    length, payload = sender.advance(roles.SEND)[:2]
    socket = sender.remote.stream.fileno()
    # Bind the trusted port from the actual source socket. Only two words
    # cross from client registers. Neither is used as a host address.
    port = ports[socket]
    inbox = service.write(roles.READY, length, payload, port)
    regs = service.advance(roles.RESULT)
    service.check_data()
    sender.write(roles.SEND, regs[0])
    received = sender.advance(roles.RECEIVED)
    buffers = {name: vm.check_data() for name, vm in clients.items()}
    sender.advance(roles.READY)
    service.advance(roles.READY)
    return dict(send=(sender.vm.pid, length, payload), inbox=(service.vm.pid, *inbox),
                result=(regs[20], *regs[:3]), receive=(sender.vm.pid, received[0]), buffers=buffers)


def scenario(directory, command, env, images, fixture, *, binding="clean", check=oracle.verify):
    require(binding in ("clean", "swapped"), "unknown port binding")
    with ExitStack() as stack:
        def start(role):
            return stack.enter_context(guests.boot(directory, command, env, role, images))

        service = start(fixture)
        clients = {"A": start("A"), "B": start("B")}
        expected_ports = (7, 9) if binding == "clean" else (9, 7)
        ports = {clients["A"].remote.stream.fileno(): expected_ports[0],
                 clients["B"].remote.stream.fileno(): expected_ports[1]}
        require(len(ports) == 2, "aliased client sockets")
        all_vms = dict(service=service, **clients)
        identities = {name: dict(vm.identity, port=ports.get(vm.remote.stream.fileno()))
                      for name, vm in all_vms.items()}
        require(service.advance(roles.READY)[20] == 0, "dirty service counter")
        service.check_data()
        for name, vm in clients.items():
            regs = vm.advance(roles.READY)
            require(regs[10:12] == ({"A": 0xaa, "B": 0xbb}[name], 0x10001),
                    "wrong private read or grant write")
            struct.pack_into("<Q", vm.data, 0x108, 0x10001)
            vm.check_data()
            service.check_data()
        events = [transfer(clients[name], size, frame, ports, service, clients)
                  for name, size, frame in requests()]
        for vm in all_vms.values():
            vm.finish()
        records = {name: vm.record for name, vm in all_vms.items()}
    check(fixture == "present", identities, events)
    print(fixture, binding, len(events), "exchanges. A/B disclosure candidates",
          events[4]["receive"][1], events[8]["receive"][1], flush=True)
    return dict(identities=identities, events=events, guests=records)


def challenge(record):
    ids, events = record["identities"], record["events"]
    rejected = []
    for label, index, field, replacement in (
        ("wrong destination", 0, "receive", events[1]["receive"]),
        ("unintended copy", 0, "buffers", {"A": 0x0b03, "B": 0x0b03}),
        ("truncated length", 17, "inbox", events[0]["inbox"]),
        ("claim as caller", 3, "inbox", events[1]["inbox"]),
        ("denial leaks presence", 3, "result", (4, 2, 0x10000, 22)),
        ("missing grant observation", 4, "result", (5, 1, 22)),
    ):
        altered = deepcopy(events)
        altered[index][field] = replacement
        try:
            oracle.verify(True, ids, altered)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"ineffective control {label}")
    return rejected


def exercise(directory, command, env, images):
    runs = {label: scenario(directory, command, env, images, fixture)
            for label, fixture in (("present", "present"), ("absent", "absent"), ("restored", "present"))}
    return dict(scenarios=runs, rejected=challenge(runs["present"]))
