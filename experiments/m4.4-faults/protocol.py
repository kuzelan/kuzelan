"""Bounded, trusted-host route gate for M4.4 fault experiments.

The host calls ``issue`` before forwarding a request, ``dispatch`` before the
service inbox write, and ``deliver`` before writing a reply to a
client. Only ``observe`` may bind a
reviewed process/socket to a role. Request bytes, grants and service policy
stay outside this module. Each call returns one immutable event for an
independent oracle; the gate retains no unbounded history.

``advance`` is a logical host tick, not QEMU debugger wall-clock time. The
harness must advance it even when messages are lost or a guest stalls.
"""

from dataclasses import dataclass


PORTS = {"A": 7, "B": 9}
MAX_GENERATION = 255
MAX_DEFERRED = 3
WAIT_TICKS = 3
_RETIRED = object()


@dataclass(frozen=True)
class Identity:
    pid: int
    socket: int


@dataclass(frozen=True)
class Route:
    port: int
    generation: int
    id: int


@dataclass(frozen=True)
class Pending:
    route: Route
    deadline: int
    dispatched: bool = False


@dataclass(frozen=True)
class Event:
    action: str
    accepted: bool
    tick: int
    reason: str
    route: Route | None = None
    identity: Identity | None = None
    value: object = None
    expired: tuple[Route, ...] = ()
    role: str | None = None


@dataclass(frozen=True)
class Snapshot:
    tick: int
    generations: tuple[int, int]
    observations: tuple[tuple[str, Identity], ...]
    pending: tuple[Route, ...]
    dispatched: tuple[Route, ...]
    deferred: tuple[Route, ...]
    retired: tuple[Route, ...]
    exhausted_b: bool


class HostGate:
    def __init__(self):
        self._tick = 0
        self._generation = {"A": 0, "B": 0}
        self._observed: dict[str, Identity] = {}
        self._slots = {"A": [None, None], "B": [None, None]}
        self._deferred: dict[Route, object] = {}
        self._exhausted_b = False

    def _event(self, action, accepted, reason, route=None, identity=None,
               value=None, expired=(), role=None):
        return Event(action, accepted, self._tick, reason, route, identity,
                     value, tuple(expired), role)

    @staticmethod
    def _identity(pid, socket):
        if (type(pid) is not int or pid <= 0 or type(socket) is not int
                or socket < 0):
            return None
        return Identity(pid, socket)

    def _role(self, identity):
        if identity is None:
            return None
        for role in PORTS:
            if self._observed.get(role) == identity:
                return role
        return None

    def _pending(self, route):
        if not isinstance(route, Route):
            return None
        role = next((name for name, port in PORTS.items()
                     if port == route.port), None)
        if (role is None or type(route.generation) is not int
                or route.generation != self._generation[role]
                or type(route.id) is not int or route.id not in (0, 1)):
            return None
        slot = self._slots[role][route.id]
        return slot if isinstance(slot, Pending) and slot.route == route else None

    def _retire(self, route):
        role = "A" if route.port == 7 else "B"
        self._slots[role][route.id] = _RETIRED
        self._deferred.pop(route, None)

    def observe(self, role, pid, socket):
        """Bind a fully inspected VM once per generation; service is fixed."""
        identity = self._identity(pid, socket)
        if role not in (*PORTS, "service") or identity is None:
            return self._event("observe", False, "invalid_observation",
                               identity=identity, role=role)
        if role in self._observed or (role == "B" and self._exhausted_b):
            return self._event("observe", False, "already_bound",
                               identity=identity, role=role)
        if any(identity.pid == old.pid or identity.socket == old.socket
               for old in self._observed.values()):
            return self._event("observe", False, "identity_collision",
                               identity=identity, role=role)
        self._observed[role] = identity
        return self._event("observe", True, "bound", identity=identity, role=role)

    def issue(self, pid, socket, id):
        """Reserve a client slot before any service inbox write."""
        identity = self._identity(pid, socket)
        role = self._role(identity)
        if role is None:
            return self._event("issue", False, "missing_observation", identity=identity)
        if type(id) is not int or id not in (0, 1):
            return self._event("issue", False, "invalid_id", identity=identity)
        route = Route(PORTS[role], self._generation[role], id)
        if self._slots[role][id] is not None:
            return self._event("issue", False, "id_exhausted", route, identity)
        self._slots[role][id] = Pending(route, self._tick + WAIT_TICKS)
        return self._event("issue", True, "issued", route, identity)

    def dispatch(self, route, pid, socket):
        """Authorize one service inbox write for a live observed route."""
        identity = self._identity(pid, socket)
        if self._observed.get("service") != identity or identity is None:
            return self._event("dispatch", False, "wrong_service", route, identity)
        slot = self._pending(route)
        if slot is None:
            return self._event("dispatch", False, "stale_route", route, identity)
        if slot.dispatched:
            return self._event("dispatch", False, "duplicate_dispatch", route,
                               identity)
        role = "A" if route.port == 7 else "B"
        self._slots[role][route.id] = Pending(route, slot.deadline, True)
        return self._event("dispatch", True, "service_write_authorized", route,
                           identity)

    def offer_reply(self, route, value, pid, socket):
        """Accept one service reply into a bounded deferred queue."""
        identity = self._identity(pid, socket)
        if self._observed.get("service") != identity or identity is None:
            return self._event("offer", False, "wrong_service", route, identity)
        slot = self._pending(route)
        if slot is None:
            return self._event("offer", False, "stale_route", route, identity)
        if not slot.dispatched:
            return self._event("offer", False, "undispatched", route, identity)
        if type(value) is not int or not 0 <= value <= 2**64 - 1:
            return self._event("offer", False, "invalid_reply", route, identity)
        if route in self._deferred:
            return self._event("offer", False, "duplicate_reply", route, identity)
        if len(self._deferred) == MAX_DEFERRED:
            self._retire(route)
            return self._event("offer", False, "queue_full", route, identity)
        self._deferred[route] = value
        return self._event("offer", True, "deferred", route, identity)

    def deliver(self, route, pid, socket):
        """Consume a live route before the harness writes to its owner."""
        identity = self._identity(pid, socket)
        role = self._role(identity)
        if role is None or not isinstance(route, Route) or route.port != PORTS[role]:
            return self._event("deliver", False, "wrong_owner", route, identity)
        if self._pending(route) is None:
            return self._event("deliver", False, "stale_route", route, identity)
        if route not in self._deferred:
            return self._event("deliver", False, "no_reply", route, identity)
        value = self._deferred[route]
        self._retire(route)
        return self._event("deliver", True, "write_authorized", route, identity, value)

    def cancel(self, route, pid, socket):
        identity = self._identity(pid, socket)
        role = self._role(identity)
        if role is None or not isinstance(route, Route) or route.port != PORTS[role]:
            return self._event("cancel", False, "wrong_owner", route, identity)
        if self._pending(route) is None:
            return self._event("cancel", False, "stale_route", route, identity)
        self._retire(route)
        return self._event("cancel", True, "cancelled", route, identity)

    def drop(self, route):
        """The trusted fault harness discards an in-flight request or reply."""
        if self._pending(route) is None:
            return self._event("drop", False, "stale_route", route)
        self._retire(route)
        return self._event("drop", True, "dropped", route)

    def fail_service(self, pid, socket):
        """Retire every live route after the observed service has failed."""
        identity = self._identity(pid, socket)
        if self._observed.get("service") != identity or identity is None:
            return self._event("fail_service", False, "wrong_service",
                               identity=identity, role="service")
        retired = []
        for role in PORTS:
            for slot in self._slots[role]:
                if isinstance(slot, Pending):
                    retired.append(slot.route)
                    self._retire(slot.route)
        self._observed.pop("service")
        return self._event("fail_service", True, "service_failed",
                           identity=identity, expired=retired, role="service")

    def advance(self, ticks=1):
        if type(ticks) is not int or ticks < 1:
            return self._event("advance", False, "invalid_ticks")
        self._tick += ticks
        expired = []
        for role in PORTS:
            for slot in self._slots[role]:
                if isinstance(slot, Pending) and slot.deadline <= self._tick:
                    expired.append(slot.route)
                    self._retire(slot.route)
        return self._event("advance", True, "tick", expired=expired)

    def restart_b(self):
        """Retire B's old routes before a cold B boot can be observed."""
        for slot in self._slots["B"]:
            if isinstance(slot, Pending):
                self._retire(slot.route)
        self._observed.pop("B", None)
        if self._generation["B"] == MAX_GENERATION:
            self._exhausted_b = True
            return self._event("restart_b", False, "generation_exhausted",
                               role="B")
        self._generation["B"] += 1
        self._slots["B"] = [None, None]
        return self._event("restart_b", True, "cold_restart", role="B")

    def snapshot(self):
        """Return a bounded immutable state record for an independent oracle."""
        pending, dispatched, retired = [], [], []
        for role, port in PORTS.items():
            for id, slot in enumerate(self._slots[role]):
                if isinstance(slot, Pending):
                    pending.append(slot.route)
                    if slot.dispatched:
                        dispatched.append(slot.route)
                elif slot is _RETIRED:
                    retired.append(Route(port, self._generation[role], id))
        return Snapshot(self._tick,
                        (self._generation["A"], self._generation["B"]),
                        tuple(sorted(self._observed.items())),
                        tuple(pending), tuple(dispatched), tuple(self._deferred),
                        tuple(retired),
                        self._exhausted_b)
