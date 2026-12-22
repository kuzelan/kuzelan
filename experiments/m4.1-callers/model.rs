// Use the same executable data operation and postcondition as M1.
include!("../m1-verified-read/src/core.rs");

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Route {
    port: u8,
    generation: u8,
    id: u8,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
struct Envelope {
    route: Route,
    request: Request,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
struct Reply {
    route: Route,
    value: Outcome,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq)]
enum Phase {
    Fresh,
    Pending,
    Completed,
    Cancelled,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Client {
    port: u8,
    generation: u8,
    slots: [Phase; 2],
}

#[cfg(verus_keep_ghost)]
verus! {
spec fn owner(port: u8) -> u8 {
    if port == 7 { 0 } else if port == 9 { 1 } else { 255 }
}

spec fn at(c: Client, r: Route, phase: Phase) -> bool {
    (c.port == 7 || c.port == 9) && c.port == r.port && c.generation == r.generation
        && r.id < 2 && c.slots[r.id as int] == phase
}

spec fn retired(c: Client, r: Route) -> bool {
    c.port == r.port && (c.generation > r.generation
        || at(c, r, Phase::Completed) || at(c, r, Phase::Cancelled))
}

spec fn preserves(c: Client, next: Client) -> bool {
    c.port == next.port && c.generation <= next.generation
        && forall|r: Route| retired(c, r) ==> retired(next, r)
}
}

// The relay supplies the ingress route. Only the request is caller-controlled.
// Grant and store belong to the service, independently of the request.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result.route == ingress.route,
        result.value == policy(*store, Context { caller: owner(ingress.route.port), grant }, ingress.request),
))]
fn serve(store: &Store, ingress: Envelope, grant: Option<Grant>) -> Reply {
    let caller = match ingress.route.port {
        7 => 0,
        9 => 1,
        _ => 255,
    };
    Reply {
        route: ingress.route,
        value: read(store, Context { caller, grant }, ingress.request),
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        preserves(c, result.0),
        result.1 == at(c, r, Phase::Fresh),
        !result.1 ==> result.0 == c,
        result.1 ==> at(result.0, r, Phase::Pending),
        result.1 ==> result.0.slots[1 - r.id as int] == c.slots[1 - r.id as int],
))]
fn open(c: Client, r: Route) -> (Client, bool) {
    if !matches!(c.port, 7 | 9)
        || c.port != r.port
        || c.generation != r.generation
        || r.id >= 2
        || !matches!(c.slots[r.id as usize], Phase::Fresh)
    {
        return (c, false);
    }
    let mut next = c;
    next.slots[r.id as usize] = Phase::Pending;
    (next, true)
}

// A trusted endpoint allocates a fresh slot. The packet does not supply
// a return route or select a service grant.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        preserves(c, result.0),
        result.1.is_some() == at(c, Route { port: c.port, generation: c.generation, id }, Phase::Fresh),
        result.1.is_none() ==> result.0 == c,
        result.1.is_some() ==> result.1.unwrap().route.port == c.port
            && result.1.unwrap().route.generation == c.generation
            && result.1.unwrap().route.id == id
            && result.1.unwrap().request == q
            && at(result.0, result.1.unwrap().route, Phase::Pending)
            && result.0.slots[1 - id as int] == c.slots[1 - id as int],
))]
fn issue(c: Client, id: u8, q: Request) -> (Client, Option<Envelope>) {
    let route = Route {
        port: c.port,
        generation: c.generation,
        id,
    };
    let (next, ok) = open(c, route);
    (
        next,
        if ok {
            Some(Envelope { route, request: q })
        } else {
            None
        },
    )
}

#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        preserves(c, result.0),
        result.1 == at(c, r, Phase::Pending),
        !result.1 ==> result.0 == c,
        result.1 ==> at(result.0, r, if cancel { Phase::Cancelled } else { Phase::Completed }),
        result.1 ==> result.0.slots[1 - r.id as int] == c.slots[1 - r.id as int],
        result.1 ==> retired(result.0, r),
        retired(c, r) ==> !result.1,
))]
fn finish(c: Client, r: Route, cancel: bool) -> (Client, bool) {
    if !matches!(c.port, 7 | 9)
        || c.port != r.port
        || c.generation != r.generation
        || r.id >= 2
        || !matches!(c.slots[r.id as usize], Phase::Pending)
    {
        return (c, false);
    }
    let mut next = c;
    next.slots[r.id as usize] = if cancel {
        Phase::Cancelled
    } else {
        Phase::Completed
    };
    (next, true)
}

#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        preserves(c, result.0),
        result.1 == (c.generation < 255),
        !result.1 ==> result.0 == c,
        result.1 ==> result.0.generation == c.generation + 1,
        result.1 ==> result.0.slots[0] == Phase::Fresh && result.0.slots[1] == Phase::Fresh,
        result.1 ==> forall|r: Route| at(c, r, Phase::Pending) ==> retired(result.0, r),
))]
fn restart(c: Client) -> (Client, bool) {
    if c.generation == u8::MAX {
        return (c, false);
    }
    let next = Client {
        port: c.port,
        generation: c.generation + 1,
        slots: [Phase::Fresh; 2],
    };
    (next, true)
}

// The trusted return gate consumes the service reply as one unit. An
// application sees the outcome only after a successful state transition.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        preserves(c, result.0),
        result.1 == (if at(c, reply.route, Phase::Pending) { Some(reply.value) } else { None }),
        result.1.is_none() ==> result.0 == c,
        result.1.is_some() ==> at(result.0, reply.route, Phase::Completed),
        result.1.is_some() ==> retired(result.0, reply.route),
        result.1.is_some() ==> result.0.slots[1 - reply.route.id as int]
            == c.slots[1 - reply.route.id as int],
        retired(c, reply.route) ==> result.1.is_none(),
))]
fn deliver(c: Client, reply: Reply) -> (Client, Option<Outcome>) {
    let (next, completed) = finish(c, reply.route, false);
    (next, if completed { Some(reply.value) } else { None })
}

#[cfg(verus_keep_ghost)]
verus! {
// Any number of subsequent steps preserves retirement. The induction
// also covers a restart that retires all outstanding older routes.
proof fn history(states: Seq<Client>, r: Route)
    requires
        0 < states.len(),
        retired(states[0], r),
        forall|i: int| 0 <= i < states.len() - 1 ==> #[trigger] preserves(states[i], states[i+1]),
    ensures
        retired(states.last(), r),
        !at(states.last(), r, Phase::Pending),
    decreases states.len()
{
    if states.len() > 1 {
        history(states.drop_last(), r);
        assert(preserves(states[states.len() - 2], states[states.len() - 2 + 1]));
    }
}

// Delay is arbitrary here. Even an unrelated candidate receiver must
// have this exact live route to receive the result.
fn exchange(sender: Client, id: u8, q: Request, store: &Store, grant: Option<Grant>, receiver: Client) {
    let (pending, packet) = issue(sender, id, q);
    if let Some(envelope) = packet {
        let reply = serve(store, envelope, grant);
        let (after, observed) = deliver(receiver, reply);
        let r = Route { port: sender.port, generation: sender.generation, id };
        let ghost context = Context { caller: owner(sender.port), grant };
        assert(observed == if at(receiver, r, Phase::Pending) {
            Some(policy(*store, context, q))
        } else { None });
        assert(observed.is_some() ==> receiver.port == sender.port && retired(after, r));
        assert(receiver == pending ==> observed.is_some());
    }
}

fn reversed() {
    let rows = [[Some(11u32), Some(111u32), None], [Some(22u32), Some(222u32), None]];
    let a = Client { port: 7, generation: 0, slots: [Phase::Fresh; 2] };
    let b = Client { port: 9, generation: 0, slots: [Phase::Fresh; 2] };
    let (a, x) = issue(a, 0, Request { tenant: 0, key: 0 });
    let (b, y) = issue(b, 0, Request { tenant: 1, key: 0 });
    let (a, z) = issue(a, 1, Request { tenant: 0, key: 2 });
    assert(x.is_some() && y.is_some() && z.is_some());
    let ra = serve(&rows, x.unwrap(), Some(Grant { tenant: 0, key: 0 }));
    let rb = serve(&rows, y.unwrap(), Some(Grant { tenant: 1, key: 0 }));
    let rm = serve(&rows, z.unwrap(), Some(Grant { tenant: 0, key: 2 }));
    let (a, missing) = deliver(a, rm);
    let (b, right) = deliver(b, rb);
    let (a, left) = deliver(a, ra);
    assert(missing == Some(Outcome::Missing));
    assert(right == Some(Outcome::Value(22)));
    assert(left == Some(Outcome::Value(11)));
}
}
