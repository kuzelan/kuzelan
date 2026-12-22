// M3.2p. Same boot objects as v2. One user, no thread creation or Resume.
// See docs/verification/M3-single.md for the pinned kernel and A64 boundaries.
use vstd::prelude::*;

verus! {

struct Call { service: int, op: int, caps: Seq<int>, args: Seq<int> }

spec fn image() -> Seq<Call> {
    seq![] /* EMBEDDED_CALLS */
}

// Boot slot numbers name objects. Each original frame has one possible
// mapping. A zero VSpace means unmapped. No admitted operation copies a frame.
struct Page { obj: int, space: int, va: int, rights: int }

spec fn page(obj: int, space: int, va: int, rights: int) -> Page {
    Page { obj, space, va, rights }
}

struct Plan {
    next: int, used: int, assigned: bool, tables: Seq<int>, pages: Seq<Page>,
    slot: int, object: int, rights: int, budget: int, period: int, priority: int, maximum: int,
}

spec fn boot() -> Plan {
    Plan {
        next: 256, used: 0, assigned: false, tables: seq![],
        slot: -1, object: 0, rights: 0, budget: 5000, period: 5000,
        priority: 255, maximum: 255,
        pages: seq![
            page(19, 3, 0x400000, 7), page(20, 3, 0x401000, 7),
            page(21, 3, 0x402000, 7), page(22, 3, 0x403000, 7),
            page(23, 3, 0x404000, 7), page(10, 3, 0x405000, 3),
            page(9, 3, 0x406000, 3), page(261, 0, 0, 0),
            page(262, 0, 0, 0), page(263, 0, 0, 0),
        ],
    }
}

// The typed prefix in the 64 KiB untyped begins at 0x60250000.
spec fn allocation(dst: int, kind: int, bits: int, n: int) -> bool {
    (dst == 256 && kind == 8 && bits == 0 && n == 1)
    || (dst == 257 && kind == 11 && bits == 0 && n == 4)
    || (dst == 261 && kind == 9 && bits == 0 && n == 3)
    || (dst == 264 && kind == 4 && bits == 6 && n == 1)
    || (dst == 265 && kind == 3 && bits == 0 && n == 1)
}

spec fn bytes(dst: int) -> int {
    if dst == 256 { 8192 } else if dst <= 261 { 4096 } else if dst == 264 { 2048 } else { 64 }
}

spec fn index(f: int) -> int {
    if 19 <= f <= 23 { f - 19 } else if 261 <= f <= 263 { f - 254 } else { -1 }
}

spec fn vacant(p: Seq<Page>, vs: int, va: int, except: int, i: int) -> bool
    decreases i
{
    i <= 0 || ((i-1 == except || p[i-1].space != vs || p[i-1].va != va)
        && vacant(p, vs, va, except, i-1))
}

spec fn base(va: int, level: int) -> int {
    let span: int = if level % 2 == 0 { 0x40000000 } else { 0x200000 };
    va - va % span
}

spec fn covered(s: Plan, va: int, i: int) -> bool {
    s.tables.len() > i+1 && s.tables[i] == base(va, 0) && s.tables[i+1] == base(va, 1)
}

spec fn legal(s: Plan, c: Call) -> bool {
    let f = c.service;
    let a = c.args;
    let k = c.caps;
    if c.op == 1 {
        f == 51 && k == seq![2int] && a.len() == 6 && a[2] == 0 && a[3] == 0
        && a[4] == s.next && allocation(s.next, a[0], a[1], a[5])
        && s.used % bytes(s.next) == 0 && s.used + a[5]*bytes(s.next) <= 65536
    } else if c.op == 54 {
        f == 6 && k == seq![256int] && a.len() == 0 && s.next > 256 && !s.assigned
    } else if c.op == 44 {
        let i = s.tables.len() as int;
        f == 257 + i && i < 4 && s.next > f && s.assigned && k == seq![256int]
        && a.len() == 2 && a[1] == 3 && a[0] < 0x10000000000
        && (i == 0 || (i == 2 && base(a[0], 0) != s.tables[0])
            || (i % 2 == 1 && s.tables[i-1] == base(a[0], 0)))
    } else if c.op == 47 {
        (f == 22 || f == 23) && k.len() == 0 && a.len() == 0 && s.pages[index(f)].space == 3
    } else if c.op == 46 {
        let i = index(f);
        i >= 0 && f < s.next && k.len() == 1 && a.len() == 3
        && (a[1] == 2 || a[1] == 3) && (a[2] == 3 || a[2] == 7)
        && a[0] % 4096 == 0 && a[0] < 0x10000000000 && vacant(s.pages, k[0], a[0], i, 10)
        && ((k[0] == 3 && s.pages[i].space == 3 && s.pages[i].va == a[0])
            || (k[0] == 256 && s.pages[i].space == 0
                && (covered(s, a[0], 0) || covered(s, a[0], 2))))
    } else if c.op == 21 {
        f == 264 && k == seq![2int] && s.next > 265 && s.slot == -1
        && a.len() == 5 && a[0] < 64 && a[1] == 6 && a[2] == 265 && a[3] == 64 && a[4] <= 3
    } else if c.op == 33 {
        f == 18 && k == seq![14int] && a == seq![1000int, 1000int, 0int, 0int, 0int]
    } else {
        c.op == 8 && f == 1 && k == seq![1int, 14int, 0int]
        && a.len() == 2 && a[1] <= a[0] <= s.maximum
    }
}

spec fn apply(s: Plan, c: Call) -> Plan {
    let f = c.service;
    let a = c.args;
    if c.op == 1 { Plan { next: s.next+a[5], used: s.used+bytes(s.next)*a[5], ..s } }
    else if c.op == 54 { Plan { assigned: true, ..s } }
    else if c.op == 44 { Plan { tables: s.tables.push(base(a[0], s.tables.len() as int)), ..s } }
    else if c.op == 47 || c.op == 46 {
        let p = if c.op == 47 { page(f, 0, 0, 0) }
            else { page(f, c.caps[0], a[0], a[1] + if a[2] == 3 { 4int } else { 0int }) };
        Plan { pages: s.pages.update(index(f), p), ..s }
    } else if c.op == 21 { Plan { slot: a[0], object: a[2], rights: a[4], ..s } }
    else if c.op == 33 { Plan { budget: a[0], period: a[1], ..s } }
    else if c.op == 8 { Plan { maximum: a[0], priority: a[1], ..s } }
    else { s }
}

spec fn usable(s: Plan) -> bool {
    let p = s.pages;
    p[0].space == 3 && p[0].va == 0x400000 && p[0].rights >= 6
    && p[1].space == 3 && p[1].va == 0x401000 && p[1].rights >= 2
    && p[5] == page(10, 3, 0x405000, 3)
}

struct Build { s: Plan, ok: bool }

spec fn build(i: int) -> Build
    decreases i
{
    if i <= 0 { Build { s: boot(), ok: usable(boot()) } }
    else {
        let prior = build(i-1);
        let c = image()[i-1];
        let t = apply(prior.s, c);
        Build { s: t, ok: prior.ok && legal(prior.s, c) && usable(t) }
    }
}

spec fn prepared(s: Plan) -> bool {
    s.next == 266 && s.used == 0x9840 && s.assigned
    && s.tables == seq![0int, 0x400000int, 0xffc0000000int, 0xffffe00000int]
    && s.pages == seq![
        page(19, 3, 0x400000, 6), page(20, 3, 0x401000, 2), page(21, 3, 0x402000, 3),
        page(22, 256, 0x400000, 6), page(23, 256, 0x401000, 3),
        page(10, 3, 0x405000, 3), page(9, 3, 0x406000, 3),
        page(261, 256, 0xffffffc000, 3), page(262, 256, 0xffffffd000, 3),
        page(263, 256, 0xfffffff000, 3),
    ]
    && s.slot == 1 && s.object == 265 && s.rights == 2
    && s.priority == 0 && s.maximum == 0 && s.budget == 1000 && s.period == 1000
}

spec fn configure(c: Call) -> bool {
    c.service == 1 && c.op == 5 && c.caps == seq![264int, 256int, 263int]
    && c.args == seq![58int, 0int, 0xfffffff000int]
}

proof fn construction()
    ensures image().len() == 24, build(23).ok, prepared(build(23).s), configure(image()[23]),
{
    assert(image().len() == 24 && build(23).ok) by(compute_only);
    assert(prepared(build(23).s)) by(compute_only);
    assert(configure(image()[23])) by(compute_only);
}

// A cut is a boundary between calls, individual kernel root updates or
// landing instructions. Track an arbitrary integer register r in 0..31.
// A clear flag means the corresponding overwrite has actually happened.
struct Cut {
    i: int, cs: int, vs: int, buffer: int, failed: bool, stopped: bool,
    stack: bool, tls: bool, flags: bool, cleared: bool,
}

enum Event { Pause, Fault, Error, Next, Invoke(int) }

spec fn start() -> Cut {
    Cut { i: 0, cs: 2, vs: 3, buffer: 10, failed: false, stopped: false,
          stack: false, tls: false, flags: false, cleared: false }
}

spec fn regain(s: Plan, slot: int) -> bool {
    slot == s.slot && (s.object != 265 || s.rights != 2)
}

spec fn step(x: Cut, e: Event, c: Call, s: Plan, r: int) -> Cut {
    let i = x.i;
    if x.stopped || e == Event::Pause { x }
    else if e == Event::Fault { Cut { stopped: true, ..x } }
    else if i == 70 {
        // Only the running component can make a new request. A non-receive
        // grant would conservatively allow recovery of the privileged table.
        match e {
            Event::Invoke(slot) => if regain(s, slot) { Cut { cs: 2, ..x } } else { x },
            _ => x,
        }
    } else if e == Event::Error && i <= 30 {
        // Overapproximate errors even between kernel writes. If the new
        // translation is active, a nonzero reply goes to its CBNZ. The old
        // mapping has a checked error loop. No translation means a fault.
        if x.vs == 256 { Cut { i: 31, failed: true, ..x } }
        else { Cut { failed: true, stopped: true, ..x } }
    } else if e != Event::Next { x }
    else if i < 24 {
        // 23 successful construction calls and entry into self-Configure.
        Cut { i: i+1, ..x }
    } else if i == 24 { Cut { i: 25, cs: 0, ..x } }
    else if i == 25 { Cut { i: 26, cs: c.caps[0], ..x } }
    else if i == 26 { Cut { i: 27, vs: 0, ..x } }
    else if i == 27 { Cut { i: 28, vs: c.caps[1], ..x } }
    else if i == 28 { Cut { i: 29, buffer: 0, ..x } }
    else if i == 29 { Cut { i: 30, buffer: c.caps[2], ..x } }
    else if i == 30 { Cut { i: 31, ..x } } // successful return to 0x4000c0
    else if i == 31 && x.failed { Cut { stopped: true, ..x } }
    else if i == 35 { Cut { i: 36, stack: true, ..x } }
    else if i == 36 { Cut { i: 37, tls: true, ..x } }
    else if i == 37 { Cut { i: 38, flags: true, ..x } }
    else if i == 38+r { Cut { i: i+1, cleared: true, ..x } }
    else { Cut { i: i+1, ..x } } // guard, construct SP, other GPR or final branch
}

spec fn safe(x: Cut, r: int) -> bool {
    let i = x.i;
    0 <= i <= 70 && (x.failed ==> i <= 31 && (i == 31 || x.stopped))
    && (!x.failed ==> (
        x.cs == (if i <= 24 { 2int } else if i == 25 { 0int } else { 264int })
        && x.vs == (if i <= 26 { 3int } else if i == 27 { 0int } else { 256int })
        && x.buffer == (if i <= 28 { 10int } else if i == 29 { 0int } else { 263int })
        && (i >= 36 ==> x.stack) && (i >= 37 ==> x.tls) && (i >= 38 ==> x.flags)
        && (i > 38+r ==> x.cleared)))
}

// M3.8. Only a Next event can complete a call. Configure starts at cut
// 23, installs the three bindings and succeeds only on the return at 30.
spec fn succeeds(x: Cut, e: Event) -> bool {
    !x.stopped && !x.failed && e == Event::Next && (x.i < 23 || x.i == 30)
}

spec fn completed(x: Cut) -> int {
    if x.i < 23 { x.i } else if x.i >= 31 && !x.failed { 24 } else { 23 }
}

proof fn preserve(x: Cut, e: Event, c: Call, s: Plan, r: int)
    requires 0 <= r < 31, safe(x, r), configure(c), prepared(s),
    ensures safe(step(x, e, c, s, r), r),
        completed(step(x, e, c, s, r)) == completed(x) + if succeeds(x, e) { 1int } else { 0int },
        !step(x, e, c, s, r).failed ==> step(x, e, c, s, r).i ==
            (if x.stopped || x.i == 70 || e != Event::Next { x.i } else { x.i+1 }),
        x.failed ==> step(x, e, c, s, r).failed,
        x.stopped ==> step(x, e, c, s, r) == x,
        e == Event::Error && x.i <= 30 && !x.stopped ==> step(x, e, c, s, r).failed,
        e == Event::Fault ==> step(x, e, c, s, r).stopped,
        e == Event::Pause ==> step(x, e, c, s, r) == x,
{}

spec fn run(events: Seq<Event>, n: int, r: int) -> Cut
    decreases n
{
    if n <= 0 { start() }
    else { step(run(events, n-1, r), events[n-1], image()[23], build(23).s, r) }
}

proof fn reachable(events: Seq<Event>, n: int, r: int)
    requires 0 <= r < 31, 0 <= n <= events.len(),
    ensures safe(run(events, n, r), r),
    decreases n
{
    if n > 0 {
        construction();
        reachable(events, n-1, r);
        preserve(run(events, n-1, r), events[n-1], image()[23], build(23).s, r);
    }
}

// Fold the events, recording the call at the pre-event cut, independently
// of how far step advances. The last call changes Cut bindings, not Plan.
struct History { calls: Seq<Call>, graph: Plan }

spec fn history(events: Seq<Event>, n: int, r: int) -> History
    decreases n
{
    if n <= 0 { History { calls: seq![], graph: boot() } }
    else {
        let h = history(events, n-1, r);
        let x = run(events, n-1, r);
        if succeeds(x, events[n-1]) {
            let c = image()[if x.i == 30 { 23int } else { x.i }];
            History { calls: h.calls.push(c),
                graph: if x.i == 30 { h.graph } else { apply(h.graph, c) } }
        } else { h }
    }
}

proof fn execution(events: Seq<Event>, n: int, r: int)
    requires 0 <= r < 31, 0 <= n <= events.len(),
    ensures
        history(events, n, r).calls == image().subrange(0, completed(run(events, n, r))),
        history(events, n, r).graph ==
            build(if run(events, n, r).i < 23 { run(events, n, r).i } else { 23int }).s,
        !run(events, n, r).failed ==> run(events, n, r).i <= n,
    decreases n
{
    construction();
    if n > 0 {
        let x = run(events, n-1, r);
        let e = events[n-1];
        execution(events, n-1, r);
        reachable(events, n-1, r);
        preserve(x, e, image()[23], build(23).s, r);
        if succeeds(x, e) {
            let k = completed(x);
            assert(image().subrange(0, k).push(image()[k]) =~= image().subrange(0, k+1));
            if x.i < 23 { assert(build(x.i+1).s == apply(build(x.i).s, image()[x.i])); }
        }
    } else {
        assert(image().subrange(0, 0) =~= Seq::<Call>::empty());
    };
}

proof fn entry(events: Seq<Event>, n: int, r: int, slot: int)
    requires 0 <= r < 31, 0 <= n <= events.len(),
    ensures run(events, n, r).i == 70 ==> (
        n >= 70 && history(events, n, r).calls == image()
        && history(events, n, r).graph == build(23).s
        && prepared(history(events, n, r).graph) && !regain(history(events, n, r).graph, slot)
        && build(23).ok && prepared(build(23).s) && !regain(build(23).s, slot)
        && !run(events, n, r).failed && run(events, n, r).cs == 264
        && run(events, n, r).vs == 256 && run(events, n, r).buffer == 263
        && run(events, n, r).stack && run(events, n, r).tls
        && run(events, n, r).flags && run(events, n, r).cleared),
{
    construction();
    reachable(events, n, r);
    execution(events, n, r);
    assert(image().subrange(0, 24) =~= image());
}

proof fn fail_closed(events: Seq<Event>, i: int, n: int, r: int)
    requires 0 <= r < 31, 0 <= i <= n <= events.len(),
        run(events, i, r).failed || run(events, i, r).stopped,
    ensures run(events, n, r).failed || run(events, n, r).stopped,
        run(events, n, r).failed ==> run(events, n, r).i < 70,
        run(events, i, r).i < 70 ==> run(events, n, r).i < 70,
    decreases n
{
    construction();
    reachable(events, n, r);
    if i < n {
        fail_closed(events, i, n-1, r);
        reachable(events, n-1, r);
        preserve(run(events, n-1, r), events[n-1], image()[23], build(23).s, r);
    }
}

spec fn forward(n: int) -> Seq<Event>
    decreases n
{
    if n <= 0 { seq![] } else { forward(n-1).push(Event::Next) }
}

proof fn witnesses() {
    assert(forward(70).len() == 70 && run(forward(70), 70, 30).i == 70
        && !run(forward(70), 70, 30).stopped) by(compute_only);
    assert(run(forward(28).push(Event::Error).push(Event::Next), 30, 0).stopped)
        by(compute_only);
}

}
