// Fixed-image proof. The launcher fills the single data hole with decoded integers.
// Object names are the slots holding the original caps in the boot CNode.
// See docs/verification/M3-initialiser.md for the correspondence assumptions.
use vstd::prelude::*;

verus! {

struct Call { service: int, op: int, caps: Seq<int>, args: Seq<int> }

spec fn image() -> Seq<Call> {
    seq![] /* EMBEDDED_CALLS */
}

// Exactly one original map-cap per frame. No operation in this fragment can
// duplicate one. A removed mapping has root 0. Access bits are R=2 W=1 X=4.
struct Page { frame: int, root: int, va: int, access: int }

spec fn page(frame: int, root: int, va: int, access: int) -> Page {
    Page { frame, root, va, access }
}

// Sparse 64-slot CNode, initially empty. The fragment rejects a second copy.
struct Node { slot: int, object: int, rights: int }
spec fn empty() -> Node { Node { slot: -1, object: 0, rights: 0 } }

struct State {
    boot: bool, active: bool, runnable: bool,
    next: int, used: int, asid: bool, tables: Seq<int>, pages: Seq<Page>,
    child: Node, setup: Node, root: int, buffer: int,
    budget: int, period: int, sc: int, priority: int, maximum: int, pc: int, sp: int,
}

spec fn start() -> State {
    State {
        boot: true, active: true, runnable: false, next: 256, used: 0,
        asid: false, tables: seq![], child: empty(), setup: empty(),
        root: 0, buffer: 0, budget: 0, period: 0, sc: 0,
        priority: 0, maximum: 0, pc: 0, sp: 0,
        pages: seq![
            page(19, 3, 0x400000, 7), page(20, 3, 0x401000, 7),
            page(21, 3, 0x402000, 7), page(22, 3, 0x403000, 7),
            page(23, 3, 0x404000, 7), page(10, 3, 0x405000, 3),
            page(9, 3, 0x406000, 3), page(261, 0, 0, 0),
            page(262, 0, 0, 0), page(263, 0, 0, 0),
        ],
    }
}

// The only supported retypes extend a contiguous typed prefix at 0x60250000.
// Each tuple fixes object type, size argument, multiplicity and bytes per object.
spec fn allocation(dst: int, kind: int, bits: int, n: int, size: int) -> bool {
    (dst == 256 && kind == 8 && bits == 0 && n == 1 && size == 8192)
    || (dst == 257 && kind == 11 && bits == 0 && n == 4 && size == 4096)
    || (dst == 261 && kind == 9 && bits == 0 && n == 3 && size == 4096)
    || (dst == 264 && kind == 1 && bits == 0 && n == 1 && size == 2048)
    || (dst == 265 && kind == 4 && bits == 6 && n == 2 && size == 2048)
    || (dst == 267 && kind == 5 && bits == 8 && n == 1 && size == 256)
    || (dst == 268 && kind == 3 && bits == 0 && n == 1 && size == 64)
}

spec fn size(dst: int) -> int {
    if dst == 256 { 8192 } else if dst <= 261 { 4096 } else if dst <= 265 { 2048 }
    else if dst == 267 { 256 } else { 64 }
}

spec fn index(f: int) -> int {
    if f >= 19 && f <= 23 { f - 19 } else if f >= 261 && f <= 263 { f - 254 } else { -1 }
}

spec fn vacant(p: Seq<Page>, root: int, va: int, except: int, i: int) -> bool
    decreases i
{
    i <= 0 || ((i - 1 == except || p[i-1].root != root || p[i-1].va != va)
        && vacant(p, root, va, except, i-1))
}

spec fn base(va: int, level: int) -> int {
    let span: int = if level % 2 == 0 { 0x40000000 } else { 0x200000 };
    va - va % span
}

spec fn mapped(s: State, va: int, i: int) -> bool {
    s.tables.len() > i+1 && s.tables[i] == base(va, 0) && s.tables[i+1] == base(va, 1)
}

// Partial kernel semantics. Reject unsupported modes, including any operation
// outside the typed boot slots and any use of the old CSpace after SetSpace.
spec fn enabled(s: State, c: Call) -> bool {
    let f = c.service;
    let a = c.args;
    let k = c.caps;
    s.active && (
    if c.op == 12 {
        f == 1 && a.len() == 0 && k.len() == 0
        && (s.boot || (s.setup.slot == f && s.setup.object == 1))
    } else if !s.boot { false }
    else if c.op == 1 {
        f == 51 && k == seq![2int] && a.len() == 6 && a[2] == 0 && a[3] == 0
        && a[4] == s.next && allocation(s.next, a[0], a[1], a[5], size(s.next))
        && s.used % size(s.next) == 0 && s.used + a[5]*size(s.next) <= 65536
    } else if c.op == 54 {
        f == 6 && k == seq![256int] && a.len() == 0 && s.next > 256 && !s.asid
    } else if c.op == 44 {
        let i = s.tables.len() as int;
        f == 257 + i && i < 4 && s.next > f && s.asid && k == seq![256int]
        && a.len() == 2 && a[1] == 3 && a[0] < 0x10000000000
        && (i == 0 || (i == 2 && base(a[0], 0) != s.tables[0])
            || (i % 2 == 1 && s.tables[i-1] == base(a[0], 0)))
    } else if c.op == 47 {
        (f == 22 || f == 23) && k.len() == 0 && a.len() == 0
        && s.pages[index(f)].root == 3
    } else if c.op == 46 {
        let i = index(f);
        i >= 0 && f < s.next && k.len() == 1 && a.len() == 3
        && (a[1] == 2 || a[1] == 3) && (a[2] == 3 || a[2] == 7)
        && a[0] % 4096 == 0 && a[0] < 0x10000000000
        && vacant(s.pages, k[0], a[0], i, 10)
        && ((k[0] == 3 && s.pages[i].root == 3 && s.pages[i].va == a[0])
            || (k[0] == 256 && s.pages[i].root == 0
                && (mapped(s, a[0], 0) || mapped(s, a[0], 2))))
    } else if c.op == 21 {
        k == seq![2int] && a.len() == 5 && a[0] < 64 && a[1] == 6 && a[3] == 64
        && f < s.next && ((f == 265 && s.child == empty()) || (f == 266 && s.setup == empty()))
        && ((a[2] == 268 && s.next > 268 && a[4] <= 3) || (a[2] == 1 && a[4] == 15))
    } else if c.op == 33 {
        f == 18 && s.next > 267 && k == seq![267int] && s.sc == 0
        && a == seq![1000int, 1000int, 0int, 0int, 0int]
    } else if f == 264 && s.next > 264 && !s.runnable {
        if c.op == 5 {
            k == seq![265int, 256int, 263int] && a == seq![58int, 0int, 0xfffffff000int]
            && s.next > 265 && s.asid && s.pages[9] == page(263, 256, a[2], 3)
        } else if c.op == 8 {
            k == seq![1int, 267int, 0int] && s.budget > 0 && s.sc == 0
            && a.len() == 2 && a[1] <= a[0] && a[0] <= 255
        } else if c.op == 3 {
            k.len() == 0 && a.len() == 4 && a[0] == 0 && a[1] == 2
            && a[2] % 4 == 0 && a[3] % 16 == 0
        } else { c.op == 13 && k.len() == 0 && a.len() == 0 }
    } else {
        c.op == 11 && f == 1 && s.next > 266 && k == seq![0int, 266int, 3int]
        && a == seq![58int, 0int]
    })
}

spec fn effect(s: State, c: Call) -> State {
    let f = c.service;
    let a = c.args;
    let k = c.caps;
    if c.op == 1 {
        State { next: s.next + a[5], used: s.used + size(s.next)*a[5], ..s }
    } else if c.op == 54 { State { asid: true, ..s } }
    else if c.op == 44 {
        State { tables: s.tables.push(base(a[0], s.tables.len() as int)), ..s }
    } else if c.op == 47 || c.op == 46 {
        let p = if c.op == 47 { page(f, 0, 0, 0) }
            else { page(f, k[0], a[0], a[1] + if a[2] == 3 { 4int } else { 0int }) };
        State { pages: s.pages.update(index(f), p), ..s }
    } else if c.op == 21 {
        let cap = Node { slot: a[0], object: a[2], rights: a[4] };
        if f == 265 { State { child: cap, ..s } } else { State { setup: cap, ..s } }
    } else if c.op == 33 { State { budget: a[0], period: a[1], ..s } }
    else if c.op == 5 { State { root: k[0], buffer: k[2], ..s } }
    else if c.op == 8 { State { sc: k[1], maximum: a[0], priority: a[1], ..s } }
    else if c.op == 3 { State { pc: a[2], sp: a[3], ..s } }
    else if c.op == 13 { State { runnable: true, ..s } }
    else if c.op == 11 { State { boot: false, ..s } }
    else if c.op == 12 { State { active: false, ..s } }
    else { s }
}

// Independent contract-v2 postcondition. The sparse domain is exhaustive.
// Fault endpoints, notification bindings, badges and extra actors are absent
// initially and no enabled transition installs one.
spec fn prepared(s: State) -> bool {
    s.next == 269 && s.used == 0xa940 && s.asid
    && s.tables == seq![0int, 0x200000int, 0xffc0000000int, 0xffffe00000int]
    && s.pages == seq![
        page(19, 3, 0x400000, 6), page(20, 3, 0x401000, 2), page(21, 3, 0x402000, 3),
        page(22, 256, 0x200000, 6), page(23, 256, 0x201000, 3),
        page(10, 3, 0x405000, 3), page(9, 3, 0x406000, 3),
        page(261, 256, 0xffffffc000, 3), page(262, 256, 0xffffffd000, 3),
        page(263, 256, 0xfffffff000, 3),
    ]
    && s.child == (Node { slot: 1, object: 268, rights: 2 })
    && s.setup == (Node { slot: 1, object: 1, rights: 15 })
    && s.root == 265 && s.buffer == 263 && s.sc == 267
    && s.budget == 1000 && s.period == 1000 && s.priority == 0 && s.maximum == 0
    && s.pc == 0x200000 && s.sp == 0xffffffe000
}

spec fn retired(s: State) -> bool {
    !s.active && !s.boot && s.runnable && prepared(s)
}

// One core, one domain. A tie is conservatively allowed to dispatch the child.
spec fn dispatch(s: State, eligible: bool) -> bool {
    s.runnable && (!s.active || !eligible || s.priority >= 255)
}

spec fn accessible(s: State) -> bool {
    let p = s.pages;
    p[0].root == 3 && p[0].va == 0x400000 && p[0].access >= 6
    && p[1].root == 3 && p[1].va == 0x401000 && p[1].access >= 2
    && p[5] == page(10, 3, 0x405000, 3)
}

struct Run { s: State, legal: bool, safe: bool }

// Accumulate all proper prefixes. On an error the machine stops issuing
// calls. Both sides of every returning transition are checked for dispatch.
spec fn run(calls: Seq<Call>, n: int) -> Run
    decreases n
{
    if n <= 0 { Run { s: start(), legal: true, safe: true } }
    else {
        let r = run(calls, n-1);
        let c = calls[n-1];
        let t = effect(r.s, c);
        Run {
            s: t,
            legal: r.legal && n <= calls.len() && enabled(r.s, c),
            safe: r.safe && r.s.active && accessible(r.s) && !dispatch(r.s, true)
                && r.s.priority < 255 && accessible(t) && (!t.runnable || prepared(t)),
        }
    }
}

proof fn construction()
    ensures run(image(), 31).legal, run(image(), 31).safe, retired(run(image(), 31).s),
{
    assert(image().len() == 31 && run(image(), 31).legal) by(compute_only);
    assert(run(image(), 31).safe && retired(run(image(), 31).s)) by(compute_only);
}

proof fn scheduling_witness() {
    assert(run(image(), 29).s.boot && dispatch(run(image(), 29).s, false)) by(compute_only);
    assert(run(image(), 30).s.active && !dispatch(run(image(), 30).s, true)) by(compute_only);
    assert(dispatch(run(image(), 31).s, true)) by(compute_only);
}

// Every proper success prefix, including zero, is also the state immediately
// before a possible rejected call. An error may have other effects, provided
// it preserves setup eligibility and cannot raise the child's priority.
proof fn prefix(calls: Seq<Call>, n: int, i: int)
    requires 0 <= i < n, run(calls, n).safe,
    ensures run(calls, i).s.active, run(calls, i).s.priority < 255, !dispatch(run(calls, i).s, true),
    decreases n
{
    if i < n-1 { prefix(calls, n-1, i); }
}

proof fn failure_stop(i: int, failed: State)
    requires 0 <= i < 31, failed.active, failed.priority <= run(image(), i).s.priority,
    ensures !dispatch(run(image(), i).s, true), !dispatch(failed, true),
{
    construction();
    prefix(image(), 31, i);
}

// Project through the current CSpace. The initial root (including its
// self-reference) has no user path once both new roots have been installed.
spec fn lookup(node: Node, cptr: int) -> int {
    if 0 <= cptr < 64 && cptr == node.slot { node.object } else { 0 }
}

// Overapproximate *any* authority change by its necessary first source.
// Setup execution, a management/transfer capability, or another user sender
// could change arbitrary fields. The closed two-user system has no third
// sender, queued transfer, fault endpoint or debug channel. Local computation,
// private data writes, waits, scheduling and faults may change non-authority
// state, projected away. The runnable field records Resume, not later waits.
spec fn step(s: State, t: State, cptr: int) -> bool {
    let obj = lookup(s.child, cptr);
    t == s || s.active || s.root != 265
        || (obj != 0 && (obj != 268 || s.child.rights != 2))
}

proof fn no_first_change(s: State, t: State, cptr: int)
    requires retired(s), step(s, t, cptr),
    ensures t == s, retired(t), !t.boot, !t.active,
        lookup(s.child, cptr) == 0 || lookup(s.child, cptr) == 268,
        lookup(s.setup, 1) == 1,
{}

spec fn path(states: Seq<State>, choices: Seq<int>, n: int) -> bool
    decreases n
{
    n <= 0 || (path(states, choices, n-1)
        && step(states[n-1], states[n], choices[n-1]))
}

proof fn retirement(states: Seq<State>, choices: Seq<int>, n: int)
    requires 0 <= n < states.len(), n <= choices.len(), retired(states[0]),
        path(states, choices, n),
    ensures states[n] == states[0], retired(states[n]),
    decreases n
{
    if n > 0 {
        retirement(states, choices, n-1);
        no_first_change(states[n-1], states[n], choices[n-1]);
    }
}

proof fn handover(states: Seq<State>, choices: Seq<int>, n: int, slot: int)
    requires 0 <= n < states.len(), n <= choices.len(),
        states[0] == run(image(), 31).s, path(states, choices, n),
    ensures retired(states[n]), !states[n].active, !states[n].boot,
        lookup(states[n].child, slot) == (if slot == 1 { 268int } else { 0int }),
{
    construction();
    retirement(states, choices, n);
}

}
