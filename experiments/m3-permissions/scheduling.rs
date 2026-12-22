// M3.2j–m. Checked in the same Verus crate as the decoded invocation plan.
// Project the pinned kernel onto just the fields that can affect first dispatch.
// See docs/verification/M3-scheduling.md for the correspondence and limits.

verus! {

// Additional check independent of the old dispatch(..., true) calculation.
// Typed object identities and guards are established by construction(). No
// domain, endpoint, unbind, yield, priority or SC operation on setup is allowed.
spec fn schedule_call(c: Call, index: int) -> bool {
    let op = c.op;
    if index == 28 { op == 13 && c.service == 264 }
    else if index == 29 { op == 11 && c.service == 1 && c.caps == seq![0int, 266int, 3int] }
    else if index == 30 { op == 12 && c.service == 1 }
    else if op == 33 { c.service == 18 && c.caps == seq![267int] }
    else if op == 8 { c.service == 264 && c.args == seq![0int, 0int] }
    else if op == 3 { c.service == 264 && c.args[0] == 0 }
    else if op == 5 { c.service == 264 }
    else { op == 1 || op == 21 || op == 44 || op == 46 || op == 47 || op == 54 }
}

spec fn projected(calls: Seq<Call>, n: int) -> bool
    decreases n
{
    n <= 0 || (schedule_call(calls[n-1], n-1) && projected(calls, n-1))
}

proof fn projection(calls: Seq<Call>, n: int, i: int)
    requires 0 <= i < n <= calls.len(), projected(calls, n),
    ensures schedule_call(calls[i], i),
    decreases n
{
    if i < n-1 { projection(calls, n-1, i); }
}

// scPeriod zero. The two refill amounts have constant sum. The head time
// is set once by refill_new. No supported operation reconfigures this SC.
struct Budget { head: int, tail: int, ready_at: int, now: int, postponed: bool }

spec fn sound(b: Budget) -> bool {
    1250 <= b.head && 0 <= b.tail && b.head + b.tail == 312500
    && 0 <= b.ready_at <= b.now && !b.postponed
}

// Total usage since last commit, including pending ticks. Independent of
// the sample time to cover even the largest representable accounting input.
struct Entry {
    now: int, usage: int, commit: bool, expired: bool,
    outcome: Outcome,
}

enum Outcome { Interrupt, Retry, Error, Success }
enum Action { Current, Choose, Candidate }

spec fn enough(b: Budget, e: Entry) -> bool {
    e.usage <= b.head && b.head - e.usage >= 1250
}

spec fn charge(b: Budget, e: Entry) -> Budget {
    if !enough(b, e) {
        // chargeBudget → endTimeslice. The timeout path requires a nonzero period.
        let restored = b.head + b.tail;
        Budget { head: restored, tail: 0, now: e.now,
            postponed: b.ready_at > e.now || restored < 1250, ..b }
    } else if e.commit {
        Budget { head: b.head - e.usage, tail: b.tail + e.usage, now: e.now, ..b }
    } else {
        Budget { now: e.now, ..b }
    }
}

proof fn refill(b: Budget, e: Entry)
    requires sound(b), e.now >= b.now, e.usage >= 0,
    ensures sound(charge(b, e)), charge(b, e).ready_at == b.ready_at,
        0 <= charge(b, e).head <= 312500, 0 <= charge(b, e).tail <= 312500,
{}

// Scheduler cut before user return. 1 = Running, 2 = Restart, 0 = Inactive.
// An invocation error enters the compiled closed loop. Conservatively allow
// a ready child on every error, even before its creation. No rollback needed.
struct Cut { budget: Budget, count: int, failed: bool, state: int, child: bool }

spec fn valid(x: Cut) -> bool {
    sound(x.budget) && 0 <= x.count <= 31
    && (if x.count == 31 { !x.failed && x.state == 0 } else { x.state == 1 || x.state == 2 })
    && (if x.failed { x.child } else { x.child == (x.count >= 29) })
}

spec fn initial(b: Budget) -> Cut {
    Cut { budget: b, count: 0, failed: false, state: 1, child: false }
}

spec fn advance(x: Cut, c: Call, e: Entry) -> Cut {
    let budget = charge(x.budget, e);
    if x.failed || e.outcome == Outcome::Interrupt {
        Cut { budget, state: 1, ..x }
    } else if !enough(x.budget, e) || e.expired || e.outcome == Outcome::Retry {
        Cut { budget, state: 2, ..x }
    } else if e.outcome == Outcome::Error {
        Cut { budget, failed: true, state: 1, child: true, ..x }
    } else {
        Cut { budget, count: x.count + 1, failed: false,
            state: if c.op == 12 { 0 } else { 1 },
            child: x.child || c.op == 13 }
    }
}

// isSchedulable restricted to the boot SC (bound, two refills), both actors
// in domain 0. An expired domain rotates to the sole schedule entry. Consider
// all three scheduler actions even if the concrete kernel forces a reschedule.
spec fn available(x: Cut) -> bool {
    (x.state == 1 || x.state == 2) && !x.budget.postponed
}

spec fn selects_child(x: Cut, action: Action, root_prio: int, child_prio: int) -> bool {
    let queued = available(x);
    let highest = if queued && root_prio > child_prio { root_prio } else { child_prio };
    let from_queue = x.child && highest == child_prio;
    if !x.child { false }
    else if action == Action::Current && queued { false }
    else if action == Action::Candidate {
        // schedule enqueues a schedulable current thread before fastfail.
        let fastfail = child_prio < root_prio;
        if fastfail && child_prio != highest { from_queue }
        else if queued && child_prio == root_prio { from_queue }
        else { true }
    } else { from_queue }
}

proof fn arbitration(x: Cut, a: Action)
    requires valid(x),
    ensures selects_child(x, a, 255, 0) == (x.count == 31),
        available(x) == (x.count < 31),
{}

// M3.8. An exhausted or expired attempt retries, including a nominal
// Success. No further setup call succeeds in the error loop.
spec fn succeeds(x: Cut, e: Entry) -> bool {
    !x.failed && enough(x.budget, e) && !e.expired && e.outcome == Outcome::Success
}

proof fn preserve(x: Cut, c: Call, e: Entry)
    requires valid(x), x.count < 31, schedule_call(c, x.count),
        e.now >= x.budget.now, e.usage >= 0,
    ensures valid(advance(x, c, e)),
        advance(x, c, e).count == x.count + if succeeds(x, e) { 1int } else { 0int },
        x.failed ==> advance(x, c, e).failed,
        enough(x.budget, e) && !e.expired && e.outcome == Outcome::Error
            ==> advance(x, c, e).failed,
        advance(x, c, e).count == 31 ==> x.count == 30 && !x.failed
            && e.outcome == Outcome::Success && enough(x.budget, e) && !e.expired && c.op == 12,
{
    refill(x.budget, e);
}

// All finite interleavings up to first dispatch, including arbitrarily many
// interrupts during an error spin. Once self-suspended no setup step is allowed.
spec fn trace(calls: Seq<Call>, xs: Seq<Cut>, es: Seq<Entry>, n: int) -> bool
    decreases n
{
    if n <= 0 { xs[0] == initial(xs[0].budget) && sound(xs[0].budget) }
    else {
        let x = xs[n-1];
        let e = es[n-1];
        trace(calls, xs, es, n-1) && x.count < 31 && e.now >= x.budget.now
        && e.usage >= 0 && xs[n] == advance(x, calls[x.count], e)
    }
}

proof fn reachable(calls: Seq<Call>, xs: Seq<Cut>, es: Seq<Entry>, n: int)
    requires calls.len() == 31, projected(calls, 31),
        0 <= n < xs.len(), n <= es.len(), trace(calls, xs, es, n),
    ensures valid(xs[n]), xs[n].count == 31 ==> n > 0 && xs[n-1].count == 30
        && es[n-1].outcome == Outcome::Success && calls[30].op == 12,
    decreases n
{
    if n > 0 {
        reachable(calls, xs, es, n-1);
        let x = xs[n-1];
        projection(calls, 31, x.count);
        preserve(x, calls[x.count], es[n-1]);
    }
}

proof fn error_latched(calls: Seq<Call>, xs: Seq<Cut>, es: Seq<Entry>, n: int, i: int)
    requires 0 <= i <= n < xs.len(), n <= es.len(), trace(calls, xs, es, n), xs[i].failed,
    ensures xs[n].failed,
    decreases n
{
    if i < n { error_latched(calls, xs, es, n-1, i); }
}

// Fold successful invocations using the call attempted at each pre-event
// cut. Do not infer success or graph updates from the resulting counter.
struct History { calls: Seq<Call>, graph: State }

spec fn history(calls: Seq<Call>, xs: Seq<Cut>, es: Seq<Entry>, n: int) -> History
    decreases n
{
    if n <= 0 { History { calls: seq![], graph: start() } }
    else {
        let h = history(calls, xs, es, n-1);
        let x = xs[n-1];
        if succeeds(x, es[n-1]) {
            let c = calls[x.count];
            History { calls: h.calls.push(c), graph: effect(h.graph, c) }
        } else { h }
    }
}

proof fn execution(calls: Seq<Call>, xs: Seq<Cut>, es: Seq<Entry>, n: int)
    requires calls.len() == 31, projected(calls, 31),
        0 <= n < xs.len(), n <= es.len(), trace(calls, xs, es, n),
    ensures history(calls, xs, es, n).calls == calls.subrange(0, xs[n].count),
        history(calls, xs, es, n).graph == run(calls, xs[n].count).s,
        xs[n].count <= n,
    decreases n
{
    if n > 0 {
        execution(calls, xs, es, n-1);
        reachable(calls, xs, es, n-1);
        let x = xs[n-1];
        let k = x.count;
        projection(calls, 31, k);
        preserve(x, calls[k], es[n-1]);
        if succeeds(x, es[n-1]) {
            assert(calls.subrange(0, k).push(calls[k]) =~= calls.subrange(0, k+1));
            assert(run(calls, k+1).s == effect(run(calls, k).s, calls[k]));
        }
    } else {
        assert(calls.subrange(0, 0) =~= Seq::<Call>::empty());
    };
}

proof fn first_dispatch(xs: Seq<Cut>, es: Seq<Entry>, n: int, action: Action, i: int)
    requires 0 <= n < xs.len(), n <= es.len(), trace(image(), xs, es, n),
    ensures
        xs[n].count < 31 ==> available(xs[n]),
        xs[n].count < 31 ==> !selects_child(xs[n], action, 255, 0),
        0 <= i <= n && xs[i].failed ==> !selects_child(xs[n], action, 255, 0),
        selects_child(xs[n], action, 255, 0) ==> (
            xs[n].count == 31 && !xs[n].failed && n > 0 && xs[n-1].count == 30
            && es[n-1].outcome == Outcome::Success && retired(run(image(), 31).s)
            && n >= 31 && history(image(), xs, es, n).calls == image()
            && history(image(), xs, es, n).graph == run(image(), 31).s
            && retired(history(image(), xs, es, n).graph)),
{
    assert(image().len() == 31 && projected(image(), 31)) by(compute_only);
    reachable(image(), xs, es, n);
    execution(image(), xs, es, n);
    assert(image().subrange(0, 31) =~= image());
    if 0 <= i <= n && xs[i].failed { error_latched(image(), xs, es, n, i); }
    arbitration(xs[n], action);
    construction();
}

// Exhibit a trace accepted by the same relation as first_dispatch.
struct Example { xs: Seq<Cut>, es: Seq<Entry> }
spec fn witness(n: int) -> Example
    decreases n
{
    if n <= 0 {
        let b = Budget { head: 312500, tail: 0, now: 1, ready_at: 1, postponed: false };
        Example { xs: seq![initial(b)], es: seq![] }
    } else {
        let w = witness(n-1);
        let e = Entry { now: n+1, usage: 1, commit: true, expired: false, outcome: Outcome::Success };
        Example { xs: w.xs.push(advance(w.xs[n-1], image()[n-1], e)), es: w.es.push(e) }
    }
}

spec fn example(w: Example) -> bool {
    w.xs.len() == 32 && w.es.len() == 31 && trace(image(), w.xs, w.es, 31)
    && w.xs[31].count == 31 && selects_child(w.xs[31], Action::Choose, 255, 0)
    && w.xs[29].child && w.xs[29].count == 29
    // Losing setup to an unhandled fault or replaying an earlier clock
    // sample at exhaustion is outside the trace. Both expose the old risk.
    && selects_child(Cut { state: 0, ..w.xs[29] }, Action::Choose, 255, 0)
    && selects_child(advance(w.xs[29], image()[29], Entry {
        now: 0, usage: 312500, commit: true, expired: false, outcome: Outcome::Interrupt,
    }), Action::Choose, 255, 0)
}

spec fn window() -> bool {
    let w = witness(29);
    let s = w.xs[29];
    let retry = Entry { now: s.budget.now + s.budget.head,
        usage: s.budget.head, commit: true, expired: false, outcome: Outcome::Success };
    let a = advance(s, image()[29], retry);
    let fail = Entry { now: retry.now + 1, usage: 1, commit: false,
        expired: false, outcome: Outcome::Error };
    let b = advance(a, image()[29], fail);
    trace(image(), w.xs.push(a).push(b), w.es.push(retry).push(fail), 31)
        && a.count == 29 && a.budget.head == 312500 && a.budget.tail == 0
        && b.count == 29 && b.failed && !selects_child(b, Action::Choose, 255, 0)
}

proof fn witnesses() {
    assert(example(witness(31))) by(compute_only);
    assert(window()) by(compute_only);
}

}
