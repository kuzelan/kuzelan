#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

type Store = [[Option<u32>; 3]; 2];

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
struct Grant {
    tenant: u8,
    key: u8,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
struct Context {
    caller: u8,
    grant: Option<Grant>,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
struct Request {
    tenant: u8,
    key: u8,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, PartialEq)]
enum Outcome {
    Denied,
    Missing,
    Value(u32),
}

#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures result == policy(*store, context, request),
))]
fn read(store: &Store, context: Context, request: Request) -> Outcome {
    let Some(grant) = context.grant else {
        return Outcome::Denied;
    };
    if context.caller >= 2
        || request.tenant != context.caller
        || grant.tenant != context.caller
        || grant.key != request.key
        || request.key >= 3
        || request.key == 1
    {
        return Outcome::Denied;
    }
    let row = context.caller as usize;
    match store[row][request.key as usize] {
        Some(value) => Outcome::Value(value),
        None => Outcome::Missing,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
spec fn permitted(c: Context, q: Request) -> bool {
    (c.caller == 0 || c.caller == 1)
        && q.tenant == c.caller
        && (q.key == 0 || q.key == 2)
        && c.grant == Some(Grant { tenant: c.caller, key: q.key })
}

spec fn policy(s: Store, c: Context, q: Request) -> Outcome {
    if permitted(c, q) {
        match s[c.caller as int][q.key as int] {
            Some(v) => Outcome::Value(v),
            None => Outcome::Missing,
        }
    } else {
        Outcome::Denied
    }
}

// Verification harnesses call the real read. All inputs are unconstrained.
fn compare_reads(a: &Store, b: &Store, c: Context, q: Request) {
    let left = read(a, c, q);
    let right = read(b, c, q);
    assert(!permitted(c, q) ==> left == Outcome::Denied && right == Outcome::Denied);
    assert((c.caller == 0 ==> a[0] == b[0])
        && (c.caller == 1 ==> a[1] == b[1]) ==> left == right);
}

fn witnesses() {
    let s = [[Some(11u32), Some(111u32), None], [Some(22u32), Some(222u32), None]];
    let t = [[Some(11u32), Some(111u32), None], [None, Some(222u32), None]];
    let a = Context { caller: 0, grant: Some(Grant { tenant: 0, key: 0 }) };
    let b = Context { caller: 1, grant: Some(Grant { tenant: 1, key: 0 }) };
    let a2 = Context { caller: 0, grant: Some(Grant { tenant: 0, key: 2 }) };
    let qa = Request { tenant: 0, key: 0 };
    let qb = Request { tenant: 1, key: 0 };
    let first = read(&s, a, qa);
    let second = read(&t, a, qa);
    let other = read(&s, b, qb);
    let missing = read(&s, a2, Request { tenant: 0, key: 2 });
    let denied = read(&s, a, qb);
    assert(s[0] == t[0] && s[1][0] != t[1][0]);
    assert(first == Outcome::Value(11) && second == first);
    assert(other == Outcome::Value(22));
    assert(missing == Outcome::Missing);
    assert(denied == Outcome::Denied);
}
}

#[cfg(not(verus_keep_ghost))]
#[path = "demo.rs"]
pub(crate) mod demo;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
