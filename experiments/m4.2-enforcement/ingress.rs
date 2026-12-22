include!("../m4.1-callers/model.rs");

// The adapter keeps the original length and at most the first two bytes.
// The endpoint supplies the route. Only the service supplies a grant.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures result as int == if length != 2 {
        0int
    } else {
        match policy(*store, Context { caller: owner(route.port), grant }, Request { tenant, key }) {
            Outcome::Denied => 1int,
            Outcome::Missing => 2int,
            Outcome::Value(v) => 3 + 256 * (v as int),
        }
    },
))]
fn ingress(
    store: &Store,
    route: Route,
    grant: Option<Grant>,
    length: u64,
    tenant: u8,
    key: u8,
) -> u64 {
    if length != 2 {
        return 0;
    }
    let envelope = Envelope {
        route,
        request: Request { tenant, key },
    };
    match serve(store, envelope, grant).value {
        Outcome::Denied => 1,
        Outcome::Missing => 2,
        Outcome::Value(v) => 3 + 256 * (v as u64),
    }
}
