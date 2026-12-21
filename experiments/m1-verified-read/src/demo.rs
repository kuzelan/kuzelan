use super::{Context, Grant, Request, Store, read};

const A: u8 = 0;
const B: u8 = 1;

fn granted(caller: u8, tenant: u8, key: u8) -> Context {
    Context {
        caller,
        grant: Some(Grant { tenant, key }),
    }
}

pub(crate) fn run() {
    let store: Store = [[Some(11), Some(111), None], [Some(22), Some(222), None]];
    let a0 = granted(A, A, 0);
    let a2 = granted(A, A, 2);
    let no_grant = Context {
        caller: A,
        grant: None,
    };

    // Only the final two bytes of each example form the untrusted request.
    let show = |name: &str, context, tenant, key| {
        let result = read(&store, context, Request { tenant, key });
        println!("{name} -> {result:?}");
    };

    show("A reads key 0", a0, A, 0);
    show("B reads key 0", granted(B, B, 0), B, 0);
    show("A reads key 2", a2, A, 2);
    show("No grant, present target", no_grant, A, 0);
    show("No grant, absent target", no_grant, A, 2);
    show("A holds B's grant", granted(A, B, 0), A, 0);
    show("A holds a grant for the wrong key", a2, A, 0);
    show("A claims B", a0, B, 0);
    show("Forbidden key 1 with grant", granted(A, A, 1), A, 1);
    show("Invalid tenant 2", granted(2, 2, 0), 2, 0);
    show("Invalid tenant 255", granted(255, 255, 0), 255, 0);
    show("Invalid key 3", granted(A, A, 3), A, 3);
    show("Invalid key 255", granted(A, A, 255), A, 255);
}
