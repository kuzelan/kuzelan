// Trusted, deterministic host driver. No I/O enters the model.
include!("model.rs");

const STORE: Store = [[Some(11), Some(111), None], [Some(22), Some(222), None]];
const A: Client = Client {
    port: 7,
    generation: 0,
    slots: [Phase::Fresh; 2],
};
const B: Client = Client {
    port: 9,
    generation: 0,
    slots: [Phase::Fresh; 2],
};
const A0: Request = Request { tenant: 0, key: 0 };
const B0: Request = Request { tenant: 1, key: 0 };
const A2: Request = Request { tenant: 0, key: 2 };
const GRANTS: [Grant; 3] = [
    Grant { tenant: 0, key: 0 },
    Grant { tenant: 1, key: 0 },
    Grant { tenant: 0, key: 2 },
];

fn record(stage: &str, r: Route, detail: &str) {
    println!("{stage} {} {} {} {detail}", r.port, r.generation, r.id);
}

fn run(order: [usize; 3]) {
    let mut clients = [A, B];
    let mut replies = [None, None, None];
    let requests = [(0, 0, A0), (1, 0, B0), (0, 1, A2)];

    for (i, (caller, id, request)) in requests.into_iter().enumerate() {
        let (next, issued) = issue(clients[caller], id, request);
        clients[caller] = next;
        let envelope = issued.expect("fresh request");
        let q = envelope.request;
        let body = format!("{} {}", q.tenant, q.key);
        record("send", envelope.route, &body);
        record("relay_in", envelope.route, &body);
        let grant = GRANTS[i];
        record(
            "service_in",
            envelope.route,
            &format!("{body} {} {}", grant.tenant, grant.key),
        );
        let reply = serve(&STORE, envelope, Some(grant));
        record("service_out", reply.route, &format!("{:?}", reply.value));
        replies[i] = Some(reply);
    }

    for i in order {
        let reply = replies[i].take().expect("reply waiting");
        let route = reply.route;
        record("relay_out", route, &format!("{:?}", reply.value));
        let receiver = match route.port {
            7 => 0,
            9 => 1,
            _ => panic!("unknown return port"),
        };
        let (next, observed) = deliver(clients[receiver], reply);
        clients[receiver] = next;
        let value = observed.expect("delivery for a pending invocation");
        record("receive", route, &format!("{receiver} {value:?}"));
    }
}

fn main() {
    run([0, 1, 2]);
    run([2, 1, 0]);
}

#[cfg(test)]
mod controls {
    use super::*;

    fn response(port: u8, generation: u8, id: u8) -> Reply {
        Reply {
            route: Route {
                port,
                generation,
                id,
            },
            value: Outcome::Value(11),
        }
    }

    #[test]
    fn wrong_destination_and_duplicate() {
        let (a, envelope) = issue(A, 0, A0);
        let (b, _) = issue(B, 0, B0);
        assert_eq!(deliver(b, response(7, 0, 0)), (b, None));
        assert_eq!(deliver(a, response(7, 0, 1)), (a, None));
        assert!(issue(a, 0, A2).1.is_none());
        let reply = serve(&STORE, envelope.unwrap(), Some(GRANTS[0]));
        let (done, result) = deliver(a, reply);
        assert_eq!(result, Some(Outcome::Value(11)));
        assert_eq!(deliver(done, response(7, 0, 0)), (done, None));
        assert!(!finish(done, response(7, 0, 0).route, true).1);
        assert!(issue(done, 0, A0).1.is_none());
    }

    #[test]
    fn cancellation_and_restart() {
        let (a, envelope) = issue(A, 0, A0);
        let reply = serve(&STORE, envelope.unwrap(), Some(GRANTS[0]));
        let (cancelled, ok) = finish(a, reply.route, true);
        assert!(ok);
        assert_eq!(deliver(cancelled, reply), (cancelled, None));
        assert!(issue(cancelled, 0, A0).1.is_none());

        let (b, old) = issue(B, 0, B0);
        let stale = serve(&STORE, old.unwrap(), Some(GRANTS[1]));
        let (fresh, ok) = restart(b);
        assert!(ok);
        let (b, new) = issue(fresh, 0, B0);
        let current = serve(&STORE, new.unwrap(), Some(GRANTS[1]));
        assert!(!finish(b, stale.route, true).1);
        assert_eq!(deliver(b, stale), (b, None));
        assert_eq!(deliver(b, current).1, Some(Outcome::Value(22)));
    }

    #[test]
    fn no_wrap_or_bad_slot() {
        let last = Client {
            generation: 255,
            ..B
        };
        assert_eq!(restart(last), (last, false));
        for id in 2..=255 {
            assert!(issue(A, id, A0).1.is_none());
            assert_eq!(deliver(A, response(7, 0, id)), (A, None));
        }
        assert!(issue(Client { port: 10, ..B }, 0, B0).1.is_none());
    }

    #[test]
    fn claim_and_grant_are_independent_of_origin() {
        for (q, grant) in [
            (B0, Some(GRANTS[1])),
            (A0, Some(GRANTS[1])),
            (A2, Some(GRANTS[0])),
            (A0, None),
        ] {
            let (a, envelope) = issue(A, 0, q);
            let denied = serve(&STORE, envelope.unwrap(), grant);
            assert_eq!(deliver(a, denied).1, Some(Outcome::Denied));
        }
    }
}
