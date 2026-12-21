use super::*;

const ROWS: Store = [[Some(11), Some(111), None], [Some(22), Some(222), None]];

fn granted(caller: u8, tenant: u8, key: u8) -> Context {
    Context {
        caller,
        grant: Some(Grant { tenant, key }),
    }
}

fn request(tenant: u8, key: u8) -> Request {
    Request { tenant, key }
}

#[test]
fn own_value() {
    let store = ROWS;
    let context = granted(0, 0, 0);
    assert_eq!(read(&store, context, request(0, 0)), Outcome::Value(11));
    assert_eq!(
        read(&store, granted(1, 1, 0), request(1, 0)),
        Outcome::Value(22)
    );
}

#[test]
fn allowed_keys_distinguish_missing_from_integer_extremes() {
    for tenant in [0, 1] {
        for key in [0, 2] {
            let context = granted(tenant, tenant, key);
            let req = request(tenant, key);
            let mut store = ROWS;
            store[tenant as usize][key as usize] = None;
            assert_eq!(read(&store, context, req), Outcome::Missing);
            for value in [0, u32::MAX] {
                store[tenant as usize][key as usize] = Some(value);
                assert_eq!(read(&store, context, req), Outcome::Value(value));
            }
        }
    }
}

#[test]
fn denials_hide_target_presence() {
    let absent = [[None; 3]; 2];
    let no_grant = Context {
        caller: 0,
        grant: None,
    };
    for (reason, context, req) in [
        ("missing grant", no_grant, request(0, 0)),
        ("other tenant grant", granted(0, 1, 0), request(0, 0)),
        ("wrong key grant", granted(0, 0, 2), request(0, 0)),
        ("cross-tenant request", granted(0, 0, 0), request(1, 0)),
        (
            "grant and claim agree against caller",
            granted(0, 1, 0),
            request(1, 0),
        ),
        ("forbidden even if granted", granted(0, 0, 1), request(0, 1)),
    ] {
        assert_eq!(read(&ROWS, context, req), Outcome::Denied, "{reason}");
        assert_eq!(read(&absent, context, req), Outcome::Denied, "{reason}");
    }
}

#[test]
fn other_row_cannot_change_result() {
    for caller in [0, 1] {
        let mut changed = ROWS;
        changed[1 - caller as usize] = [None, None, Some(33)];
        for key in [0, 1, 2] {
            let context = granted(caller, caller, key);
            let req = request(caller, key);
            assert_eq!(read(&ROWS, context, req), read(&changed, context, req));
        }
    }
}

#[test]
fn all_matching_byte_pairs_obey_policy_and_preserve_store() {
    let store = ROWS;
    for tenant in 0..=u8::MAX {
        for key in 0..=u8::MAX {
            let expected = match (tenant, key) {
                (0, 0) => Outcome::Value(11),
                (1, 0) => Outcome::Value(22),
                (0 | 1, 2) => Outcome::Missing,
                _ => Outcome::Denied,
            };
            let actual = read(&store, granted(tenant, tenant, key), request(tenant, key));
            assert_eq!(actual, expected, "tenant={tenant} key={key}");
            assert_eq!(store, ROWS);
        }
    }
}
