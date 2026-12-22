#![allow(dead_code)]
include!("ingress.rs");

const ROWS: Store = [[Some(11), Some(111), None], [Some(22), Some(222), None]];

fn origin(port: u8) -> Route {
    Route {
        port,
        generation: 0,
        id: 0,
    }
}

fn granted(tenant: u8, key: u8) -> Option<Grant> {
    Some(Grant { tenant, key })
}

#[test]
fn every_pair_matches_reference_table() {
    // Enumerate the few allowed tuples directly, independently of owner(), read() and policy().
    let rows = [
        [Some(11), Some(111), Some(0)],
        [Some(22), Some(222), Some(u32::MAX)],
    ];
    for port in [7, 9, 255] {
        for grant in [
            None,
            Some((0, 0)),
            Some((0, 1)),
            Some((0, 2)),
            Some((1, 0)),
            Some((1, 1)),
            Some((1, 2)),
            Some((255, 255)),
        ] {
            for pair in 0..=u16::MAX {
                let [tenant, key] = pair.to_le_bytes();
                let expected = match (port, grant, tenant, key) {
                    (7, Some((0, 0)), 0, 0) => 0x0b03,
                    (7, Some((0, 2)), 0, 2) => 0x0003,
                    (9, Some((1, 0)), 1, 0) => 0x1603,
                    (9, Some((1, 2)), 1, 2) => 0x00ff_ffff_ff03,
                    _ => 1,
                };
                let actual = ingress(
                    &rows,
                    origin(port),
                    grant.map(|(tenant, key)| Grant { tenant, key }),
                    2,
                    tenant,
                    key,
                );
                assert_eq!(actual, expected, "{port} {grant:?} {tenant} {key}");
            }
        }
    }
}

#[test]
fn forged_claim_hides_presence() {
    for (b0, legitimate) in [(Some(22), 0x1603), (None, 2)] {
        let mut rows = ROWS;
        rows[1][0] = b0;
        for grant in [granted(0, 0), granted(1, 0), granted(0, 2), None] {
            assert_eq!(ingress(&rows, origin(7), grant, 2, 1, 0), 1);
        }
        assert_eq!(
            ingress(&rows, origin(9), granted(1, 0), 2, 1, 0),
            legitimate
        );
        assert_eq!(ingress(&rows, origin(7), granted(0, 0), 2, 0, 0), 0x0b03);
        assert_eq!(ingress(&rows, origin(7), granted(0, 2), 2, 0, 2), 2);
    }
}

#[test]
fn rejects_wrong_length_even_with_valid_prefix() {
    // The adapter preserves the original length and passes at most two bytes.
    for bytes in [
        &[][..],
        &[0],
        &[0, 0, 9],
        &[0, 0, 1, 0],
        &[1, 0, 1, 0],
        &[0; 258],
    ] {
        let result = ingress(
            &ROWS,
            origin(7),
            granted(0, 0),
            bytes.len() as u64,
            bytes.first().copied().unwrap_or(0),
            bytes.get(1).copied().unwrap_or(0),
        );
        assert_eq!(result, 0);
    }
    for length in [u64::MAX, (1u64 << 32) + 2] {
        assert_eq!(ingress(&ROWS, origin(7), granted(0, 0), length, 0, 0), 0);
    }
}
