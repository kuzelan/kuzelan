"""Deterministic M4.4 route-gate checks; run directly with python3 -B."""

import unittest

from protocol import HostGate, Identity, Route, WAIT_TICKS


class GateTests(unittest.TestCase):
    def setUp(self):
        self.gate = HostGate()
        for role, pid, socket in (("A", 101, 11), ("B", 202, 22),
                                  ("service", 303, 33)):
            self.assertTrue(self.gate.observe(role, pid, socket).accepted)

    def issue(self, pid, socket, id):
        event = self.gate.issue(pid, socket, id)
        self.assertTrue(event.accepted, event)
        dispatched = self.gate.dispatch(event.route, 303, 33)
        self.assertTrue(dispatched.accepted, dispatched)
        return event.route

    def offer(self, route, value):
        event = self.gate.offer_reply(route, value, 303, 33)
        self.assertTrue(event.accepted, event)

    def test_reply_requires_recorded_service_dispatch(self):
        issued = self.gate.issue(101, 11, 0)
        self.assertTrue(issued.accepted)
        route = issued.route
        self.assertEqual(self.gate.snapshot().dispatched, ())
        premature = self.gate.offer_reply(route, 99, 303, 33)
        self.assertEqual((premature.accepted, premature.reason, premature.value),
                         (False, "undispatched", None))
        self.assertEqual(self.gate.deliver(route, 101, 11).reason, "no_reply")
        self.assertEqual(self.gate.dispatch(route, 303, 34).reason,
                         "wrong_service")
        self.assertEqual(self.gate.snapshot().dispatched, ())
        observed = self.gate.dispatch(route, 303, 33)
        self.assertEqual((observed.accepted, observed.reason),
                     (True, "service_write_authorized"))
        self.assertEqual(self.gate.snapshot().dispatched, (route,))
        self.assertEqual(self.gate.dispatch(route, 303, 33).reason,
                         "duplicate_dispatch")
        self.offer(route, 99)
        self.assertEqual(self.gate.deliver(route, 101, 11).value, 99)

    def test_reply_must_be_exact_unsigned_u64(self):
        route = self.issue(101, 11, 0)
        for invalid in (True, False, -1, 2**64, None, 1.0, "11", object()):
            rejected = self.gate.offer_reply(route, invalid, 303, 33)
            self.assertEqual((rejected.accepted, rejected.reason, rejected.value),
                             (False, "invalid_reply", None))
            self.assertIn(route, self.gate.snapshot().pending)
            self.assertEqual(self.gate.snapshot().deferred, ())
        self.offer(route, 0)
        self.assertEqual(self.gate.deliver(route, 101, 11).value, 0)
        maximum = self.issue(202, 22, 0)
        self.offer(maximum, 2**64 - 1)
        self.assertEqual(self.gate.deliver(maximum, 202, 22).value, 2**64 - 1)

    def test_reversed_delivery_and_duplicate_refusal(self):
        a0 = self.issue(101, 11, 0)
        b0 = self.issue(202, 22, 0)
        a1 = self.issue(101, 11, 1)
        self.assertEqual((a0, b0, a1),
                         (Route(7, 0, 0), Route(9, 0, 0), Route(7, 0, 1)))
        for route, value in ((a0, 11), (b0, 22), (a1, 0x10000)):
            self.offer(route, value)
        duplicate = self.gate.offer_reply(a0, 999, 303, 33)
        self.assertEqual((duplicate.accepted, duplicate.reason, duplicate.value),
                         (False, "duplicate_reply", None))
        self.assertEqual(len(self.gate.snapshot().deferred), 3)
        for route, pid, socket, value in ((a1, 101, 11, 0x10000),
                                           (b0, 202, 22, 22), (a0, 101, 11, 11)):
            delivered = self.gate.deliver(route, pid, socket)
            self.assertEqual((delivered.accepted, delivered.value), (True, value))
            again = self.gate.deliver(route, pid, socket)
            self.assertFalse(again.accepted)
            self.assertIsNone(again.value)
        self.assertEqual(self.gate.snapshot().pending, ())
        self.assertEqual(self.gate.snapshot().deferred, ())

    def test_cancel_and_completion_race_both_orders(self):
        first = self.issue(101, 11, 0)
        self.assertTrue(self.gate.cancel(first, 101, 11).accepted)
        self.assertEqual(self.gate.offer_reply(first, 11, 303, 33).reason,
                         "stale_route")
        second = self.issue(101, 11, 1)
        self.offer(second, 111)
        self.assertTrue(self.gate.cancel(second, 101, 11).accepted)
        denied = self.gate.deliver(second, 101, 11)
        self.assertEqual((denied.reason, denied.value), ("stale_route", None))
        third = self.issue(202, 22, 0)
        self.offer(third, 22)
        self.assertTrue(self.gate.deliver(third, 202, 22).accepted)
        self.assertEqual(self.gate.cancel(third, 202, 22).reason, "stale_route")
        self.assertEqual(len(self.gate.snapshot().retired), 3)

    def test_capacity_loss_timeout_and_recovery(self):
        routes = [self.issue(*args) for args in
                  ((101, 11, 0), (101, 11, 1), (202, 22, 0), (202, 22, 1))]
        self.assertEqual(len(self.gate.snapshot().pending), 4)
        self.assertEqual(self.gate.issue(101, 11, 0).reason, "id_exhausted")
        for route in routes[:3]:
            self.offer(route, route.port)
        self.assertEqual(self.gate.offer_reply(routes[3], -1, 303, 33).reason,
                         "invalid_reply")
        self.assertIn(routes[3], self.gate.snapshot().pending)
        overflow = self.gate.offer_reply(routes[3], 22, 303, 33)
        self.assertEqual((overflow.accepted, overflow.reason), (False, "queue_full"))
        self.assertNotIn(routes[3], self.gate.snapshot().pending)
        self.assertEqual(self.gate.offer_reply(routes[3], 22, 303, 33).reason,
                         "stale_route")
        self.assertEqual(self.gate.advance(WAIT_TICKS - 1).expired, ())
        self.assertEqual(set(self.gate.snapshot().pending), set(routes[:3]))
        expired = self.gate.advance().expired
        self.assertEqual(set(expired), set(routes[:3]))
        self.assertEqual(self.gate.snapshot().deferred, ())
        self.assertEqual(self.gate.deliver(routes[0], 101, 11).reason, "stale_route")
        self.assertEqual(self.gate.issue(202, 22, 0).reason, "id_exhausted")
        self.assertTrue(self.gate.restart_b().accepted)
        self.assertTrue(self.gate.observe("B", 204, 24).accepted)
        recovered = self.issue(204, 24, 0)
        self.offer(recovered, 222)
        self.assertEqual(self.gate.deliver(recovered, 204, 24).value, 222)

    def test_drop_request_and_deferred_reply(self):
        lost_request = self.gate.issue(101, 11, 0).route
        self.assertTrue(self.gate.drop(lost_request).accepted)
        self.assertEqual(self.gate.offer_reply(lost_request, 11, 303, 33).reason,
                         "stale_route")
        lost_reply = self.issue(202, 22, 0)
        self.offer(lost_reply, 22)
        self.assertTrue(self.gate.drop(lost_reply).accepted)
        self.assertEqual(self.gate.deliver(lost_reply, 202, 22).reason, "stale_route")
        self.assertEqual(self.gate.drop(lost_reply).reason, "stale_route")

    def test_service_fault_retires_all_live_routes_without_revealing_values(self):
        a0 = self.issue(101, 11, 0)
        self.offer(a0, 11)
        b0 = self.issue(202, 22, 0)
        a1 = self.gate.issue(101, 11, 1).route  # Issued, not dispatched.
        before = self.gate.snapshot()
        self.assertEqual(self.gate.fail_service(303, 34).reason, "wrong_service")
        self.assertEqual(self.gate.snapshot(), before)

        fault = self.gate.fail_service(303, 33)
        self.assertEqual((fault.action, fault.accepted, fault.reason,
                          fault.expired, fault.value),
                         ("fail_service", True, "service_failed", (a0, a1, b0), None))
        after = self.gate.snapshot()
        self.assertEqual((after.pending, after.dispatched, after.deferred),
                         ((), (), ()))
        self.assertNotIn("service", dict(after.observations))
        self.assertEqual(self.gate.dispatch(a1, 303, 33).reason, "wrong_service")
        self.assertEqual(self.gate.offer_reply(b0, 22, 303, 33).reason,
                         "wrong_service")
        self.assertEqual(self.gate.deliver(a0, 101, 11).reason, "stale_route")
        self.assertEqual(self.gate.issue(101, 11, 0).reason, "id_exhausted")
        self.assertEqual(self.gate.issue(202, 22, 0).reason, "id_exhausted")
        self.assertEqual(self.gate.fail_service(303, 33).reason, "wrong_service")

        self.assertTrue(self.gate.observe("service", 304, 34).accepted)
        b1 = self.gate.issue(202, 22, 1).route
        self.assertTrue(self.gate.dispatch(b1, 304, 34).accepted)
        self.assertEqual(self.gate.offer_reply(b1, 222, 303, 33).reason,
                         "wrong_service")
        self.assertTrue(self.gate.offer_reply(b1, 222, 304, 34).accepted)
        self.assertEqual(self.gate.deliver(b1, 202, 22).value, 222)

    def test_old_b_reply_after_cold_restart_and_reused_id(self):
        old = self.issue(202, 22, 0)
        self.offer(old, 22)
        self.assertTrue(self.gate.restart_b().accepted)
        self.assertEqual(self.gate.snapshot().deferred, ())
        self.assertEqual(self.gate.issue(202, 22, 0).reason, "missing_observation")
        self.assertTrue(self.gate.observe("B", 204, 24).accepted)
        new = self.issue(204, 24, 0)
        self.assertEqual(new, Route(9, 1, 0))
        self.assertEqual(self.gate.offer_reply(old, 22, 303, 33).reason,
                         "stale_route")
        old_delivery = self.gate.deliver(old, 204, 24)
        self.assertEqual((old_delivery.reason, old_delivery.value),
                         ("stale_route", None))
        self.offer(new, 222)
        self.assertEqual(self.gate.deliver(new, 204, 24).value, 222)

    def test_generation_wrap_fails_closed(self):
        for generation in range(1, 256):
            self.assertTrue(self.gate.restart_b().accepted)
            self.assertTrue(self.gate.observe("B", 1000 + generation,
                                             1000 + generation).accepted)
        last = self.issue(1255, 1255, 0)
        refused = self.gate.restart_b()
        self.assertEqual((refused.accepted, refused.reason),
                         (False, "generation_exhausted"))
        self.assertEqual(self.gate.snapshot().generations, (0, 255))
        self.assertTrue(self.gate.snapshot().exhausted_b)
        self.assertEqual(self.gate.offer_reply(last, 22, 303, 33).reason,
                         "stale_route")
        self.assertEqual(self.gate.issue(1255, 1255, 0).reason,
                         "missing_observation")
        self.assertFalse(self.gate.observe("B", 5000, 5000).accepted)

    def test_malformed_identity_cannot_claim_fresh_unobserved_a(self):
        fresh = HostGate()
        initial = fresh.snapshot()
        route = Route(7, 0, 0)
        for pid, socket in ((0, 11), (101, -1), ("101", 11),
                            (True, 11), (101, False)):
            with self.subTest(pid=pid, socket=socket):
                issued = fresh.issue(pid, socket, 0)
                self.assertEqual((issued.accepted, issued.reason),
                                 (False, "missing_observation"))
                for operation in (fresh.deliver, fresh.cancel):
                    denied = operation(route, pid, socket)
                    self.assertEqual((denied.accepted, denied.reason, denied.value),
                                     (False, "wrong_owner", None))
                self.assertEqual(fresh.snapshot(), initial)

    def test_malformed_identity_cannot_claim_unobserved_b_after_restart(self):
        old = self.issue(202, 22, 0)
        self.offer(old, 22)
        self.assertTrue(self.gate.restart_b().accepted)
        gap = self.gate.snapshot()
        self.assertNotIn("B", dict(gap.observations))
        route = Route(9, 1, 0)
        issued = self.gate.issue(202, -1, 0)
        self.assertEqual((issued.accepted, issued.reason),
                         (False, "missing_observation"))
        for operation in (self.gate.deliver, self.gate.cancel):
            denied = operation(route, 202, -1)
            self.assertEqual((denied.accepted, denied.reason, denied.value),
                             (False, "wrong_owner", None))
        self.assertEqual(self.gate.snapshot(), gap)
        self.assertEqual(self.gate.deliver(old, 202, -1).reason, "wrong_owner")
        self.assertTrue(self.gate.observe("B", 204, 24).accepted)
        new = self.issue(204, 24, 0)
        self.offer(new, 222)
        self.assertEqual(self.gate.deliver(new, 204, 24).value, 222)

    def test_malformed_identity_cannot_reopen_exhausted_b(self):
        for generation in range(1, 256):
            self.assertTrue(self.gate.restart_b().accepted)
            self.assertTrue(self.gate.observe("B", 1000 + generation,
                                              1000 + generation).accepted)
        self.assertEqual(self.gate.restart_b().reason, "generation_exhausted")
        exhausted = self.gate.snapshot()
        route = Route(9, 255, 0)
        self.assertEqual(self.gate.issue(1255, -1, 0).reason,
                         "missing_observation")
        for operation in (self.gate.deliver, self.gate.cancel):
            denied = operation(route, 1255, -1)
            self.assertEqual((denied.accepted, denied.reason, denied.value),
                             (False, "wrong_owner", None))
        self.assertEqual(self.gate.snapshot(), exhausted)
        self.assertTrue(self.gate.issue(101, 11, 0).accepted)

    def test_missing_wrong_and_colliding_observations(self):
        fresh = HostGate()
        self.assertEqual(fresh.issue(101, 11, 0).reason, "missing_observation")
        self.assertEqual(fresh.offer_reply(Route(7, 0, 0), 11, 303, 33).reason,
                         "wrong_service")
        self.assertFalse(fresh.observe("A", 0, 1).accepted)
        bound = fresh.observe("A", 101, 11)
        self.assertEqual((bound.accepted, bound.role, bound.identity),
                         (True, "A", Identity(101, 11)))
        self.assertEqual(fresh.observe("B", 101, 22).reason,
                         "identity_collision")
        self.assertEqual(fresh.observe("B", 202, 11).reason,
                         "identity_collision")
        self.assertEqual(fresh.issue(101, 12, 0).reason, "missing_observation")
        self.assertEqual(fresh.issue(102, 11, 0).reason, "missing_observation")
        route = fresh.issue(101, 11, 0).route
        self.assertEqual(fresh.cancel(route, 101, 12).reason, "wrong_owner")
        self.assertEqual(fresh.deliver(route, 101, 12).reason, "wrong_owner")
        self.assertEqual(fresh.snapshot().observations, (("A", Identity(101, 11)),))

    def test_wrong_owner_service_and_no_reply_never_authorize_write(self):
        route = self.issue(101, 11, 0)
        self.assertEqual(self.gate.deliver(route, 101, 11).reason, "no_reply")
        self.assertEqual(self.gate.offer_reply(route, 999, 303, 34).reason,
                         "wrong_service")
        self.offer(route, 11)
        fake_writes = []
        for pid, socket in ((202, 22), (101, 12), (102, 11)):
            event = self.gate.deliver(route, pid, socket)
            if event.accepted:
                fake_writes.append((event.identity, event.value))
            self.assertIsNone(event.value)
        self.assertEqual(fake_writes, [])
        allowed = self.gate.deliver(route, 101, 11)
        if allowed.accepted:
            fake_writes.append((allowed.identity, allowed.value))
        self.assertEqual(fake_writes, [(Identity(101, 11), 11)])
        self.assertEqual(self.gate.advance(0).reason, "invalid_ticks")


if __name__ == "__main__":
    unittest.main()
