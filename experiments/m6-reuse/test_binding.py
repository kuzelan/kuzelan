"""Offline cases for the edit that gives A's second capability B's badge. No image is booted."""

import unittest

from build import rebadge
from policy import Mismatch

A, B, UNUSED = (bytes([channel, 0, 0, 0, 0, 0, 0, 0x80]) for channel in (3, 4, 5))


class Rebadge(unittest.TestCase):
    def test_changes_only_the_unused_badge(self):
        self.assertEqual(rebadge(b"\5" + A + UNUSED + B), b"\5" + A + B + B)

    def test_refuses_none_or_two(self):
        for loader, count in ((A + B, 0), (UNUSED + A + UNUSED, 2)):
            with self.subTest(count=count), self.assertRaisesRegex(Mismatch, f"{count} times"):
                rebadge(loader)


if __name__ == "__main__":
    unittest.main()
