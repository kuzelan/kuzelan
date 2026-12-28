"""Offline cases for the expected job queue result, counted by hand from the brief."""

import unittest

from jobs import DENIED, MISSING, UNSET, VALUE, expected

REST = [(MISSING, 0), (DENIED, 0)]


class Expected(unittest.TestCase):
    def test_original_fixture(self):
        self.assertEqual(expected([(VALUE, 11), *REST]), (2, 2, 11, 1, 11, 29, 66, 2, 1, 0, 0, 0))
        # B admits 1-14, 16-19 and 21-24.
        self.assertEqual(expected([(VALUE, 22)]), (2, 2, 22, 1, 22, 18, 265, 2, *[UNSET] * 4))

    def test_zero_pauses(self):
        self.assertEqual(expected([(VALUE, 0), *REST]), (2, 2, 0, 2, 0, 40, 0, 0, 1, 0, 0, 0))

    def test_missing_uses_the_default(self):
        self.assertEqual(expected([(MISSING, 0), *REST]), (2, 1, 0, 3, 4, 36, 10, 0, 1, 0, 0, 0))

    def test_denied_closes(self):
        self.assertEqual(expected([(DENIED, 0), *REST]), (2, 0, 0, 4, 0, 40, 0, 0, 1, 0, 0, 0))

    def test_room_for_32(self):
        # Jobs 1-37 without 15, 20, 25, 30 and 35.
        self.assertEqual(expected([(VALUE, 33)])[3:8], (1, 32, 8, 703 - 125, 2))

    def test_urgent_limit(self):
        # With no urgent job: 1-4, 6-9 and 11-13. With one: 1-9, 11 and 12.
        for answer, total, urgent in (((VALUE, 0), 76, 0), ((VALUE, 1), 68, 1),
                                      ((DENIED, 0), 76, 0), ((VALUE, 40), 66, 2)):
            with self.subTest(answer=answer):
                words = expected([(VALUE, 11), answer, (DENIED, 0)])
                self.assertEqual(words[6:10], (total, urgent, *answer))


if __name__ == "__main__":
    unittest.main()
