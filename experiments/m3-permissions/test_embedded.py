"""Synthetic controls for the archive reader, independent of the outer digest."""

import struct
import unittest

import embedded


class EmbeddedTests(unittest.TestCase):
    def test_loader_identity(self):
        with self.assertRaisesRegex(ValueError, "length"):
            embedded.decode(b"")
        with self.assertRaisesRegex(ValueError, "header"):
            embedded.decode(bytes(2742712))

    def test_cap_fields(self):
        objects = {"ntfn": {"type": "notification"}}
        slot = bytearray(40)
        struct.pack_into("<I4xB7xI4xQ4B", slot, 0, 1, 2, 0, 41, 1, 0, 0, 0)
        self.assertEqual(embedded._slot(slot, 0, ["ntfn"], objects),
                         ("1", dict(target="ntfn", badge=41, rights=["receive"])))
        slot[33] = 1
        self.assertEqual(embedded._slot(slot, 0, ["ntfn"], objects)[1]["rights"],
                         ["receive", "send"])
        for offset, value in ((33, 2), (16, 1), (8, 1), (8, 255)):
            changed = slot.copy()
            changed[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                embedded._slot(changed, 0, ["ntfn"], objects)

    def test_frame_rights_and_high_address(self):
        objects = {
            "task": dict(slots={"1": dict(target="pud")}),
            "pud": dict(level=1, slots={"1023": dict(target="pd")}),
            "pd": dict(level=2, slots={"511": dict(target="pt")}),
            "pt": dict(level=3, slots={}),
            "page": dict(type="frame"),
        }
        slot = bytearray(40)
        struct.pack_into("<I4xB3xI6B", slot, 0, 511, 7, 4, 1, 0, 0, 0, 1, 1)
        key, cap = embedded._slot(slot, 0, list(objects), objects)
        objects["pt"]["slots"][key] = cap
        self.assertEqual(embedded._mappings(objects, "task"), {
            str(0xFFFFFFF000): dict(target="page", cached=True, rights=["read", "execute"]),
        })
        objects["pt"]["slots"]["512"] = cap
        with self.assertRaisesRegex(ValueError, "page index"):
            embedded._mappings(objects, "task")
        objects["pd"]["level"] = 3
        with self.assertRaisesRegex(ValueError, "table level"):
            embedded._mappings(objects, "task")

    def test_archive_bounds(self):
        # A valid single record ends just before a vector of (relative offset, count).
        for offset, count in ((-41, 1), (0, 1), (-40, 2), (-40, 2**32 - 1)):
            data = bytes(40) + struct.pack("<iI", offset, count)
            with self.subTest(offset=offset, count=count), self.assertRaises(ValueError):
                embedded._vector(data, 40, 40, 40)
        data = bytes(40) + struct.pack("<iI", -40, 1)
        self.assertEqual(list(embedded._vector(data, 40, 40, 40)), [0])


if __name__ == "__main__":
    unittest.main()
