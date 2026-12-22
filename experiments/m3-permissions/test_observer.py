"""The monitor and the task start at the same PC. Reject incorrect attribution."""

import struct
import unittest
from unittest.mock import Mock

from observer import Remote, stop_at
from probe import ENTRY


class ObserverTests(unittest.TestCase):
    def test_stop_identity(self):
        for pc, state, code, response in [
            (ENTRY + 4, 0, b"T", b"T05"), (ENTRY, 8, b"T", b"T05"),
            (ENTRY, 0, b"M", b"T05"), (ENTRY, 0, b"T", b"T0b"),
        ]:
            with self.subTest(pc=pc, state=state, code=code, response=response):
                remote = Remote(None)
                registers = bytes(256) + struct.pack("<QI", pc, state)
                remote.packet = Mock(side_effect=[response, registers.hex().encode(),
                                                 (code * 64).hex().encode()])
                with self.assertRaises(ValueError):
                    remote.at_entry(b"T" * 64)

    def test_fault_pc_requires_all_eight_bytes(self):
        # The fault PC has zero high bytes. Dropping them preserves its integer value.
        good = (ENTRY + 4).to_bytes(8, "little").hex().encode()
        def read(payload):
            stream = Mock()
            stream.recv.return_value = b"+$" + payload + b"#%02x" % (sum(payload) % 256)
            return Remote(stream).read(0x110, 8)

        self.assertEqual(read(good), (ENTRY + 4).to_bytes(8, "little"))
        self.assertEqual(read(b"00" * 8), bytes(8))
        for invalid in (b" " * 16, good[:8] + b" " * 8, good[:-2] + b"\t\n",
                        good[:-2], good + b"00", good[:-2] + b"xx"):
            with self.subTest(payload=invalid), self.assertRaises(ValueError):
                read(invalid)

    def test_registers_at_entry_and_breakpoint(self):
        registers = struct.pack("<33QI", *range(32), ENTRY, 0)
        good = registers.hex().encode()

        def sample(payload, entry):
            remote = Remote(None)
            if entry:
                remote.packet = Mock(side_effect=[b"T05", payload, b"af" * 64])
                return remote.at_entry(b"\xaf" * 64)["sp"]
            remote.packet = Mock(side_effect=[b"OK", b"T05", b"OK", payload])
            return stop_at(remote, ENTRY)[31]

        for entry in (True, False):
            for valid in (good, good + b"ABcd"):
                self.assertEqual(sample(valid, entry), 31)
            for invalid in (b"  " + good, good + b"\t\n", good[:2] + b"  " + good[2:],
                            good[:-2], good + b"0", good + b"xx", b""):
                with self.subTest(entry=entry, payload=invalid), self.assertRaises(ValueError):
                    sample(invalid, entry)

    def test_packet_integrity(self):
        stream = Mock()
        stream.recv.side_effect = [b"+$OK#", b"9a"]
        self.assertEqual(Remote(stream).packet("?"), b"OK")
        for invalid in (b"+$OK#00", b"-$OK#9a", b"", b"x" * 2049):
            stream.recv.side_effect = [invalid]
            with self.assertRaises(ValueError):
                Remote(stream).packet("?")


if __name__ == "__main__":
    unittest.main()
