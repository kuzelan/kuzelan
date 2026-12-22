"""Offline E1 controls. No emulator, compiler or private evidence required."""

from pathlib import Path
import runpy
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/verification"))
from qemu_remote import Remote
import pi_boot as pi
import root_memory as ram


class Debugger(unittest.TestCase):
    def test_fragmented_reply(self):
        stream = Mock()
        stream.recv.side_effect = [b"+$a", b"f#", b"c7"]
        self.assertEqual(Remote(stream).read(0x400000, 1), b"\xaf")
        stream.sendall.assert_called_with(b"+")

    def test_reject_invalid_reply(self):
        for reply in (b"-$af#c7", b"+$af#c6", b"+$  #40", b"+$fg#cd",
                      b"+$a#61", b"", b"+$" + b"a"*2044 + b"#00"):
            stream = Mock()
            stream.recv.side_effect = [reply[i:i+1024] for i in range(0, len(reply), 1024)] + [b""]
            with self.subTest(reply=reply[:8]), self.assertRaises(ValueError):
                Remote(stream).read(0x400000, 1)

    def test_expired_session(self):
        stream = Mock()
        stream.recv.return_value = b"+$af#c7"
        client = Remote(stream)
        client.deadline = 0
        with self.assertRaisesRegex(ValueError, "late debugger"):
            client.read(0x400000, 1)


class Controls(unittest.TestCase):
    def test_pins(self):
        verify = runpy.run_path(str(ROOT / "experiments/e1-pi-boot/run.py"))["verify"]
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            values = {"kernel_all_pp.c": b"C", "gen_config.h": b"header", "kernel.elf": b"ELF"}
            for name, raw in values.items():
                (folder / name).write_bytes(raw)
            hashes = [pi.digest(raw) for raw in values.values()]
            self.assertEqual(verify(folder, *hashes)[1], b"ELF")
            for name, raw in values.items():
                (folder / name).write_bytes(raw + b" ")
                with self.assertRaisesRegex(ValueError, name):
                    verify(folder, *hashes)
                (folder / name).write_bytes(raw)

    def test_table_walk(self):
        words = {0x439008: 0x438003, 0x438038: 0x23f003, 0x23fff8: 0x400001ffe00411}

        def read(address, count):
            self.assertEqual(count, 8)
            return struct.pack("<Q", words[address])

        self.assertEqual(pi.translate(read, 0x439000, 0x80843510, 0x81fffc0000)[0], 0x1fffc0000)
        with self.assertRaisesRegex(ValueError, "translation regime"):
            pi.translate(read, 0x439000, 0x80843511, 0x81fffc0000)
        for address in words:
            words[address] ^= 1
            with self.assertRaisesRegex(ValueError, "descriptors"):
                pi.translate(read, 0x439000, 0x80843510, 0x81fffc0000)
            words[address] ^= 1

    def test_specific_abort(self):
        before = dict(ESR_EL2=0, x0=0x81fffc0000, x1=0x81fffe0000)
        after = dict(ESR_EL2=0x96000050, ELR_EL2=0xffc0000ee8, FAR_EL2=0x81fffc0000)
        pi.check_fault(before, after, 0x1fffc0000)
        for row in (before, after):
            for name in row:
                row[name] ^= 1
                with self.assertRaises(ValueError):
                    pi.check_fault(before, after, 0x1fffc0000)
                row[name] ^= 1
        with self.assertRaises(ValueError):
            pi.check_fault(before, after, 0x7ffc0000)

    def test_control_needs_executed_instruction(self):
        start = dict(x0=0x402000, x15=0)
        end = dict(x0=0x402000, x15=0x77)
        pi.check_user(start, end)
        for a, b in ((start, start), (end, end), (start, end | {"x0": 0})):
            with self.assertRaises(ValueError):
                pi.check_user(a, b)

    def test_reference_only_on_eight(self):
        for executable, control in ((None, False), ("/local/qemu", True)):
            with self.assertRaisesRegex(ValueError, "requires the reference"):
                pi.trial(None, b"", b"", control, executable=executable, eight=True)

    def test_high_memory(self):
        data = bytearray(4096)
        struct.pack_into("<21Q", data, 0, *pi.BOOT_WORDS)
        slots = bytearray(51 * 32)
        for i in range(50):
            struct.pack_into("<QBB", data, 168 + 16*i, 4096*i, 12, i < 33)
            struct.pack_into("<QQ", slots, 32*i, 0x1000008000000000 + 4096*i,
                             0x100004c if i < 33 else 0x100000c)
        # One pinned 1 TiB device block is aligned in kernel pointer space.
        struct.pack_into("<QBB", data, 168, 0x8000000000, 40, 1)
        struct.pack_into("<QQ", slots, 0, 0x1000010000000000, 0x10000000000068)
        template = bytes(data)
        slot = struct.pack("<4Q", *pi.SELF)

        def observe(virtual=template, high=template, low=bytes(4096), cnode=slot):
            def read(addr, length):
                if addr == 0x1fffc0040:
                    return cnode
                base = 0x1fffc0000 + 32*20
                if base <= addr < base + len(slots):
                    return bytes(slots[addr-base:addr-base+length])
                for start, page in ((0x402000, virtual), (0x1fffe3000, high), (0x7ffe3000, low)):
                    if start <= addr < start + 4096:
                        return page[addr-start:addr-start+length]
                self.fail("unexpected address")

            remote = Mock()
            remote.read.side_effect = read
            value = pi.high_state(remote)
            remote.ok.assert_called_once_with("Qqemu.PhyMemMode:1")
            return value

        self.assertEqual(observe()["physical"], pi.digest(template))
        self.assertEqual(observe()["untyped"]["normal_bytes"], 17 * 4096)
        for i in range(51):
            slots[32*i] ^= 1
            with self.assertRaises(ValueError):
                observe()
            slots[32*i] ^= 1
        for change in (dict(virtual=bytes(4096)), dict(high=template[:-1] + b"x"),
                       dict(virtual=bytes(4096), high=bytes(4096)), dict(low=template),
                       dict(cnode=bytes(32))):
            with self.assertRaises(ValueError):
                observe(**change)

    def test_cpu_description(self):
        remote = Mock()
        for packet in (b"l<broken>", b"l<feature/>", b"l" + b"x" * 769, b"mx"):
            remote.packet.return_value = packet
            with self.assertRaises(ValueError):
                pi.register_map(remote)

    def test_missing_registers(self):
        remote = Mock()
        for raw in (b"", b" ", b"0" * 15, b"0" * 15 + b" "):
            remote.packet.return_value = raw
            with self.assertRaises(ValueError):
                pi.get_register(remote, 1)


class RootMemory(unittest.TestCase):
    def test_budget(self):
        self.assertEqual(ram.Layout(1, 0x800000).args, pi.ARGS)
        self.assertEqual(ram.header(1), pi.BOOT_WORDS)
        self.assertEqual(ram.header(510)[9], 19)
        self.assertEqual(ram.header(511)[9], 20)
        self.assertEqual(ram.header(3013)[-2:], (3037, 3087))
        self.assertEqual(ram.header(4020)[-1], 4096)
        self.assertEqual(ram.header(4021)[-1], 4097)
        self.assertEqual(ram.Layout(1).images()["root"], (0x43b000, pi.TASK))
        for args in ((0,), (4020,), (4021,), (1, 0x43a000), (1, 0x43b001), (2, 0x800000),
                     (1, 0x43b000, b"")):
            with self.assertRaises(ValueError):
                ram.Layout(*args)
        with self.assertRaisesRegex(ValueError, "require 8 GiB"):
            pi.trial(None, b"", b"", False, layout=ram.Layout(1))

    def test_predictions(self):
        self.assertEqual(list(ram.frontier()), [
            (1, 989675520), (5, 2063400960), (69, 3136880640), (197, 3673227264),
            (453, 3940614144), (965, 4072734720), (3013, 4131454976)])
        for layout, size in ((ram.Layout(1, 0x800000), 8208384), (ram.Layout(3014), 520155136)):
            blocks = ram.normal(*layout.args[:2])
            self.assertEqual(sum(1 << bits for _, bits in blocks), size)
        # Independent bound. With no task image there are 23 aligned low blocks.
        # Seven consecutive blocks can fit in a root image only at the start.
        pages = [1, 4, 64, 128, 256, 512, 2048, 4096, 8192, 16384, 32768, 65536,
                 65536, 32768, 8192, 4096, 1024, 262144, 262144, 131072, 65536, 32768, 16384]
        for address, group in ((0x43b000, pages[:17]), (0x40000000, pages[17:])):
            end = address + sum(group)*4096
            for count in group:
                size = count*4096
                self.assertEqual(address % size, 0)
                self.assertTrue(address % (2*size) or address + 2*size > end)
                address += size
        self.assertEqual(sum(pages[:17])*4096 + 0x43b000, 0x3b400000)
        self.assertEqual(sum(pages[17:])*4096 + 0x40000000, 0xfc000000)
        self.assertEqual([i for i in range(17) if sum(pages[i:i+7]) <= 4020], [0])
        self.assertEqual(sum(pages[:7]), 3013)
        self.assertGreater(sum(pages[:8]), 4020)

    def test_image_and_ordinary_caps(self):
        layout = ram.Layout(1)
        entries = [{"device": 1}]*33 + [dict(device=0, pa=a, bits=b)
                                       for a, b in ram.normal(*layout.args[:2])]
        slot = struct.pack("<4Q", 0x0800000080000080, 0x100800043b000, 0, 0)
        remote = Mock()
        remote.read.return_value = slot
        self.assertEqual(layout.inspect(remote, dict(entries=entries), None)["empty_slots"], 4026)
        remote.read.assert_called_once_with(0x1fffc0260, 32)
        remote.read.return_value = bytes(32)
        with self.assertRaisesRegex(ValueError, "frame"):
            layout.inspect(remote, dict(entries=entries), None)
        entries[-1]["pa"] += 4096
        with self.assertRaisesRegex(ValueError, "prediction"):
            layout.inspect(remote, dict(entries=entries), None)

    def test_allocation_checks(self):
        source = dict(slot=69, pa=0x3b000000, bits=22, device=0, cap=(0x100000803b000000, 0x400000016))
        parent = (source["cap"][0], 0x1000016)
        frame = (0x0800000000000080, 0x803b000000)
        mapped = (0x0800000080600080, 0x100803b000000)
        write = struct.pack("<Q", 0x5a17)

        def check(denial=0x8000, denied_cap=frame, physical=write, loaded=0x5a17):
            remote = Mock()
            reads, stops = [], []
            for extra, args, reply, cap in (
                    (2, (69, 0x1086, 7, 0, 0, 0), 0, frame),
                    (2, (69, 0x1086, 7, 0, 0, 0), denial, denied_cap),
                    (3, (70, 0x28083, 0x403000, 3, 5, 0), 0, mapped)):
                stops.extend([(*args, 0, 2**64-1), (0, reply)])
                reads.extend([struct.pack("<I", 0xd4000001), struct.pack("<Q", extra)])
                if extra == 2:
                    reads.append(struct.pack("<QQ", 70, 1))
                reads.extend(struct.pack("<QQ", *words) for words in (parent, cap))
            remote.read.side_effect = [*reads, bytes(8), write, physical]
            sample = Mock(side_effect=[*stops, (0,)*14 + (loaded,)])
            return ram.allocate(remote, sample, source, 0x401000)

        self.assertEqual(check()["after"], 0x5a17)
        for mutation in (dict(denial=0), dict(denial=0x7000), dict(denied_cap=(0, 0)),
                         dict(physical=bytes(8)), dict(loaded=0)):
            with self.assertRaises(ValueError):
                check(**mutation)


if __name__ == "__main__":
    unittest.main()
