"""Bounded GDB remote client for a private QEMU socket with acknowledgements."""

from binascii import unhexlify
import time


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Remote:
    def __init__(self, stream):
        self.stream = stream
        self.deadline = time.monotonic() + 12

    def packet(self, command):
        payload = command.encode("ascii")
        self.stream.sendall(b"$" + payload + b"#%02x" % (sum(payload) % 256))
        response = bytearray()
        while b"#" not in response or len(response) < response.index(b"#") + 3:
            self.stream.settimeout(max(0.001, self.deadline - time.monotonic()))
            part = self.stream.recv(1024)
            require(part and len(response) + len(part) <= 2048 and time.monotonic() < self.deadline,
                    "incomplete, oversized or late debugger response")
            response.extend(part)
        body, _, checksum = bytes(response).partition(b"#")
        require(body.startswith(b"+$") and checksum.lower() == b"%02x" % (sum(body[2:]) % 256),
                "bad debugger acknowledgement or checksum")
        self.stream.sendall(b"+")
        return body[2:]

    def ok(self, command):
        require(self.packet(command) == b"OK", f"unsupported debugger operation {command}")

    def read(self, address, size):
        data = self.packet(f"m{address:x},{size:x}")
        require(len(data) == size * 2, "missing memory")
        return unhexlify(data)

    def stop(self, command):
        require(self.packet(command).startswith((b"T05", b"S05")), "expected trap")
