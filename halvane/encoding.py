"""Canonical binary encoding for everything that is hashed, signed or relayed.

Integers are fixed-width little-endian or unsigned LEB128 varints. Decoding is strict:
non-minimal varints, truncated data and trailing bytes are all rejected, so every object
has exactly one valid encoding.
"""

MAX_U64 = (1 << 64) - 1


class DecodeError(ValueError):
    pass


def varint(n: int) -> bytes:
    if not 0 <= n <= MAX_U64:
        raise ValueError("varint out of range")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class Writer:
    __slots__ = ("_parts",)

    def __init__(self):
        self._parts = []

    def u8(self, v: int):
        self._parts.append(bytes([v]))
        return self

    def u32(self, v: int):
        self._parts.append(v.to_bytes(4, "little"))
        return self

    def u64(self, v: int):
        self._parts.append(v.to_bytes(8, "little"))
        return self

    def varint(self, v: int):
        self._parts.append(varint(v))
        return self

    def raw(self, b: bytes):
        self._parts.append(bytes(b))
        return self

    def var_bytes(self, b: bytes):
        self._parts.append(varint(len(b)))
        self._parts.append(bytes(b))
        return self

    def getvalue(self) -> bytes:
        return b"".join(self._parts)


class Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def varint(self) -> int:
        result = shift = 0
        for i in range(10):
            byte = self.u8()
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                if byte == 0 and i > 0:
                    raise DecodeError("non-minimal varint")
                if result > MAX_U64:
                    raise DecodeError("varint overflow")
                return result
            shift += 7
        raise DecodeError("varint too long")

    def var_bytes(self, max_len: int) -> bytes:
        n = self.varint()
        if n > max_len:
            raise DecodeError("field too long")
        return self.take(n)

    def done(self):
        if self.pos != len(self.data):
            raise DecodeError("trailing bytes")
