"""Exercise SHAKE with hashlib, fixed known answers and unaligned byte arrays.

Invoke as python3 tests/test_shake.py path/to/library.so
Build once normally and once with LAT_SHAKE4_FORCE_PORTABLE to cover both
dispatch paths on a host with AVX2.
"""

import ctypes as C
import hashlib
from pathlib import Path
import random
import sys


class State(C.Structure):
    _fields_ = [
        ("lanes", C.c_uint64 * 25),
        ("rate", C.c_size_t),
        ("position", C.c_size_t),
        ("squeezing", C.c_uint),
    ]


class State4(C.Structure):
    _fields_ = [("lanes", (C.c_uint64 * 4) * 25)]


Pointers = C.c_void_p * 4
States = C.POINTER(State) * 4
RATE128 = 168
RATES = {128: RATE128, 256: 136}
REFERENCE = {128: hashlib.shake_128, 256: hashlib.shake_256}
EMPTY = {
    128: "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
    256: "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
         "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
}


def bind(path):
    lib = C.CDLL(str(Path(path).resolve()))
    ctx, ctx4, size = C.POINTER(State), C.POINTER(State4), C.c_size_t

    def declare(name, *args, result=None):
        fn = getattr(lib, "lat_" + name)
        fn.argtypes = list(args)
        fn.restype = result

    for bits in RATES:
        declare(f"shake{bits}_init", ctx)
        declare(f"shake{bits}", C.c_void_p, size, C.c_void_p, size)
        declare(f"shake{bits}x4", Pointers, size, Pointers, size)
    declare("shake_absorb", ctx, C.c_void_p, size)
    declare("shake_squeeze", ctx, C.c_void_p, size)
    declare("shake4_backend", result=C.c_char_p)
    declare("shake128x4_init", ctx4, Pointers, size)
    declare("shake128x4_block", ctx4, Pointers)
    declare("shake128x4_export", ctx4, C.c_uint, ctx)
    declare("shake128x4_import", ctx4, States)
    return lib


class Buffer:
    """Guard both ends of an intentionally unaligned call buffer."""

    def __init__(self, size, prefix=3, data=b""):
        self.head = b"\x9a" * prefix
        self.tail = b"\xe6" * 19
        self.data = C.create_string_buffer(
            self.head + data.ljust(size, b"\x35") + self.tail,
            prefix + size + len(self.tail),
        )
        self.ptr = C.addressof(self.data) + prefix if size else None

    def check(self, expected, name):
        if self.data.raw != self.head + expected + self.tail:
            raise AssertionError(f"data or guard mismatch in {name}")


def pointers(buffers):
    return Pointers(*(b.ptr for b in buffers))


def squeeze(lib, ctx, expected, name):
    out = Buffer(len(expected))
    lib.lat_shake_squeeze(ctx, out.ptr, len(expected))
    out.check(expected, name)


def parts(total, rate, rng):
    while total:
        take = min(total, rng.choice((1, 7, 8, 9, 31, rate - 1, rate, rate + 1)))
        yield take
        total -= take


def check_stream(lib, bits, data, expected, rng):
    rate = RATES[bits]
    name = f"stream SHAKE{bits}({len(data)}, {len(expected)})"
    ctx = State()
    getattr(lib, f"lat_shake{bits}_init")(ctx)
    lib.lat_shake_absorb(ctx, None, 0)
    pos = 0
    for count in parts(len(data), rate, rng):
        piece = data[pos:pos + count]
        lib.lat_shake_absorb(ctx, piece, count)
        pos += count
    if rng.randrange(2):
        lib.lat_shake_squeeze(ctx, None, 0)
        lib.lat_shake_absorb(ctx, b"ignored", 7)
    pos = 0
    for count in parts(len(expected), rate, rng):
        squeeze(lib, ctx, expected[pos:pos + count], name)
        lib.lat_shake_squeeze(ctx, None, 0)
        pos += count
    # Exercise successive squeezes including the case of a zero-length request.
    squeeze(lib, ctx, b"", name)
    lib.lat_shake_absorb(ctx, b"ignored", 7)
    tail = REFERENCE[bits](data).digest(pos + 25)[pos:]
    squeeze(lib, ctx, tail, name)


def check_all(lib, bits, data, length, rng):
    expected = [REFERENCE[bits](message).digest(length) for message in data]
    n = len(data[0])
    name = f"SHAKE{bits}({n}, {length})"
    src = [Buffer(n, i + 1, message) for i, message in enumerate(data)]
    dst = [Buffer(length, i + 5) for i in range(4)]
    one = getattr(lib, f"lat_shake{bits}")
    four = getattr(lib, f"lat_shake{bits}x4")
    four(pointers(dst), length, pointers(src), n)
    for i in range(4):
        dst[i].check(expected[i], f"{name} stream {i}")
        src[i].check(data[i], f"{name} input {i}")
    single = Buffer(length)
    one(single.ptr, length, src[0].ptr, n)
    single.check(expected[0], name)
    check_stream(lib, bits, data[1], expected[1], rng)


def check_in_place(lib, bits, rng):
    n = RATES[bits] + 7
    length = 2 * n + 3
    data = [rng.randbytes(n) for _ in range(4)]
    expected = [REFERENCE[bits](m).digest(length) for m in data]
    buf = [Buffer(length, i + 1, m) for i, m in enumerate(data)]
    getattr(lib, f"lat_shake{bits}x4")(pointers(buf), length, pointers(buf), n)
    for i in range(4):
        buf[i].check(expected[i], f"in-place SHAKE{bits}x4")
    solo = Buffer(length, data=data[0])
    getattr(lib, f"lat_shake{bits}")(solo.ptr, length, solo.ptr, n)
    solo.check(expected[0], f"in-place SHAKE{bits}")


def check_blocks(lib, data):
    rate = RATE128
    n = len(data[0])
    expected = [hashlib.shake_128(m).digest(8 * rate) for m in data]
    ctx = State4()
    inputs = [Buffer(n, i + 1, m) for i, m in enumerate(data)]
    lib.lat_shake128x4_init(ctx, pointers(inputs), n)
    for j in range(5):
        # Export before any output and after each whole block. Advance the
        # snapshots independently, then repack mixed offsets in another order.
        refs = [State() for _ in range(4)]
        for i, state in enumerate(refs):
            lib.lat_shake128x4_export(ctx, i, state)
            pos = j * rate
            snapshot = State.from_buffer_copy(state)
            squeeze(lib, snapshot, expected[i][pos:pos + 2 * rate + 11], "export")
            if i & 1:
                squeeze(lib, state, expected[i][pos:pos + rate], "single step")

        order = [2, 3, 0, 1]
        repacked = State4()
        lib.lat_shake128x4_import(repacked, States(*(C.pointer(refs[i]) for i in order)))
        for state4, indices, mixed in ((ctx, range(4), False), (repacked, order, True)):
            chunks = [Buffer(rate, i + 1) for i in range(4)]
            lib.lat_shake128x4_block(state4, pointers(chunks))
            for out, i in zip(chunks, indices):
                offset = (j + (i % 2 if mixed else 0)) * rate
                out.check(expected[i][offset:offset + rate], f"block {j}, lane {i}")


def check_import(lib, rng):
    # Assemble unrelated messages with different lengths and output positions.
    states = [State() for _ in range(4)]
    result = []
    for i, state in enumerate(states):
        msg = rng.randbytes(i * 93)
        lib.lat_shake128_init(state)
        lib.lat_shake_absorb(state, msg, len(msg))
        ref = hashlib.shake_128(msg).digest((i + 1) * RATE128)
        squeeze(lib, state, ref[:i * RATE128], "scalar prefix")
        result.append(ref[i * RATE128:])
    packed = State4()
    ptrs = States(*(C.pointer(s) for s in states))
    lib.lat_shake128x4_import(packed, ptrs)
    chunks = [Buffer(RATE128) for _ in states]
    lib.lat_shake128x4_block(packed, pointers(chunks))
    for chunk, expected in zip(chunks, result):
        chunk.check(expected, "scalar to parallel")

    original = bytes(packed)
    lib.lat_shake_squeeze(states[3], chunks[0].ptr, 1)
    lib.lat_shake128x4_import(packed, ptrs)
    if bytes(packed) != original:
        raise AssertionError("partial block import changed state")
    lib.lat_shake256_init(states[3])
    lib.lat_shake_squeeze(states[3], None, 0)
    lib.lat_shake128x4_import(packed, ptrs)
    if bytes(packed) != original:
        raise AssertionError("SHAKE256 import changed state")
    before = bytes(states[0])
    lib.lat_shake128x4_export(packed, 4, states[0])
    if bytes(states[0]) != before:
        raise AssertionError("out-of-range export changed state")


def main(path):
    lib = bind(path)
    backend = lib.lat_shake4_backend()
    if backend not in (b"avx2", b"portable"):
        raise AssertionError(f"unrecognized backend {backend!r}")
    rng = random.Random(202)
    cases = 0
    for bits, rate in RATES.items():
        answer = bytes.fromhex(EMPTY[bits])
        out = Buffer(len(answer))
        getattr(lib, f"lat_shake{bits}")(out.ptr, len(answer), None, 0)
        out.check(answer, f"empty SHAKE{bits} known answer")
        bounds = [0, 1, 7, 8, 9, 31, 32, 33, 34, rate - 8, rate - 1, rate,
                  rate + 1, 2 * rate - 1, 2 * rate, 2 * rate + 1, 3 * rate + 7]
        for n in bounds:
            data = [rng.randbytes(n) for _ in range(4)]
            for length in bounds:
                check_all(lib, bits, data, length, rng)
                cases += 1
            if bits == 128:
                check_blocks(lib, data)
        for _ in range(64):
            n = rng.randrange(4097)
            check_all(lib, bits, [rng.randbytes(n) for _ in range(4)], rng.randrange(4097), rng)
            cases += 1
        check_in_place(lib, bits, rng)
    check_import(lib, rng)
    print(f"SHAKE ({backend.decode()}): {cases} differential cases, known answers, "
          "in-place, block export and import passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 tests/test_shake.py path/to/library.so")
    main(sys.argv[1])
