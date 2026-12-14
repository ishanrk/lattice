"""Exercise the internal SHAKE interface against hashlib using a host C compiler."""

import ctypes as ct
import hashlib
import os
from pathlib import Path
import random
import shlex
import subprocess
import tempfile


SRC = Path(__file__).resolve().parents[1] / "src"
State = ct.c_uint64 * 25
READ = """
#include "tiny_xof.h"
void read_rate(const uint64_t *s, uint8_t *out, unsigned rate)
{
    for (unsigned i = 0; i < rate; ++i)
        out[i] = tiny_byte(s, i);
}
"""


def build(folder, fallback):
    helper = folder / "read.c"
    helper.write_text(READ)
    library = folder / ("portable.so" if fallback else "native.so")
    cc = shlex.split(os.environ.get("CC", "cc"))
    flags = ["-U__BYTE_ORDER__"] if fallback else []
    subprocess.run([*cc, "-std=c11", "-Os", "-shared", "-fPIC", *flags,
                    "-I", str(SRC), str(helper), str(SRC / "tiny_xof.c"),
                    "-o", str(library)], check=True)
    lib = ct.CDLL(str(library))
    ptr, uint = ct.c_void_p, ct.c_uint
    for name, args in [
        ("tiny_init", [ptr]),
        ("tiny_absorb", [ptr, ct.POINTER(uint), uint, ptr, ct.c_size_t]),
        ("tiny_final", [ptr, uint, uint]),
        ("tiny_perm", [ptr]),
        ("read_rate", [ptr, ptr, uint]),
    ]:
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, None
    return lib


def check(lib, msg, rate, reference, rng):
    state = State()
    ct.memset(state, 0xa5, ct.sizeof(state))
    lib.tiny_init(state)
    pos = ct.c_uint(0)
    lib.tiny_absorb(state, ct.byref(pos), rate, None, 0)
    start = 0
    while start < len(msg):
        count = rng.choice([1, 7, 8, rate - 1, rate, rate + 1, 3 * rate])
        chunk = msg[start:start + count]
        lib.tiny_absorb(state, ct.byref(pos), rate, chunk, len(chunk))
        start += len(chunk)
        if pos.value != start % rate:
            raise AssertionError(f"invalid cursor at length {start}, rate {rate}")
    lib.tiny_final(state, pos.value, rate)
    expected = reference(msg).digest(rate * 4)
    block = (ct.c_uint8 * rate)()
    for j in range(4):
        if j:
            lib.tiny_perm(state)
        lib.read_rate(state, block, rate)
        if bytes(block) != expected[j * rate:(j + 1) * rate]:
            raise AssertionError(f"rate {rate}, input length {len(msg)}, block {j}")


def main():
    with tempfile.TemporaryDirectory(prefix="tiny-xof-") as work:
        for fallback in (False, True):
            lib = build(Path(work), fallback)
            rng = random.Random(202)
            count = 0
            for rate, reference in ((168, hashlib.shake_128), (136, hashlib.shake_256)):
                for n in [*range(2 * rate + 2), 4096, 65537]:
                    check(lib, rng.randbytes(n), rate, reference, rng)
                    count += 1
            mode = "portable byte access" if fallback else "default byte access"
            print(f"SHAKE128 and SHAKE256 ({mode}) passed {count} cases")


if __name__ == "__main__":
    main()
