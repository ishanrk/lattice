"""ctypes test adapter for fixed-key pure ML-DSA, with workspace canaries."""
import ctypes as ct
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from compile_key import compile_key

FIXED_BYTES = 272


class Request(ct.Structure):
    _fields_ = [('key', ct.c_char_p), ('keylen', ct.c_size_t),
                ('sig', ct.c_char_p), ('siglen', ct.c_size_t),
                ('msg', ct.c_char_p), ('msglen', ct.c_size_t),
                ('ctx', ct.c_char_p), ('ctxlen', ct.c_size_t)]

    @classmethod
    def from_bytes(cls, key, sig, msg, ctx):
        # Explicit lengths preserve embedded NULs. Empty messages and
        # contexts also exercise the C interface's null pointer convention.
        return cls(key, len(key), sig, len(sig), msg or None, len(msg),
                   ctx or None, len(ctx))


class Fixed:
    def __init__(self, path):
        lib = ct.CDLL(str(Path(path).resolve()))
        self.verify = lib.lat_fixed_verify
        self.verify.argtypes = [ct.POINTER(Request), ct.c_void_p, ct.c_size_t]
        self.verify.restype = ct.c_int

    def run(self, request, *, size=FIXED_BYTES, unaligned=False, null=False):
        buf = (ct.c_uint64 * (FIXED_BYTES // 8 + 6))()
        base = ct.addressof(buf)
        begin = 16 + (-base % 8) + int(unaligned)
        end = begin + size
        ct.memset(buf, 0xa5, ct.sizeof(buf))
        rc = self.verify(request, None if null else base + begin, size)
        raw = bytes(buf)
        if raw[:begin] != b'\xa5' * begin or raw[end:] != b'\xa5' * (len(raw) - end):
            raise AssertionError('fixed verifier changed a workspace guard')
        return rc
