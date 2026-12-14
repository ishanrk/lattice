"""Compare the pinned ML-DSA-44 verifier with all three tiny modes, offline."""
import argparse
import ctypes as c
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PIN = '72c6a3f30ad0faa990dd3324500f0412760e51c8'
OLD_FILES = ('poly.c', 'ntt.c', 'shake.c', 'round.c', 'encode.c', 'sample.c',
             'vector.c', 'message.c', 'verify.c', 'mldsa44_internal.h',
             'zetas.inc', 'keccak_tables.inc', 'mldsa_poly.h', 'mldsa44.h',
             'mldsa_shake.h')


def compile_test(repo, tmp):
    # Read exact blobs by object ID. No checkout, build hooks or remote fetch.
    for name in OLD_FILES:
        folder = 'include' if name in ('mldsa44.h', 'mldsa_poly.h', 'mldsa_shake.h') else 'src'
        blob = subprocess.check_output(['git', '--no-replace-objects', '-C', str(repo),
                                        'cat-file', 'blob', f'{PIN}:{folder}/{name}'],
                                       env=dict(os.environ, GIT_NO_LAZY_FETCH='1'))
        (tmp / name).write_bytes(blob)
    # Redirect the permutation definition in a temporary copy only. Calls
    # both inside and outside the XOF module go through the observer.
    current = ROOT / 'src'
    xof = (current / 'tiny_xof.c').read_text()
    decl = 'void tiny_perm('
    if xof.count(decl) != 1:
        raise RuntimeError('Unexpected tiny_perm definition')
    (tmp / 'observed_xof.c').write_text(xof.replace(decl, 'void original_perm('))
    so = tmp / 'check.so'
    old = [name for name in OLD_FILES if name.endswith('.c') and name != 'verify.c']
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-O2', '-std=c11',
                    '-fPIC', '-shared', '-I.', '-I', str(current), '-I', str(ROOT / 'include'),
                    *old, str(HERE / 'observe.c'), str(current / 'tiny.c'),
                    'observed_xof.c', '-o', str(so)], cwd=tmp, check=True)
    lib = c.CDLL(str(so))
    values = [c.c_char_p, c.c_size_t] * 4
    lib.mldsa44_verify.argtypes = values
    lib.mldsa44_verify.restype = c.c_int
    lib.lat_tiny_workspace.argtypes = [c.c_uint]
    lib.lat_tiny_workspace.restype = c.c_size_t
    lib.lat_tiny_verify.argtypes = [c.c_uint, *values, c.c_void_p, c.c_size_t, c.c_uint]
    lib.lat_tiny_verify.restype = c.c_int
    lib.reset_trace.argtypes = []
    lib.reset_trace.restype = None
    return lib


def cases():
    data = (ROOT / 'tests/data/tiny.txt').read_text().splitlines()
    start = data.index('level=44')
    fields = dict(line.split('=', 1) for line in data[start + 1:start + 5])
    pk, sig, msg, ctx = (bytes.fromhex(fields[k]) for k in ('pk', 'sig', 'msg', 'ctx'))
    yield 'valid', 1, pk, sig, msg, ctx
    yield 'message', 0, pk, sig, msg + b'X', ctx
    yield 'context', 0, pk, sig, msg, b''
    yield 'public seed', 0, bytes([pk[0] ^ 1]) + pk[1:], sig, msg, ctx
    yield 'public polynomial', 0, pk[:-1] + bytes([pk[-1] ^ 1]), sig, msg, ctx
    yield 'challenge', 0, pk, bytes([sig[0] ^ 1]) + sig[1:], msg, ctx


def check(lib, mode, name, expected, pk, sig, msg, ctx):
    lib.reset_trace()
    old = lib.mldsa44_verify(pk, len(pk), msg, len(msg), ctx, len(ctx), sig, len(sig))
    size = lib.lat_tiny_workspace(mode)
    work = (c.c_uint64 * ((size + 7) // 8))()
    new = lib.lat_tiny_verify(44, pk, len(pk), sig, len(sig), msg, len(msg), ctx, len(ctx),
                              work, size, mode)
    if old != expected - 1 or new != expected:
        raise RuntimeError(f'{name}, mode {mode}: old={old}, new={new}, expected={expected}')
    if c.c_size_t.in_dll(lib, 'legacy_len').value != 832:
        raise RuntimeError('Unexpected legacy challenge input length')
    if c.c_uint.in_dll(lib, 'observed').value != 7:
        raise RuntimeError(f'{name}, mode {mode}: expected seven SHAKE256 blocks')
    src = bytes((c.c_ubyte * 832).in_dll(lib, 'legacy_input'))
    dst = bytes((c.c_ubyte * 952).in_dll(lib, 'tiny_input'))
    if dst != src + b'\x1f' + bytes(118) + b'\x80':
        raise RuntimeError(f'{name}, mode {mode}: challenge transcript differs')
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes([0, len(ctx)]) + ctx + msg).digest(64)
    if src[:64] != mu or (hashlib.shake_256(src).digest(32) == sig[:32]) != bool(expected):
        raise RuntimeError(f'{name}: SHAKE256 reference differs')
    return hashlib.sha256(src[64:]).hexdigest()


def frames(tmp):
    # Upper-level frames only. Compile each unchanged translation unit in
    # isolation with the same frontend and target, without the trace shim.
    zig = [sys.executable, '-m', 'ziglang']
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(tmp / 'global'),
               ZIG_LOCAL_CACHE_DIR=str(tmp / 'local'))
    version = subprocess.check_output([*zig, 'version'], cwd=tmp, env=env, text=True).strip()
    print(f'Zig {version}, Thumb Cortex-M4, static frames only (excludes callees and workspace)')
    for src, name in ((tmp / 'verify.c', 'mldsa44_verify'),
                      (ROOT / 'src/tiny.c', 'lat_tiny_check')):
        subprocess.run([*zig, 'cc', '-target', 'thumb-freestanding-eabi', '-mcpu=cortex_m4',
                        '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all',
                        '-mfloat-abi=soft', '-ffunction-sections', '-fdata-sections', '-Os',
                        '-g', '-fno-lto', '-nostdlib', '-fstack-usage', '-I.',
                        '-I', str(ROOT / 'include'), '-c', str(src), '-o', name + '.o'],
                       cwd=tmp, env=env, check=True)
        values = {int(line.split('\t')[1]) for file in tmp.rglob('*.su')
                  for line in file.read_text().splitlines() if ':' + name + '\t' in line}
        if len(values) != 1:
            raise RuntimeError('Could not identify static frame for ' + name)
        print(f'{name} {values.pop()} bytes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo', type=Path, help='Local historical repository containing ' + PIN)
    parser.add_argument('--frames', action='store_true',
                        help='also compile the two static frames with the ziglang package')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as path:
        lib = compile_test(args.repo.resolve(), Path(path))
        total = 0
        for case in cases():
            for mode in range(3):
                digest = check(lib, mode, *case)
                total += 1
            print(f'{case[0]:18} w1 SHA-256 {digest}')
        print(f'{total} decisions and 832-byte transcripts matched. Padding checked separately.')
        if args.frames:
            frames(Path(path))


if __name__ == '__main__':
    main()
