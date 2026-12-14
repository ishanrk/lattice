#!/usr/bin/env python3
"""Exercise the standalone verifier against temporary OpenSSL ML-DSA signatures."""
import argparse
import base64
import hashlib
from pathlib import Path
import subprocess
import tempfile

SIZES = {"44": (1312, 2420), "65": (1952, 3309), "87": (2592, 4627)}


def changed(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def check_level(cli, openssl, level, cwd):
    pk_len, sig_len = SIZES[level]
    calls = 0

    def oracle(*args):
        subprocess.run([openssl, *args], cwd=cwd, check=True, stdout=subprocess.PIPE,
                       stdin=subprocess.DEVNULL, timeout=30)

    def check(status, *args, pipe=b""):
        nonlocal calls
        calls += 1
        r = subprocess.run([cli, *args], cwd=cwd, capture_output=True, input=pipe, timeout=30)
        expected = {0: b"valid", 1: b"invalid", 2: b""}[status]
        if (r.returncode != status or r.stdout.strip() != expected or
                bool(r.stderr) != (status == 2)):
            raise AssertionError(f"{level} case {calls}, wanted exit {status}, "
                                 f"got {r.returncode}, stdout {r.stdout!r}, stderr {r.stderr!r}")

    oracle("genpkey", "-algorithm", f"ML-DSA-{level}", "-out", "test.key")
    for fmt in ("PEM", "DER"):
        oracle("pkey", "-in", "test.key", "-pubout", "-outform", fmt, "-out", fmt)
    der = (cwd / "DER").read_bytes()
    pem = (cwd / "PEM").read_bytes().replace(b"\r\n", b"\n")
    if len(der) != pk_len + 22 or base64.b64decode(b"".join(pem.splitlines()[1:-1])) != der:
        raise AssertionError("Unexpected OpenSSL public key encoding")
    raw = der[-pk_len:]
    (cwd / "raw").write_bytes(raw)
    (cwd / "crlf").write_bytes(pem.replace(b"\n", b"\r\n"))
    (cwd / "no-lf").write_bytes(pem.rstrip(b"\n"))
    msg = cwd / "message.bin"
    sig = cwd / "detached.sig"

    def signed(message, context):
        msg.write_bytes(message)
        opts = ["-pkeyopt", "hexcontext-string:" + context.hex()] if context else []
        oracle("pkeyutl", "-sign", "-rawin", "-inkey", "test.key", "-in", msg.name,
               "-out", sig.name, *opts)
        oracle("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "PEM",
               "-in", msg.name, "-sigfile", sig.name, *opts)
        if sig.stat().st_size != sig_len:
            raise AssertionError("Unexpected OpenSSL signature length")
        return sig.read_bytes()

    # Exact block boundary, empty context, then a large non-seekable binary stream.
    signed(bytes(range(256)) * 4, b"")
    check(0, level, "PEM", sig.name, msg.name)
    check(0, "--context-hex", "", level, "DER", sig.name, "-", pipe=msg.read_bytes())
    check(1, level, "DER", sig.name, "-", pipe=b"")
    message = hashlib.shake_256(level.encode()).digest(1024 * 1024 + 19)
    context = bytes.fromhex("00ff01007f")
    good = signed(message, context)
    opts = ["--context-hex", context.hex().upper()]
    for fmt in ("PEM", "DER", "crlf", "no-lf"):
        check(0, *opts, level, fmt, sig.name, "-", pipe=message)
    check(0, "--raw", *opts, level, "raw", sig.name, msg.name)
    check(0, *opts, "--raw", level, "raw", sig.name, "-", pipe=message)
    check(1, *opts, level, "PEM", sig.name, "-", pipe=changed(message, len(message) - 1))
    check(1, *opts, level, "PEM", sig.name, "-", pipe=message[:-1])
    check(1, level, "DER", sig.name, msg.name)
    check(1, "--context-hex", "00ff01007e", level, "PEM", sig.name, msg.name)
    (cwd / "other").write_bytes(changed(der, 22))
    check(1, *opts, level, "other", sig.name, msg.name)
    for bad in (b"", good[:-1], good + b"x", changed(good, 0)):
        (cwd / "bad.sig").write_bytes(bad)
        check(1, *opts, level, "PEM", "bad.sig", msg.name)

    # A valid ASN.1 NULL parameter is still forbidden by the ML-DSA profile.
    with_null = (der[:2] + (len(der) - 2).to_bytes(2, "big") + b"\x30\x0d" +
                 der[6:17] + b"\x05\x00" + der[17:])
    malformed = [
        b"", raw, der[:-1], der + b"\0", with_null, changed(der, 3), changed(der, 16),
        changed(der, 21), pem + b"x", pem + pem, pem.replace(b"PUBLIC", b"PRIVATE"),
        pem.replace(b"\n", b"\n\n", 1), pem[:-12], pem.replace(b"\n", b"\n!", 1),
        pem.replace(b"\n", b"\n\0", 1), b"x" * 65536,
    ]
    if len(der) % 3:
        # Change only a discarded low bit, which permissive decoders may ignore.
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        i = pem.index(b"=") - 1
        malformed.append(pem[:i] + bytes([alphabet[alphabet.index(pem[i]) ^ 1]]) + pem[i+1:])
        malformed.append(pem.replace(b"=", b"A", 1))
    for bad in malformed:
        (cwd / "bad.key").write_bytes(bad)
        check(2, *opts, level, "bad.key", sig.name, msg.name)
    check(2, "--raw", level, "PEM", sig.name, msg.name)
    check(2, "--raw", level, "DER", sig.name, msg.name)
    check(2, "65" if level == "44" else "44", "DER", sig.name, msg.name)
    check(2, level, "PEM", sig.name, "missing")
    check(2, level, "PEM", "missing", msg.name)
    check(2, level, "missing", sig.name, msg.name)
    for bad in ("0", "gg", "a b", "0x41", "ff" * 256):
        check(2, "--context-hex", bad, level, "PEM", sig.name, msg.name)
    check(2, "--raw", "--raw", level, "raw", sig.name, msg.name)
    check(2, *opts, *opts, level, "PEM", sig.name, msg.name)
    check(2, "2", "PEM", sig.name, msg.name)
    check(2, level, "PEM", sig.name)
    check(2, "--unknown", level, "PEM", sig.name, msg.name)
    longest = bytes(range(255))
    signed(b"\x00", longest)
    check(0, "--context-hex", longest.hex(), level, "DER", sig.name, "-", pipe=b"\x00")
    print(f"ML-DSA-{level} passed {calls} CLI checks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verify", type=Path, nargs="?", default=Path("build/lattice-verify"))
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    print(subprocess.check_output([args.openssl, "version"], text=True).strip(), flush=True)
    for level in SIZES:
        with tempfile.TemporaryDirectory() as work:
            check_level(args.verify.resolve(), args.openssl, level, Path(work))


if __name__ == "__main__":
    main()
