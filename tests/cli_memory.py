#!/usr/bin/env python3
"""Optional Linux test. The input is twice the verifier's address space limit."""
from pathlib import Path
import subprocess
import sys
import tempfile

MIB = 1024 * 1024


def cap_verifier():
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (16 * MIB, 16 * MIB))


def main():
    if sys.platform != "linux" or len(sys.argv) > 2:
        sys.exit("Run on Linux with python3 tests/cli_memory.py [build/lattice-verify]")
    exe = Path(sys.argv[1] if len(sys.argv) == 2 else "build/lattice-verify").resolve()
    with tempfile.TemporaryDirectory() as work:
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=work, check=True, timeout=60)

        # OpenSSL may buffer this file. Apply the limit only to the verifier.
        block = bytes(range(256)) * (MIB // 256)
        with (Path(work) / "message").open("wb") as out:
            for _ in range(32):
                out.write(block)
        openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", "test.key")
        openssl("pkey", "-in", "test.key", "-pubout", "-out", "test.pem")
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", "test.key", "-in", "message",
                "-out", "test.sig", "-pkeyopt", "hexcontext-string:00ff41")
        cmd = [exe, "--context-hex", "00ff41", "87", "test.pem", "test.sig", "-"]
        with subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              preexec_fn=cap_verifier) as verifier:
            with verifier.stdin:
                for _ in range(32):
                    verifier.stdin.write(block)
            if verifier.wait(timeout=30) or verifier.stdout.read() != b"valid\n":
                sys.exit("Verification failed with a 16 MiB address space limit")
    print("ML-DSA-87 verified a 32 MiB pipe under a 16 MiB address space limit")


if __name__ == "__main__":
    main()
