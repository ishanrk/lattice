"""Exercise the installed-style CLI using the signed Cortex-M4 test image."""
from base64 import b64encode
from hashlib import shake_256
from pathlib import Path
import subprocess
import sys
from textwrap import wrap


def main():
    example = Path(__file__).resolve().parent
    binary = example.parent / "build/lattice-verify"
    out = example.parent / "build/demo"
    out.mkdir(parents=True, exist_ok=True)
    fields = dict(line.split("=", 1) for line in
                  (example / "firmware/fixture.txt").read_text("ascii").splitlines())
    pk = bytes.fromhex(fields["pk"])
    der = bytes.fromhex("30820a32300b060960864801650304031303820a2100") + pk
    pem = ["-----BEGIN PUBLIC KEY-----", *wrap(b64encode(der).decode(), 64),
           "-----END PUBLIC KEY-----"]
    (out / "public.pem").write_text("\n".join(pem) + "\n", encoding="ascii")
    (out / "public.bin").write_bytes(pk)
    (out / "image.sig").write_bytes(bytes.fromhex(fields["sig"]))
    image = shake_256(b"lattice-demo-firmware-v1").digest(128 * 1024)
    (out / "image.bin").write_bytes(image)
    cmd = [binary, "--context-hex", fields["ctx"], fields["level"], "public.pem", "image.sig"]

    for label, data in (("Original file", None), ("Original pipe", image),
                        ("One-bit change", image[:-1] + bytes([image[-1] ^ 1]))):
        run = subprocess.run([*cmd, "-" if data is not None else "image.bin"],
                             cwd=out, input=data, stdout=subprocess.PIPE)
        expected = int(data is not None and data != image)
        if run.returncode != expected or run.stdout.strip() != (b"invalid" if expected else b"valid"):
            sys.exit(f"Unexpected verifier result on {label}")
        print(f"{label:16} {run.stdout.decode().strip()}")
    print(f"Replay with build/lattice-verify --context-hex {fields['ctx']} 87 "
          "build/demo/public.pem build/demo/image.sig build/demo/image.bin")


if __name__ == "__main__":
    main()
