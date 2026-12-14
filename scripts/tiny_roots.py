"""Print the FIPS 204 twiddles multiplied by 2^32 modulo q."""
q = 8380417
z = 1753
if pow(z, 256, q) != q - 1:
    raise ValueError("expected a primitive 512th root")
roots = [(pow(z, int(f"{i:08b}"[::-1], 2), q) << 32) % q for i in range(256)]
for i in range(0, 256, 8):
    print("    " + ", ".join(f"{v:7}" for v in roots[i:i+8]) + ",")
