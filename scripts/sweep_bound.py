"""Integer communication bounds for the independent-column ML-DSA row model."""

Q = 8380417
N = 256


def minimum_bytes(columns, passes):
    """Minimum whole-byte channel allowed by the counting inequality."""
    if columns < 2 or passes < 1:
        raise ValueError("need at least two columns and one sweep")
    possibilities = pow(Q, N * (columns - 1))
    bits = (possibilities - 1).bit_length()
    cost = 8 * (passes * columns - 1)
    return (bits + cost - 1) // cost


def main():
    print("level  columns   one   two  three  four    carry in bytes")
    for level, cols, expected in [(44, 4, (736, 316, 201, 148)),
                                  (65, 5, (736, 328, 211, 155)),
                                  (87, 7, (736, 340, 221, 164))]:
        table = tuple(minimum_bytes(cols, p) for p in range(1, 5))
        if table != expected or not table[3] <= 192 < table[2]:
            raise ValueError(f"unexpected boundary for ML-DSA-{level}")
        print(f"{level:5d}  {cols:7d}  " + " ".join(f"{x:5d}" for x in table))


if __name__ == "__main__":
    main()
