# Replay the ML-DSA benchmark challenges

The optional replay checks all 225 messages of length 69 in the three [public fixture files](https://github.com/sebastien-riou/crypto-benchmark/tree/508c45e34ad3ce30145b7a1500b006bded28999f/libmldsa-lbmk/include) from Sébastien Riou's crypto-benchmark project. It needs the built shared library, Python 3.10 or later and OpenSSL 3.5 with ML-DSA support. The C fixture files are read as data. The script checks each file's SHA-256 before parsing it and leaves the checkout untouched.

Run from the project root with a fresh path for the separate checkout.

```sh
git clone https://github.com/sebastien-riou/crypto-benchmark.git ../crypto-benchmark
git -C ../crypto-benchmark checkout --detach 508c45e34ad3ce30145b7a1500b006bded28999f
python3 tests/replay_ball.py --repo ../crypto-benchmark --lib build/liblattice.so
```

For each parameter set, the script uses the public test seed to reconstruct a seed-form key following [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html). OpenSSL signs every message deterministically with empty context. The script checks the SHA-256 digest of the ordered concatenation of signatures against the fixture. Each signature starts with a 32, 48 or 64 byte challenge seed. The compact C sampler and a dense Python shuffle driven by hashlib must agree on all 256 coefficients. The logical input count must equal the fixture's `sib_bytes` plus eight sign bytes.

| Suite | Accepted challenges | Position draws per challenge | Digest prefix |
| --- | ---: | ---: | --- |
| ML-DSA-44 | 75 | 39 to 47 | BFB024F2 |
| ML-DSA-65 | 50 | 49 to 61 | E1970117 |
| ML-DSA-87 | 100 | 60 to 74 | F0AA0CAA |

All three checks passed with OpenSSL 3.5.10. The replay covers the final accepted challenge of each signature. It cannot observe challenges from rejected signing attempts. OpenSSL provides the signer, while this library recomputes the challenges separately. For inputs spanning multiple SHAKE blocks, the [stream tests](ball.md) deliberately force long rejection runs.
