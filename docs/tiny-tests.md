# Reproducing the ML-DSA verification checks

All suites run pure ML-DSA-44, ML-DSA-65 and ML-DSA-87 in the compact,
minimal and fast modes. Run these commands from the repository root.
The signatures and keys are public test data. Never use these seeds for
anything that needs a secret key.

## Offline tests

```sh
make build/liblattice.so
python3 tests/test_tiny.py build/liblattice.so
```

The test checks the local copy of `tests/data/tiny.txt` against a
fixed SHA-256 digest, then verifies one signature per level. It exercises
both strict norm boundaries, duplicate and unsorted hints, hint counts
and padding, wrong lengths, null pointers and workspace errors. It checks
sentinel bytes around the workspace after each call. These sentinels
detect nearby writes that change the bytes, with no coverage for reads.

## Differential test with OpenSSL

Install OpenSSL 3.5 or later with development headers and an ML-DSA
provider. The commands below use Linux shared library paths.

```sh
make build/liblattice.so
cc -std=c11 -Wall -Wextra -Wpedantic -O3 -Iinclude \
    tests/tiny_openssl.c ./build/liblattice.so -lcrypto -o build/tiny_openssl
./build/tiny_openssl
./build/tiny_openssl --fixtures | cmp - tests/data/tiny.txt
```

The harness uses two keys per level. OpenSSL signs 14 inputs for each
level and independently verifies those signatures plus nine altered
cases. Each verdict must match all three modes for 207 verifier calls.
Empty inputs, binary contexts up to 255 bytes and a 65,537-byte message
exercise input handling. With an empty context, the representative hash
absorbs 66 bytes before the message. Lengths 69, 70, 71 and 205, 206, 207
therefore bracket the first two SHAKE256 rate boundaries.

The fixture generator uses the first key for each level. For a tag
`t`, byte `i` is `(t + 131*i + floor(i/256)) mod 256`, starting at
index zero. The 32-byte key seed uses the numerical level as its tag,
the 69-byte message uses 13, and the 9-byte context uses zero.
OpenSSL's [key generation](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/)
and [deterministic signing](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
produce the checked-in public key and signature. The fixture file also
stores the raw message and context, without a domain separator.

## Wycheproof verification vectors

Fetch only the three pure ML-DSA verification files into a fresh checkout.
The runner reads local files and checks each SHA-256 digest before parsing.

```sh
git init ../wycheproof
git -C ../wycheproof remote add origin https://github.com/C2SP/wycheproof.git
git -C ../wycheproof sparse-checkout set --no-cone '/testvectors_v1/mldsa_*_verify_test.json'
git -C ../wycheproof fetch --depth 1 --filter=blob:none origin cb2308fa39a7451e03405ef4796d62dc9924d82d
git -C ../wycheproof checkout --detach FETCH_HEAD
make build/liblattice.so
python3 tests/wycheproof_tiny.py --repo ../wycheproof --lib build/liblattice.so
```

| Level | Valid | Invalid | Total |
| --- | ---: | ---: | ---: |
| 44 | 77 | 103 | 180 |
| 65 | 79 | 131 | 210 |
| 87 | 71 | 170 | 241 |
| All | 227 | 404 | 631 |

The default run makes 1,893 calls. Add `--mode 0`, `--mode 1` or
`--mode 2` to isolate one mode. Fifteen invalid cases supply 256-byte
contexts and must return the API error `-1`. All other invalid cases
must return `0`. Every valid case must return `1`.

These are implementation checks. They confer no certification or
side-channel guarantees.

## NIST ACVP verification samples

The [replay](../tests/replay_acvp.py) checks hashes of the public
[ACVP Server sigVer samples](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204).
Its scope is the external pure interface implemented here. Internal and
prehash test groups require different interfaces.

```sh
mkdir -p build/acvp
python3 tests/replay_acvp.py --urls | while read -r url
do
    curl -fsSL "$url" -o "build/acvp/${url##*/}"
done
python3 tests/replay_acvp.py --vectors build/acvp --lib build/liblattice.so --openssl --csv build/acvp.csv
```

All 45 applicable examples matched the expected verdict in each mode.
Nine signatures were accepted and 36 rejected. OpenSSL 3.5.10 agreed
on every example. Omit `--openssl` to check only the three C modes.
