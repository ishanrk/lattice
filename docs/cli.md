# Verify a detached ML-DSA signature

Use a trusted public key and the expected parameter set. The verifier reads the message once, in 1,024-byte chunks. It holds the public key and detached signature in bounded buffers and uses the compact verification workspace. The executable needs only a C runtime.

From the project root, build and run it with

```sh
mkdir -p build
cc -std=c11 -O3 -Iinclude tools/verify.c src/tiny*.c src/stream.c -o build/lattice-verify
build/lattice-verify 65 public.pem detached.sig message.bin
```

Use `-` as the message path for binary standard input. If the signer used a context, provide the same bytes as up to 255 hexadecimal pairs. The default context is empty. The example below verifies a message with context bytes `00 ff 41` and includes the newline from `printf`.

```sh
printf 'release 1\n' | build/lattice-verify --context-hex 00ff41 44 public.der detached.sig -
```

| Level | Raw public key bytes | Detached signature bytes |
| --- | ---: | ---: |
| 44 | 1,312 | 2,420 |
| 65 | 1,952 | 3,309 |
| 87 | 2,592 | 4,627 |

Supply one [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-4) SubjectPublicKeyInfo as DER or `PUBLIC KEY` PEM. PEM must use 64-character base64 lines except the last, standard padding and LF or CRLF line breaks. Certificates, extra objects and extraneous text are rejected. To supply the raw public key bytes, run `build/lattice-verify --raw 87 public.bin detached.sig message.bin`. Signatures are always raw. Only pure ML-DSA is supported.

Exit **0** prints `valid`. Exit **1** prints `invalid`, including when the signature length is wrong. In that case the message is never read. Exit **2** reports a usage, key format, file or API error on standard error. Trust the supplied key independently. This utility does not authenticate the key or validate a certificate chain.

## Interoperability check

Run `python3 tests/cli.py build/lattice-verify` with OpenSSL 3.5 or later and its ML-DSA provider. The test creates disposable keys in temporary directories. It signs and independently verifies messages with OpenSSL at all three levels, then checks the same signatures through the CLI using files and pipes. It also exercises binary contexts, altered inputs and malformed key encodings. The OpenSSL dependency is confined to this test.

On Linux, `make cli-test` also checks that a signed 32 MiB message can be verified from a pipe under a 16 MiB process address space limit. The test applies the limit to the verifier alone. It uses OpenSSL to sign the message in a separate process.
