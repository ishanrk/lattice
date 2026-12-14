# Using the verifier from C or C++

The static library needs a C11 compiler and CMake 3.21 or later. It builds the
one-shot, streaming and fixed-key verifiers. The public declarations support C++
callers. Building, installing and using the library requires no Python or external
cryptography library.

## Install a relocatable package

Run these commands from the repository root. Omit the CLI option to build only
the static library.

```sh
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release -DLATTICE_BUILD_CLI=ON
cmake --build build/cmake --config Release
cmake --install build/cmake --config Release --prefix "$PWD/build/prefix"
```

In the application, link the CMake target. It supplies the include directory.

```cmake
cmake_minimum_required(VERSION 3.21)
project(check_image LANGUAGES C)
find_package(lattice CONFIG REQUIRED)
add_executable(check_image main.c)
target_link_libraries(check_image PRIVATE lattice::verify)
```

Configure the application with `-DCMAKE_PREFIX_PATH=/absolute/path/to/build/prefix`.
A C++ application can use `LANGUAGES CXX` and a C++ source instead. When
embedding the source tree, replace `find_package` with
`add_subdirectory(vendor/lattice)`. Installation rules default to off for
subprojects. Set `LATTICE_INSTALL=ON` to opt in.

Include the relevant public header.

| Header | Use |
| --- | --- |
| `<lattice/tiny.h>` | A complete message with a raw public key |
| `<lattice/stream.h>` | Message bytes received in chunks |
| `<lattice/fixed.h>` | A trusted, precomputed LFK1 key image |

Only a final verification result of **1** accepts a signature. Keep the public
key and signature immutable while verifying. The fixed-key API relies on the
provisioner to check and authenticate the entire precomputed image.

## Copy one header

Use the [standalone header](../dist/lattice_verify.h) directly or regenerate it with Python 3.10 or later. The header depends only on standard C headers.

```sh
mkdir -p build
python3 scripts/amalgamate.py > build/lattice_verify.h
```

Copy `lattice_verify.h` into the application and compile this dedicated
`implementation.c` exactly once as C11.

```c
#define LAT_VERIFY_IMPLEMENTATION
#include "lattice_verify.h"
```

Include `"lattice_verify.h"` normally in all other C or C++ files. This method
already supplies the verifier symbols. Leave the static library out of that link.

## Test the distribution

```sh
python3 tests/test_package.py
```

The test builds an independent C11 and C++17 application in paths with spaces.
It checks a moved install prefix with a custom include directory, a nested build,
a standalone header and the installed CLI. The default inputs cover valid and
changed messages at all three levels. To use the 45 pinned, external, pure
[ACVP verification cases](tiny-tests.md#nist-acvp-verification-samples), first
obtain both JSON files as described there and run this command.

```sh
python3 tests/test_package.py --vectors build/acvp
```
