# Replaying the original ML-DSA-44 verifier

The 2026 development history of Ishan Kumthekar's [ML-DSA project](https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection) gives a useful reference for checking the compact schedules. These dates refer to commits in the repository.

| Date | Implementation |
| --- | --- |
| March 22 | [Forward and inverse NTT](https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection/commit/e9fc1fc9076fd7044510fc98d14f83205855446f) |
| April 18 | [SHAKE](https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection/commit/6c419675584c386d01e4f90e5f8e780546f746d3) |
| May 5 | [Matrix and polynomial samplers](https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection/commit/1349dcfd7b333a04ea9c7600ff3bd904ea05fab8) |
| May 17 | [ML-DSA-44 verification](https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection/blob/72c6a3f30ad0faa990dd3324500f0412760e51c8/src/verify.c) |

The original verifier expands a 4 by 4 matrix, transforms complete polynomials and packs all four result rows before hashing. The new implementation generates matrix coefficients as needed and absorbs the encoded result incrementally. Matching the entire hash input checks the order and values of the reconstructed coefficients, including on inputs for which both versions reject.

## Run the optional comparison

Use a local Git repository containing the May 17 commit. The following commands start in the project root. Omit the clone if the repository is already available.

~~~sh
git clone --no-checkout https://github.com/ishanrk/MLDSA_NTT_Algebraic_Fault_Detection.git ../original-mldsa
python3 tests/legacy/check.py ../original-mldsa
~~~

The test reads the pinned source blobs with Git and compiles the verification routines in a temporary directory. The working tree and current branch of the supplied repository are irrelevant. Python 3, Git and a host C compiler supporting shared libraries are sufficient. No signing routine or private key is used.

The ML-DSA-44 record in [tiny.txt](../data/tiny.txt) supplies one valid case. Five additional cases change the message, context, public matrix seed, public polynomial or challenge. All three modes must match both the expected decision and the legacy result, for 18 comparisons. The same packed output is expected when only the message or context changes because these enter the message representative.

## Checking the bytes

The [test observer](observe.c) records the original verifier's final 64-byte message representative and 768-byte packed polynomial vector. It locates the current implementation's corresponding SHAKE256 stream by its 64-byte prefix. XORing each pre-permutation rate with the preceding post-permutation rate recovers the absorbed bytes. The first block starts from zero. The test checks the full 832 bytes plus the SHAKE suffix and padding across seven 136-byte blocks. Python's SHAKE256 independently checks the message representative and the final challenge decision.

For the unmodified fixture the SHA-256 digest of the packed 768 bytes is `c92b514b279a46757dd1648f25e0bd6e47eef128bd7ed8eabbbc03acff357697`. The observer runs only in this host test. Its buffers are excluded from production builds. Agreement on this fixture and its five variations is a regression check, with no coverage claim for other inputs or parameter sets.

## Comparing local stack frames

With the Python package `ziglang==0.13.0` installed, add `--frames` to the command above. The optional step compiles uninstrumented source for Cortex-M4 Thumb with `-Os -fno-lto -fstack-usage`. The compiler reported 42,480 bytes for the original `mldsa44_verify` frame and 208 bytes for `lat_tiny_check`. Each figure excludes called functions and external workspace. In particular, the compact implementation also requires its caller-provided workspace. See the [ARM measurements](../arm/README.md) for complete call-path observations.
