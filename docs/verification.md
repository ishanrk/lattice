# Host memory and time for pure ML-DSA verification

For ML-DSA-87, **compact** used 2,176 bytes of observed working memory and took 1.29 ms per valid verification. The [pq-crystals C reference](https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be/ref) used 93,592 bytes and took 0.239 ms. Both read a 2,592-byte public key. Compact used 97.7% less working memory at 5.41 times the median CPU time on this host.

**Fixed** traded read-only storage and time for a smaller working set. It used 896 bytes across all three parameter sets, including 624 bytes of observed stack and 272 bytes of workspace. ML-DSA-87 required a trusted 59,944-byte key image and took 9.12 ms. This option assumes that the verifier can read a previously validated image in place.

## Measurements

Memory columns are bytes. The key column counts read-only storage for one key, separate from working memory. Times are microseconds per verification. The [raw batches](verification.csv) cover 25 rounds per method per level, or 3,000 timed verifications.

| ML-DSA | Method | Stack | Workspace | Working memory | Key | Median | Q1 to Q3 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 44 | Reference | 36,976 | 0 | 36,976 | 1,312 | 115.7 | 94.4 to 173.1 |
| 44 | Compact | 816 | 1,360 | 2,176 | 1,312 | 685.2 | 442.4 to 742.7 |
| 44 | Minimal | 816 | 688 | 1,504 | 1,312 | 2,776.9 | 2,090.3 to 3,105.4 |
| 44 | Fast | 816 | 1,936 | 2,752 | 1,312 | 566.4 | 392.3 to 654.9 |
| 44 | Fixed | 624 | 272 | 896 | 17,704 | 4,124.8 | 3,015.0 to 4,630.3 |
| 65 | Reference | 58,488 | 0 | 58,488 | 1,952 | 162.6 | 144.5 to 185.3 |
| 65 | Compact | 816 | 1,360 | 2,176 | 1,952 | 770.9 | 747.8 to 856.6 |
| 65 | Minimal | 816 | 688 | 1,504 | 1,952 | 3,399.8 | 3,263.6 to 3,567.4 |
| 65 | Fast | 816 | 1,936 | 2,752 | 1,952 | 721.1 | 677.5 to 773.5 |
| 65 | Fixed | 624 | 272 | 896 | 32,680 | 5,184.9 | 4,996.4 to 5,568.6 |
| 87 | Reference | 93,592 | 0 | 93,592 | 2,592 | 239.2 | 229.0 to 261.1 |
| 87 | Compact | 816 | 1,360 | 2,176 | 2,592 | 1,293.6 | 1,249.0 to 1,365.0 |
| 87 | Minimal | 816 | 688 | 1,504 | 2,592 | 6,022.7 | 5,939.5 to 6,213.8 |
| 87 | Fast | 816 | 1,936 | 2,752 | 2,592 | 1,217.9 | 1,149.2 to 1,295.2 |
| 87 | Fixed | 624 | 272 | 896 | 59,944 | 9,119.1 | 8,871.0 to 9,612.9 |

Timing varied on this shared host, especially for ML-DSA-44. Compare methods within each parameter set. Use a dedicated target for latency budgets.

## What the measurements include

**Read-only inputs.** The runner uses the same eight public keys, 69-byte messages and valid signatures for every method at a given level. The context is empty. Before timing, it [compiles](../scripts/compile_key.py) each public key to an LFK1 image, then [checks](../scripts/check_key.py) the embedded key and evaluates every stored polynomial at all 256 roots. The image size includes its eight-byte header, raw key and expanded matrix. The host maps all inputs read-only. This models direct access to immutable data. It does not measure flash access times. In deployment, independently validate the image against the trusted key during provisioning and protect it against substitution.

**Working memory.** The total includes observed stack use, the exact caller workspace, internal heap and writable static storage. The verifier objects used zero internal heap bytes, zero initialized writable bytes (`.data`) and zero uninitialized writable bytes (`.bss`). Input storage, read-only code and tables, harness buffers, guards and runtime overhead are excluded. For ML-DSA-87 fixed, buffering the 4,627-byte signature and 69-byte message raises the subtotal to 5,592 bytes. Copying the key image into RAM would raise it to 65,536 bytes before application overhead.

**Stack.** The [assembly trampoline](../bench/verify/stack.S) switches to a 16-byte aligned, 256 KiB stack with inaccessible guard pages. A calibration callback must touch exactly 4,096 bytes down. Each valid verification runs twice on fresh paint, first `0x5a` and then `0xa5`. The largest distance to the lowest changed byte over eight fixtures and both patterns includes the dispatch adapter, outgoing arguments, return addresses and any local request descriptors. The host calls `lat_tiny_verify` for compact, minimal and fast, and `lat_fixed_verify` for fixed. Untouched reservations can escape detection. These watermarks carry no worst-case guarantee or embedded target extrapolation.

**Static storage and heap.** GNU ld discards unreachable sections. The project verifiers share one copy of the XOF in the measured executable. For accounting, the runner separately isolates sections reachable from each API and sums allocated writable sections with and without contents. It checks remaining imports against an allowlist of memory primitives and stack checks before reporting zero internal heap usage. This covers only the verifier objects.

**Timing.** A separate process derives public test cases using SHAKE256. Only public keys, signatures and messages leave that process. The runner checks fixture digests, valid acceptance, rejection of a changed message and workspace guards. Each measurement includes parsing, message hashing and verification. Key generation, signing, image provisioning and validation all occur outside the timer. Each batch uses all eight cases in shuffled order, identical across methods. Every group of five rounds rotates a shuffled method order so each method appears once in each position. CPU time comes from `CLOCK_THREAD_CPUTIME_ID` on the regular process stack. The table reports inclusive quartiles of batch time divided by eight. It does not measure tail latency.

## Reproduce

Use x86-64 Linux, Python 3.10 or later, Git, GCC and GNU binutils. From the project root run

```sh
git clone https://github.com/pq-crystals/dilithium.git ../dilithium
python3 bench/verify/run.py --dilithium ../dilithium --cpu 6 --rounds 25 --csv build/verification.csv
```

The [runner](../bench/verify/run.py) reads committed reference sources at `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be` and builds in a temporary directory. The clone must contain that commit. Omit `--cpu 6` to use the first available logical CPU. Use `--rounds 5` for a short check. The round count must be a positive multiple of five up to 100,000.

This run used an Intel Xeon Platinum 8573C, logical CPU 6, Linux 6.18.64 x86-64, glibc 2.41, GCC 14.2.0 and GNU binutils 2.44. All methods used `-std=c11 -O3 -fomit-frame-pointer -ffunction-sections -fdata-sections -Wall -Wextra -Wpedantic`. The reference uses its per-level mode definition. The project verifiers support all three levels in one object. The executable binds dynamic symbols at startup with `-Wl,-z,now`.

The runner printed project source SHA-256 `03ebc36a7488b6031e37296a576f3993e566378f161bb03cd2d59c0645c8db47`. This digest includes the verifier sources, headers, key compiler and independent checker.
