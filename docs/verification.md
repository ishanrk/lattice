# Host memory and time for pure ML-DSA verification

For ML-DSA-87, **compact** used 2,176 bytes of observed working memory and took 1.80 ms per valid verification. The [pq-crystals C reference](https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be/ref) used 93,592 bytes and took 0.275 ms. That is 97.7% less observed working memory at 6.54 times the median CPU time on this host.

**Minimal** saved another 672 bytes across all three parameter sets. For ML-DSA-87 this raised the median to 8.47 ms. The **fast** mode spent 576 bytes more than compact to reach 1.47 ms. The middle 50% timing ranges of fast and compact overlap.

## Measurements

All memory columns are in bytes. Times are microseconds per verification. The [raw batches](verification.csv) contain 24 rounds per method per parameter set.

| ML-DSA | Method | Stack | Workspace | Working memory | Median | Q1 to Q3 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 44 | Reference | 36,976 | 0 | 36,976 | 165.2 | 160.4 to 182.5 |
| 44 | Compact | 816 | 1,360 | 2,176 | 768.5 | 700.8 to 814.6 |
| 44 | Minimal | 816 | 688 | 1,504 | 3,020.7 | 2,879.3 to 3,057.5 |
| 44 | Fast | 816 | 1,936 | 2,752 | 687.2 | 630.2 to 714.5 |
| 65 | Reference | 58,488 | 0 | 58,488 | 168.5 | 142.6 to 262.1 |
| 65 | Compact | 816 | 1,360 | 2,176 | 760.0 | 737.5 to 1,028.2 |
| 65 | Minimal | 816 | 688 | 1,504 | 3,943.3 | 3,686.8 to 5,351.2 |
| 65 | Fast | 816 | 1,936 | 2,752 | 728.4 | 676.5 to 1,073.0 |
| 87 | Reference | 93,592 | 0 | 93,592 | 275.0 | 233.9 to 338.8 |
| 87 | Compact | 816 | 1,360 | 2,176 | 1,797.7 | 1,376.2 to 2,050.0 |
| 87 | Minimal | 816 | 688 | 1,504 | 8,473.5 | 7,595.3 to 9,416.5 |
| 87 | Fast | 816 | 1,936 | 2,752 | 1,466.9 | 1,205.5 to 1,789.3 |

The host was shared. Absolute times varied enough that the compact medians for ML-DSA-44 and ML-DSA-65 were nearly equal. Compare methods within each parameter set. Use a dedicated target for latency budgets.

**Memory accounting.** Working memory includes the measured stack high water mark, the exact caller workspace and any internal heap or writable static storage. The verification objects used zero internal heap bytes, zero initialized writable bytes (`.data`) and zero uninitialized writable bytes (`.bss`). The harness provides the workspace once before verification and counts all requested bytes. Its guards, the benchmark harness itself, read-only tables and process runtime are excluded.

Both verifiers receive the same immutable inputs. A system buffering one public key, signature and 69-byte message in RAM should add 3,801 bytes for ML-DSA-44, 5,330 for ML-DSA-65 or 7,288 for ML-DSA-87. For example, ML-DSA-87 compact with those inputs totals 9,464 bytes before application overhead. The inputs must remain accessible for repeated reads.

**Stack.** The [assembly trampoline](../bench/verify/stack.S) switches to a 16-byte aligned, 256 KiB stack with inaccessible guard pages. A calibration callback must touch exactly 4,096 bytes down. Each successful verification runs twice on fresh paint, first `0x5a` and then `0xa5`. We retain the largest distance from the stack top to the lowest changed byte over all eight fixtures and both patterns. This includes the common dispatch adapter, call arguments and return address. The host calls `lat_tiny_verify`, so the watermark includes any stack cost of its local `lat_tiny_request` descriptor. Untouched reservations can escape detection. These are observed host watermarks, with no worst-case guarantee or embedded target extrapolation.

**Static storage and heap.** The runner uses GNU ld to discard sections unreachable from each verifier API, removes unused symbols and links these same objects into the benchmark. It sums allocated writable sections with and without contents separately. The runner checks the remaining undefined symbols against an allowlist of memory primitives and stack checks before reporting zero internal heap usage. This check covers only the verifier objects.

**Timing.** A separate generator derives eight public test cases per set using SHAKE256, including the key seed, signing randomizer and message. Only public keys, signatures and messages leave that process. The runner checks the fixture digests, valid acceptance, rejection of a changed message and workspace guards. The signatures use pure ML-DSA with an empty context. Each measured call includes parsing, message hashing and verification. Each batch uses all eight valid cases in shuffled order, identical across methods. Every group of four rounds rotates a shuffled method order so each appears once in each position. CPU time comes from `CLOCK_THREAD_CPUTIME_ID` on the regular process stack. The table uses inclusive quartiles of batch time divided by eight. The measurements describe this shared Linux host and this small corpus. They do not measure tail latency.

## Reproduce

Use x86-64 Linux, Python 3.10 or later, Git, GCC and GNU binutils. From the project root run

```sh
git clone https://github.com/pq-crystals/dilithium.git ../dilithium
python3 bench/verify/run.py --dilithium ../dilithium --csv build/verification.csv
```

The [runner](../bench/verify/run.py) reads only committed sources at `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be` and builds in a temporary directory. The clone must contain that commit. The first available logical CPU is used by default. Select a different one with `--cpu 6` or use `--rounds 4` for a short check.

This run used an Intel Xeon Platinum 8573C, logical CPU 6, Linux 6.18.64 x86-64, glibc 2.41, GCC 14.2.0 and GNU binutils 2.44. Both implementations used `-std=c11 -O3 -fomit-frame-pointer -ffunction-sections -fdata-sections -Wall -Wextra -Wpedantic`. The reference uses its per-level mode definition. The project verifier supports all three levels in one object. The executable binds dynamic symbols at startup with `-Wl,-z,now`.

The project source SHA-256 printed by the runner for this run was `cfe824c3be9ccfdebbcdf19d72da4cdf80ad8961ebd2d5f37a56218a35ae61c5`.
