# Lattice sampling

A four-lane SHAKE128 sampler can spend different amounts of work on a
public ML-KEM matrix and its transpose. For ML-KEM-1024, this happens
for about one fresh matrix in 319 under the independent XOF model.

[The batching argument](docs/geometry.md) gives a necessary and sufficient
condition for transpose invariance, the joint row and column distribution,
and a locality bound for two-by-two tiles.

Run the exact calculation and the independent enumeration with Python 3.10 or later.

```sh
python3 scripts/geometry.py
python3 tests/test_geometry.py
```
