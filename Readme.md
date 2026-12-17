# Hellman Time-Memory Trade-Off (TMTO) Simulation

Python implementation and benchmark of Martin Hellman's 1980 cryptanalytic time-memory trade-off ($M = T = N^{2/3}$ at $m = t = l = N^{1/3}$) on reduced-keyspace DES, developed alongside **Project TACTICS** (Math Club, Centre for Innovation — IIT Madras).

## Overview

For an $N$-key block cipher, exhaustive search requires $O(N)$ time and $O(1)$ memory, while a full lookup table requires $O(1)$ time and $O(N)$ memory. Hellman's trade-off bridges the two by precomputing $l$ tables of $m$ chains of length $t$ (storing only each chain's starting point and endpoint), achieving $M = T = N^{2/3}$ at $m = t = l = N^{1/3}$ after $O(N)$ offline precomputation.

## Setup & Usage

```bash
pip install -r requirements.txt
python hellman_simulation.py
```

By default, `KEY_BYTES = 2` ($N = 2^{16}$), which completes precomputation and 100 online key-recovery trials in under two seconds. You can change `KEY_BYTES` at the top of `hellman_simulation.py` to test larger keyspaces.

## Benchmark Results (Reduced-Keyspace DES)

| Keyspace ($N$) | Parameters ($m, t, l$) | Stored Pairs | Memory Reduction | Precomputation Time | Success Rate | Online Speedup vs. Brute Force | Avg False Alarms / Trial |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| $2^{16}$ (65,536) | 41, 41, 41 | 1,681 | 38.99× | 1.70s | 61.0% (61/100) | 24.82× (1,320.4 vs. 32,768.0 evals) | 14.58 |

## Implementation Notes

* **Deterministic Cipher & Parity Bits:** Uses `DES.MODE_ECB` and packs 7 key bits per byte into the upper bits (`conv_to_8`) so DES's ignored LSB parity bits do not introduce key collisions.
* **Table-Specific Reduction Functions:** Each table $i$ uses a distinct bitmask reduction function $R_i$ (mapping 64-bit ciphertexts to key-sized bitstrings) cached via `@lru_cache`.
* **Sorted Tables & Binary Search:** Stores `(endpoint, start_point)` pairs sorted by endpoint and queries them using $O(\log m)$ binary search (`bisect_left`), scanning adjacent matching endpoints to handle chain merges and false alarms—matching Hellman's original 1980 formulation.

## Reference

* M. E. Hellman, *"A Cryptanalytic Time-Memory Trade-Off,"* IEEE Transactions on Information Theory, vol. IT-26, no. 4, pp. 401–406, July 1980.