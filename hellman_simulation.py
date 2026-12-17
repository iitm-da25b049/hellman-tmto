import random
import time
from bisect import bisect_left
from functools import lru_cache
from Crypto.Cipher import DES

# Key size in bytes: 2 bytes -> N = 2^16 (fast to run), 4 bytes -> N = 2^32
KEY_BYTES = 2
N = 2 ** (8 * KEY_BYTES)
m = int(N ** (1 / 3)) + 1
t = int(N ** (1 / 3)) + 1
data = b'8byttext'


def conv_to_8(k):
    # DES ignores the LSB (parity bit) of each byte, so pack 7 key bits per byte
    val = int.from_bytes(k, byteorder='big')
    out = bytearray(8)
    for i in range(7, -1, -1):
        out[i] = (val & 0x7F) << 1
        val >>= 7
    return bytes(out)


def crypt_key(key):
    return DES.new(key, DES.MODE_ECB)


def encrypt(data, crypted_key):
    return crypted_key.encrypt(data)


@lru_cache(maxsize=2048)
def _get_chunk_masks(table_idx: int) -> list:
    rng = random.Random(table_idx)
    deleted = sorted(rng.sample(range(64), 8))

    bounds = [-1] + deleted + [64]

    chunks = []
    for k in range(9):
        start = bounds[k] + 1
        end = bounds[k + 1] - 1
        length = end - start + 1

        if length > 0:
            mask = ((1 << length) - 1) << start
            shift = k
            chunks.append((mask, shift))

    return chunks


def reduction(data_bytes: bytes, table_idx: int) -> bytes:
    if len(data_bytes) != 8:
        raise ValueError(f"Expected 8 bytes, got {len(data_bytes)}")

    data_int = int.from_bytes(data_bytes, byteorder='big')

    result_int = 0
    for mask, shift in _get_chunk_masks(table_idx):
        result_int |= (data_int & mask) >> shift

    return result_int.to_bytes(7, byteorder='big')


def f(k, p, table_idx):
    return reduction(encrypt(p, crypt_key(conv_to_8(k))), table_idx)[:KEY_BYTES]


def build_tables(m, t, data):
    # Store (endpoint, start_point) pairs sorted by endpoint, matching Hellman (1980)
    tables = []
    for i in range(t):
        table = []
        for _ in range(m):
            sp = random.randbytes(KEY_BYTES)
            curr = sp
            for _ in range(t):
                curr = f(curr, data, i)
            table.append((curr, sp))
        table.sort()
        tables.append(table)
    return tables


def recover_key(c0, tables, t, data):
    evals = 0
    false_alarms = 0

    for i in range(t):
        table = tables[i]
        y = reduction(c0, i)[:KEY_BYTES]

        for num in range(1, t + 1):
            idx = bisect_left(table, (y, b''))
            # Check all matching endpoints (handles merged chains)
            while idx < len(table) and table[idx][0] == y:
                act = table[idx][1]
                for _ in range(t - num):
                    act = f(act, data, i)
                    evals += 1
                evals += 1
                if c0 == encrypt(data, crypt_key(conv_to_8(act))):
                    return act, evals, false_alarms
                false_alarms += 1
                idx += 1

            if num < t:
                y = f(y, data, i)
                evals += 1

    return None, evals, false_alarms


def run_benchmark(trials=100):
    print(f"Keyspace N = 2^{8 * KEY_BYTES} ({N:,}), m = {m}, t = {t}, tables = {t}")
    print(f"Stored pairs: {m * t:,} ({N / (m * t):.2f}x memory reduction)")

    start_time = time.time()
    tables = build_tables(m, t, data)
    print(f"Precomputation done in {time.time() - start_time:.2f}s")

    found_count = 0
    total_evals = 0
    total_fa = 0

    for _ in range(trials):
        key = random.randbytes(KEY_BYTES)
        c0 = encrypt(data, crypt_key(conv_to_8(key)))
        act, evals, fa = recover_key(c0, tables, t, data)
        total_evals += evals
        total_fa += fa
        if act == key:
            found_count += 1

    avg_evals = total_evals / trials
    print(f"Success rate: {found_count}/{trials} ({100 * found_count / trials:.1f}%)")
    print(f"Avg online evaluations: {avg_evals:.1f} (vs {N / 2:.1f} brute force -> {(N / 2) / avg_evals:.2f}x speedup)")
    print(f"Avg false alarms per trial: {total_fa / trials:.2f}")


if __name__ == "__main__":
    run_benchmark(trials=100)