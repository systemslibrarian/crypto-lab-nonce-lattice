import time

SIGNATURES = 9  # The program of the first exercise, unchanged. Only the signer is different.


def recover(oracle) -> bytes:
    info = oracle.info()
    n = int(info["order"])
    known = info["leaked_bits"]  # 0 here: RFC 6979 makes k from the key and the message
    unknown = 256 - known        # so 0 <= k < 2^unknown

    # Every signature gives one equation k = u + t*d (mod n) with t and u that you can compute.
    t, u = [], []
    for _ in range(SIGNATURES):
        signature = oracle.sign()
        h, r, s = int(signature["h"]), int(signature["r"]), int(signature["s"])
        w = pow(s, -1, n)
        t.append(r * w % n)
        # Center the nonce: k - 2^(unknown-1) lies between -2^(unknown-1) and 2^(unknown-1).
        u.append((h * w - 2 ** (unknown - 1)) % n)

    # The rows of a lattice. One combination of them is the vector
    #     (W*(k_1 - c), ..., W*(k_m - c), d, n),
    # and the weight W = 2^known makes every coordinate of it at most about as large as n.
    # With enough signatures, that vector is much shorter than the lattice usually allows.
    weight = 2 ** known
    m = SIGNATURES
    rows = [[weight * n if j == i else 0 for j in range(m)] + [0, 0] for i in range(m)]
    rows.append([weight * value for value in t] + [1, 0])
    rows.append([weight * value for value in u] + [0, n])

    start = time.perf_counter()
    reduced = oracle.reduce([[str(value) for value in row] for row in rows])
    print(f"LLL on {m + 2} rows took {1000 * (time.perf_counter() - start):.0f} ms")

    # A short row that ends with n or -n has d (or -d) next to that last number.
    for row in reduced:
        last, before_last = int(row[-1]), int(row[-2])
        if abs(last) != n:
            continue
        d = before_last % n if last == n else -before_last % n
        if oracle.check(d.to_bytes(32, "big")):
            return d.to_bytes(32, "big")
    # With 0 known bits the vector with d is not short, and no row holds the key.
    return bytes(32)
