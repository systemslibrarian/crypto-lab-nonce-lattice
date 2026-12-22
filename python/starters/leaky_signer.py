def as_text(rows):
    """oracle.reduce wants every number as text: [[1, 0], [5, 7]] becomes [["1", "0"], ["5", "7"]]."""
    return [[str(value) for value in row] for row in rows]


def as_numbers(rows):
    """The rows that come back from oracle.reduce, as Python numbers again."""
    return [[int(value) for value in row] for row in rows]


def recover(oracle) -> bytes:
    info = oracle.info()
    n = int(info["order"])
    print("Known top bits of every nonce:", info["leaked_bits"], "(they are all 0)")

    signatures = []
    for _ in range(9):
        signature = oracle.sign()
        signatures.append((int(signature["h"]), int(signature["r"]), int(signature["s"])))
    print("First signature (h, r, s):", signatures[0])

    # TODO: every signature satisfies s = k^-1 (h + r*d) mod n, and k < 2^224.
    # Build a lattice that has a short vector with d in it, reduce it with
    # oracle.reduce(as_text(rows)), and test your candidates with oracle.check(...).
    # Return d as 32 bytes: d.to_bytes(32, "big"). For now this returns 32 zero bytes.
    return bytes(32)
