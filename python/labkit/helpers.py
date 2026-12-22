"""Byte helpers for Crypto Lab adversaries written in Python.

The same six helpers are in scope in the browser editor (Pyodide) and here,
in the take-home kit, so a program that runs in one runs in the other:

    xor(a, b, ...)      byte-wise XOR of equal-length byte strings
    blocks(data, 16)    split into whole blocks (a list of bytes)
    concat(a, b, ...)   join byte strings
    equal(a, b)         compare contents (same as a == b for bytes)
    complement(data)    flip every bit
    fill(n, value=0)    n copies of one byte value, e.g. fill(16, 0xff)

Python already has the rest: bytes(16) is sixteen zero bytes,
bytes.fromhex('00ff') parses hex and data.hex() prints it.

Every error message says what was expected, what arrived, and what to do.
This file is the one copy: the browser editor loads this exact text.
"""

__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement", "fill"]


def hex(text):
    """Parse hexadecimal text into bytes; data.hex() performs the reverse."""
    if not isinstance(text, str):
        raise TypeError("hex: pass hexadecimal text, for example hex('00ff').")
    return bytes.fromhex(text)


def _describe(value):
    if value is None:
        return "None (did you forget to await an oracle call or to return a value?)"
    if hasattr(value, "__await__"):
        return "a coroutine (put await in front of the oracle call)"
    if isinstance(value, (bytes, bytearray)):
        return f"{len(value)} bytes"
    if isinstance(value, str):
        return f"the text {value[:40]!r}"
    return f"a {type(value).__name__}"


def _as_bytes(value, name, helper):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)) and all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255 for v in value):
        return bytes(value)
    raise TypeError(f"{helper}: {name} must be bytes (or a list of numbers 0-255), but it is {_describe(value)}.")


def xor(*parts):
    """XOR two or more byte strings of the same length."""
    if len(parts) < 2:
        raise TypeError("xor: give at least two byte strings, for example xor(a, b).")
    arrays = [_as_bytes(p, f"argument {i + 1}", "xor") for i, p in enumerate(parts)]
    size = len(arrays[0])
    for i, a in enumerate(arrays):
        if len(a) != size:
            raise ValueError(
                f"xor: all inputs must have the same length, but argument 1 has {size} bytes and "
                f"argument {i + 1} has {len(a)}. Use blocks(...) or slicing like c[0:16] to pick matching pieces."
            )
    out = bytearray(size)
    for a in arrays:
        for i, byte in enumerate(a):
            out[i] ^= byte
    return bytes(out)


def blocks(data, size=16):
    """Split data into whole blocks of `size` bytes."""
    data = _as_bytes(data, "its first argument", "blocks")
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise ValueError("blocks: the block size must be a positive whole number, such as 16.")
    if len(data) % size:
        raise ValueError(f"blocks: {len(data)} bytes do not split into whole {size}-byte blocks ({len(data) % size} bytes are left over).")
    return [data[i:i + size] for i in range(0, len(data), size)]


def concat(*parts):
    """Join byte strings in order."""
    return b"".join(_as_bytes(p, f"argument {i + 1}", "concat") for i, p in enumerate(parts))


def equal(a, b):
    """True when two byte strings have the same contents."""
    return _as_bytes(a, "the first argument", "equal") == _as_bytes(b, "the second argument", "equal")


def complement(data):
    """Flip every bit."""
    return bytes(byte ^ 0xFF for byte in _as_bytes(data, "its argument", "complement"))


def fill(n, value=0):
    """n bytes, all equal to value: fill(16, 1) is the JavaScript lab's bytes(16, 1)."""
    if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= 4096:
        raise ValueError(f"fill: the length must be a whole number from 0 to 4096, but it is {n!r}.")
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
        raise ValueError(f"fill: the byte value must be a whole number from 0 to 255, but it is {value!r}.")
    return bytes([value]) * n
