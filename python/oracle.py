"""The Nonce Lattice game: a signer whose nonces leak, and a free lattice reduction.

Every game makes a new secp256k1 private key d. Your program asks for signatures (h, r, s) of
fixed messages. In the exercise "leaky-signer" every nonce k is a new random number below 2^224,
so its top 32 bits are 0. In "rfc6979-signer" the nonces come from RFC 6979 and no bit is known.
Your program returns d as 32 bytes. It wins when d*G is the signer's public key and it asked for
at most 9 signatures.

This file is a separate Python version of the game on the page. It uses only the Python
standard library.
"""

import re
import secrets
from collections import namedtuple

from labkit import ecdsa, lll

EXERCISES = ("leaky-signer", "rfc6979-signer")
LEAKED_BITS = 32
SIGN_LIMIT = 12
WIN_SIGNATURES = 9
INFO_LIMIT = 8
REDUCE_LIMIT = 3
CHECK_LIMIT = 64
MIN_ROWS = 2
MAX_ROWS = SIGN_LIMIT + 2
MAX_DIGITS = 150
KEY_BYTES = 32

CURVE = ecdsa.SECP256K1
ORDER = CURVE.n

Result = namedtuple("Result", "won title detail")
Evaluation = namedtuple("Evaluation", "in_range key_matches few_enough won value signatures_used")

BASIS_EXAMPLE = 'such as [["7", "0"], ["3", "1"]]'
RETURN_SHAPE = 'recover(oracle) must return the private key as 32 bytes, most significant byte first, such as d.to_bytes(32, "big")'


def message_for(index):
    """The message of signature number index (from 1), as on the page."""
    return f"nonce-lattice sample {index}"


def is_key_for(value, public_key):
    """True when value is a private key whose public key is public_key."""
    return 0 < value < ORDER and ecdsa.public_key(CURVE, value) == public_key


def evaluate(key, public_key, signatures_used):
    """State each win condition separately."""
    value = int.from_bytes(key, "big")
    in_range = 0 < value < ORDER
    key_matches = in_range and is_key_for(value, public_key)
    few_enough = signatures_used <= WIN_SIGNATURES
    return Evaluation(in_range, key_matches, few_enough, key_matches and few_enough, value, signatures_used)


def explain(result):
    """Name the first thing that went wrong, in the same words as the page."""
    used = result.signatures_used
    asked = f"Your program asked for {used} {'signature' if used == 1 else 'signatures'}."
    if result.value == 0:
        return Result(False, "No key returned",
                      f"Your program returned 32 zero bytes, which is the number 0. A private key is a number from 1 to n - 1. {asked}")
    if not result.in_range:
        return Result(False, "Not a private key",
                      f'The 32 bytes are a number that is n or larger. A private key is a number from 1 to n - 1, where n is the "order" in oracle.info(). {asked}')
    if not result.key_matches:
        return Result(False, "Wrong key", f"d·G is not the signer's public key. {asked}")
    if not result.few_enough:
        return Result(False, "Right key, but too many signatures",
                      f"d·G is the signer's public key, but your program asked for {used} signatures. A win needs at most {WIN_SIGNATURES}.")
    return Result(True, "Private key recovered",
                  f"d·G is the signer's public key. Your program asked for {used} {'signature' if used == 1 else 'signatures'}, and a win allows at most {WIN_SIGNATURES}.")


def _describe(value):
    if isinstance(value, str):
        return "text"
    if isinstance(value, bool):
        return "True or False"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, (list, tuple)):
        return "a list"
    return "a dictionary"


def read_key(answer):
    """Check the shape of the answer. A wrong shape is an error, never a loss."""
    if answer is None:
        raise TypeError("recover(oracle) finished without returning anything. End it with return and the key.")
    if isinstance(answer, bytes):
        if len(answer) != KEY_BYTES:
            raise TypeError(f"{RETURN_SHAPE}, but it returned {len(answer)} bytes.")
        return answer
    raise TypeError(f"{RETURN_SHAPE}, but it returned {_describe(answer)}.")


def read_basis(raw):
    """Check a basis for oracle.reduce, in the same order as the page."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"oracle.reduce takes one list of rows. Each row is a list of whole numbers written as text, {BASIS_EXAMPLE}.")
    if not MIN_ROWS <= len(raw) <= MAX_ROWS:
        raise ValueError(f"oracle.reduce takes from {MIN_ROWS} to {MAX_ROWS} rows, but your basis has {len(raw)}.")
    rows = []
    for r, row in enumerate(raw, 1):
        if not isinstance(row, (list, tuple)):
            raise ValueError(f"Row {r} of your basis is not a list.")
        if len(row) != len(raw):
            raise ValueError(f"The basis must be square: {len(raw)} rows of {len(raw)} numbers each. Row {r} has {len(row)} numbers.")
        values = []
        for c, value in enumerate(row, 1):
            if not isinstance(value, str) or not re.fullmatch(r"-?[0-9]+", value):
                raise ValueError(f'Row {r}, number {c} of your basis is not a whole number written as text, such as "-42". Write str(x) for every number.')
            digits = len(value) - value.startswith("-")
            if digits > MAX_DIGITS:
                raise ValueError(f"Row {r}, number {c} of your basis has {digits} digits. oracle.reduce takes at most {MAX_DIGITS} digits for one number.")
            values.append(int(value))
        rows.append(values)
    if lll.determinant(rows) == 0:
        raise ValueError("The rows of your basis are not linearly independent: one row is a combination of the others, so they do not form a basis.")
    return rows


def reduce_basis(rows):
    """oracle.reduce: the same LLL as the page, with delta = 3/4 and the same step limit."""
    limit = max(10000, 100 * len(rows) ** 2)
    try:
        reduced = lll.reduce_basis(rows, limit)
    except (RuntimeError, OverflowError):
        raise RuntimeError(f"oracle.reduce stopped: this lab's LLL did not finish within {limit} steps.") from None
    return [[str(value) for value in row] for row in reduced]


def _argument(args):
    """What the page receives: one argument as itself, none or several as a list."""
    return args[0] if len(args) == 1 else list(args)


def _empty(args):
    argument = _argument(args)
    return isinstance(argument, (list, tuple)) and len(argument) == 0


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, private_key=None, nonces=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._leaked_bits = LEAKED_BITS if exercise == "leaky-signer" else 0
        self._key = private_key if private_key is not None else secrets.randbelow(ORDER - 1) + 1
        self._nonces = nonces
        self._public = ecdsa.public_key(CURVE, self._key)
        self._signed = 0
        self._calls = {"info": 0, "reduce": 0, "check": 0}

    def _count(self, name, limit):
        self._calls[name] += 1
        if self._calls[name] > limit:
            raise RuntimeError(f"This game allows at most {limit} calls to oracle.{name}().")

    def _nonce(self, digest):
        if self._nonces is not None:
            return self._nonces[self._signed]
        if self._exercise == "rfc6979-signer":
            return ecdsa.rfc6979_nonce(CURVE, self._key, digest)
        while True:  # A new random nonce below 2^224: its top 32 bits are 0.
            k = secrets.randbits(256 - LEAKED_BITS)
            if k:
                return k

    def info(self, *args):
        """The public facts: the curve, its order n, the leaked bits and the public key."""
        self._count("info", INFO_LIMIT)
        if not _empty(args):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return {"curve": "secp256k1", "order": str(ORDER), "leaked_bits": self._leaked_bits, "public_key": self._public}

    def sign(self, *args):
        """One signature of the next message, as a dictionary of decimal text: h, r and s."""
        if self._signed >= SIGN_LIMIT:
            raise RuntimeError(
                f"Over budget: this game allows {SIGN_LIMIT} oracle calls, and your program made call number "
                f"{self._signed + 1} (oracle.sign). The game ends as an error, never a win.")
        if not _empty(args):
            raise ValueError("Call oracle.sign() with nothing between the parentheses. It signs the next message of the list.")
        h, r, s = ecdsa.sign(CURVE, self._key, message_for(self._signed + 1), self._nonce)
        self._signed += 1
        return {"h": str(h), "r": str(r), "s": str(s)}

    def reduce(self, *args):
        """This lab's LLL on a square basis of 2 to 14 rows, every number as decimal text."""
        self._count("reduce", REDUCE_LIMIT)
        return reduce_basis(read_basis(_argument(args)))

    def check(self, *args):
        """True when the 32 bytes are the signer's private key."""
        self._count("check", CHECK_LIMIT)
        key = _argument(args)
        if not isinstance(key, bytes) or len(key) != KEY_BYTES:
            raise ValueError('oracle.check takes one key as 32 bytes, most significant byte first, such as d.to_bytes(32, "big").')
        return is_key_for(int.from_bytes(key, "big"), self._public)

    def finish(self, answer):
        return explain(evaluate(read_key(answer), self._public, self._signed))


def create_game(exercise):
    return Game(exercise)
