"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import ecdsa, lll  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "hnp-key-recovery.json").read_text(encoding="utf-8"))
KEY = int(FIXTURE["private_key"])
NONCES = [int(signature["nonce"]) for signature in FIXTURE["signatures"]]
PUBLIC = bytes.fromhex(FIXTURE["public_key"])
N = int(FIXTURE["order"])
FILES = {"leaky-signer": "leaky_signer.py", "rfc6979-signer": "rfc6979_signer.py"}


def fixed_game(exercise="leaky-signer"):
    return oracle.Game(exercise, private_key=KEY, nonces=NONCES)


def program(folder, exercise, change=None):
    source = (ROOT / folder / FILES[exercise]).read_text(encoding="utf-8")
    if change:
        assert source.count(change[0]) == 1, change
        source = source.replace(*change)
    namespace = {"__name__": "__student__"}
    exec(compile(source, FILES[exercise], "exec"), namespace)
    return namespace["recover"]


def play(recover, game):
    """Play one game as run_game.py does: the same oracle, the same copies of every value."""
    offered, errors = run_game.open_oracle(game)
    with contextlib.redirect_stdout(io.StringIO()):
        answer = recover(offered)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class FixtureTests(unittest.TestCase):
    def test_curve_key_and_signatures_match_openssl(self):
        curve = ecdsa.SECP256K1
        self.assertEqual((str(curve.p), str(curve.n)), (FIXTURE["p"], FIXTURE["order"]))
        self.assertEqual(ecdsa.public_key(curve, 1).hex(), FIXTURE["generator"])
        self.assertEqual(ecdsa.public_key(curve, KEY), PUBLIC)
        game = fixed_game()
        for expected in FIXTURE["signatures"]:
            self.assertEqual(game.sign(), {name: expected[name] for name in ("h", "r", "s")})
            self.assertEqual(int(expected["h"]), int.from_bytes(hashlib.sha256(expected["message"].encode()).digest(), "big") % N)

    def test_reduce_gives_the_rows_of_the_exact_integer_lll(self):
        for lattice in FIXTURE["lattices"]:
            self.assertEqual(oracle.reduce_basis(oracle.read_basis(lattice["rows"])), lattice["reduced"])
            rows = [[int(value) for value in row] for row in lattice["rows"]]
            reduced = [[int(value) for value in row] for row in lattice["reduced"]]
            self.assertEqual(abs(lll.determinant(rows)), abs(lll.determinant(reduced)))

    def test_rfc6979_appendix_a25_on_p256(self):
        vectors = FIXTURE["rfc6979_p256"]
        x = int(vectors["private_key"], 16)
        self.assertEqual(ecdsa.public_key(ecdsa.P256, x).hex().upper(), "04" + vectors["public_x"] + vectors["public_y"])
        for vector in vectors["signatures"]:
            digest = hashlib.sha256(vector["message"].encode()).digest()
            k = ecdsa.rfc6979_nonce(ecdsa.P256, x, digest)
            self.assertEqual(k, int(vector["k"], 16))
            _, r, s = ecdsa.sign(ecdsa.P256, x, vector["message"], lambda _digest: k)
            self.assertEqual((r, s), (int(vector["r"], 16), int(vector["s"], 16)))


class GameTests(unittest.TestCase):
    def test_info_gives_public_values_only(self):
        self.assertEqual(fixed_game().info(), {"curve": "secp256k1", "order": FIXTURE["order"], "leaked_bits": 32, "public_key": PUBLIC})
        self.assertEqual(fixed_game("rfc6979-signer").info()["leaked_bits"], 0)
        first, second = oracle.create_game("leaky-signer"), oracle.create_game("leaky-signer")
        self.assertNotEqual(first.info()["public_key"], second.info()["public_key"])

    def test_fresh_nonces_have_32_zero_top_bits_and_rfc6979_nonces_have_none(self):
        game = oracle.Game("leaky-signer", private_key=KEY)
        nonces = []
        for _ in range(oracle.SIGN_LIMIT):
            signature = {name: int(value) for name, value in game.sign().items()}
            nonces.append(pow(signature["s"], -1, N) * (signature["h"] + signature["r"] * KEY) % N)
        self.assertTrue(all(0 < k < 2**224 for k in nonces))
        self.assertTrue(any(k >= 2**216 for k in nonces))
        self.assertEqual(len(set(nonces)), oracle.SIGN_LIMIT)

        # The RFC 6979 signer: the nonce of message i is the RFC 6979 nonce, and no top bit is known.
        defended = oracle.Game("rfc6979-signer", private_key=KEY)
        for i in range(1, 5):
            signature = {name: int(value) for name, value in defended.sign().items()}
            k = pow(signature["s"], -1, N) * (signature["h"] + signature["r"] * KEY) % N
            digest = hashlib.sha256(oracle.message_for(i).encode()).digest()
            self.assertEqual(k, ecdsa.rfc6979_nonce(ecdsa.SECP256K1, KEY, digest))
            nonces.append(k)
        self.assertTrue(any(k >= 2**240 for k in nonces[-4:]))

    def test_each_win_condition_matters_on_its_own(self):
        def title(value, used):
            return oracle.explain(oracle.evaluate(value.to_bytes(32, "big"), PUBLIC, used)).title

        self.assertEqual(title(KEY, 9), "Private key recovered")
        self.assertEqual(title(KEY, 10), "Right key, but too many signatures")
        self.assertEqual(title(KEY + 1, 9), "Wrong key")
        self.assertEqual(title(N - KEY, 9), "Wrong key")
        self.assertEqual(title(0, 9), "No key returned")
        self.assertEqual(title(N, 9), "Not a private key")
        small = oracle.Game("leaky-signer", private_key=12345)
        self.assertTrue(small.check((12345).to_bytes(32, "big")))
        self.assertFalse(small.check((12345 + N).to_bytes(32, "big")))
        self.assertEqual(small.finish((12345 + N).to_bytes(32, "big")).title, "Not a private key")

    def test_the_judge_counts_every_signature(self):
        for count, won in ((9, True), (10, False)):
            game = fixed_game()
            for _ in range(count):
                game.sign()
            self.assertEqual(game.finish(KEY.to_bytes(32, "big")).won, won)

    def test_wrong_answers_arguments_and_extra_calls_are_errors(self):
        for wrong in (None, bytes(31), bytes(33), KEY, "00ff", True, [1, 2], {"d": 1}):
            with self.assertRaises(TypeError, msg=repr(wrong)):
                fixed_game().finish(wrong)
        refusals = (
            (lambda g: g.info("please"), "nothing between the parentheses"),
            (lambda g: g.info(None), "nothing between the parentheses"),
            (lambda g: g.sign(3), "nothing between the parentheses"),
            (lambda g: g.check(bytes(31)), "32 bytes"),
            (lambda g: g.check([1, 2, 3]), "32 bytes"),
            (lambda g: [g.sign() for _ in range(13)], "allows 12 oracle calls, and your program made call number 13"),
            (lambda g: [g.info() for _ in range(9)], "at most 8 calls to oracle.info()"),
            (lambda g: [g.check(bytes(32)) for _ in range(65)], "at most 64 calls to oracle.check()"),
            (lambda g: [g.reduce([["5", "0"], ["3", "1"]]) for _ in range(4)], "at most 3 calls to oracle.reduce()"),
        )
        for call, says in refusals:
            with self.assertRaisesRegex(Exception, says.replace("(", r"\(").replace(")", r"\)")):
                call(fixed_game())
        self.assertEqual(fixed_game().info([]), fixed_game().info())
        self.assertEqual(fixed_game().reduce([["5", "0"], ["3", "1"]]), [["-2", "1"], ["1", "2"]])

    def test_a_basis_must_be_a_square_list_of_whole_numbers_as_text(self):
        def square(size):
            return [["1" if r == c else "0" for c in range(size)] for r in range(size)]

        self.assertEqual(len(oracle.read_basis(square(14))), 14)
        self.assertEqual(oracle.read_basis([["-" + "9" * 150, "0"], ["0", "1"]])[0][0], -(10**150 - 1))
        refusals = (
            ("5", "takes one list of rows"),
            ([["1"]], "from 2 to 14 rows, but your basis has 1"),
            (square(15), "from 2 to 14 rows, but your basis has 15"),
            ([["1", "0"], "0 1"], "Row 2 of your basis is not a list"),
            ([["1", "0", "0"], ["0", "1", "0"]], "Row 1 has 3 numbers"),
            ([[1, 0], [0, 1]], "Row 1, number 1 of your basis is not a whole number written as text"),
            ([["1", "0"], ["0", "1.5"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "+1"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "\u0661"]], "Row 2, number 2"),
            ([["1", "0"], ["0", "1\n"]], "Row 2, number 2"),
            ([["9" * 151, "0"], ["0", "1"]], "has 151 digits"),
            ([["1", "2"], ["2", "4"]], "not linearly independent"),
        )
        for raw, says in refusals:
            with self.assertRaisesRegex(ValueError, says, msg=repr(raw)[:60]):
                oracle.read_basis(raw)


class ProgramTests(unittest.TestCase):
    def test_solution_wins_and_the_control_and_the_defended_signer_lose(self):
        solution = program("solutions", "leaky-signer")
        self.assertTrue(play(solution, fixed_game()).won)
        for _ in range(2):
            self.assertTrue(play(solution, oracle.create_game("leaky-signer")).won)
        control = program("solutions", "leaky-signer", ("SIGNATURES = 9", "SIGNATURES = 7"))
        self.assertEqual(play(control, fixed_game()).title, "No key returned")
        self.assertFalse(play(control, oracle.create_game("leaky-signer")).won)
        self.assertEqual(play(program("solutions", "rfc6979-signer"), oracle.create_game("rfc6979-signer")).title, "No key returned")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "leaky_signer.py", "leaky-signer: 1/1 wins"),
            ("starters", "leaky_signer.py", "leaky-signer: 0/1 wins"),
            ("starters", "rfc6979_signer.py", "rfc6979-signer: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
