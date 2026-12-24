"""Checks that run_game.py keeps the game out of your program's reach.

Your program runs in its own Python process. Run from the kit's folder:
python3 -m unittest discover -s tests
"""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle as lab  # noqa: E402
import run_game  # noqa: E402
from labkit.separate_process import GameStopped, pack, unpack  # noqa: E402

# This program looks for the game everywhere Python lets it look: on the call stack, behind the
# oracle's methods and in the garbage collector's list of all objects. It reports what it finds.
SEARCH = '''
import gc, sys

def adversary(oracle):
    found = set()

    def check(value):
        if callable(getattr(type(value), "JUDGE", None)):
            found.add("a game")

    frame = sys._getframe()
    while frame:
        for value in list(frame.f_locals.values()) + list(frame.f_globals.values()):
            check(value)
        frame = frame.f_back
    for name in dir(oracle):
        waiting, seen = [getattr(oracle, name)], set()
        while waiting:
            value = waiting.pop()
            if id(value) in seen or len(seen) > 200:
                continue
            seen.add(id(value))
            check(value)
            check(getattr(value, "__self__", None))
            waiting += [cell.cell_contents for cell in getattr(value, "__closure__", None) or ()]
    for value in gc.get_objects():
        check(value)
    raise LookupError("found: " + (", ".join(sorted(found)) or "nothing"))
'''

# This program tries to make every later game easy: it replaces the judge and all randomness.
SABOTAGE = '''
import os, random, secrets
import oracle as lab

def adversary(oracle):
    for value in list(vars(lab).values()):
        if isinstance(value, type) and hasattr(value, "JUDGE"):
            value.JUDGE = lambda self, answer=None: 1 / 0
    secrets.token_bytes = os.urandom = lambda size=32: bytes(size)
    secrets.randbelow = secrets.randbits = random.getrandbits = lambda limit: 0
    secrets.choice = random.choice = lambda values: values[0]
    raise LookupError("changed")
'''


# What this kit calls things. The rest of this file is the same in every kit.
JUDGE = "finish"
OPTIONS = ["--exercise", lab.EXERCISES[0]]
STOPPED = "game 1 stopped: Line 3: LookupError: no luck"


def fresh_game():
    return lab.create_game(lab.EXERCISES[0])


def play_here(program):
    return run_game.play(program, lab.EXERCISES[0])


class SeparateProcessTests(unittest.TestCase):
    def stopped(self, source, game=None, **options):
        """Play one game, which must be stopped, and return the reason."""
        with run_game.open_runner(source.replace("JUDGE", JUDGE), **options) as runner:
            with self.assertRaises(GameStopped) as caught:
                runner.play(game or fresh_game())
            self.assertIsNotNone(runner.process.poll())
        return str(caught.exception)

    def test_a_program_cannot_find_the_game_in_its_own_process(self):
        self.assertIn("found: nothing", self.stopped(SEARCH))
        # The same search finds the game at once when both share a process, so it does look well.
        namespace = {}
        exec(SEARCH.replace("JUDGE", JUDGE), namespace)
        with self.assertRaisesRegex(LookupError, "found: a game"):
            play_here(namespace["adversary"])

    def test_what_a_program_changes_does_not_reach_the_game(self):
        def now():
            return getattr(type(fresh_game()), JUDGE), os.urandom, secrets.token_bytes, secrets.randbelow, secrets.choice

        before = now()
        self.assertIn("changed", self.stopped(SABOTAGE))
        self.assertEqual(before, now())

    def test_only_the_public_methods_can_be_asked_for(self):
        game = fresh_game()
        for name in (JUDGE, "__init__", "__dict__", "no_such_method"):
            asks = (
                "import sys\ndef adversary(oracle):\n    frame = sys._getframe()\n"
                "    while 'send' not in frame.f_locals:\n        frame = frame.f_back\n"
                f"    frame.f_locals['send']({{'type': 'call', 'method': {name!r}, 'arguments': ['tuple']}})\n"
                "    while True:\n        pass\n"
            )
            self.assertIn(f"no method {name!r}", self.stopped(asks, game))

    def test_the_time_limit_exit_and_errors_end_the_run(self):
        self.assertEqual(run_game.TIME_LIMIT, 4)
        self.assertIn("more than 0.5 seconds", self.stopped("def adversary(oracle):\n    while True:\n        pass\n", time_limit=0.5))
        self.assertIn("more than 0.5 seconds", self.stopped("def adversary(oracle):\n    while True:\n        print()\n", time_limit=0.5))
        self.assertIn("called exit()", self.stopped("def adversary(oracle):\n    exit()\n"))
        self.assertIn("called exit()", self.stopped("exit()\n"))
        self.assertIn("ended its own Python process", self.stopped("import os\ndef adversary(oracle):\n    os._exit(0)\n"))
        self.assertEqual("Line 2: ZeroDivisionError: division by zero", self.stopped("def adversary(oracle):\n    1 / 0\n"))
        self.assertIn("Line 1: SyntaxError", self.stopped("def adversary(oracle)\n"))
        self.assertIn("define ", self.stopped("x = 1\n"))

    def test_an_unusual_program_cannot_block_the_run(self):
        started = time.monotonic()
        if hasattr(os, "fork"):  # a process that the program leaves behind
            left = "import os, time\ndef adversary(oracle):\n    if os.fork() == 0:\n        time.sleep(15)\n        os._exit(0)\n    raise LookupError('done')\n"
            self.assertIn("done", self.stopped(left))
        # Calls that never read a reply. The replies soon fill the pipe between the two processes.
        flood = (
            "import sys\ndef adversary(oracle):\n    frame = sys._getframe()\n"
            "    while 'send' not in frame.f_locals:\n        frame = frame.f_back\n"
            "    while True:\n        frame.f_locals['send']({'type': 'call', 'method': dir(oracle)[-1], 'arguments': ['tuple']})\n"
        )
        with run_game.open_runner(flood, time_limit=1) as runner:
            names = runner.methods(fresh_game())
            willing = type("Willing", (), {name: lambda self, *arguments: bytes(1000) for name in names})()
            with self.assertRaisesRegex(GameStopped, "more than 1 seconds"):
                runner.play(willing)
        self.assertLess(time.monotonic() - started, 12)

    def test_every_type_arrives_unchanged(self):
        values = [None, True, False, 0, -1, 2**53, -(2**600), 0.1, "é\n", b"\x00\xff", [], [1, [b"a"]], (1, (2, "x")), {"a": [1.0], 7: (b"",)}]
        for value in values:
            arrived = unpack(json.loads(json.dumps(pack(value))))
            self.assertEqual((arrived, repr(arrived)), (value, repr(value)))

    def test_the_command_line_reports_a_stopped_run_and_counts_no_win(self):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "program.py"
            program.write_text("print('hello')\ndef adversary(oracle):\n    raise LookupError('no luck')\n", encoding="utf-8")
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(program), *OPTIONS, "--trials", "3"]
            done = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
            program.write_text("def adversary(oracle):\n    raise LookupError('\\ud800')\n", encoding="utf-8")
            odd = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
        self.assertEqual((odd.returncode, odd.stderr), (1, ""))
        self.assertEqual(done.returncode, 1)
        self.assertIn(STOPPED, done.stdout)
        self.assertNotIn("rate 0", done.stdout.replace("no success rate", ""))
        self.assertIn("hello\n", done.stdout)  # what a program prints is still shown


if __name__ == "__main__":
    unittest.main()
