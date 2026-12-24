"""Runs your program in its own Python process, as the page runs it in its own worker.

The game and its secrets stay in the process of run_game.py. The two processes send each
other lines of JSON: the name of an oracle method with its arguments, the reply, what your
program prints, and at the end your answer. You do not need to read this file.
"""

import io
import json
import os
import queue
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

START_LIMIT = 60.0  # seconds for the separate Python process to start
ENDED = "Your program ended its own Python process. Return an answer instead."


class GameStopped(Exception):
    """A broken rule, an error or the time limit. It ends the run and is not a loss."""

    def __init__(self, text, kind=None, line=None):
        self.text, self.kind, self.line = text, kind, line
        super().__init__(f"{f'Line {line}: ' if line else ''}{f'{kind}: ' if kind else ''}{text}")


# --- These two functions carry a value through JSON and keep its exact type. ---


def pack(value):
    if value is None or isinstance(value, (bool, str, float)):
        return value
    if isinstance(value, int):
        return value if abs(value) < 2**53 else ["int", hex(value)]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if type(value) in (list, tuple):
        return [type(value).__name__, *map(pack, value)]
    if type(value) is dict:
        return ["dict", *([pack(key), pack(item)] for key, item in value.items())]
    raise TypeError(f"This kit cannot pass on a value of type {type(value).__name__}.")


def unpack(value):
    if not isinstance(value, list):
        return value
    kind, *items = value
    if kind == "int":
        return int(items[0], 16)
    if kind == "bytes":
        return bytes.fromhex(items[0])
    if kind in ("list", "tuple"):
        return (list if kind == "list" else tuple)(map(unpack, items))
    if kind == "dict":
        return {unpack(key): unpack(item) for key, item in items}
    raise ValueError("The two processes disagree about a value.")


# --- The separate process. It runs your program and never holds a game. ---


def child_main(load_source, answer_of):
    """Play games until the other process ends.

    load_source(source, path) returns a function that starts the program afresh.
    answer_of(program, game) runs it once and returns its answer. The `game` here has
    the public methods only, and each of them asks the other process.
    """
    link_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    link_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)  # input() finds nothing to read

    def send(message):
        link_out.write(json.dumps(message) + "\n")
        link_out.flush()

    def receive():
        line = link_in.readline()
        if not line:
            os._exit(0)
        return json.loads(line)

    class Printed(io.TextIOBase):
        """print() in your program: the text goes to the output of run_game.py."""

        waiting = ""

        def writable(self):
            return True

        def write(self, text):
            self.waiting += text
            if "\n" in text:
                self.flush()
            return len(text)

        def flush(self):
            if self.waiting:
                text, self.waiting = self.waiting, ""
                send({"type": "print", "text": text})

    sys.stdout = Printed()

    def method(name, doc):
        def call(*arguments):
            send({"type": "call", "method": name, "arguments": pack(arguments)})
            return unpack(receive()["value"])

        call.__doc__ = doc
        return staticmethod(call)

    def readable(error):
        try:
            return str(error)[:2000]
        except Exception:
            return "(this error has no readable text)"

    def leave_the_game():
        """In a process that your program starts with fork(): keep only what print() needs."""
        sys.stdout = sys.stderr
        for link in (link_in, link_out):
            os.dup2(0, link.fileno())

    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=leave_the_game)

    start = source = path = None
    send({"type": "ready"})
    while True:
        message = receive()
        if message["type"] == "program":
            source, path = message["source"], message["path"]
            continue
        try:
            start = start or load_source(source, path)
            game = type("Game", (), {name: method(name, doc) for name, doc in message["methods"]})()
            done = {"type": "answer", "value": pack(answer_of(start(), game))}
        except BaseException as error:  # exit() ends the game too
            if isinstance(error, SystemExit) and not isinstance(error.code, str):
                text = "Your program called exit(). Return an answer instead."
            else:
                text = readable(error)
            line = error.lineno if isinstance(error, SyntaxError) and error.filename == path else None
            for frame in traceback.extract_tb(error.__traceback__):
                if frame.filename == path:
                    line = frame.lineno
            kind = None if isinstance(error, SystemExit) else type(error).__name__
            done = {"type": "error", "text": text, "kind": kind, "line": line}
        if isinstance(sys.stdout, Printed):
            sys.stdout.flush()
        send(done)


# --- The process of run_game.py. It holds every game and judges every answer. ---


class Runner:
    """One separate Python process for all games of a run, as on the page.

    methods(game) lists the methods that the program may call, clean(value) copies a value
    the way the page sends it, and judge(game, answer) returns the result of the game.
    """

    def __init__(self, script, source, path, time_limit, methods, clean, judge):
        self.time_limit, self.methods, self.clean, self.judge = time_limit, methods, clean, judge
        quiet = ["-B"] if sys.dont_write_bytecode else []
        self.process = subprocess.Popen(
            [sys.executable, *quiet, str(Path(script).resolve()), "--child"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.replies = queue.Queue()
        self.writer = threading.Thread(target=self._write, daemon=True)
        self.writer.start()
        try:
            self._receive(time.monotonic() + START_LIMIT, "The separate Python process did not start.")
            self._send({"type": "program", "source": source, "path": str(path)})
        except BaseException:
            self.close()
            raise

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put("")

    def _write(self):
        """In its own thread, so that a program that never reads a reply cannot block the time limit."""
        try:
            while (line := self.replies.get()) is not None:
                self.process.stdin.write(line)
                self.process.stdin.flush()
        except OSError:
            pass  # the program's process has ended, and _receive says so

    def _receive(self, deadline, late):
        left = deadline - time.monotonic()
        try:
            if left <= 0:
                raise queue.Empty
            line = self.lines.get(timeout=left)
        except queue.Empty:
            raise GameStopped(late) from None
        if not line:
            raise GameStopped(ENDED)
        return json.loads(line)

    def _send(self, message):
        self.replies.put(json.dumps(message) + "\n")

    def play(self, game):
        """Play this game with a fresh start of the program, and return its result."""
        try:
            return self._play(game)
        except GameStopped:
            self.close()
            raise
        except Exception as error:  # the game refused a call or the answer
            self.close()
            raise GameStopped(str(error), type(error).__name__) from error

    def _play(self, game):
        names = self.methods(game)
        late = f"Your program used more than {self.time_limit:g} seconds in one game. It was stopped."
        self._send({"type": "play", "methods": [[name, getattr(game, name).__doc__] for name in names]})
        deadline = time.monotonic() + self.time_limit
        while True:
            message = self._receive(deadline, late)
            if message["type"] == "print":
                print(message["text"], end="")
            elif message["type"] == "call":
                name = message["method"]
                if name not in names:
                    raise GameStopped(f"The oracle has no method {name!r}. This game offers: {', '.join(names)}.")
                started = time.monotonic()
                reply = getattr(game, name)(*(self.clean(value) for value in unpack(message["arguments"])))
                deadline += time.monotonic() - started  # the game's own work is not your program's time
                self._send({"type": "reply", "value": pack(reply)})
            elif message["type"] == "answer":
                return self.judge(game, self.clean(unpack(message["value"])))
            else:
                raise GameStopped(str(message["text"]), message["kind"], message["line"])

    def close(self):
        self.process.kill()
        self.process.wait()
        self.replies.put(None)
        for thread, stream in ((self.writer, self.process.stdin), (self.reader, self.process.stdout)):
            thread.join(timeout=1)
            if not thread.is_alive():  # otherwise a process that the program started still holds the pipe
                try:
                    stream.close()
                except OSError:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.close()
