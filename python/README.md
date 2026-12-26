# Nonce Lattice Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/leaky_signer.py` and read it. It already asks for 9 signatures and turns the
   numbers into Python numbers.
2. Run it. It returns 32 zero bytes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/leaky_signer.py
   ```

3. Change the program until it wins.
4. Copy your finished program into `starters/rfc6979_signer.py` and run that file. No game is won
   there, and you find out why.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | The signer makes every nonce k | `leaked_bits` |
| --- | --- | --- |
| `leaky_signer.py` | as a new random number below 2^224, so its top 32 bits are 0 | 32 |
| `rfc6979_signer.py` | with RFC 6979, from the private key and the message, so no bit of it is known | 0 |

Every game makes a new private key d on the curve secp256k1. The signer signs the messages
`nonce-lattice sample 1`, `nonce-lattice sample 2` and so on with ECDSA. Every signature satisfies

    s = k^-1 (h + r*d) mod n

where n is the order of the curve, h is the SHA-256 hash of the message as a number below n, and
k is the nonce.

Your program `recover(oracle)` may call:

- `oracle.info()`: a dictionary with `curve`, `order` (n, as decimal text), `leaked_bits` and
  `public_key` (65 bytes). Free, up to 8 calls.
- `oracle.sign()`: the next signature, as a dictionary with `h`, `r` and `s`, each as decimal text.
  At most 12 signatures in one game.
- `oracle.reduce(rows)`: this lab's LLL with delta = 3/4, the same reduction as on the page. It takes
  a square basis of 2 to 14 rows. Every number is written as text, such as `"-42"`, with at most 150
  digits, and the rows must be linearly independent. It returns the reduced rows, again as text.
  Free, up to 3 calls.
- `oracle.check(key)`: `True` when the 32 bytes are the signer's private key. Free, up to 64 calls.

It returns the private key d as 32 bytes, most significant byte first: `d.to_bytes(32, "big")`.

You win a game when both are true:

1. d·G is the signer's public key. G is the fixed base point of the curve.
2. Your program asked for at most 9 signatures.

A wrong return type, a wrong argument or one call too many is an error, and the game ends at the
first broken rule, even when your program catches the error. An error is never a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first. The two files hold the
  same program.
- `oracle.py`: the signer and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: ECDSA on secp256k1, the LLL reduction and small helper functions, in plain Python, for
  this game only. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The signer here is a small teaching program. It leaks nonce bits on purpose, and it makes no attempt
to hide its timing. Real systems should use a maintained and reviewed library.
