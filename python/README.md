# KEM Trap Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-kem-trap/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/broken_caller.py` and read it. It already contains two functions: `session_key`
   makes a session key in the same way as Bob, and `open_sealed` opens 16 bytes that he sealed with it.
2. Run it. It passes on Alice's ciphertext without a change, so it wins no games yet.

   ```sh
   python3 run_game.py starters/broken_caller.py
   ```

3. Change the program until it wins.
4. Then run the same program against the caller that handles the return code:

   ```sh
   python3 run_game.py starters/broken_caller.py --exercise safe-caller
   ```

On Windows, type `py` instead of `python3`.

## The game

Alice opens a connection to Bob with ML-KEM-768. She sends a ciphertext, and Bob gets their shared
secret from it with a function called Decaps. From the secret and the ciphertext he makes a session
key. With this key he seals (encrypts) a secret note of 16 bytes for Alice. You are on the path
between them.

| Exercise | What Bob does with the return code of Decaps |
| --- | --- |
| `broken-caller` | He never looks at it. He goes on with the 32 bytes that are in his output buffer, the memory where Decaps writes its result. He uses the same buffer for all connections. |
| `safe-caller` | He checks the length first and then a confirmation tag. He answers every failure with the same words. |

A confirmation tag is a check value made with the session key. It shows that the sender has the same
key. Your own connection sends the right tag for every ciphertext from `oracle.encapsulate()`. Alice's
connection always sends Alice's tag: you can replace only her ciphertext. The BROKEN caller never looks
at the tag.

Your program is a function `recover(oracle)`. It can use four methods:

| Method | What it returns | Limit in one game |
| --- | --- | --- |
| `oracle.info()` | `alice_ciphertext` (1088 bytes) and `greeting` (16 bytes) | 16 calls together with `encapsulate()` |
| `oracle.encapsulate()` | a new `ciphertext` for Bob and the `shared_secret` inside it | 16 calls together with `info()` |
| `oracle.connect(ciphertext)` | Bob's answer on a connection of your own. He seals the greeting there. | 8 calls together with `replace_alice()` |
| `oracle.replace_alice(ciphertext)` | Bob's answer on Alice's connection. He seals the note there. | 1 call |

An answer from Bob is a dictionary with `text`, `nonce` (16 random bytes, new in every answer) and
`sealed` (the 16 encrypted bytes). When the text is `handshake failed`, the other two are empty.
A ciphertext may have any length from 0 to 2048 bytes.

Return the note as exactly 16 bytes. You win a game when two things are true:

1. your 16 bytes are Alice's note;
2. Decaps refused the ciphertext that you put on Alice's connection, so its return code was not 0.

The second rule is there because anyone can open an ordinary session with Bob. A KEM does not say
who is calling. That is another mistake, and it needs no dropped return code.

Every game makes a new key pair, a new ciphertext from Alice and a new note. Bob has just served
another visitor, so a secret that you do not know is in his buffer when the game starts.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: Alice, Bob, the two callers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: ML-KEM-768 in plain Python, and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The ML-KEM code here is slow, and its running time depends on secret values. It is for this
classroom game only. Real software should use a maintained and reviewed library, and it should
check every return code.
