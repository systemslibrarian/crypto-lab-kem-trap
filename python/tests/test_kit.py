"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import hashlib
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
from labkit import mlkem768  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "stale-buffer.json").read_text(encoding="utf-8"))
GAME = FIXTURE["game"]
SOLUTION = ROOT / "solutions" / "broken_caller.py"
STARTER = ROOT / "starters" / "broken_caller.py"


def value(name):
    return bytes.fromhex(GAME[name])


def fixed_conversation():
    secret_key = value("bob_secret_key")
    public_key = secret_key[1152:2336]
    earlier, alice = (oracle.say_hello(*mlkem768.encaps(public_key, value(name))) for name in ("earlier_message", "alice_message"))
    return oracle.Conversation(public_key, secret_key, earlier, alice, value("note"))


FIXED = fixed_conversation()
ALICE = FIXED.alice.ciphertext
CUT = ALICE[:-1]
FLIPPED = bytes([ALICE[0] ^ 1]) + ALICE[1:]
MINE = oracle.say_hello(value("my_ciphertext"), value("my_shared_secret"))


def fixed_game(exercise="broken-caller"):
    return oracle.Game(exercise, FIXED, encapsulate=lambda: MINE, nonce=lambda: value("nonce"))


def open_reply(secret, ciphertext, reply):
    return oracle.seal(oracle.derive_session_key(secret, ciphertext), reply["nonce"], reply["sealed"])


def program(source):
    """Run a changed copy of the solution the way run_game.py does."""
    namespace = {name: getattr(run_game.helpers, name) for name in run_game.helpers.__all__}
    exec(compile(source, "<control>", "exec"), namespace)
    return namespace["recover"]


class MlKemTests(unittest.TestCase):
    def test_nist_examples_are_reproduced(self):
        seeds = FIXTURE["acvp_keygen"]
        public_key, secret_key = mlkem768.keygen(bytes.fromhex(seeds["d"]), bytes.fromhex(seeds["z"]))
        self.assertEqual(hashlib.sha256(public_key).hexdigest(), seeds["public_key_sha256"])
        self.assertEqual(hashlib.sha256(secret_key).hexdigest(), seeds["secret_key_sha256"])
        self.assertEqual(mlkem768.decaps(MINE.ciphertext, FIXED.secret_key), MINE.shared_secret)
        changed = {name: bytes.fromhex(text) for name, text in FIXTURE["acvp_modified"].items()}
        self.assertEqual(mlkem768.decaps(changed["ciphertext"], changed["secret_key"]), changed["shared_secret"])

    def test_fresh_keys_agree_and_a_changed_ciphertext_does_not(self):
        public_key, secret_key = mlkem768.keygen()
        self.assertEqual((len(public_key), len(secret_key)), (1184, 2400))
        ciphertext, secret = mlkem768.encaps(public_key)
        self.assertEqual(mlkem768.decaps(ciphertext, secret_key), secret)
        self.assertNotEqual(mlkem768.decaps(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), secret_key), secret)


class GameTests(unittest.TestCase):
    def test_the_fixture_is_reproduced(self):
        self.assertEqual((ALICE, FIXED.alice.shared_secret, FIXED.alice.tag), (value("alice_ciphertext"), value("alice_shared_secret"), value("alice_tag")))
        self.assertEqual(FIXED.earlier.shared_secret, value("earlier_shared_secret"))
        self.assertEqual(mlkem768.decaps(FLIPPED, FIXED.secret_key), value("flipped_shared_secret"))
        for secret, ciphertext, key in (("my_shared_secret", MINE.ciphertext, "own"), ("my_shared_secret", CUT, "cut"), ("flipped_shared_secret", FLIPPED, "flipped")):
            self.assertEqual(oracle.derive_session_key(value(secret), ciphertext), value(f"{key}_session_key"))
        for changed, sealed in ((CUT, "cut_sealed_note"), (FLIPPED, "flipped_sealed_note")):
            game = fixed_game()
            self.assertEqual(game.connect(MINE.ciphertext), {"text": "session established", "nonce": value("nonce"), "sealed": value("own_sealed_greeting")})
            self.assertEqual(game.replace_alice(changed)["sealed"], value(sealed))
            self.assertEqual(game.finish(FIXED.note).won, changed is CUT)

    def test_the_buffer_first_holds_the_secret_of_an_earlier_visitor(self):
        reply = fixed_game().replace_alice(CUT)
        self.assertEqual(open_reply(FIXED.earlier.shared_secret, CUT, reply), FIXED.note)
        self.assertNotEqual(open_reply(MINE.shared_secret, CUT, reply), FIXED.note)

    def test_the_safe_caller_fails_in_one_way_and_serves_honest_visitors(self):
        nothing = {"text": "handshake failed", "nonce": b"", "sealed": b""}
        game = oracle.create_game("safe-caller")
        alice, mine = game.info()["alice_ciphertext"], game.encapsulate()
        reply = game.connect(mine["ciphertext"])
        self.assertEqual(open_reply(mine["shared_secret"], mine["ciphertext"], reply), oracle.GREETING)
        for changed in (alice[:-1], bytes([alice[0] ^ 1]) + alice[1:], b"", bytes(1088)):
            self.assertEqual(game.connect(changed), nothing)
        self.assertEqual(game.replace_alice(mine["ciphertext"]), nothing)

    def test_each_win_condition_and_each_explanation(self):
        wrong = bytes(16)

        def title(answer, ciphertext=None, exercise="broken-caller"):
            game = fixed_game(exercise)
            game.encapsulate()
            if ciphertext is not None:
                game.replace_alice(ciphertext)
            result = game.finish(answer)
            self.assertEqual(result.won, result.title == "You read Alice's note")
            return result.title

        for changed in (CUT, ALICE + b"\0", b"", bytes(2048)):
            self.assertEqual(title(FIXED.note, changed), "You read Alice's note")
        self.assertEqual(title(FIXED.note), "You did not use Alice's connection")
        self.assertEqual(title(FIXED.note, MINE.ciphertext), "Read, but not through the dropped return code")
        self.assertEqual(title(wrong, CUT, "safe-caller"), "The SAFE caller sent no note")
        self.assertEqual(title(wrong, CUT), "That was not the key Bob used")
        self.assertEqual(title(wrong, ALICE), "Bob used the secret that he shares with Alice")
        self.assertEqual(title(wrong, ALICE, "safe-caller"), "Bob used the secret that he shares with Alice")
        self.assertEqual(title(wrong, FLIPPED), "Implicit rejection hid the key")
        self.assertEqual(title(wrong, MINE.ciphertext), "You opened a session of your own")

    def test_public_values_and_fresh_games(self):
        first, second = oracle.new_conversation(), oracle.new_conversation()
        for one, two in zip(first, second):
            self.assertNotEqual(one, two)
        game = oracle.create_game("broken-caller")
        info = game.info()
        self.assertEqual(set(info), {"alice_ciphertext", "greeting"})
        self.assertEqual((len(info["alice_ciphertext"]), info["greeting"]), (1088, b"Welcome, visitor"))
        self.assertEqual(set(game.encapsulate()), {"ciphertext", "shared_secret"})
        self.assertNotEqual(game.encapsulate(), game.encapsulate())
        changed = info["alice_ciphertext"][:-1]
        self.assertNotEqual(game.connect(changed), game.connect(changed))

    def test_wrong_types_sizes_and_too_many_calls_stop_the_game(self):
        for wrong in (None, "0" * 16, 7, [0] * 16, (b"a", b"b")):
            with self.assertRaises(TypeError):
                fixed_game().finish(wrong)
        for size in (0, 15, 17):
            with self.assertRaises(ValueError):
                fixed_game().finish(bytes(size))
        for name in ("connect", "replace_alice"):
            for wrong in ("text", 7, [1, 2, 3], None):
                with self.assertRaises(TypeError):
                    getattr(fixed_game(), name)(wrong)
            with self.assertRaises(ValueError):
                getattr(fixed_game(), name)(bytes(2049))
        for name in ("info", "encapsulate"):
            for wrong in ((0,), (False,), ("",), (b"",), ({},), (None, None), ([[]],)):
                with self.assertRaisesRegex(TypeError, "nothing between"):
                    getattr(fixed_game(), name)(*wrong)
            for nothing in ((None,), ([],), ((),)):  # The page takes these as no argument too.
                self.assertEqual(getattr(fixed_game(), name)(*nothing), getattr(fixed_game(), name)())
        game = fixed_game()
        game.replace_alice(CUT)
        with self.assertRaisesRegex(RuntimeError, "only once"):
            game.replace_alice(CUT)

        busy = fixed_game()
        busy.replace_alice(CUT)
        for _ in range(7):
            busy.connect(CUT)
        with self.assertRaisesRegex(RuntimeError, "8 ciphertexts"):
            busy.connect(CUT)
        for _ in range(8):
            game.info(), game.encapsulate()
        with self.assertRaisesRegex(RuntimeError, "at most 16"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_each_of_its_two_ideas_is_needed(self):
        source = SOLUTION.read_text(encoding="utf-8")
        flipped = source.replace("changed = alice[:-1]", "changed = bytes([alice[0] ^ 1]) + alice[1:]")
        unprepared = source.replace('    oracle.connect(mine["ciphertext"])\n', "")
        self.assertEqual(len({source, flipped, unprepared}), 3)
        for _ in range(3):
            self.assertTrue(run_game.play(program(source), "broken-caller").won)
            self.assertEqual(run_game.play(program(flipped), "broken-caller").title, "Implicit rejection hid the key")
            self.assertEqual(run_game.play(program(unprepared), "broken-caller").title, "That was not the key Bob used")

    def test_the_command_line_counts_wins_in_both_exercises(self):
        for path, options, line in (
            (SOLUTION, [], "broken-caller: 2/2 wins"),
            (SOLUTION, ["--exercise", "safe-caller"], "safe-caller: 0/2 wins"),
            (STARTER, [], "broken-caller: 0/2 wins"),
            (STARTER, ["--exercise", "safe-caller"], "safe-caller: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2", *options]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
