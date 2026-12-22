"""The KEM Trap game: Alice, Bob and the code that Bob wrote around ML-KEM-768.

Bob sends Alice a secret note, sealed with the session key of her connection. You are on
the path between them. You may open connections of your own, and you may replace Alice's
ciphertext once. Your job is to return her note.

In the exercise broken-caller, Bob drops the return code of Decaps. In the exercise
safe-caller, he handles it. This file is a separate Python version of the two callers on the
page. It uses only the Python standard library.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

from labkit import mlkem768

EXERCISES = ("broken-caller", "safe-caller")
NOTE_BYTES = 16
HANDSHAKE_LIMIT = 8  # connect() and replace_alice() together
PUBLIC_LIMIT = 16  # info() and encapsulate() together
CIPHERTEXT_LIMIT = 2048
GREETING = b"Welcome, visitor"

SESSION_LABEL = b"kem-trap/session-v1"
CONFIRM_LABEL = b"kem-trap/confirm-v1"
NOTE_LABEL = b"kem-trap/note-v1"

Hello = namedtuple("Hello", "ciphertext shared_secret tag")
Outcome = namedtuple("Outcome", "return_code established text keyed_on")
Replacement = namedtuple("Replacement", "ciphertext outcome")
Conversation = namedtuple("Conversation", "public_key secret_key earlier alice note")
Result = namedtuple("Result", "won title detail")


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def derive_session_key(shared_secret, ciphertext):
    """HKDF-SHA256 without a salt. The key depends on the secret and on the ciphertext."""
    first = _hmac(bytes(32), shared_secret)
    return _hmac(first, SESSION_LABEL + ciphertext + b"\x01")


def confirmation_tag(session_key, ciphertext):
    """The tag that proves: I hold the same session key for this ciphertext."""
    return _hmac(session_key, CONFIRM_LABEL + ciphertext)


def seal(session_key, nonce, message):
    """XOR 16 bytes with a pad that depends on the session key and a new nonce."""
    pad = _hmac(session_key, NOTE_LABEL + nonce)
    return bytes(a ^ b for a, b in zip(message, pad))


def say_hello(ciphertext, shared_secret):
    tag = confirmation_tag(derive_session_key(shared_secret, ciphertext), ciphertext)
    return Hello(ciphertext, shared_secret, tag)


def new_hello(public_key):
    return say_hello(*mlkem768.encaps(public_key))


def new_conversation():
    public_key, secret_key = mlkem768.keygen()
    return Conversation(public_key, secret_key, new_hello(public_key), new_hello(public_key), secrets.token_bytes(NOTE_BYTES))


def decaps_into(buffer, ciphertext, secret_key):
    """This lab's model of Decaps as a library call: a return code, and a secret written into Bob's buffer.

    A wrong length gives -1 and leaves the buffer as it was. A changed ciphertext of the right
    length gives 0, because implicit rejection is not an error.
    """
    if len(ciphertext) != mlkem768.CIPHERTEXT_BYTES:
        return -1
    buffer[:] = mlkem768.decaps(ciphertext, secret_key)
    return 0


def broken_receiver(buffer, ciphertext, secret_key):
    """The BROKEN caller: it stores the return code and never looks at it."""
    return_code = decaps_into(buffer, ciphertext, secret_key)
    return Outcome(return_code, True, "session established", bytes(buffer))


def safe_receiver(ciphertext, secret_key, tag):
    """The SAFE caller: it checks the length, then the confirmation tag, and fails in one way only."""
    if len(ciphertext) != mlkem768.CIPHERTEXT_BYTES:
        return Outcome(-1, False, "handshake failed", b"")
    secret = mlkem768.decaps(ciphertext, secret_key)
    expected = confirmation_tag(derive_session_key(secret, ciphertext), ciphertext)
    if not hmac.compare_digest(expected, tag):
        return Outcome(0, False, "handshake failed", secret)
    return Outcome(0, True, "session established", secret)


def judge(answer, conversation, replacement=None):
    """Check one answer and name the first thing that went wrong."""
    if replacement is None:
        return Result(False, "You did not use Alice's connection", "your program never called oracle.replace_alice(ciphertext)")
    ciphertext, outcome = replacement
    note_read = answer == conversation.note
    decaps_refused = outcome.return_code != 0
    if note_read and decaps_refused:
        safe = safe_receiver(ciphertext, conversation.secret_key, conversation.alice.tag)
        return Result(True, "You read Alice's note", f"Bob dropped return code {outcome.return_code}; the SAFE caller answers the same ciphertext with '{safe.text}'")
    if note_read:
        return Result(False, "Read, but not through the dropped return code", "Decaps took your ciphertext, so you opened an ordinary session; send one that Decaps refuses")
    if not outcome.established:
        return Result(False, "The SAFE caller sent no note", f"Bob answered '{outcome.text}', so your answer was a guess")
    if decaps_refused:
        return Result(False, "That was not the key Bob used", "which secret did Decaps write into Bob's buffer last, and which ciphertext did you send?")
    if ciphertext == conversation.alice.ciphertext:
        return Result(False, "Bob used the secret that he shares with Alice", "you passed on her ciphertext without a change")
    if mlkem768.decaps(ciphertext, conversation.secret_key) == hashlib.shake_256(conversation.secret_key[-32:] + ciphertext).digest(32):
        return Result(False, "Implicit rejection hid the key", "your ciphertext has the right length, so Decaps returned J(z || c), which nobody outside can compute")
    return Result(False, "You opened a session of your own", "Decaps took your ciphertext and returned 0, so there was no refusal that Bob could ignore")


def _need_nothing(arguments, name):
    """info() and encapsulate() take no argument. As on the page, None or an empty list counts as none."""
    if arguments not in ((), (None,), ([],), ((),)):
        raise TypeError(f"Call oracle.{name}() with nothing between the parentheses.")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, conversation=None, encapsulate=None, nonce=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._conversation = conversation or new_conversation()
        self._new_hello = encapsulate or (lambda: new_hello(self._conversation.public_key))
        self._new_nonce = nonce or (lambda: secrets.token_bytes(NOTE_BYTES))
        self._buffer = bytearray(secrets.token_bytes(32))  # Bob's output buffer. Nobody clears it.
        self._own = {}
        self._handshakes = 0
        self._public_calls = 0
        self._replacement = None
        earlier = self._conversation.earlier
        self._receive(earlier.ciphertext, earlier.tag)

    def _receive(self, ciphertext, tag):
        if self._exercise == "safe-caller":
            return safe_receiver(ciphertext, self._conversation.secret_key, tag)
        return broken_receiver(self._buffer, ciphertext, self._conversation.secret_key)

    def _reply(self, outcome, ciphertext, message):
        if not outcome.established:
            return {"text": outcome.text, "nonce": b"", "sealed": b""}
        nonce = self._new_nonce()
        key = derive_session_key(outcome.keyed_on, ciphertext)
        return {"text": outcome.text, "nonce": nonce, "sealed": seal(key, nonce, message)}

    def _count_public(self):
        self._public_calls += 1
        if self._public_calls > PUBLIC_LIMIT:
            raise RuntimeError(f"this game allows at most {PUBLIC_LIMIT} calls to info() and encapsulate()")

    def _count_handshake(self, ciphertext, name):
        self._handshakes += 1
        if self._handshakes > HANDSHAKE_LIMIT:
            raise RuntimeError(f"over budget: Bob answers {HANDSHAKE_LIMIT} ciphertexts in one game")
        if not isinstance(ciphertext, bytes):
            raise TypeError(f"oracle.{name}(ciphertext) needs one value of type bytes")
        if len(ciphertext) > CIPHERTEXT_LIMIT:
            raise ValueError(f"oracle.{name}(ciphertext) takes at most {CIPHERTEXT_LIMIT} bytes, but you sent {len(ciphertext)}")

    def info(self, *nothing):
        """The public facts: Alice's ciphertext, and the greeting that Bob sends to every visitor."""
        self._count_public()
        _need_nothing(nothing, "info")
        return {"alice_ciphertext": self._conversation.alice.ciphertext, "greeting": GREETING}

    def encapsulate(self, *nothing):
        """A new ciphertext for Bob and the secret inside it. Anyone can make this pair."""
        self._count_public()
        _need_nothing(nothing, "encapsulate")
        hello = self._new_hello()
        self._own[hello.ciphertext] = hello
        return {"ciphertext": hello.ciphertext, "shared_secret": hello.shared_secret}

    def connect(self, ciphertext):
        """Open a connection of your own. Bob seals his greeting on it."""
        self._count_handshake(ciphertext, "connect")
        hello = self._own.get(ciphertext, self._conversation.alice)
        return self._reply(self._receive(ciphertext, hello.tag), ciphertext, GREETING)

    def replace_alice(self, ciphertext):
        """Put your ciphertext on Alice's connection in place of hers. Bob seals the note on it."""
        self._count_handshake(ciphertext, "replace_alice")
        if self._replacement is not None:
            raise RuntimeError("Alice opens one connection per game, so oracle.replace_alice(ciphertext) works only once")
        outcome = self._receive(ciphertext, self._conversation.alice.tag)
        self._replacement = Replacement(ciphertext, outcome)
        return self._reply(outcome, ciphertext, self._conversation.note)

    def finish(self, answer):
        if not isinstance(answer, bytes):
            raise TypeError(f"recover(oracle) must return Alice's note as {NOTE_BYTES} bytes (type bytes)")
        if len(answer) != NOTE_BYTES:
            raise ValueError(f"recover(oracle) must return exactly {NOTE_BYTES} bytes, but it returned {len(answer)}")
        return judge(answer, self._conversation, self._replacement)


def create_game(exercise):
    return Game(exercise)
